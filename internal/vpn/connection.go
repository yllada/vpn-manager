// Package vpn provides VPN connection management functionality.
// This file contains connection logic: Connect, Disconnect, and related helpers.
package vpn

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/yllada/vpn-manager/internal/daemon"
	"github.com/yllada/vpn-manager/internal/errors"
	"github.com/yllada/vpn-manager/internal/eventbus"
	"github.com/yllada/vpn-manager/internal/logger"
	"github.com/yllada/vpn-manager/internal/resilience"
	"github.com/yllada/vpn-manager/internal/vpn/profile"
	"github.com/yllada/vpn-manager/internal/vpn/security"
	vpntypes "github.com/yllada/vpn-manager/internal/vpn/types"
)

// Connect initiates a VPN connection for the specified profile.
// Returns an error if a connection is already active for this profile.
func (m *Manager) Connect(profileID string, username string, password string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Check for existing active connection
	if conn, exists := m.connections[profileID]; exists {
		if conn.Status == StatusConnected || conn.Status == StatusConnecting {
			return ErrAlreadyConnected
		}
	}

	// Domain-level mutual exclusion: refuse to start a second tunnel while any
	// OTHER tunnel (any protocol) is already connected or connecting. This is
	// the single source of truth — the UI's ConnectExclusive is a friendlier
	// front end for the same rule, but it only covers the window's connect
	// buttons and does not reach tray / external / programmatic triggers.
	if m.hasOtherActiveTunnel(profileID) {
		return ErrOtherTunnelActive
	}

	// Get the profile
	profile, err := m.profileManager.Get(profileID)
	if err != nil {
		return fmt.Errorf("profile not found: %w", err)
	}

	// Use profile's username if not provided
	if username == "" {
		username = profile.Username
	}

	// Mark profile as used
	if err := m.profileManager.MarkUsed(profileID); err != nil {
		logger.LogWarn("vpn", "Failed to mark profile as used: %v", err)
	}

	// Create new connection
	conn := &Connection{
		Profile:   profile,
		Status:    StatusConnecting,
		StartTime: time.Now(),
		stopChan:  make(chan struct{}),
	}

	m.connections[profileID] = conn

	// Emit connection starting event
	eventbus.Emit(eventbus.EventConnectionStarting, "Manager", eventbus.ConnectionEventData{
		ProfileID:   profileID,
		ProfileName: profile.Name,
	})

	// Use NetworkManager if enabled and available
	if profile.UseNetworkManager && m.nmBackend.IsAvailable() {
		resilience.SafeGoWithName("vpn-nm-connection", func() {
			m.runNMConnection(conn, username, password)
		})
	} else {
		// Start connection in goroutine (direct OpenVPN)
		resilience.SafeGoWithName("vpn-openvpn-connection", func() {
			m.runConnection(conn, username, password)
		})
	}

	return nil
}

// hasOtherActiveTunnel reports whether any tunnel OTHER than profileID is
// currently connected or connecting. Called with m.mu held. This is the
// domain-level mutual-exclusion check: the single source of truth that no second
// tunnel may start while another is up, regardless of which path (panel, tray,
// or programmatic) initiated the connect.
func (m *Manager) hasOtherActiveTunnel(profileID string) bool {
	for id, c := range m.connections {
		if id == profileID {
			continue
		}
		c.mu.RLock()
		active := c.Status == StatusConnected || c.Status == StatusConnecting
		c.mu.RUnlock()
		if active {
			return true
		}
	}
	for _, c := range m.otherConns {
		if c.Status == StatusConnected || c.Status == StatusConnecting {
			return true
		}
	}
	return false
}

// Disconnect terminates an active VPN connection.
// Returns an error if no connection exists for the specified profile.
func (m *Manager) Disconnect(profileID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	conn, exists := m.connections[profileID]
	if !exists {
		return ErrNotConnected
	}

	conn.mu.Lock()
	conn.Status = StatusDisconnecting
	useNM := false
	nmConnName := ""
	if conn.Profile != nil {
		useNM = conn.Profile.UseNetworkManager
		nmConnName = conn.Profile.NMConnectionName
	}
	conn.mu.Unlock()

	// Mark this as a user-requested disconnect BEFORE signalling stop, so the
	// monitor never mistakes it for an unexpected drop and engages the network
	// lock. Set before close() so the flag is visible by the time the daemon is
	// told to stop and the status turns "disconnected".
	conn.userDisconnect.Store(true)

	// Signal the connection to stop (this triggers monitorDaemonConnection to disconnect)
	select {
	case <-conn.stopChan:
		// Already closed
	default:
		close(conn.stopChan)
	}

	// Use NetworkManager to disconnect if that was used for connection
	if useNM && m.nmBackend.IsAvailable() && nmConnName != "" {
		if err := m.nmBackend.Disconnect(nmConnName); err != nil {
			logger.LogDebug("vpn", "NM disconnect failed: %v, trying daemon", err)
		}
	}

	// Disconnect via daemon (the daemon manages the OpenVPN process). Capture the
	// error but keep tearing down local state (security features, registry) — then
	// surface it at the end. A swallowed failure here would let callers (e.g. the
	// mutual-exclusion path) believe the tunnel is gone when the OpenVPN process
	// may still be running.
	var daemonErr error
	if daemon.IsDaemonAvailable() {
		client := &daemon.OpenVPNClient{}
		if err := client.Disconnect(profileID); err != nil {
			// "no connection found" means the daemon already reaped the process
			// (e.g. an external drop the process-monitor caught first). The tunnel
			// is gone, so that is success from our side — do NOT surface it as a
			// disconnect failure (it would show a spurious error on the disconnect
			// button and make the mutual-exclusion gate think teardown failed). Only
			// a genuine failure propagates.
			if strings.Contains(err.Error(), "no connection found") {
				logger.LogDebug("vpn", "daemon had no connection for %s (already gone)", profileID)
			} else {
				logger.LogWarn("vpn", "Daemon disconnect failed: %v", err)
				daemonErr = fmt.Errorf("daemon disconnect failed for %s: %w", profileID, err)
			}
		}
	}

	// Wait a moment for cleanup
	time.Sleep(CleanupDelay)

	// Disable kill switch, DNS and IPv6 protection if no other connections
	// remain, restoring the system to its pre-VPN state on user disconnect.
	// Shared by every protocol's disconnect path; a no-op while another tunnel
	// is still active. (Shutdown hooks also restore these on app exit; this
	// covers the normal disconnect path.)
	// At this point m.connections still holds the record being torn down and
	// m.mu is held: count it as active and skip while another tunnel is up.
	m.teardownTunnelSecurityLocked(1)

	// Update status
	conn.mu.Lock()
	conn.Status = StatusDisconnected
	conn.mu.Unlock()

	// Stop traffic statistics collection
	if summary := m.StopStatsCollection(); summary != nil {
		logger.LogInfo("vpn", "Session stats: ↓%d MB ↑%d MB duration=%v",
			summary.TotalBytesIn/(1024*1024),
			summary.TotalBytesOut/(1024*1024),
			summary.Duration.Round(time.Second))
	}

	// Stop connection-quality measurement (M3).
	m.StopQualityMonitor()

	delete(m.connections, profileID)

	logger.LogDebug("vpn", "Disconnected from %s", profileID)

	// Emit event
	eventbus.Emit(eventbus.EventConnectionClosed, "Manager", eventbus.ConnectionEventData{
		ProfileID: profileID,
	})

	return daemonErr
}

// drainWG tears down a WireGuard interface through the daemon. Best-effort on
// shutdown: when the daemon is absent the interface is left as-is and the
// caller logs rather than failing the whole shutdown.
var drainWG = func(iface string) error {
	if !daemon.IsDaemonAvailable() {
		return fmt.Errorf("daemon not available")
	}
	return (&daemon.WireGuardClient{}).Disconnect(iface)
}

// drainTS stops Tailscale through the daemon. Best-effort, same contract as drainWG.
var drainTS = func() error {
	if !daemon.IsDaemonAvailable() {
		return fmt.Errorf("daemon not available")
	}
	return (&daemon.TailscaleClient{}).Down()
}

// DisconnectAll disconnects all active VPN connections.
// Used during graceful shutdown.
func (m *Manager) DisconnectAll() error {
	m.mu.Lock()
	profileIDs := make([]string, 0, len(m.connections))
	for id := range m.connections {
		profileIDs = append(profileIDs, id)
	}
	// Snapshot non-OpenVPN entries (WireGuard/Tailscale) registered via the
	// cross-protocol registry. They never flow through m.connections, so the
	// loop below would not see them; without draining them the VPNs stay up
	// after the app exits.
	others := make([]ActiveConnection, 0, len(m.otherConns))
	for _, c := range m.otherConns {
		others = append(others, c)
	}
	m.mu.Unlock()

	var errs errors.ErrorList
	for _, id := range profileIDs {
		if err := m.Disconnect(id); err != nil {
			errs.Add(err)
		}
	}

	for _, c := range others {
		var err error
		switch c.Protocol {
		case vpntypes.ProtocolWireGuard:
			err = drainWG(c.Iface)
		case vpntypes.ProtocolTailscale:
			err = drainTS()
		default:
			continue
		}
		if err != nil {
			logger.LogWarn("vpn", "failed to drain %s connection %s: %v", c.Protocol, c.ID, err)
			errs.Add(err)
		}
		m.UnregisterConnection(c.ID)
	}

	return errs.Combined()
}

// AdoptRunningConnections reconciles the GUI's connection registry with VPNs the
// daemon is already running. The daemon outlives the GUI, so after the GUI is
// restarted (or crashes) while a VPN stays up, the daemon still reports the
// profile connected but the fresh GUI's registry is empty — the connection shows
// as disconnected and clicking Connect fails with "already connected". Adopting
// registers each live daemon connection so the UI reflects it, Disconnect works,
// and the connection monitor re-applies the security features (kill switch, DNS,
// IPv6) and arms the drop-lock. Call once at startup.
func (m *Manager) AdoptRunningConnections() {
	if !daemon.IsDaemonAvailable() {
		return
	}
	client := &daemon.OpenVPNClient{}
	active, err := client.List()
	if err != nil {
		logger.LogDebug("vpn", "Could not list daemon connections to adopt: %v", err)
		return
	}
	m.adoptConnections(active)
}

// adoptConnections registers the daemon's active OpenVPN connections into the
// local registry. Split out from AdoptRunningConnections so it can be tested
// without a running daemon.
func (m *Manager) adoptConnections(active []daemon.OpenVPNStatusResult) {
	for _, st := range active {
		if st.Status != "connected" && st.Status != "connecting" {
			continue
		}

		prof, err := m.profileManager.Get(st.ProfileID)
		if err != nil {
			// The daemon is running a profile this GUI doesn't know about. Don't
			// fabricate one; leave it for DetectOrphanedVPN to surface.
			logger.LogWarn("vpn", "Daemon is running unknown profile %s; not adopting", st.ProfileID)
			continue
		}

		m.mu.Lock()
		if _, exists := m.connections[st.ProfileID]; exists {
			m.mu.Unlock()
			continue
		}
		// Reflect the daemon's actual status: a record can be "connecting" (handshake
		// not yet complete, IP still empty). Registering it as Connected would flash
		// a bogus "connected, no IP" state until the monitor's first poll corrects it.
		status := StatusConnected
		if st.Status == "connecting" {
			status = StatusConnecting
		}
		conn := &Connection{
			Profile:   prof,
			Status:    status,
			IPAddress: st.IPAddress,
			StartTime: time.Now(), // best effort; the original start time is not tracked across restarts
			stopChan:  make(chan struct{}),
		}
		m.connections[st.ProfileID] = conn
		m.mu.Unlock()

		logger.LogInfo("vpn", "Adopted running VPN connection for profile %s (ip: %s)", prof.Name, st.IPAddress)

		// The monitor's first poll sees "connected" and runs
		// enablePostConnectionFeatures (re-applies kill switch/DNS/IPv6, captures
		// tunIface/serverIP for the drop-lock) and emits the established event.
		monitorStarter(m, conn)
	}
}

// shouldEngageNetworkLock reports whether an unexpected tunnel drop should trip
// the Auto-mode network lock. Only an established tunnel (wasConnected) that
// dropped WITHOUT the user asking to disconnect, while the kill switch is in Auto
// mode, engages it: Always mode is already blocking, Off does nothing, a
// user-requested disconnect must never lock the network, and a connect that never
// established (wasConnected=false) has nothing to protect.
func shouldEngageNetworkLock(wasConnected, userRequested bool, mode security.KillSwitchMode) bool {
	return wasConnected && !userRequested && mode == security.KillSwitchAuto
}

// monitorStarter launches the per-connection daemon monitor. It is a package var
// so tests can substitute it and avoid spinning a real daemon-polling goroutine.
var monitorStarter = func(m *Manager, conn *Connection) {
	resilience.SafeGoWithName("vpn-adopt-monitor", func() {
		m.monitorDaemonConnection(conn)
	})
}

// tunnelSecurityShouldTeardown reports whether the shared tunnel security
// teardown should run given how many tunnels are still up INCLUDING the one
// being torn down (callersActive: 0 for the WireGuard path, which has already
// unregistered; 1 for the OpenVPN path, whose record is still present). The
// caller must hold m.mu (read or write).
func (m *Manager) tunnelSecurityShouldTeardown(callersActive int) bool {
	return len(m.connections)+len(m.otherConns)-callersActive == 0
}

// teardownTunnelSecurityLocked disables kill switch, DNS and IPv6 protection
// when no other active tunnel remains. See tunnelSecurityShouldTeardown for
// callersActive. The caller must hold m.mu (read or write).
func (m *Manager) teardownTunnelSecurityLocked(callersActive int) {
	if !m.tunnelSecurityShouldTeardown(callersActive) {
		return
	}
	if m.killSwitch != nil {
		if err := m.killSwitch.Disable(); err != nil {
			logger.LogWarn("killswitch", "failed to disable: %v", err)
		}
	}
	if m.dnsProtection != nil {
		if err := m.dnsProtection.Disable(); err != nil {
			logger.LogWarn("dns", "failed to disable: %v", err)
		}
	}
	if m.ipv6Protection != nil {
		if err := m.ipv6Protection.Disable(); err != nil {
			logger.LogWarn("ipv6", "failed to disable: %v", err)
		}
	}
	if m.appTunnel != nil && m.appTunnel.IsEnabled() {
		if err := m.appTunnel.Disable(); err != nil {
			logger.LogWarn("apptunnel", "failed to disable: %v", err)
		}
	}
}

// TeardownTunnelSecurity restores the system to its pre-VPN state when a
// tunnel is torn down and no other tunnel remains active. Call it after
// unregistering the connection being disconnected. It is a no-op while any
// other tunnel is still up.
func (m *Manager) TeardownTunnelSecurity() {
	m.mu.RLock()
	defer m.mu.RUnlock()
	m.teardownTunnelSecurityLocked(0)
}

// EstablishTunnelSecurity arms the protocol-agnostic post-connection security
// features (kill switch, DNS protection, IPv6 protection) for a confirmed
// tunnel. OpenVPN calls it from runPostConnectionFeatures; WireGuard and
// Tailscale reach it through their onEstablished hooks, so protection is no
// longer OpenVPN-only. vpnIP is empty for non-OpenVPN tunnels (the kill
// switch then locks everything down without a server exception).
func (m *Manager) EstablishTunnelSecurity(vpnIface, vpnIP string) {
	if m.killSwitch != nil {
		switch m.killSwitch.GetMode() {
		case security.KillSwitchAlways:
			if err := m.killSwitch.Enable(vpnIface, vpnIP); err != nil {
				logger.LogWarn("killswitch", "failed to enable: %v", err)
			}
		case security.KillSwitchAuto:
			// Clear any network lock left over from a previous unexpected drop.
			if err := m.killSwitch.Disable(); err != nil {
				logger.LogDebug("killswitch", "no prior network lock to clear: %v", err)
			}
		}
	}
	if m.dnsProtection != nil {
		dnsServers := m.dnsProtection.ConfiguredServers()
		if err := m.dnsProtection.Enable(vpnIface, dnsServers); err != nil {
			logger.LogWarn("dns", "failed to enable: %v", err)
		}
	}
	if m.ipv6Protection != nil {
		// The tunnel's server side does not provide IPv6 (OpenVPN configs here
		// are IPv4; WireGuard/Tailscale have no server endpoint to trust), so
		// the safe choice blocks IPv6 to prevent leaks.
		if err := m.ipv6Protection.Enable(vpnIface, false); err != nil {
			logger.LogWarn("ipv6", "failed to enable: %v", err)
		}
	}
}

// runPostConnectionFeatures applies the protocol-agnostic security features
// for a connection and starts stats collection. It is the single entry point
// every protocol reaches once its tunnel is confirmed up.
func (m *Manager) runPostConnectionFeatures(conn *Connection) {
	tunIface := m.detectTunInterface()
	vpnServerIP := m.getVPNServerIP(conn.Profile)

	// Remember these so the Auto-mode network lock can, on an unexpected drop,
	// keep the VPN server reachable (otherwise reconnection would be blocked).
	conn.mu.Lock()
	conn.tunIface = tunIface
	conn.serverIP = vpnServerIP
	conn.mu.Unlock()

	m.EstablishTunnelSecurity(tunIface, vpnServerIP)

	// Split Tunnel Routes for the NetworkManager backend only.
	// With direct OpenVPN both modes are handled by the daemon via OpenVPN's own
	// --route options (include: routes into the tunnel; exclude: routes around it
	// via net_gateway), so nothing is applied here. The NetworkManager backend
	// does not go through those args, so its routes are still applied separately.
	if conn.Profile.SplitTunnelEnabled && len(conn.Profile.SplitTunnelRoutes) > 0 {
		if conn.Profile.UseNetworkManager {
			resilience.SafeGoWithName("vpn-split-tunnel-routes", func() {
				m.applySplitTunnelRoutes(conn)
			})
		}
	}

	// Stats Collection
	m.StartStatsCollection(conn.Profile.ID, vpntypes.ProviderOpenVPN, tunIface, vpnServerIP)

	// Connection quality (M3): live latency toward the real VPN server endpoint
	// for the stats panel. No-op when already measuring the same target.
	m.StartQualityMonitor(tunIface, vpnServerIP)
}

// enablePostConnectionFeatures enables kill switch, split tunneling, and stats
// after a successful VPN connection. Used by both direct OpenVPN and NetworkManager paths.
func (m *Manager) enablePostConnectionFeatures(conn *Connection) {
	m.runPostConnectionFeatures(conn)
}

// runNMConnection executes VPN connection via NetworkManager.
// This shows the VPN icon in the system panel.
func (m *Manager) runNMConnection(conn *Connection, username, password string) {
	logger.LogDebug("vpn", "Starting NetworkManager connection to %s", conn.Profile.Name)

	// First, ensure the profile is imported to NetworkManager
	connName := conn.Profile.NMConnectionName
	if connName == "" {
		// Import the profile
		var err error
		connName, err = m.nmBackend.ImportProfile(conn.Profile.ConfigPath, conn.Profile.Name)
		if err != nil {
			logger.LogError("vpn", "Failed to import profile to NetworkManager: %v", err)
			m.handleConnectionError(conn, fmt.Errorf("failed to import to NetworkManager: %w", err))
			return
		}

		// Save the connection name to the profile
		conn.Profile.NMConnectionName = connName
		_ = m.profileManager.Save()
		logger.LogDebug("vpn", "Imported to NetworkManager as '%s'", connName)
	} else {
		// Connection exists - ensure password storage is enabled
		// This fixes existing connections that have password-flags=1
		_ = m.nmBackend.FixPasswordFlags(connName)
	}

	// Connect using NetworkManager (this also saves credentials permanently)
	var err error
	if conn.Profile.RequiresOTP {
		// For OTP, password includes OTP appended
		err = m.nmBackend.ConnectWithSecrets(connName, username, password, "")
	} else {
		err = m.nmBackend.Connect(connName, username, password)
	}

	if err != nil {
		logger.LogError("vpn", "NetworkManager connection failed: %v", err)
		m.handleConnectionError(conn, err)
		return
	}

	// Monitor connection status
	ticker := time.NewTicker(StatusCheckInterval)
	defer ticker.Stop()

	timeout := time.After(NMConnectionTimeout)

	for {
		select {
		case <-conn.stopChan:
			// Disconnection requested
			return
		case <-timeout:
			logger.LogError("vpn", "Connection timeout")
			m.handleConnectionError(conn, fmt.Errorf("connection timeout"))
			return
		case <-ticker.C:
			connected, name, ip := m.nmBackend.GetStatus()
			if connected && (name == connName || strings.Contains(name, conn.Profile.Name)) {
				conn.mu.Lock()
				conn.Status = StatusConnected
				conn.IPAddress = ip
				profileID := conn.Profile.ID
				profileName := conn.Profile.Name
				conn.mu.Unlock()
				logger.LogDebug("vpn", "Connected via NetworkManager - IP: %s", ip)

				// Emit connection established event
				eventbus.Emit(eventbus.EventConnectionEstablished, "Manager", eventbus.ConnectionEventData{
					ProfileID:   profileID,
					ProfileName: profileName,
					IPAddress:   ip,
				})

				// Enable post-connection features (kill switch, split tunnel, stats)
				m.enablePostConnectionFeatures(conn)
				return
			}
		}
	}
}

// daemonStatusErrorThreshold is the number of consecutive daemon status errors
// that force the GUI to mark a connection disconnected. Below this, a dead or
// wedged daemon must not leave the UI "connected" indefinitely; at or above it,
// the monitor drops the connection and emits EventConnectionClosed, matching the
// daemon-side dead-process path.
const daemonStatusErrorThreshold = 5

// monitorTickInterval is how often monitorDaemonConnection polls the daemon for
// status. Declared as a var so tests can shrink it for fast, deterministic runs.
var monitorTickInterval = 2 * time.Second

// daemonStatus is a seam over the daemon openvpn.status call made by
// monitorDaemonConnection. Production returns the live status; tests stub it to
// drive the desync guard without a daemon.
var daemonStatus = func(profileID string) (*daemon.OpenVPNStatusResult, error) {
	c := &daemon.OpenVPNClient{}
	return c.Status(profileID)
}

// desyncCounter tracks consecutive daemon-status errors for a single connection
// monitor. fail() returns true when the threshold is reached; ok() resets it.
type desyncCounter struct {
	n int
}

func (d *desyncCounter) fail() bool {
	d.n++
	return d.n >= daemonStatusErrorThreshold
}

func (d *desyncCounter) ok() {
	d.n = 0
}

// runConnection executes the VPN connection via the daemon.
// The daemon handles all privileged operations (no pkexec needed).
func (m *Manager) runConnection(conn *Connection, username string, password string) {
	logger.LogDebug("vpn", "Starting connection to %s", conn.Profile.Name)
	logger.LogDebug("vpn", "Configuration file: %s", conn.Profile.ConfigPath)

	// Check daemon availability
	if !daemon.IsDaemonAvailable() {
		err := fmt.Errorf("vpn-managerd daemon is not running. Install and start it with: sudo ./build/install-daemon.sh")
		logger.LogError("vpn", "%v", err)
		m.handleConnectionError(conn, err)
		return
	}

	client := &daemon.OpenVPNClient{}

	params := daemon.OpenVPNConnectParams{
		ProfileID:         conn.Profile.ID,
		ConfigPath:        conn.Profile.ConfigPath,
		Username:          username,
		Password:          password,
		SplitTunnelEnable: conn.Profile.SplitTunnelEnabled,
		SplitTunnelMode:   conn.Profile.SplitTunnelMode,
		SplitTunnelRoutes: conn.Profile.SplitTunnelRoutes,
	}

	result, err := client.Connect(params)
	if err != nil {
		logger.LogError("vpn", "Daemon connection failed: %v", err)
		m.handleConnectionError(conn, err)
		return
	}

	logger.LogInfo("vpn", "OpenVPN started via daemon, PID: %d", result.PID)

	// Start monitoring the connection status via daemon
	m.monitorDaemonConnection(conn)
}

// monitorDaemonConnection monitors an OpenVPN connection managed by the daemon.
func (m *Manager) monitorDaemonConnection(conn *Connection) {
	ticker := time.NewTicker(monitorTickInterval)
	defer ticker.Stop()

	profileID := conn.Profile.ID
	wasConnected := false
	desync := &desyncCounter{}

	for {
		select {
		case <-conn.stopChan:
			// Disconnection requested - just exit, Disconnect() handles the daemon call
			return

		case <-ticker.C:
			status, err := daemonStatus(profileID)
			if err != nil {
				logger.LogDebug("vpn", "Error getting daemon status: %v", err)
				// A wedged/dead daemon must not leave the UI "connected" forever.
				// After N consecutive status errors, treat it as a real disconnect.
				if desync.fail() {
					m.handleDesync(conn, fmt.Errorf("daemon status unavailable %d times in a row; assuming disconnected: %v", desync.n, err))
					return
				}
				continue
			}
			desync.ok()

			conn.mu.Lock()
			switch status.Status {
			case "connected":
				if !wasConnected {
					conn.Status = StatusConnected
					conn.IPAddress = status.IPAddress
					wasConnected = true
					logger.LogInfo("vpn", "Connected via daemon - IP: %s", status.IPAddress)

					// Emit connection established event
					eventbus.Emit(eventbus.EventConnectionEstablished, "Manager", eventbus.ConnectionEventData{
						ProfileID:   profileID,
						ProfileName: conn.Profile.Name,
						IPAddress:   status.IPAddress,
					})

					// Enable post-connection features
					conn.mu.Unlock()
					m.enablePostConnectionFeatures(conn)
					conn.mu.Lock()
				}

			case "disconnected", "error":
				if wasConnected || status.Status == "error" {
					conn.Status = StatusDisconnected
					if status.LastError != "" {
						conn.LastError = status.LastError
						conn.Status = StatusError
					}
					lockIface := conn.tunIface
					lockServer := conn.serverIP
					// Snapshot the auth-failure callback (M7): when the daemon reports an
					// authentication failure on a profile that was not configured for OTP,
					// fire it so the UI can prompt for an OTP token and retry with
					// RequiresOTP enabled. The callback was wired at connect time but
					// previously never invoked, leaving the "intelligent OTP fallback" dead.
					authFailed := conn.onAuthFailed
					authProfile := conn.Profile
					authProfileRequiresOTP := authProfile.RequiresOTP
					conn.mu.Unlock()

					if status.Status == "error" && authFailed != nil &&
						!authProfileRequiresOTP && isAuthFailure(status.LastError) {
						authFailed(authProfile, true)
					}

					// Network lock: an established tunnel dropped without the user
					// asking to disconnect. In Auto mode the kill switch stays out
					// of the way while connected, so engage the block now to stop
					// traffic leaking in the clear until the VPN comes back. Use
					// Enable (block everything EXCEPT the tunnel and the VPN server)
					// — NOT block-all — so the server the VPN must reconnect to stays
					// reachable; otherwise the lock would strand the user. Always
					// mode is already blocking; Off does nothing.
					if m.killSwitch != nil &&
						shouldEngageNetworkLock(wasConnected, conn.userDisconnect.Load(), m.killSwitch.GetMode()) {
						if err := m.killSwitch.Enable(lockIface, lockServer); err != nil {
							logger.LogWarn("killswitch", "failed to engage network lock after drop: %v", err)
						} else {
							logger.LogWarn("killswitch", "VPN tunnel dropped — network locked (VPN server still reachable for reconnect; Auto kill switch)")
						}
					}

					// Emit disconnection event
					eventbus.Emit(eventbus.EventConnectionClosed, "Manager", eventbus.ConnectionEventData{
						ProfileID: profileID,
					})

					// Clean up (drop path): remove the record and tear down the
					// shared security so an unrequested drop never leaves the
					// firewall armed behind a tunnel the GUI no longer tracks.
					m.dropCleanup(profileID)
					return
				}

			case "connecting":
				conn.Status = StatusConnecting
			}
			conn.mu.Unlock()
		}
	}
}

// dropCleanup tears down a connection that ended without going through the
// user's Disconnect path — the daemon reported it down, or the monitor lost
// track of it (desync). It removes the record from the registry, stops the
// quality monitor, and runs the shared security teardown (no-op while another
// tunnel is still active). Guarded by a seam so tests can stub the whole body.
func (m *Manager) dropCleanup(profileID string) {
	dropCleanupFn(m, profileID)
}

// dropCleanupFn is the real body of dropCleanup. Declared as a var so tests
// can substitute a stub that records the call without triggering the GTK
// event bus or a daemon RPC.
var dropCleanupFn = func(m *Manager, profileID string) {
	m.mu.Lock()
	delete(m.connections, profileID)
	m.mu.Unlock()
	m.StopQualityMonitor()
	m.mu.Lock()
	m.teardownTunnelSecurityLocked(0)
	m.mu.Unlock()
}

// handleDesync marks a daemon-monitored connection as disconnected after the
// daemon-status poll kept failing (dead/wedged daemon). It mirrors the
// "disconnected" path of monitorDaemonConnection: set the status, emit
// EventConnectionClosed, then drop the record and tear down shared security.
func (m *Manager) handleDesync(conn *Connection, err error) {
	logger.LogWarn("vpn", "Daemon desync: assuming %s disconnected: %v", conn.Profile.Name, err)

	conn.mu.Lock()
	conn.Status = StatusDisconnected
	conn.LastError = err.Error()
	profileID := conn.Profile.ID
	conn.mu.Unlock()

	eventbus.Emit(eventbus.EventConnectionClosed, "Manager", eventbus.ConnectionEventData{
		ProfileID: profileID,
	})

	// Remove from the registry and tear down shared security (kill switch/
	// DNS/IPv6) if this was the last tunnel. Before the fix this branch only
	// deleted the record, so a dead daemon left the firewall armed with no
	// tunnel behind it.
	m.dropCleanup(profileID)
}

// isAuthFailure reports whether a daemon-reported LastError indicates an
// authentication failure (as opposed to a TLS or route error). It drives the
// intelligent OTP fallback (M7).
func isAuthFailure(lastError string) bool {
	return strings.Contains(strings.ToLower(lastError), "authentication failed") ||
		strings.Contains(lastError, "AUTH_FAILED")
}

// handleConnectionError handles connection errors
func (m *Manager) handleConnectionError(conn *Connection, err error) {
	logger.LogError("vpn", "%v", err)
	conn.mu.Lock()
	conn.Status = StatusError
	conn.LastError = err.Error()
	profileID := conn.Profile.ID
	profileName := conn.Profile.Name
	conn.mu.Unlock()

	// Emit connection failed event
	eventbus.Emit(eventbus.EventConnectionFailed, "Manager", eventbus.ConnectionEventData{
		ProfileID:   profileID,
		ProfileName: profileName,
		Error:       err,
	})

	if conn.logHandler != nil {
		conn.logHandler(fmt.Sprintf("Error: %v", err))
	}
}

// Auxiliary functions

func checkCommandExists(command string) bool {
	_, err := exec.LookPath(command)
	return err == nil
}

// SetLogHandler sets a handler for connection logs
func (c *Connection) SetLogHandler(handler func(string)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.logHandler = handler
}

// SetOnAuthFailed sets a callback for authentication failures.
// The callback receives the profile and a boolean indicating if OTP might be needed.
// This is used for intelligent OTP fallback - when auth fails without OTP,
// the UI can prompt for OTP and retry.
func (c *Connection) SetOnAuthFailed(handler func(prof *profile.Profile, needsOTP bool)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onAuthFailed = handler
}

// GetStatus returns the current connection status
func (c *Connection) GetStatus() ConnectionStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Status
}

// GetUptime returns the connection uptime
func (c *Connection) GetUptime() time.Duration {
	if c.Status != StatusConnected {
		return 0
	}
	return time.Since(c.StartTime)
}

// UpdateStats updates the connection statistics from the tun interface.
// Returns true if stats were updated successfully.
func (c *Connection) UpdateStats() bool {
	if c.Status != StatusConnected {
		return false
	}

	// Find the tun interface
	tunInterface := ""
	files, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return false
	}
	for _, f := range files {
		if strings.HasPrefix(f.Name(), "tun") {
			tunInterface = f.Name()
			break
		}
	}
	if tunInterface == "" {
		return false
	}

	// Read TX bytes from /sys/class/net/<iface>/statistics/tx_bytes
	txPath := fmt.Sprintf("/sys/class/net/%s/statistics/tx_bytes", tunInterface)
	txData, err := os.ReadFile(txPath)
	if err != nil {
		return false
	}
	txBytes, err := strconv.ParseUint(strings.TrimSpace(string(txData)), 10, 64)
	if err != nil {
		return false
	}

	// Read RX bytes from /sys/class/net/<iface>/statistics/rx_bytes
	rxPath := fmt.Sprintf("/sys/class/net/%s/statistics/rx_bytes", tunInterface)
	rxData, err := os.ReadFile(rxPath)
	if err != nil {
		return false
	}
	rxBytes, err := strconv.ParseUint(strings.TrimSpace(string(rxData)), 10, 64)
	if err != nil {
		return false
	}

	c.mu.Lock()
	c.BytesSent = txBytes
	c.BytesRecv = rxBytes
	c.mu.Unlock()

	return true
}

// getVPNServerIP extracts the VPN server IP from the profile config
func (m *Manager) getVPNServerIP(prof *profile.Profile) string {
	if prof == nil || prof.ConfigPath == "" {
		return ""
	}

	data, err := os.ReadFile(prof.ConfigPath)
	if err != nil {
		logger.LogDebug("vpn", "Failed to read config for server IP: %v", err)
		return ""
	}

	// Look for "remote <ip/hostname> <port>" directive
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "remote ") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				// parts[1] is the server address (could be IP or hostname)
				serverAddr := parts[1]
				// Check if it's already an IP
				if ip := net.ParseIP(serverAddr); ip != nil {
					return serverAddr
				}
				// Try to resolve hostname
				ips, err := net.LookupIP(serverAddr)
				if err == nil && len(ips) > 0 {
					// Prefer IPv4
					for _, ip := range ips {
						if ip.To4() != nil {
							return ip.String()
						}
					}
					return ips[0].String()
				}
				logger.LogDebug("vpn", "Could not resolve server hostname: %s", serverAddr)
				return serverAddr // Return hostname as fallback
			}
		}
	}

	return ""
}
