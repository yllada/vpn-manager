// Package vpn provides VPN connection management functionality.
// This file contains the Manager type which orchestrates VPN connections
// using OpenVPN or OpenVPN3 as the underlying tunnel implementation.
package vpn

import (
	"context"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yllada/vpn-manager/internal/daemon"
	"github.com/yllada/vpn-manager/internal/errors"
	"github.com/yllada/vpn-manager/internal/logger"
	"github.com/yllada/vpn-manager/internal/resilience"
	"github.com/yllada/vpn-manager/internal/shutdown"
	"github.com/yllada/vpn-manager/internal/vpn/health"
	"github.com/yllada/vpn-manager/internal/vpn/network"
	"github.com/yllada/vpn-manager/internal/vpn/profile"
	"github.com/yllada/vpn-manager/internal/vpn/security"
	"github.com/yllada/vpn-manager/internal/vpn/stats"
	"github.com/yllada/vpn-manager/internal/vpn/trust"
	"github.com/yllada/vpn-manager/internal/vpn/tunnel"
	vpntypes "github.com/yllada/vpn-manager/internal/vpn/types"
)

// Common errors - re-exported from errors package for convenience.
var (
	ErrAlreadyConnected  = errors.ErrAlreadyConnected
	ErrOtherTunnelActive = errors.ErrOtherTunnelActive
	ErrNotConnected      = errors.ErrNotConnected
	ErrConnectionFailed  = errors.ErrConnectionFailed
)

// ConnectionStatus is an alias for vpntypes.ConnectionStatus.
// Using alias allows local code to use the type without package prefix.
type ConnectionStatus = vpntypes.ConnectionStatus

// Status constants aliased from vpntypes package.
const (
	StatusDisconnected  = vpntypes.StatusDisconnected
	StatusConnecting    = vpntypes.StatusConnecting
	StatusConnected     = vpntypes.StatusConnected
	StatusDisconnecting = vpntypes.StatusDisconnecting
	StatusError         = vpntypes.StatusError
)

// Connection represents an active VPN connection.
// It tracks connection state, statistics, and provides methods for management.
type Connection struct {
	// Profile is the VPN profile associated with this connection.
	Profile *profile.Profile
	// Status is the current connection status.
	Status ConnectionStatus
	// StartTime is when the connection was initiated.
	StartTime time.Time
	// BytesSent is the total bytes transmitted.
	BytesSent uint64
	// BytesRecv is the total bytes received.
	BytesRecv uint64
	// IPAddress is the assigned VPN IP address.
	IPAddress string
	// LastError contains the last error message if Status is StatusError.
	LastError string

	mu           sync.RWMutex
	stopChan     chan struct{}
	logHandler   func(string)
	onAuthFailed func(profile *profile.Profile, needsOTP bool)
	// userDisconnect marks a disconnect the user requested, so the connection
	// monitor can tell it apart from an unexpected tunnel drop: only the latter
	// engages the Auto-mode network lock.
	userDisconnect atomic.Bool
	// tunIface and serverIP are captured at connect time so the Auto-mode network
	// lock can, on an unexpected drop, block everything EXCEPT the VPN server —
	// otherwise the lock would block the very server the VPN must reach to
	// reconnect, stranding the user. (Guarded by mu.)
	tunIface string
	serverIP string
}

// Manager orchestrates VPN connections.
// It maintains a registry of active connections and provides methods
// to connect, disconnect, and query connection status.
type Manager struct {
	profileManager *profile.ProfileManager
	connections    map[string]*Connection
	// otherConns holds live WireGuard/Tailscale connections, which do not flow
	// through Manager.Connect. Unified with connections by ActiveConnections().
	otherConns       map[string]ActiveConnection
	healthChecker    *health.Checker
	killSwitch       *security.KillSwitch
	appTunnel        *tunnel.AppTunnel
	providerRegistry *vpntypes.ProviderRegistry
	nmBackend        *network.NMBackend      // NetworkManager backend for system VPN icon
	qualityMonitor   *network.QualityMonitor // M3: live connection-quality measurement
	qualityMu        sync.Mutex              // Guards qualityMonitor (created on connect, stopped on disconnect)

	// Security features
	dnsProtection  *security.DNSProtection
	ipv6Protection *security.IPv6Protection

	// Trust management (uses Coordinator pattern)
	trustCoordinator *trust.Coordinator

	// Traffic statistics
	statsManager *stats.StatsManager

	mu sync.RWMutex
}

// NewManager creates a new VPN connection manager.
// It initializes the profile manager and prepares the connection registry.
func NewManager() (*Manager, error) {
	pm, err := profile.NewProfileManager()
	if err != nil {
		return nil, errors.WrapError(err, "failed to initialize profile manager")
	}

	m := &Manager{
		profileManager:   pm,
		connections:      make(map[string]*Connection),
		otherConns:       make(map[string]ActiveConnection),
		providerRegistry: vpntypes.NewProviderRegistry(),
		killSwitch:       security.NewKillSwitch(),
		appTunnel:        tunnel.NewAppTunnel(),
		nmBackend:        network.NewNMBackend(),
		dnsProtection:    security.NewDNSProtection(),
		ipv6Protection:   security.NewIPv6Protection(),
	}

	// Initialize health checker with default config
	// Use HealthAdapter to implement health.ConnectionProvider interface
	m.healthChecker = health.NewChecker(NewHealthAdapter(m), health.DefaultConfig())

	// Initialize traffic statistics (non-fatal if it fails)
	if statsManager, err := stats.NewStatsManager(""); err != nil {
		logger.LogWarn("vpn", "Failed to initialize stats manager: %v (traffic statistics will be unavailable)", err)
	} else {
		m.statsManager = statsManager
		// M8: enforce retention on startup so old traffic records are pruned.
		if err := statsManager.Cleanup(stats.DefaultRetentionDays); err != nil {
			logger.LogWarn("vpn", "Failed to prune old stats records: %v", err)
		}
	}

	// Register shutdown hooks
	m.registerShutdownHooks()

	// Fix password-flags for all existing VPN connections
	// This ensures reconnection works without asking for password
	m.FixAllVPNConnections()

	return m, nil
}

// registerShutdownHooks registers cleanup functions for graceful shutdown.
func (m *Manager) registerShutdownHooks() {
	sm := shutdown.GetShutdownManager()

	// Stop trust management first
	sm.Register("trust-stop", shutdown.PriorityFirst, func(ctx context.Context) error {
		logger.LogInfo("Shutdown: Stopping trust management")
		m.StopTrustManagement()
		return nil
	})

	// Disconnect all VPNs first
	sm.Register("vpn-disconnect-all", shutdown.PriorityFirst, func(ctx context.Context) error {
		logger.LogInfo("Shutdown: Disconnecting all VPN connections")
		return m.DisconnectAll()
	})

	// Restore DNS settings
	sm.Register("dns-restore", shutdown.PriorityLow, func(ctx context.Context) error {
		logger.LogInfo("Shutdown: Restoring DNS settings")
		return m.dnsProtection.Disable()
	})

	// Restore IPv6 settings
	sm.Register("ipv6-restore", shutdown.PriorityLow, func(ctx context.Context) error {
		logger.LogInfo("Shutdown: Restoring IPv6 settings")
		return m.ipv6Protection.Disable()
	})

	// Disable kill switch
	sm.Register("killswitch-disable", shutdown.PriorityLow, func(ctx context.Context) error {
		logger.LogInfo("Shutdown: Force-disabling kill switch")
		return m.killSwitch.ForceDisable()
	})

	// Stop health checker
	sm.Register("health-checker-stop", shutdown.PriorityNormal, func(ctx context.Context) error {
		m.StopHealthChecker()
		return nil
	})

	// Close stats manager
	sm.Register("stats-close", shutdown.PriorityLow, func(ctx context.Context) error {
		if m.statsManager != nil {
			logger.LogInfo("Shutdown: Closing stats manager")
			return m.statsManager.Close()
		}
		return nil
	})

	// Stop connection-quality measurement (M3).
	sm.Register("quality-stop", shutdown.PriorityLow, func(ctx context.Context) error {
		m.StopQualityMonitor()
		return nil
	})
}

// DNSProtection returns the DNS protection manager.
func (m *Manager) DNSProtection() *security.DNSProtection {
	return m.dnsProtection
}

// IPv6Protection returns the IPv6 protection manager.
func (m *Manager) IPv6Protection() *security.IPv6Protection {
	return m.ipv6Protection
}

// HealthChecker returns the health checker instance.
func (m *Manager) HealthChecker() *health.Checker {
	return m.healthChecker
}

// StartHealthChecker starts the health monitoring goroutine.
func (m *Manager) StartHealthChecker() {
	if m.healthChecker != nil {
		m.healthChecker.Start()
	}
}

// StopHealthChecker stops the health monitoring goroutine.
func (m *Manager) StopHealthChecker() {
	if m.healthChecker != nil {
		m.healthChecker.Stop()
	}
}

// ProfileManager returns the associated profile manager.
func (m *Manager) ProfileManager() *profile.ProfileManager {
	return m.profileManager
}

// ProviderRegistry returns the provider registry.
func (m *Manager) ProviderRegistry() *vpntypes.ProviderRegistry {
	return m.providerRegistry
}

// RegisterProvider adds a VPN provider to the registry.
func (m *Manager) RegisterProvider(provider vpntypes.VPNProvider) {
	m.providerRegistry.Register(provider)
}

// GetProvider returns a provider by type.
func (m *Manager) GetProvider(providerType vpntypes.VPNProviderType) (vpntypes.VPNProvider, bool) {
	return m.providerRegistry.Get(providerType)
}

// AvailableProviders returns all available providers on this system.
func (m *Manager) AvailableProviders() []vpntypes.VPNProvider {
	return m.providerRegistry.Available()
}

// NetworkManagerAvailable returns true if NetworkManager backend is available.
func (m *Manager) NetworkManagerAvailable() bool {
	return m.nmBackend != nil && m.nmBackend.IsAvailable()
}

// FixAllVPNConnections fixes password-flags for all existing VPN connections.
// This ensures that reconnection works without asking for password again.
// Should be called at startup to fix any legacy connections.
func (m *Manager) FixAllVPNConnections() {
	if m.nmBackend == nil || !m.nmBackend.IsAvailable() {
		return
	}

	fixed, err := m.nmBackend.FixAllVPNConnections()
	if err != nil {
		logger.LogWarn("vpn", "Failed to fix VPN connections: %v", err)
		return
	}

	if fixed > 0 {
		logger.LogDebug("vpn", "Fixed password-flags for %d connection(s) - reconnection will now work without password", fixed)
	}
}

// KillSwitch returns the kill switch instance
func (m *Manager) KillSwitch() *security.KillSwitch {
	return m.killSwitch
}

// ApplyKillSwitchConfig applies persisted kill switch settings to the runtime
// kill switch. Without this the mode chosen in Preferences is written to config
// but the runtime object stays KillSwitchOff, so enablePostConnectionFeatures
// never arms it on connect — the kill switch silently does nothing. Call this at
// startup and whenever the setting changes.
func (m *Manager) ApplyKillSwitchConfig(mode string, allowLAN bool) {
	if m.killSwitch == nil {
		return
	}
	m.killSwitch.SetAllowLAN(allowLAN)
	m.killSwitch.SetMode(security.ParseKillSwitchMode(mode))
}

// ApplyDNSConfig applies persisted DNS protection settings to the runtime DNS
// protection object. Like the kill switch, the mode chosen in Preferences is
// written to config but the runtime object keeps its defaults until this maps
// config → runtime, so the configured resolver (cloudflare/google/custom) is
// never applied on connect. Call this at startup and whenever the setting
// changes. Takes primitives so the vpn package need not import internal/config.
func (m *Manager) ApplyDNSConfig(mode string, customDNS []string, blockDoH, blockDoT bool) {
	if m.dnsProtection == nil {
		return
	}
	m.dnsProtection.SetConfig(security.ParseDNSConfig(mode, customDNS, blockDoH, blockDoT))

	// Live re-apply: if a VPN is currently connected, re-apply DNS now so the
	// change takes effect immediately instead of only on the next connect.
	// Disable() reverts the previous resolver (this is what makes switching a
	// resolver back to "System" actually revert); for non-off modes Enable()
	// reassigns the new servers. Mirrors ApplyKillSwitchConfig's live behaviour.
	conn, ok := m.activeConnection()
	if !ok {
		return
	}
	conn.mu.RLock()
	tunIface := conn.tunIface
	conn.mu.RUnlock()
	if tunIface == "" {
		return
	}

	off := m.dnsProtection.Mode() == security.DNSProtectionOff
	servers := m.dnsProtection.ConfiguredServers()
	reapplyDNSAsync(m.dnsProtection, tunIface, servers, off)
}

// activeConnection returns the first connection currently in the Connected
// state, if any. Used by live-apply paths that need the running tun interface.
func (m *Manager) activeConnection() (*Connection, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, conn := range m.connections {
		conn.mu.RLock()
		status := conn.Status
		conn.mu.RUnlock()
		if status == StatusConnected {
			return conn, true
		}
	}
	return nil, false
}

// reapplyDNSAsync re-applies DNS protection off the GTK main thread so a slow
// daemon round-trip never blocks the UI. Declared as a package var so tests can
// substitute a synchronous recorder and assert the trigger logic without a
// running daemon or goroutine-timing flakiness.
var reapplyDNSAsync = func(dp *security.DNSProtection, tunIface string, servers []string, off bool) {
	resilience.SafeGoWithName("vpn-dns-reapply", func() {
		if err := dp.Disable(); err != nil {
			logger.LogWarn("dns", "live re-apply: disable failed: %v", err)
		}
		if off {
			return
		}
		if err := dp.Enable(tunIface, servers); err != nil {
			logger.LogWarn("dns", "live re-apply: enable failed: %v", err)
		}
	})
}

// ApplyIPv6Config applies persisted IPv6 protection settings to the runtime
// IPv6 protection object. Without this the mode chosen in Preferences never
// reaches the runtime, so IPv6 leak protection stays at its default and the
// user's choice is silently ignored on connect. Call this at startup and
// whenever the setting changes. Takes primitives so the vpn package need not
// import internal/config.
func (m *Manager) ApplyIPv6Config(mode string) {
	if m.ipv6Protection == nil {
		return
	}
	// WebRTC port-blocking was removed from the product: blocking STUN/TURN
	// ports did not stop the real browser IP leak (host candidates), broke
	// legitimate real-time apps, and is redundant with the tunnel + kill switch.
	// Always disabled now.
	m.ipv6Protection.SetConfig(security.ParseIPv6Config(mode, false))
}

// AppTunnel returns the per-app tunnel manager.
func (m *Manager) AppTunnel() *tunnel.AppTunnel {
	return m.appTunnel
}

// =============================================================================
// TRAFFIC STATISTICS
// =============================================================================

// StatsManager returns the traffic statistics manager.
// May return nil if stats initialization failed.
func (m *Manager) StatsManager() *stats.StatsManager {
	return m.statsManager
}

// StartStatsCollection begins traffic statistics collection for a connection.
// Call this when a VPN connection is established.
// Returns the session ID for tracking, or empty string if stats unavailable.
func (m *Manager) StartStatsCollection(profileID string, providerType vpntypes.VPNProviderType, vpnIface, serverAddr string) string {
	if m.statsManager == nil {
		return ""
	}

	sessionID, err := m.statsManager.StartSession(profileID, providerType, vpnIface, serverAddr)
	if err != nil {
		logger.LogWarn("stats", "Failed to start stats collection: %v", err)
		return ""
	}
	return sessionID
}

// StartQualityMonitor begins live connection-quality measurement for a
// confirmed tunnel (M3). It replaces any in-flight monitor, so reconnecting
// with a new server or interface never leaks the previous loop. The monitor
// measures TCP-dial latency to serverAddr (empty = interface/bandwidth only)
// and byte throughput on vpnIface; the Stats panel reads the latest metrics
// through QualityMonitor().
func (m *Manager) StartQualityMonitor(vpnIface, serverAddr string) {
	m.qualityMu.Lock()
	defer m.qualityMu.Unlock()

	if m.qualityMonitor != nil {
		m.qualityMonitor.Stop()
	}
	m.qualityMonitor = network.NewQualityMonitor(vpnIface, serverAddr, network.DefaultQualityInterval)
	if err := m.qualityMonitor.Start(); err != nil {
		logger.LogWarn("quality", "Failed to start quality monitor: %v", err)
		m.qualityMonitor = nil
	}
}

// QualityMonitor returns the live quality monitor for the active tunnel, or
// nil when no tunnel is up (M3). The Stats panel uses this to render real
// connection-quality data instead of the dead 50% placeholder.
func (m *Manager) QualityMonitor() *network.QualityMonitor {
	m.qualityMu.Lock()
	defer m.qualityMu.Unlock()
	return m.qualityMonitor
}

// StopQualityMonitor halts the live quality monitor, if any (M3).
func (m *Manager) StopQualityMonitor() {
	m.qualityMu.Lock()
	defer m.qualityMu.Unlock()

	if m.qualityMonitor != nil {
		m.qualityMonitor.Stop()
		m.qualityMonitor = nil
	}
}

// StopStatsCollection ends traffic statistics collection.
// Call this when a VPN connection is terminated.
// Returns the session summary, or nil if stats unavailable.
func (m *Manager) StopStatsCollection() *stats.SessionSummary {
	if m.statsManager == nil {
		return nil
	}

	summary, err := m.statsManager.EndSession()
	if err != nil {
		logger.LogWarn("stats", "Failed to end stats collection: %v", err)
		return nil
	}
	return summary
}

// GetCurrentStats returns live statistics for the active session.
// Returns nil if no session is active or stats unavailable.
func (m *Manager) GetCurrentStats() *stats.SessionSummary {
	if m.statsManager == nil {
		return nil
	}
	return m.statsManager.GetCurrentStats()
}

// =============================================================================
// TRUST MANAGEMENT
// =============================================================================

// InitTrustManagement initializes the network trust management system.
// This creates the TrustCoordinator which handles all trust-related operations.
func (m *Manager) InitTrustManagement() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Create trust coordinator with Manager as the dependency provider
	coordinator, err := trust.NewCoordinator(trust.CoordinatorConfig{
		VPNConnector:     m,
		ProfileProvider:  m,
		ProviderRegistry: m.providerRegistry,
		KillSwitchCtrl:   m.killSwitch,
		ConnectionLister: m,
		CrossProtocol:    m,
	})
	if err != nil {
		return err
	}

	m.trustCoordinator = coordinator

	// Start the coordinator (subscribes to events, starts monitor if enabled)
	return coordinator.Start()
}

// StopTrustManagement stops the network trust management system.
// This should be called during shutdown to clean up resources.
func (m *Manager) StopTrustManagement() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.trustCoordinator != nil {
		m.trustCoordinator.Stop()
	}

	logger.LogDebug("trust", "Trust management stopped")
}

// SecurityState returns the daemon-managed security snapshot (kill switch,
// DNS protection, IPv6 protection) used by the Hero status page, or nil when
// the daemon is unavailable. Threat Firewall (Tier A.1) is not in the
// snapshot yet; the UI renders it as "Soon".
func (m *Manager) SecurityState() *daemon.SecurityStateSnapshot {
	if !daemon.IsDaemonAvailable() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	snap, err := (&daemon.StateClient{}).Snapshot(ctx)
	if err != nil {
		return nil
	}
	return snap
}

// TrustManager returns the trust manager instance.
func (m *Manager) TrustManager() *trust.TrustManager {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.trustCoordinator == nil {
		return nil
	}
	return m.trustCoordinator.Manager()
}

// TrustConfig returns the trust configuration.
func (m *Manager) TrustConfig() *trust.TrustConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.trustCoordinator == nil {
		return nil
	}
	return m.trustCoordinator.Config()
}

// NetworkMonitor returns the network monitor instance.
func (m *Manager) NetworkMonitor() *trust.NetworkMonitor {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.trustCoordinator == nil {
		return nil
	}
	return m.trustCoordinator.Monitor()
}

// SetTrustEnabled enables or disables trust management.
func (m *Manager) SetTrustEnabled(enabled bool) error {
	m.mu.RLock()
	coordinator := m.trustCoordinator
	m.mu.RUnlock()

	if coordinator == nil {
		return errors.WrapError(nil, "trust management not initialized")
	}

	return coordinator.SetEnabled(enabled)
}

// =============================================================================
// TRUST COORDINATOR INTERFACE IMPLEMENTATIONS
// =============================================================================

// GetProfile implements trust.ProfileProvider.
// Returns an OpenVPN profile by ID.
func (m *Manager) GetProfile(id string) (*profile.Profile, error) {
	return m.profileManager.Get(id)
}

// ListActiveProfileIDs implements trust.ConnectionLister.
// Returns IDs of all connected/connecting profiles.
func (m *Manager) ListActiveProfileIDs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	ids := make([]string, 0, len(m.connections))
	for id, conn := range m.connections {
		if conn.Status == StatusConnected || conn.Status == StatusConnecting {
			ids = append(ids, id)
		}
	}
	return ids
}

// =============================================================================
// ORPHANED VPN DETECTION
// =============================================================================

// OrphanedVPNInfo contains information about a VPN connection not managed by this app.
type OrphanedVPNInfo struct {
	Interface string
	IPAddress string
}

// DetectOrphanedVPN checks for running OpenVPN processes not managed by this app.
// Returns true and info if an orphaned VPN is detected.
func (m *Manager) DetectOrphanedVPN() (bool, *OrphanedVPNInfo) {
	// Check for tun interface
	tunIface := m.detectTunInterface()
	if tunIface == "" {
		return false, nil
	}

	// Check for running openvpn process
	cmd := exec.Command("pgrep", "-x", "openvpn")
	if err := cmd.Run(); err != nil {
		// No openvpn process running
		return false, nil
	}

	// Get VPN IP if available
	ipAddr := m.getVPNGateway(tunIface)

	logger.LogWarn("vpn", "Detected orphaned VPN connection (interface: %s, ip: %s)", tunIface, ipAddr)

	return true, &OrphanedVPNInfo{
		Interface: tunIface,
		IPAddress: ipAddr,
	}
}

// =============================================================================
// HEALTH CONNECTION PROVIDER INTERFACE
// =============================================================================

// ListConnectionsForHealth returns all connections in a format suitable for health checking.
// This implements part of the health.ConnectionProvider interface.
func (m *Manager) ListConnectionsForHealth() []*health.ConnectionInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]*health.ConnectionInfo, 0, len(m.connections))
	for _, conn := range m.connections {
		conn.mu.RLock()
		serverIP := conn.serverIP
		conn.mu.RUnlock()
		result = append(result, &health.ConnectionInfo{
			ProfileID:   conn.Profile.ID,
			ProfileName: conn.Profile.Name,
			Status:      health.ConnectionStatus(conn.Status),
			Profile:     conn.Profile,
			// Reuse the IP captured (and firewall-allow-listed) at connect time.
			// Re-resolving here would (a) do a blocking net.LookupIP under m.mu —
			// which the kill switch's DNS block can hang for 15-30s, freezing
			// Disconnect — and (b) risk returning a different IP than the one the
			// firewall permits for multi-address endpoints, causing false failures.
			ServerIP: serverIP,
		})
	}
	return result
}

// GetConnectionForHealth returns a connection by profile ID in a format suitable for health checking.
// This implements part of the health.ConnectionProvider interface.
func (m *Manager) GetConnectionForHealth(profileID string) (*health.ConnectionInfo, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	conn, exists := m.connections[profileID]
	if !exists {
		return nil, false
	}

	conn.mu.RLock()
	serverIP := conn.serverIP
	conn.mu.RUnlock()
	return &health.ConnectionInfo{
		ProfileID:   conn.Profile.ID,
		ProfileName: conn.Profile.Name,
		Status:      health.ConnectionStatus(conn.Status),
		Profile:     conn.Profile,
		// Reuse the connect-time IP; see ListConnectionsForHealth for why we must
		// not re-resolve here (blocking lookup under m.mu + false-failure risk).
		ServerIP: serverIP,
	}, true
}
