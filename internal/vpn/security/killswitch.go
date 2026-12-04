// Package security provides VPN connection security functionality.
// This file implements kill switch functionality using iptables/nftables.
package security

import (
	"fmt"
	"log"
	"os/exec"
	"sync"

	"github.com/yllada/vpn-manager/internal/daemon"
)

// KillSwitchMode defines the kill switch operating mode.
type KillSwitchMode string

const (
	// KillSwitchOff disables the kill switch.
	KillSwitchOff KillSwitchMode = "off"
	// KillSwitchAuto enables kill switch only when VPN is connected.
	KillSwitchAuto KillSwitchMode = "auto"
	// KillSwitchAlways keeps kill switch enabled at all times.
	KillSwitchAlways KillSwitchMode = "always"
)

// ParseKillSwitchMode maps a persisted config value ("off", "on-disconnect",
// "always-on") to the runtime KillSwitchMode. The config vocabulary differs from
// the runtime constants, so this bridges them. Unknown values fall back to Off so
// a malformed config never silently arms or disarms protection.
func ParseKillSwitchMode(configValue string) KillSwitchMode {
	switch configValue {
	case "always-on":
		return KillSwitchAlways
	case "on-disconnect":
		return KillSwitchAuto
	default:
		return KillSwitchOff
	}
}

// KillSwitch manages firewall rules to prevent traffic leaks when VPN disconnects.
// It uses iptables (or nftables) to block all non-VPN traffic.
type KillSwitch struct {
	mu       sync.Mutex
	enabled  bool
	mode     KillSwitchMode
	vpnIface string
	// vpnServerIP is the VPN server's IP address
	vpnServerIP string
	// allowedIPs contains IPs that bypass the kill switch (e.g., LAN, VPN server)
	allowedIPs []string
	// chainName is the iptables chain used for kill switch rules
	chainName string
	// backend indicates which firewall backend to use
	backend string
	// allowLAN indicates whether LAN access is allowed
	allowLAN bool
	// lanRanges are the IP ranges considered as LAN
	lanRanges []string
}

// NewKillSwitch creates a new KillSwitch instance.
func NewKillSwitch() *KillSwitch {
	ks := &KillSwitch{
		mode:       KillSwitchOff,
		chainName:  KillSwitchChainName,
		allowedIPs: PrivateNetworkRanges,
		allowLAN:   false,
		lanRanges:  DefaultLANRanges,
	}
	ks.detectBackend()
	return ks
}

// detectBackend determines which firewall backend is available.
func (ks *KillSwitch) detectBackend() {
	// Prefer nftables if available
	if _, err := exec.LookPath("nft"); err == nil {
		ks.backend = "nftables"
		return
	}
	// Fall back to iptables
	if _, err := exec.LookPath("iptables"); err == nil {
		ks.backend = "iptables"
		return
	}
	ks.backend = "none"
}

// IsAvailable returns true if firewall control is available.
func (ks *KillSwitch) IsAvailable() bool {
	return ks.backend != "none"
}

// Backend returns the detected firewall backend.
func (ks *KillSwitch) Backend() string {
	return ks.backend
}

// SetMode sets the kill switch operating mode.
func (ks *KillSwitch) SetMode(mode KillSwitchMode) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.mode = mode

	if mode == KillSwitchOff {
		_ = ks.disable()
	}
}

// GetMode returns the current kill switch mode.
func (ks *KillSwitch) GetMode() KillSwitchMode {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.mode
}

// IsEnabled returns true if kill switch is currently active.
func (ks *KillSwitch) IsEnabled() bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.enabled
}

// Enable activates the kill switch for the specified VPN interface.
// Requires the vpn-managerd daemon to be running.
func (ks *KillSwitch) Enable(vpnInterface string, vpnServerIP string) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	if ks.mode == KillSwitchOff {
		return nil
	}

	if !ks.IsAvailable() {
		return fmt.Errorf("no firewall backend available")
	}

	ks.vpnIface = vpnInterface
	ks.vpnServerIP = vpnServerIP

	// Use daemon for privileged operations
	if !daemonAvailable() {
		return fmt.Errorf("vpn-managerd daemon is not running")
	}

	result, err := killSwitchEnable(daemon.KillSwitchEnableParams{
		VPNInterface: vpnInterface,
		VPNServerIP:  vpnServerIP,
		AllowLAN:     ks.allowLAN,
		LANRanges:    ks.lanRanges,
		Mode:         string(ks.mode),
	})
	if err != nil {
		return fmt.Errorf("daemon call failed: %w", err)
	}

	ks.enabled = true
	ks.backend = result.Backend
	log.Printf("KillSwitch: Enabled via daemon for interface %s (backend: %s, allowLAN: %v)",
		vpnInterface, result.Backend, ks.allowLAN)
	return nil
}

// EnableWithLAN enables the kill switch with LAN access allowed.
// This is a convenience method that sets allowLAN=true and custom LAN ranges.
func (ks *KillSwitch) EnableWithLAN(vpnIface string, vpnServerIP string, lanRanges []string) error {
	ks.mu.Lock()
	ks.allowLAN = true
	if len(lanRanges) > 0 {
		ks.lanRanges = lanRanges
	} else {
		ks.lanRanges = DefaultLANRanges
	}
	ks.mu.Unlock()

	return ks.Enable(vpnIface, vpnServerIP)
}

// SetAllowLAN configures whether LAN access is allowed while kill switch is active.
func (ks *KillSwitch) SetAllowLAN(allow bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.allowLAN = allow
}

// GetAllowLAN returns whether LAN access is currently allowed.
func (ks *KillSwitch) GetAllowLAN() bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.allowLAN
}

// SetLANRanges sets the IP ranges considered as LAN.
func (ks *KillSwitch) SetLANRanges(ranges []string) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if len(ranges) > 0 {
		ks.lanRanges = ranges
	} else {
		ks.lanRanges = DefaultLANRanges
	}
}

// GetLANRanges returns the current LAN ranges.
func (ks *KillSwitch) GetLANRanges() []string {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	result := make([]string, len(ks.lanRanges))
	copy(result, ks.lanRanges)
	return result
}

// Disable deactivates the kill switch.
func (ks *KillSwitch) Disable() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	if ks.mode == KillSwitchAlways {
		log.Printf("KillSwitch: Mode is 'always', not disabling")
		return nil
	}

	return ks.disable()
}

// disable is the internal method that actually disables the kill switch.
// Requires the vpn-managerd daemon to be running.
func (ks *KillSwitch) disable() error {
	if !ks.enabled {
		return nil
	}

	// Use daemon for privileged operations (required)
	if !daemonAvailable() {
		return fmt.Errorf("vpn-managerd daemon is not running")
	}

	if err := killSwitchDisable(); err != nil {
		return fmt.Errorf("daemon call failed: %w", err)
	}

	ks.enabled = false
	ks.vpnIface = ""
	log.Printf("KillSwitch: Disabled via daemon")
	return nil
}

// AddAllowedIP adds an IP to the kill switch whitelist.
func (ks *KillSwitch) AddAllowedIP(ip string) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.allowedIPs = append(ks.allowedIPs, ip)
}

// Status returns a human-readable status of the kill switch.
func (ks *KillSwitch) Status() string {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	if !ks.IsAvailable() {
		return "Unavailable (no firewall backend)"
	}

	if ks.enabled {
		return fmt.Sprintf("Active (interface: %s, backend: %s)", ks.vpnIface, ks.backend)
	}

	return fmt.Sprintf("Inactive (mode: %s)", ks.mode)
}

// EnableBlockAll enables the kill switch to block all non-local traffic.
// This is used when VPN connection fails on an untrusted network and
// BlockOnUntrustedFailure is enabled. It blocks all outbound traffic
// except local networks; DNS is only reachable through LAN resolvers.
// Requires the vpn-managerd daemon to be running.
func (ks *KillSwitch) EnableBlockAll() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	if !ks.IsAvailable() {
		return fmt.Errorf("no firewall backend available")
	}

	// Use daemon for privileged operations (required)
	if !daemonAvailable() {
		return fmt.Errorf("vpn-managerd daemon is not running")
	}

	result, err := killSwitchEnableBlockAll()
	if err != nil {
		return fmt.Errorf("daemon call failed: %w", err)
	}

	// Use loopback as the "allowed" interface marker (blocking all real traffic)
	ks.vpnIface = "lo"
	ks.enabled = true
	ks.backend = result.Backend
	log.Printf("KillSwitch: Block-all mode enabled via daemon (backend: %s)", result.Backend)
	return nil
}

// ForceDisable disables the kill switch regardless of mode.
// This is used when the user explicitly wants to disable the kill switch
// after it was activated due to untrusted network failure.
func (ks *KillSwitch) ForceDisable() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	// Reset mode to off before disabling
	ks.mode = KillSwitchOff
	return ks.disable()
}
