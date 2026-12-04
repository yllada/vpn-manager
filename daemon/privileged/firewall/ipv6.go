// Package firewall provides IPv6 protection operations.
package firewall

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"

	"github.com/yllada/vpn-manager/internal/atomicfile"
	"github.com/yllada/vpn-manager/internal/paths"
)

// =============================================================================
// IPV6 PROTECTION CONSTANTS
// =============================================================================

const (
	// IPv6ChainName is the ip6tables chain name for IPv6 blocking.
	IPv6ChainName = "VPN_IPV6_PROTECT"

	// IPv6NftablesTableName is the nftables table name for IPv6 protection.
	IPv6NftablesTableName = "vpn_ipv6_protect"
)

// =============================================================================
// IPV6 PROTECTION ENABLE
// =============================================================================

// IPv6ProtectionParams contains parameters for IPv6 protection operations.
type IPv6ProtectionParams struct {
	Mode        string // "block", "allow", "auto"
	BlockWebRTC bool   // Block WebRTC STUN/TURN ports
}

// EnableIPv6Protection blocks IPv6 traffic using multiple methods.
// Returns the original sysctl values for later restoration.
//
// FAIL-CLOSED: IPv6 leak protection is a security control. If neither the kernel
// sysctl disable nor a firewall drop can be confirmed in place, this returns an
// error rather than silently reporting success — otherwise the user would leak
// IPv6 while believing they are protected.
func EnableIPv6Protection() (map[string]string, error) {
	// Get network interfaces
	interfaces, err := getNetworkInterfaces()
	if err != nil {
		return nil, fmt.Errorf("failed to get interfaces: %w", err)
	}

	// Method 1: Disable IPv6 via sysctl (most reliable). sysctlOK reflects whether
	// the critical global disable_ipv6 keys are actually set to 1 (verified).
	originalSysctl, sysctlOK := disableIPv6Sysctl(interfaces)

	// Method 2/3: firewall drop as defense in depth. firewallOK is only true when a
	// backend actually installed and confirmed its drop rules.
	firewallOK := false
	if err := blockIPv6Nftables(); err == nil {
		firewallOK = true
		log.Printf("[firewall] IPv6 blocked using nftables inet family")
	} else {
		log.Printf("[firewall] nftables unavailable (%v), using ip6tables", err)
		if err := blockIPv6Iptables(); err != nil {
			log.Printf("[firewall] Warning: ip6tables block failed: %v", err)
		} else {
			firewallOK = true
		}
	}

	if !sysctlOK && !firewallOK {
		return originalSysctl, fmt.Errorf("IPv6 protection failed: neither sysctl nor firewall could block IPv6 traffic")
	}

	log.Printf("[firewall] IPv6 protection enabled (sysctl=%v, firewall=%v) for interfaces: %v",
		sysctlOK, firewallOK, interfaces)
	return originalSysctl, nil
}

// DisableIPv6Protection restores IPv6 settings.
func DisableIPv6Protection(originalSysctl map[string]string) error {
	// The restore data is persisted across daemon restarts (D9): if the in-
	// memory map was lost, fall back to the stored values so a restarted
	// daemon can still restore the sysctls it disabled before.
	if len(originalSysctl) == 0 {
		if stored, err := LoadIPv6State(); err == nil {
			originalSysctl = stored
		}
	}

	// Restore sysctl settings
	if err := restoreIPv6Sysctl(originalSysctl); err != nil {
		log.Printf("[firewall] Warning: failed to restore sysctl settings: %v", err)
	}

	// Remove nftables rules
	_ = unblockIPv6Nftables()

	// Remove ip6tables rules
	if err := unblockIPv6Iptables(); err != nil {
		log.Printf("[firewall] Warning: failed to remove ip6tables rules: %v", err)
	}

	// The restore data has been consumed; clear it so the next enable starts
	// from a clean state and a later disable cannot double-restore stale values.
	clearIPv6State()

	log.Printf("[firewall] IPv6 protection disabled")
	return nil
}

// =============================================================================
// SYSCTL OPERATIONS
// =============================================================================

// disableIPv6Sysctl disables IPv6 at the kernel level.
// Returns original values for later restoration, and a bool indicating whether the
// critical global disable_ipv6 keys were verified set to "1" afterwards.
func disableIPv6Sysctl(interfaces []string) (map[string]string, bool) {
	original := make(map[string]string)

	// Global sysctl settings for IPv6 blocking
	settings := []struct {
		key   string
		value string
	}{
		{"net.ipv6.conf.all.disable_ipv6", "1"},
		{"net.ipv6.conf.default.disable_ipv6", "1"},
		{"net.ipv6.conf.all.autoconf", "0"},
		{"net.ipv6.conf.default.autoconf", "0"},
		{"net.ipv6.conf.all.accept_ra", "0"},
		{"net.ipv6.conf.default.accept_ra", "0"},
	}

	// Add per-interface settings
	for _, iface := range interfaces {
		settings = append(settings,
			struct{ key, value string }{fmt.Sprintf("net.ipv6.conf.%s.disable_ipv6", iface), "1"},
			struct{ key, value string }{fmt.Sprintf("net.ipv6.conf.%s.autoconf", iface), "0"},
			struct{ key, value string }{fmt.Sprintf("net.ipv6.conf.%s.accept_ra", iface), "0"},
		)
	}

	for _, setting := range settings {
		// Backup original value
		if val, err := getSysctl(setting.key); err == nil {
			original[setting.key] = val
		}

		// Set new value
		if err := setSysctl(setting.key, setting.value); err != nil {
			log.Printf("[firewall] Warning: sysctl %s failed: %v", setting.key, err)
		}
	}

	// Verify the critical global keys actually took effect. IPv6 is considered
	// disabled at the kernel level only when both all/default disable_ipv6 read "1".
	allOK, _ := getSysctl("net.ipv6.conf.all.disable_ipv6")
	defOK, _ := getSysctl("net.ipv6.conf.default.disable_ipv6")
	verified := allOK == "1" && defOK == "1"

	return original, verified
}

// restoreIPv6Sysctl restores original IPv6 sysctl settings.
// restoreIPv6Sysctl is a var seam so tests can pin the exact map that
// DisableIPv6Protection restores without touching /proc/sys.
var restoreIPv6Sysctl = func(original map[string]string) error {
	var lastErr error

	for key, value := range original {
		// The interface may already be gone by the time we restore — e.g. tun0 is
		// torn down when the VPN disconnects, before IPv6 protection is disabled.
		// Its /proc/sys entry then no longer exists and there is nothing to
		// restore, so skip it silently instead of logging a spurious warning on
		// every disconnect.
		path := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
		if _, err := os.Stat(path); err != nil {
			continue
		}
		if err := setSysctl(key, value); err != nil {
			log.Printf("[firewall] Warning: failed to restore %s: %v", key, err)
			lastErr = err
		}
	}

	return lastErr
}

// ClearIPv6State is a var seam so tests can observe the consume-and-clear
// lifecycle without deleting the real root-owned file.
var clearIPv6State = func() {
	_ = os.Remove(ipv6RestoreStatePath)
}

// getSysctl reads a sysctl value from /proc/sys.
func getSysctl(key string) (string, error) {
	path := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(content)), nil
}

// setSysctl writes a sysctl value (daemon has root privileges).
func setSysctl(key, value string) error {
	// Try direct write first
	path := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
	if err := os.WriteFile(path, []byte(value), 0644); err == nil {
		return nil
	}

	// Fall back to sysctl command
	return runCmd("sysctl", "-w", fmt.Sprintf("%s=%s", key, value))
}

// =============================================================================
// IP6TABLES OPERATIONS
// =============================================================================

// blockIPv6Iptables blocks IPv6 using ip6tables.
func blockIPv6Iptables() error {
	if _, err := exec.LookPath("ip6tables"); err != nil {
		return fmt.Errorf("ip6tables not found: %w", err)
	}

	emitIPv6BlockIptables()

	// Verify the protection chain is actually hooked into OUTPUT; without this the
	// "|| ignore" rule application above could report success while nothing applied.
	if !isIPv6IptablesActive() {
		return fmt.Errorf("ip6tables IPv6 block not active after apply (verification failed)")
	}
	return nil
}

// emitIPv6BlockIptables emits the ip6tables argv for the IPv6 protection chain.
// Pure (all mutations go through the runCmd seam) so it is testable without
// root. Idempotent: each hook jump is removed before being re-inserted, so a
// repeated block cannot stack jumps that a single unblock would orphan.
func emitIPv6BlockIptables() {
	_ = runCmd("ip6tables", "-N", IPv6ChainName) // ignore error - might already exist
	for _, rule := range [][]string{
		{"-A", IPv6ChainName, "-i", "lo", "-j", "ACCEPT"},
		{"-A", IPv6ChainName, "-o", "lo", "-j", "ACCEPT"},
		{"-A", IPv6ChainName, "-j", "DROP"},
	} {
		_ = runCmd("ip6tables", rule...) // Ignore errors - rules might exist
	}

	// De-dup the hook jumps: remove any prior jump before re-inserting.
	for _, hook := range []string{"OUTPUT", "INPUT", "FORWARD"} {
		_ = runCmd("ip6tables", "-D", hook, "-j", IPv6ChainName)
		_ = runCmd("ip6tables", "-I", hook, "1", "-j", IPv6ChainName)
	}
}

// isIPv6IptablesActive reports whether the IPv6 protection chain is hooked into
// the ip6tables OUTPUT chain.
func isIPv6IptablesActive() bool {
	out, err := exec.Command("ip6tables", "-L", "OUTPUT", "-n").Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), IPv6ChainName)
}

// unblockIPv6Iptables removes ip6tables IPv6 blocking rules.
func unblockIPv6Iptables() error {
	rules := [][]string{
		{"-D", "OUTPUT", "-j", IPv6ChainName},
		{"-D", "INPUT", "-j", IPv6ChainName},
		{"-D", "FORWARD", "-j", IPv6ChainName},
		{"-F", IPv6ChainName},
		{"-X", IPv6ChainName},
	}

	for _, rule := range rules {
		_ = runCmd("ip6tables", rule...) // Ignore errors
	}

	return nil
}

// =============================================================================
// NFTABLES OPERATIONS
// =============================================================================

// blockIPv6Nftables blocks IPv6 using nftables inet family.
func blockIPv6Nftables() error {
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("nft not found: %w", err)
	}

	// Create inet family table
	_ = runCmd("nft", "add", "table", "inet", IPv6NftablesTableName)

	// Create chains
	chains := []string{
		fmt.Sprintf("add chain inet %s input { type filter hook input priority 0; }", IPv6NftablesTableName),
		fmt.Sprintf("add chain inet %s output { type filter hook output priority 0; }", IPv6NftablesTableName),
		fmt.Sprintf("add chain inet %s forward { type filter hook forward priority 0; }", IPv6NftablesTableName),
	}

	for _, chainCmd := range chains {
		_ = runCmd("nft", chainCmd)
	}

	// Add rules to drop all IPv6 traffic except loopback
	_ = runCmd("nft", "add", "rule", "inet", IPv6NftablesTableName, "input",
		"iifname", "lo", "meta", "nfproto", "ipv6", "accept")
	_ = runCmd("nft", "add", "rule", "inet", IPv6NftablesTableName, "output",
		"oifname", "lo", "meta", "nfproto", "ipv6", "accept")

	// Drop all other IPv6 traffic
	if err := runCmd("nft", "add", "rule", "inet", IPv6NftablesTableName, "input",
		"meta", "nfproto", "ipv6", "drop"); err != nil {
		return fmt.Errorf("failed to add IPv6 input drop rule: %w", err)
	}
	if err := runCmd("nft", "add", "rule", "inet", IPv6NftablesTableName, "output",
		"meta", "nfproto", "ipv6", "drop"); err != nil {
		return fmt.Errorf("failed to add IPv6 output drop rule: %w", err)
	}
	if err := runCmd("nft", "add", "rule", "inet", IPv6NftablesTableName, "forward",
		"meta", "nfproto", "ipv6", "drop"); err != nil {
		return fmt.Errorf("failed to add IPv6 forward drop rule: %w", err)
	}

	return nil
}

// unblockIPv6Nftables removes nftables IPv6 blocking rules.
func unblockIPv6Nftables() error {
	return runCmd("nft", "delete", "table", "inet", IPv6NftablesTableName)
}

// =============================================================================
// WEBRTC BLOCKING
// =============================================================================

// WebRTC STUN/TURN ports
var webrtcPorts = []string{"3478", "5349", "19302"}

// ipv6RestoreStatePath holds the original per-interface disable_ipv6 values so
// a daemon restart cannot strand them (see LoadIPv6State). It is a var seam so
// tests can point it at a temp file; production keeps the root-owned state dir.
var ipv6RestoreStatePath = paths.StateDir + "/ipv6-protection.state"

// SaveIPv6State persists the original disable_ipv6 sysctl values captured at
// protection time, so a restarted daemon can still restore them.
func SaveIPv6State(originalSysctl map[string]string) error {
	data, err := json.Marshal(originalSysctl)
	if err != nil {
		return err
	}
	return atomicfile.Write(ipv6RestoreStatePath, data, 0600)
}

// LoadIPv6State reads the persisted restore data. A missing file (no pending
// restore) returns an empty map, not an error.
func LoadIPv6State() (map[string]string, error) {
	data, err := os.ReadFile(ipv6RestoreStatePath)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// ClearIPv6State removes the persisted restore data after a successful restore.
func ClearIPv6State() {
	_ = os.Remove(ipv6RestoreStatePath)
}

// BlockWebRTCPorts blocks outgoing STUN/TURN ports used by WebRTC.
func BlockWebRTCPorts() error {
	for _, port := range webrtcPorts {
		// Block UDP (most common for STUN)
		_ = runCmd("iptables", "-A", "OUTPUT", "-p", "udp", "--dport", port, "-j", "DROP")
		_ = runCmd("iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", port, "-j", "DROP")

		// Same for IPv6
		_ = runCmd("ip6tables", "-A", "OUTPUT", "-p", "udp", "--dport", port, "-j", "DROP")
		_ = runCmd("ip6tables", "-A", "OUTPUT", "-p", "tcp", "--dport", port, "-j", "DROP")
	}

	log.Printf("[firewall] WebRTC STUN/TURN ports blocked")
	return nil
}

// UnblockWebRTCPorts removes WebRTC port blocking rules.
func UnblockWebRTCPorts() error {
	for _, port := range webrtcPorts {
		_ = runCmd("iptables", "-D", "OUTPUT", "-p", "udp", "--dport", port, "-j", "DROP")
		_ = runCmd("iptables", "-D", "OUTPUT", "-p", "tcp", "--dport", port, "-j", "DROP")
		_ = runCmd("ip6tables", "-D", "OUTPUT", "-p", "udp", "--dport", port, "-j", "DROP")
		_ = runCmd("ip6tables", "-D", "OUTPUT", "-p", "tcp", "--dport", port, "-j", "DROP")
	}

	log.Printf("[firewall] WebRTC blocking removed")
	return nil
}

// =============================================================================
// HELPERS
// =============================================================================

// getNetworkInterfaces returns active network interfaces (excluding loopback).
func getNetworkInterfaces() ([]string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	var names []string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		names = append(names, iface.Name)
	}

	return names, nil
}
