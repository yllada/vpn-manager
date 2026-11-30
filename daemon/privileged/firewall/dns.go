// Package firewall provides DNS protection firewall operations.
package firewall

import (
	"fmt"
	"log"
	"os/exec"
	"strings"
)

// =============================================================================
// DNS PROTECTION CONSTANTS
// =============================================================================

const (
	// DNSFirewallChainName is the iptables chain name for DNS strict mode rules.
	DNSFirewallChainName = "VPN_DNS_PROTECT"

	// dnsNftablesTableName is the nftables table for DNS protection. It is
	// separate from the kill switch (vpn_killswitch) and IPv6 (vpn_ipv6_protect)
	// tables so each protection can be enabled/disabled independently.
	dnsNftablesTableName = "vpn_dns_protect"

	// dnsNftChainDNS / dnsNftChainDoT / dnsNftChainDoH are the per-function
	// output chains in the DNS protection table.
	dnsNftChainDNS = "dns"
	dnsNftChainDoT = "dot"
	dnsNftChainDoH = "doh"

	// DNSOverTLSPortStr is the DNS-over-TLS port as string.
	DNSOverTLSPortStr = "853"

	// DNSOverHTTPSPortStr is the port DoH uses (HTTPS). Only traffic to known
	// DoH resolver IPs on this port is blocked, so ordinary HTTPS is unaffected.
	DNSOverHTTPSPortStr = "443"
)

// doHProviderIPs are the well-known DoH resolver addresses the daemon blocks on
// port 443. This mirrors the client's DNS provider set (Cloudflare, Google,
// Quad9); blocking these specific IPs avoids the false-positive of dropping all
// HTTPS traffic.
var doHProviderIPs = []string{
	"1.1.1.1", "1.0.0.1", // Cloudflare
	"8.8.8.8", "8.8.4.4", // Google
	"9.9.9.9", "149.112.112.112", // Quad9
}

// =============================================================================
// DNS PROTECTION ENABLE
// =============================================================================

// DNSProtectionParams contains parameters for DNS protection operations.
type DNSProtectionParams struct {
	VPNInterface string   // VPN interface for strict mode
	Servers      []string // DNS servers to use
	BlockDoT     bool     // Block DNS-over-TLS (port 853)
	LeakBlocking bool     // Enable DNS leak blocking via firewall
}

// EnableDNSFirewall blocks DNS (port 53) on all interfaces except the VPN interface.
// This ensures all DNS queries go through the VPN tunnel.
func EnableDNSFirewall(vpnInterface string) error {
	backend := detectBackend()
	switch backend {
	case BackendNftables:
		if err := emitDNSFirewallNftables(vpnInterface); err != nil {
			return err
		}
	case BackendIptables:
		// Check if iptables is available
		if _, err := exec.LookPath("iptables"); err != nil {
			return fmt.Errorf("iptables not available: %w", err)
		}
		if err := emitDNSFirewallIptables(vpnInterface); err != nil {
			return err
		}
	default:
		return fmt.Errorf("no firewall backend available (need iptables or nftables)")
	}

	log.Printf("[firewall] DNS firewall enabled (interface: %s, backend: %s)", vpnInterface, backend)
	return nil
}

// ensureDNSTableAndChain creates the DNS protection nftables table and a
// filter output chain named `chain`. Idempotent: an existing chain is flushed
// before re-population, so a repeated enable cannot stack rules.
func ensureDNSTableAndChain(chain string) error {
	// Create table (ignore error - might already exist)
	_ = runCmd("nft", "add", "table", "inet", dnsNftablesTableName)

	chainCmd := fmt.Sprintf("add chain inet %s %s { type filter hook output priority 0; policy accept; }",
		dnsNftablesTableName, chain)
	if err := runCmd("nft", chainCmd); err != nil {
		// Chain exists - flush it and continue
		_ = runCmd("nft", "flush", "chain", "inet", dnsNftablesTableName, chain)
	}
	return nil
}

// emitDNSFirewallNftables installs the DNS protection chain on the nftables
// backend: DNS is allowed on the VPN interface and loopback, dropped
// everywhere else. Mirrors emitDNSFirewallIptables for hosts without iptables.
func emitDNSFirewallNftables(vpnInterface string) error {
	if err := ensureDNSTableAndChain(dnsNftChainDNS); err != nil {
		return fmt.Errorf("failed to prepare nftables DNS chain: %w", err)
	}

	// Allow DNS through VPN interface
	if err := runCmd("nft", "add", "rule", "inet", dnsNftablesTableName, dnsNftChainDNS,
		"oifname", vpnInterface, "udp", "dport", DNSPortStr, "accept"); err != nil {
		return fmt.Errorf("failed to add VPN DNS UDP accept: %w", err)
	}
	if err := runCmd("nft", "add", "rule", "inet", dnsNftablesTableName, dnsNftChainDNS,
		"oifname", vpnInterface, "tcp", "dport", DNSPortStr, "accept"); err != nil {
		return fmt.Errorf("failed to add VPN DNS TCP accept: %w", err)
	}

	// Allow DNS to localhost (systemd-resolved stub)
	if err := runCmd("nft", "add", "rule", "inet", dnsNftablesTableName, dnsNftChainDNS,
		"oifname", "lo", "udp", "dport", DNSPortStr, "accept"); err != nil {
		log.Printf("[firewall] Warning: failed to add localhost DNS UDP accept: %v", err)
	}
	if err := runCmd("nft", "add", "rule", "inet", dnsNftablesTableName, dnsNftChainDNS,
		"oifname", "lo", "tcp", "dport", DNSPortStr, "accept"); err != nil {
		log.Printf("[firewall] Warning: failed to add localhost DNS TCP accept: %v", err)
	}

	// Block all other DNS (the catch-all)
	if err := runCmd("nft", "add", "rule", "inet", dnsNftablesTableName, dnsNftChainDNS,
		"udp", "dport", DNSPortStr, "drop"); err != nil {
		return fmt.Errorf("failed to add DNS UDP drop: %w", err)
	}
	if err := runCmd("nft", "add", "rule", "inet", dnsNftablesTableName, dnsNftChainDNS,
		"tcp", "dport", DNSPortStr, "drop"); err != nil {
		return fmt.Errorf("failed to add DNS TCP drop: %w", err)
	}

	return nil
}

// emitDNSFirewallIptables emits the iptables argv for the DNS protection chain.
// Pure (all mutations go through the runCmd seam) so it is testable without
// root. Idempotent: the OUTPUT jump is removed before being re-inserted, so a
// repeated enable cannot stack jumps that a single disable would orphan.
func emitDNSFirewallIptables(vpnInterface string) error {
	// Create our custom chain for DNS rules (ignore error - might exist)
	if err := runCmd("iptables", "-N", DNSFirewallChainName); err != nil {
		// Chain might already exist, try flushing it
		_ = runCmd("iptables", "-F", DNSFirewallChainName)
	}

	// Allow DNS through VPN interface
	if err := runCmd("iptables", "-A", DNSFirewallChainName,
		"-o", vpnInterface, "-p", "udp", "--dport", DNSPortStr, "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("failed to add VPN DNS UDP rule: %w", err)
	}

	if err := runCmd("iptables", "-A", DNSFirewallChainName,
		"-o", vpnInterface, "-p", "tcp", "--dport", DNSPortStr, "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("failed to add VPN DNS TCP rule: %w", err)
	}

	// Allow DNS to localhost (systemd-resolved stub)
	if err := runCmd("iptables", "-A", DNSFirewallChainName,
		"-o", "lo", "-p", "udp", "--dport", DNSPortStr, "-j", "ACCEPT"); err != nil {
		log.Printf("[firewall] Warning: failed to add localhost DNS UDP rule: %v", err)
	}

	if err := runCmd("iptables", "-A", DNSFirewallChainName,
		"-o", "lo", "-p", "tcp", "--dport", DNSPortStr, "-j", "ACCEPT"); err != nil {
		log.Printf("[firewall] Warning: failed to add localhost DNS TCP rule: %v", err)
	}

	// Block all other DNS (the catch-all)
	if err := runCmd("iptables", "-A", DNSFirewallChainName,
		"-p", "udp", "--dport", DNSPortStr, "-j", "DROP"); err != nil {
		return fmt.Errorf("failed to add DNS UDP drop rule: %w", err)
	}

	if err := runCmd("iptables", "-A", DNSFirewallChainName,
		"-p", "tcp", "--dport", DNSPortStr, "-j", "DROP"); err != nil {
		return fmt.Errorf("failed to add DNS TCP drop rule: %w", err)
	}

	// De-dup: remove any existing OUTPUT jump before inserting, so a repeated
	// enable leaves exactly one jump (idempotent). Best-effort — no-op if absent.
	_ = runCmd("iptables", "-D", "OUTPUT", "-j", DNSFirewallChainName)

	// Insert our chain into OUTPUT at position 1 (before other rules)
	if err := runCmd("iptables", "-I", "OUTPUT", "1", "-j", DNSFirewallChainName); err != nil {
		// Clean up on failure
		_ = runCmd("iptables", "-F", DNSFirewallChainName)
		_ = runCmd("iptables", "-X", DNSFirewallChainName)
		return fmt.Errorf("failed to insert DNS chain into OUTPUT: %w", err)
	}

	return nil
}

// DisableDNSFirewall removes the DNS firewall rules on whichever backend is
// active.
func DisableDNSFirewall() error {
	backend := detectBackend()
	switch backend {
	case BackendNftables:
		// Delete the entire DNS protection table (all three chains)
		_ = runCmd("nft", "delete", "table", "inet", dnsNftablesTableName)
	case BackendIptables:
		// Remove our chain from OUTPUT
		_ = runCmd("iptables", "-D", "OUTPUT", "-j", DNSFirewallChainName)

		// Flush and delete our chain
		_ = runCmd("iptables", "-F", DNSFirewallChainName)
		_ = runCmd("iptables", "-X", DNSFirewallChainName)
	default:
		log.Printf("[firewall] Warning: no firewall backend available, nothing to disable")
	}

	log.Printf("[firewall] DNS firewall disabled (backend: %s)", backend)
	return nil
}

// =============================================================================
// DNS-OVER-TLS BLOCKING
// =============================================================================

// BlockDNSOverTLS blocks DNS-over-TLS (port 853) using the active backend.
func BlockDNSOverTLS() error {
	backend := detectBackend()
	switch backend {
	case BackendNftables:
		if err := ensureDNSTableAndChain(dnsNftChainDoT); err != nil {
			return fmt.Errorf("failed to prepare nftables DoT chain: %w", err)
		}
		if err := runCmd("nft", "add", "rule", "inet", dnsNftablesTableName, dnsNftChainDoT,
			"tcp", "dport", DNSOverTLSPortStr, "drop"); err != nil {
			return fmt.Errorf("failed to add DoT TCP drop: %w", err)
		}
		if err := runCmd("nft", "add", "rule", "inet", dnsNftablesTableName, dnsNftChainDoT,
			"udp", "dport", DNSOverTLSPortStr, "drop"); err != nil {
			return fmt.Errorf("failed to add DoT UDP drop: %w", err)
		}
	case BackendIptables:
		cmds := [][]string{
			{"iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", DNSOverTLSPortStr, "-j", "DROP"},
			{"iptables", "-A", "OUTPUT", "-p", "udp", "--dport", DNSOverTLSPortStr, "-j", "DROP"},
		}
		for _, args := range cmds {
			_ = runCmd(args[0], args[1:]...) // Ignore errors - rule might already exist
		}
	default:
		return fmt.Errorf("no firewall backend available (need iptables or nftables)")
	}

	log.Printf("[firewall] DNS-over-TLS (port 853) blocked (backend: %s)", backend)
	return nil
}

// UnblockDNSOverTLS removes DNS-over-TLS blocking rules on the active backend.
func UnblockDNSOverTLS() error {
	backend := detectBackend()
	switch backend {
	case BackendNftables:
		for _, proto := range []string{"tcp", "udp"} {
			_ = runCmd("nft", "delete", "rule", "inet", dnsNftablesTableName, dnsNftChainDoT,
				proto, "dport", DNSOverTLSPortStr, "drop") // Ignore errors - rule might not exist
		}
	case BackendIptables:
		cmds := [][]string{
			{"iptables", "-D", "OUTPUT", "-p", "tcp", "--dport", DNSOverTLSPortStr, "-j", "DROP"},
			{"iptables", "-D", "OUTPUT", "-p", "udp", "--dport", DNSOverTLSPortStr, "-j", "DROP"},
		}
		for _, args := range cmds {
			_ = runCmd(args[0], args[1:]...) // Ignore errors
		}
	}

	log.Printf("[firewall] DNS-over-TLS blocking removed (backend: %s)", backend)
	return nil
}

// BlockDNSOverHTTPS blocks the well-known DoH resolver addresses on tcp/udp 443
// using iptables. Unlike DoT (a single port), DoH rides on normal HTTPS, so the
// rules target specific destination IPs to avoid dropping all web traffic.
func BlockDNSOverHTTPS() error {
	backend := detectBackend()
	switch backend {
	case BackendNftables:
		if err := ensureDNSTableAndChain(dnsNftChainDoH); err != nil {
			return fmt.Errorf("failed to prepare nftables DoH chain: %w", err)
		}
		for _, ip := range doHProviderIPs {
			for _, proto := range []string{"tcp", "udp"} {
				_ = runCmd("nft", "add", "rule", "inet", dnsNftablesTableName, dnsNftChainDoH,
					"ip", "daddr", ip, proto, "dport", DNSOverHTTPSPortStr, "drop")
			}
		}
	case BackendIptables:
		cmds := make([][]string, 0, len(doHProviderIPs)*2)
		for _, ip := range doHProviderIPs {
			cmds = append(cmds,
				[]string{"iptables", "-A", "OUTPUT", "-d", ip, "-p", "tcp", "--dport", DNSOverHTTPSPortStr, "-j", "DROP"},
				[]string{"iptables", "-A", "OUTPUT", "-d", ip, "-p", "udp", "--dport", DNSOverHTTPSPortStr, "-j", "DROP"},
			)
		}
		for _, args := range cmds {
			_ = runCmd(args[0], args[1:]...) // Ignore errors - rule might already exist
		}
	default:
		return fmt.Errorf("no firewall backend available (need iptables or nftables)")
	}
	log.Printf("[firewall] DNS-over-HTTPS blocked for %d known providers (backend: %s)", len(doHProviderIPs), backend)
	return nil
}

// UnblockDNSOverHTTPS removes the DNS-over-HTTPS blocking rules.
func UnblockDNSOverHTTPS() error {
	backend := detectBackend()
	switch backend {
	case BackendNftables:
		for _, ip := range doHProviderIPs {
			for _, proto := range []string{"tcp", "udp"} {
				_ = runCmd("nft", "delete", "rule", "inet", dnsNftablesTableName, dnsNftChainDoH,
					"ip", "daddr", ip, proto, "dport", DNSOverHTTPSPortStr, "drop")
			}
		}
	case BackendIptables:
		cmds := make([][]string, 0, len(doHProviderIPs)*2)
		for _, ip := range doHProviderIPs {
			cmds = append(cmds,
				[]string{"iptables", "-D", "OUTPUT", "-d", ip, "-p", "tcp", "--dport", DNSOverHTTPSPortStr, "-j", "DROP"},
				[]string{"iptables", "-D", "OUTPUT", "-d", ip, "-p", "udp", "--dport", DNSOverHTTPSPortStr, "-j", "DROP"},
			)
		}
		for _, args := range cmds {
			_ = runCmd(args[0], args[1:]...) // Ignore errors
		}
	}
	log.Printf("[firewall] DNS-over-HTTPS blocking removed (backend: %s)", backend)
	return nil
}

// =============================================================================
// DNS FIREWALL STATUS
// =============================================================================

// IsDNSFirewallActive checks if DNS firewall rules are present on the active
// backend.
func IsDNSFirewallActive() bool {
	backend := detectBackend()
	switch backend {
	case BackendNftables:
		output, err := nftListTable(dnsNftablesTableName)
		if err != nil {
			return false
		}
		return strings.Contains(output, dnsNftChainDNS)
	case BackendIptables:
		cmd := exec.Command("iptables", "-L", "OUTPUT", "-n")
		output, err := cmd.Output()
		if err != nil {
			return false
		}
		return strings.Contains(string(output), DNSFirewallChainName)
	default:
		return false
	}
}

// =============================================================================
// BACKEND SEAMS (tests pin the backend regardless of host binaries)
// =============================================================================

// detectBackend is a seam over DetectBackend for the DNS protection functions,
// so tests can force the nftables path on hosts without nft (or vice versa).
var detectBackend = DetectBackend

// nftListTable is a seam over `nft list table` used by IsDNSFirewallActive on
// the nftables backend; tests stub it to assert the active check without nft.
var nftListTable = func(table string) (string, error) {
	cmd := exec.Command("nft", "list", "table", "inet", table)
	output, err := cmd.Output()
	return string(output), err
}
