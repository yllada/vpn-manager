package firewall

import (
	"strings"
	"testing"
)

// TestEnableDNSFirewallUsesNftables (S7, issue #60): when DetectBackend picks
// nftables (no iptables on the host), EnableDNSFirewall must emit nft rules —
// not fail closed on an absent iptables. Previously the DNS firewall hardcoded
// iptables, so on nftables-only hosts the protection was silently inert.
func TestEnableDNSFirewallUsesNftables(t *testing.T) {
	rec := captureCommands(t)
	detectBackend = func() FirewallBackend { return BackendNftables }
	t.Cleanup(func() { detectBackend = DetectBackend })

	if err := EnableDNSFirewall("tun0"); err != nil {
		t.Fatalf("EnableDNSFirewall(nftables) = %v, want nil", err)
	}

	// Every firewall rule must be nft; no iptables may be emitted.
	for i, c := range *rec {
		if c[0] == "iptables" {
			t.Errorf("rec[%d] used iptables %v on an nftables backend", i, c)
		}
	}
	// The DNS protection table must be created and the chain installed.
	if !hasNftTableCreate(*rec, dnsNftablesTableName) {
		t.Errorf("no nft table create for %q", dnsNftablesTableName)
	}
	if !hasNftChain(*rec, dnsNftChainDNS) {
		t.Errorf("no nft output chain %q installed", dnsNftChainDNS)
	}
	// DNS to the VPN interface must be allowed.
	if !nftAllowsDNSOnIface(*rec, "tun0") {
		t.Errorf("no accept for DNS on tun0: %v", *rec)
	}
	// All other DNS must be dropped.
	if !nftDropsDNS(*rec) {
		t.Errorf("no drop for DNS on other interfaces: %v", *rec)
	}
}

// TestBlockDNSOverTLSUsesNftables (S7): DoT blocking (port 853) must emit nft
// rules when the backend is nftables.
func TestBlockDNSOverTLSUsesNftables(t *testing.T) {
	rec := captureCommands(t)
	detectBackend = func() FirewallBackend { return BackendNftables }
	t.Cleanup(func() { detectBackend = DetectBackend })

	if err := BlockDNSOverTLS(); err != nil {
		t.Fatalf("BlockDNSOverTLS(nftables) = %v, want nil", err)
	}
	for _, c := range *rec {
		if c[0] == "iptables" {
			t.Errorf("DoT blocking used iptables %v on an nftables backend", c)
		}
	}
	if !nftDropsPort(*rec, "tcp", DNSOverTLSPortStr) || !nftDropsPort(*rec, "udp", DNSOverTLSPortStr) {
		t.Errorf("DoT drop rules for tcp/udp 853 missing: %v", *rec)
	}
}

// TestBlockDNSOverHTTPSUsesNftables (S7): DoH blocking (port 443 to known
// resolver IPs) must emit nft rules when the backend is nftables.
func TestBlockDNSOverHTTPSUsesNftables(t *testing.T) {
	rec := captureCommands(t)
	detectBackend = func() FirewallBackend { return BackendNftables }
	t.Cleanup(func() { detectBackend = DetectBackend })

	if err := BlockDNSOverHTTPS(); err != nil {
		t.Fatalf("BlockDNSOverHTTPS(nftables) = %v, want nil", err)
	}
	for _, c := range *rec {
		if c[0] == "iptables" {
			t.Errorf("DoH blocking used iptables %v on an nftables backend", c)
		}
	}
	// At least the first Cloudflare IP must be dropped on 443.
	if !nftDropsIfacePort(*rec, "1.1.1.1", DNSOverHTTPSPortStr) {
		t.Errorf("DoH drop rule for 1.1.1.1:443 missing: %v", *rec)
	}
}

// TestIsDNSFirewallActiveNftables (S7): the active check must read the nft
// table on the nftables backend rather than running `iptables -L`.
func TestIsDNSFirewallActiveNftables(t *testing.T) {
	detectBackend = func() FirewallBackend { return BackendNftables }
	t.Cleanup(func() { detectBackend = DetectBackend })

	rec := captureCommands(t)
	origList := nftListTable
	nftListTable = func(string) (string, error) {
		return "table inet " + dnsNftablesTableName + "\nchain inet " + dnsNftablesTableName + " " + dnsNftChainDNS + " { ... }", nil
	}
	t.Cleanup(func() { nftListTable = origList })

	if !IsDNSFirewallActive() {
		t.Errorf("IsDNSFirewallActive = false, want true when the nft DNS chain exists")
	}
	for _, c := range *rec {
		if c[0] == "iptables" {
			t.Errorf("IsDNSFirewallActive ran iptables %v on an nftables backend", c)
		}
	}
}

// --- nft assertion helpers (recorded argv form) ---

func nftHasRule(rec [][]string, needle string) bool {
	for _, c := range rec {
		if c[0] == "nft" && len(c) >= 3 && c[1] == "add" && c[2] == "rule" && contains(c, needle) {
			return true
		}
	}
	return false
}

func contains(c []string, s string) bool {
	for _, x := range c {
		if x == s {
			return true
		}
	}
	return false
}

func hasNftTableCreate(rec [][]string, table string) bool {
	for _, c := range rec {
		if c[0] == "nft" && len(c) >= 3 && c[1] == "add" && c[2] == "table" {
			for _, x := range c {
				if x == table {
					return true
				}
			}
		}
	}
	return false
}

// hasNftChain matches the nft chain-create command, which passes the whole
// chain spec as a single argv token: "nft add chain inet <table> <chain> { ... }"
func hasNftChain(rec [][]string, chain string) bool {
	prefix := "add chain inet " + dnsNftablesTableName + " " + chain
	for _, c := range rec {
		if c[0] == "nft" && len(c) > 1 && strings.HasPrefix(c[1], prefix) {
			return true
		}
	}
	return false
}

// nftAllowsDNSOnIface: an accept rule in the dns chain with oifname <iface>
// for port 53.
func nftAllowsDNSOnIface(rec [][]string, iface string) bool {
	for _, c := range rec {
		if c[0] == "nft" && len(c) >= 3 && c[1] == "add" && c[2] == "rule" && contains(c, dnsNftChainDNS) && contains(c, "accept") && contains(c, "oifname") && contains(c, iface) && contains(c, DNSPortStr) {
			return true
		}
	}
	return false
}

// nftDropsDNS: a drop rule in the dns chain for port 53 (no oifname accept).
func nftDropsDNS(rec [][]string) bool {
	for _, c := range rec {
		if c[0] == "nft" && len(c) >= 3 && c[1] == "add" && c[2] == "rule" && contains(c, dnsNftChainDNS) && contains(c, "drop") && contains(c, DNSPortStr) {
			return true
		}
	}
	return false
}

// nftDropsPort: a drop rule in the dot chain for <proto> <port>.
func nftDropsPort(rec [][]string, proto, port string) bool {
	for _, c := range rec {
		if c[0] == "nft" && len(c) >= 3 && c[1] == "add" && c[2] == "rule" && contains(c, dnsNftChainDoT) && contains(c, "drop") && contains(c, proto) && contains(c, port) {
			return true
		}
	}
	return false
}

// nftDropsIfacePort: a drop rule in the doh chain for <ip> port <port>.
func nftDropsIfacePort(rec [][]string, ip, port string) bool {
	for _, c := range rec {
		if c[0] == "nft" && len(c) >= 3 && c[1] == "add" && c[2] == "rule" && contains(c, dnsNftChainDoH) && contains(c, "drop") && contains(c, ip) && contains(c, port) {
			return true
		}
	}
	return false
}
