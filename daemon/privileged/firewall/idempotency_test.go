package firewall

import (
	"testing"
)

// v4Only filters a recorded command list down to iptables (IPv4) invocations,
// so the S2 v4 idempotency pins are not skewed by the ip6tables (IPv6) hooks
// emitted by T4, which share KillSwitchChainName.
func v4Only(rec [][]string) [][]string {
	out := make([][]string, 0, len(rec))
	for _, c := range rec {
		if c[0] == "iptables" {
			out = append(out, c)
		}
	}
	return out
}

// countJumpInserts counts recorded argv lists that insert a hook jump ending in
// "-j CHAIN" and containing "-I".
func countJumpInserts(rec [][]string, chain string) int {
	n := 0
	for _, c := range rec {
		hasI, suffix := false, false
		for i := 0; i < len(c); i++ {
			if c[i] == "-I" {
				hasI = true
			}
			if i+1 < len(c) && c[i] == "-j" && c[i+1] == chain {
				suffix = true
			}
		}
		if hasI && suffix {
			n++
		}
	}
	return n
}

// countJumpDeletes counts recorded argv lists that remove a hook jump
// "-D ... -j CHAIN".
func countJumpDeletes(rec [][]string, chain string) int {
	n := 0
	for _, c := range rec {
		hasD, suffix := false, false
		for i := 0; i < len(c); i++ {
			if c[i] == "-D" {
				hasD = true
			}
			if i+1 < len(c) && c[i] == "-j" && c[i+1] == chain {
				suffix = true
			}
		}
		if hasD && suffix {
			n++
		}
	}
	return n
}

// TestEnableKillSwitchIptablesIdempotent (S2): enabling twice must not
// accumulate a second OUTPUT jump. Each enable removes any prior jump before
// inserting, so inserts == deletes. Without dedup a double-enable orphans a
// DROP chain that a single disable cannot delete.
func TestEnableKillSwitchIptablesIdempotent(t *testing.T) {
	rec := captureCommands(t)
	if err := enableKillSwitchIptables("tun0", []string{"1.1.1.1"}); err != nil {
		t.Fatalf("first enable: %v", err)
	}
	if err := enableKillSwitchIptables("tun0", []string{"1.1.1.1"}); err != nil {
		t.Fatalf("second enable: %v", err)
	}
	ins := countJumpInserts(v4Only(*rec), KillSwitchChainName)
	del := countJumpDeletes(v4Only(*rec), KillSwitchChainName)
	if ins != 2 {
		t.Fatalf("expected 2 jump inserts across two enables, got %d", ins)
	}
	if ins != del {
		t.Errorf("kill-switch jump inserts (%d) != deletes (%d): enable is not idempotent; a double-enable would orphan the DROP chain", ins, del)
	}
}

// TestEmitDNSFirewallIptablesIdempotent (S2): the DNS chain jump must de-dup on
// repeated enable so a single disable removes it cleanly.
func TestEmitDNSFirewallIptablesIdempotent(t *testing.T) {
	rec := captureCommands(t)
	if err := emitDNSFirewallIptables("tun0"); err != nil {
		t.Fatalf("first enable: %v", err)
	}
	if err := emitDNSFirewallIptables("tun0"); err != nil {
		t.Fatalf("second enable: %v", err)
	}
	ins := countJumpInserts(*rec, DNSFirewallChainName)
	del := countJumpDeletes(*rec, DNSFirewallChainName)
	if ins != 2 {
		t.Fatalf("expected 2 jump inserts, got %d", ins)
	}
	if ins != del {
		t.Errorf("DNS jump inserts (%d) != deletes (%d): enable is not idempotent", ins, del)
	}
}

// TestEmitIPv6BlockIptablesIdempotent (S2): the pure IPv6 emitter must remove a
// prior jump per hook before re-inserting, so re-blocking doesn't stack jumps.
func TestEmitIPv6BlockIptablesIdempotent(t *testing.T) {
	rec := captureCommands(t)
	emitIPv6BlockIptables()
	emitIPv6BlockIptables()
	ins := countJumpInserts(*rec, IPv6ChainName)
	del := countJumpDeletes(*rec, IPv6ChainName)
	if ins != 6 { // 3 hooks (OUTPUT/INPUT/FORWARD) x 2 emits
		t.Fatalf("expected 6 jump inserts (3 hooks x 2), got %d", ins)
	}
	if ins != del {
		t.Errorf("IPv6 jump inserts (%d) != deletes (%d): emitter is not idempotent", ins, del)
	}
}

// TestDisableKillSwitchRemovesSingleJump pins the preserved disable behavior:
// a single disable still issues remove/flush/delete.
func TestDisableKillSwitchRemovesSingleJump(t *testing.T) {
	rec := captureCommands(t)
	if err := disableKillSwitchIptables(); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if !containsArgs(*rec, "-D", "OUTPUT", "-j", KillSwitchChainName) {
		t.Error("disable did not remove the OUTPUT jump")
	}
	if !containsArgs(*rec, "-F", KillSwitchChainName) || !containsArgs(*rec, "-X", KillSwitchChainName) {
		t.Error("disable did not flush and delete the chain")
	}
}
