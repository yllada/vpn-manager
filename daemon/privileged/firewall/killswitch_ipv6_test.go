package firewall

import (
	"testing"
)

// hasIP6tables reports whether the recorded commands include at least one
// ip6tables invocation. It also reports the number of OUTPUT jump inserts and
// deletes for KillSwitchChainName among ip6tables commands.
func ip6JumpStats(rec [][]string) (hasIP6, inserts, deletes int) {
	for _, c := range rec {
		if c[0] != "ip6tables" {
			continue
		}
		hasIP6 = 1
		var isI, isD, isJ bool
		for i := 0; i < len(c); i++ {
			if c[i] == "-I" {
				isI = true
			}
			if c[i] == "-D" {
				isD = true
			}
			if i+1 < len(c) && c[i] == "-j" && c[i+1] == KillSwitchChainName {
				isJ = true
			}
		}
		if isI && isJ {
			inserts++
		}
		if isD && isJ {
			deletes++
		}
	}
	return
}

func ip6HasAction(rec [][]string, action string) bool {
	for _, c := range rec {
		if c[0] != "ip6tables" {
			continue
		}
		for _, a := range c {
			if a == action {
				return true
			}
		}
	}
	return false
}

// S4: with the iptables backend and ip6tables present, enabling the kill switch
// must ALSO emit the ip6t equivalents, otherwise IPv6 egress is never blocked
// while the user believes the kill switch is protecting them.
func TestEnableKillSwitchIptablesBlocksIPv6(t *testing.T) {
	rec := captureCommands(t)
	orig := hasIP6tables
	hasIP6tables = true
	t.Cleanup(func() { hasIP6tables = orig })

	if err := enableKillSwitchIptables("tun0", []string{"1.1.1.1", "127.0.0.0/8"}); err != nil {
		t.Fatalf("enable: %v", err)
	}

	if !ip6HasAction(*rec, "-N") && !ip6HasAction(*rec, "-F") {
		t.Error("kill switch enable did not create/flush the ip6tables chain")
	}
	if !ip6HasDrop(*rec) {
		t.Error("kill switch enable did not add an ip6tables DROP rule (IPv6 egress left open)")
	}
	if _, ins, _ := ip6JumpStats(*rec); ins < 1 {
		t.Error("kill switch enable did not insert the ip6tables OUTPUT jump (IPv6 not hooked)")
	}
}

// S4: a double-enable must not accumulate a second ip6tables OUTPUT jump either
// (idempotency must hold for the IPv6 layer, mirroring the v4 fix from S2).
func TestEnableKillSwitchIptablesIdempotentIPv6(t *testing.T) {
	rec := captureCommands(t)
	orig := hasIP6tables
	hasIP6tables = true
	t.Cleanup(func() { hasIP6tables = orig })

	for i := 0; i < 2; i++ {
		if err := enableKillSwitchIptables("tun0", []string{"1.1.1.1"}); err != nil {
			t.Fatalf("enable %d: %v", i+1, err)
		}
	}
	_, ins, del := ip6JumpStats(*rec)
	if ins != del {
		t.Errorf("ip6 jump inserts (%d) != deletes (%d): double-enable would orphan the IPv6 DROP chain", ins, del)
	}
}

// S4: disabling the kill switch must remove the ip6tables rules too, so a later
// enable does not inherit stale IPv6 hooks.
func TestDisableKillSwitchIptablesRemovesIPv6(t *testing.T) {
	rec := captureCommands(t)
	orig := hasIP6tables
	hasIP6tables = true
	t.Cleanup(func() { hasIP6tables = orig })

	if err := disableKillSwitchIptables(); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if !ip6HasAction(*rec, "-D") {
		t.Error("disable did not remove the ip6tables OUTPUT jump")
	}
	if !ip6HasAction(*rec, "-F") && !ip6HasAction(*rec, "-X") {
		t.Error("disable did not flush/delete the ip6tables chain")
	}
}

// S4: when ip6tables is absent, the iptables backend must stay IPv4-only and
// must NOT fail — it emits v4 rules and (via the warning seam) leaves the
// v6 path untouched.
func TestEnableKillSwitchIptablesIPv6AbsentWarns(t *testing.T) {
	rec := captureCommands(t)
	orig := hasIP6tables
	hasIP6tables = false
	t.Cleanup(func() { hasIP6tables = orig })

	if err := enableKillSwitchIptables("tun0", []string{"1.1.1.1"}); err != nil {
		t.Fatalf("enable without ip6tables must still succeed (v4-only): %v", err)
	}
	if has, _, _ := ip6JumpStats(*rec); has != 0 {
		t.Error("enable emitted ip6tables commands even though ip6tables is absent")
	}
}

// ip6HasDrop reports whether an ip6tables DROP action was recorded.
func ip6HasDrop(rec [][]string) bool {
	for _, c := range rec {
		if c[0] != "ip6tables" {
			continue
		}
		for i := 0; i+1 < len(c); i++ {
			if c[i] == "-j" && c[i+1] == "DROP" {
				return true
			}
		}
	}
	return false
}
