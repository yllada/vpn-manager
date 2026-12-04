package privileged

import (
	"testing"

	"github.com/yllada/vpn-manager/daemon"
	"github.com/yllada/vpn-manager/daemon/privileged/firewall"
)

// installKillSwitchSeams scripts the privileged firewall calls so the kill
// switch handlers run without root.
func installKillSwitchSeams(t *testing.T, enableErr, disableErr error) {
	t.Helper()
	origEnable, origDisable, origBlockAll := fwEnableKS, fwDisableKS, fwBlockAll
	fwEnableKS = func(p firewall.KillSwitchParams) (firewall.FirewallBackend, error) {
		return firewall.BackendIptables, enableErr
	}
	fwDisableKS = func() error { return disableErr }
	fwBlockAll = func() (firewall.FirewallBackend, error) {
		return firewall.BackendIptables, enableErr
	}
	t.Cleanup(func() { fwEnableKS, fwDisableKS, fwBlockAll = origEnable, origDisable, origBlockAll })
}

// TestKillSwitchEnableHandlerStoresMode pins D4: the mode the GUI sends must
// land in the kill_switch state that state.get serves, otherwise the Hero
// badge always falls back to its default label no matter what the user
// configured.
func TestKillSwitchEnableHandlerStoresMode(t *testing.T) {
	installKillSwitchSeams(t, nil, nil)
	state := daemon.NewState()

	params := map[string]any{
		"vpn_interface": "tun0",
		"vpn_server_ip": "10.0.0.1",
		"allow_lan":     false,
		"mode":          "always",
	}
	ctx := dnsCtx(t, state, params)
	if _, err := KillSwitchEnableHandler(state)(ctx); err != nil {
		t.Fatalf("enable failed: %v", err)
	}

	ks := state.GetKillSwitch()
	if !ks.Enabled {
		t.Error("kill switch not marked enabled")
	}
	if ks.Mode != "always" {
		t.Errorf("state mode = %q, want %q", ks.Mode, "always")
	}
}

// TestKillSwitchDisableHandlerClearsState pins D4: disable must replace the
// whole record so a stale enabled=true, mode, or interface cannot survive the
// teardown in the state.get snapshot.
func TestKillSwitchDisableHandlerClearsState(t *testing.T) {
	installKillSwitchSeams(t, nil, nil)
	state := daemon.NewState()
	state.SetKillSwitch(daemon.KillSwitchState{
		Enabled:  true,
		Mode:     "always",
		VPNIface: "tun0",
		Backend:  "iptables",
	})

	ctx := dnsCtx(t, state, nil)
	if _, err := KillSwitchDisableHandler(state)(ctx); err != nil {
		t.Fatalf("disable failed: %v", err)
	}

	ks := state.GetKillSwitch()
	if ks.Enabled {
		t.Error("kill switch still enabled after disable")
	}
	if ks.Mode != "off" {
		t.Errorf("mode = %q after disable, want %q", ks.Mode, "off")
	}
	if ks.VPNIface != "" {
		t.Errorf("VPNIface = %q after disable, want cleared", ks.VPNIface)
	}
	if ks.Backend != "" {
		t.Errorf("Backend = %q after disable, want cleared", ks.Backend)
	}
}

// TestKillSwitchBlockAllHandlerMarksMode pins D4 for the block-all path used
// on untrusted networks: the response advertises mode block_all, so the stored
// state must carry it too.
func TestKillSwitchBlockAllHandlerMarksMode(t *testing.T) {
	installKillSwitchSeams(t, nil, nil)
	state := daemon.NewState()

	ctx := dnsCtx(t, state, nil)
	if _, err := KillSwitchBlockAllHandler(state)(ctx); err != nil {
		t.Fatalf("block-all failed: %v", err)
	}

	ks := state.GetKillSwitch()
	if !ks.Enabled {
		t.Error("kill switch not marked enabled")
	}
	if ks.Mode != "block_all" {
		t.Errorf("mode = %q, want %q", ks.Mode, "block_all")
	}
}
