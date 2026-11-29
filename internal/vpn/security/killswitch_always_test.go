package security

import (
	"testing"

	"github.com/yllada/vpn-manager/internal/daemon"
)

// TestKillSwitchAlwaysReleasesOnForceDisable proves that the shutdown path can
// release a kill switch that was armed in KillSwitchAlways mode. The normal
// Disable() must refuse (the mode pins it on), while ForceDisable() must reset
// the mode and actually release the daemon-side firewall state. Without
// ForceDisable the app would exit with the kill switch still dropping traffic.
func TestKillSwitchAlwaysReleasesOnForceDisable(t *testing.T) {
	origAvail := daemonAvailable
	origDisable := killSwitchDisable
	origEnable := killSwitchEnable
	daemonAvailable = func() bool { return true }
	releaseCalled := 0
	killSwitchDisable = func() error { releaseCalled++; return nil }
	killSwitchEnable = func(p daemon.KillSwitchEnableParams) (*daemon.KillSwitchEnableResult, error) {
		return &daemon.KillSwitchEnableResult{Backend: "iptables"}, nil
	}
	defer func() {
		daemonAvailable = origAvail
		killSwitchDisable = origDisable
		killSwitchEnable = origEnable
	}()

	ks := NewKillSwitch()
	ks.mode = KillSwitchAlways
	ks.enabled = true
	ks.vpnIface = "tun0"

	// The normal Disable must refuse to touch a KillSwitchAlways instance.
	if err := ks.Disable(); err != nil {
		t.Fatalf("Disable returned error: %v", err)
	}
	if ks.mode != KillSwitchAlways {
		t.Errorf("Disable changed mode to %q, want it unchanged (KillSwitchAlways)", ks.mode)
	}
	if releaseCalled != 0 {
		t.Errorf("Disable called the daemon release %d times, want 0 for KillSwitchAlways", releaseCalled)
	}
	if !ks.enabled {
		t.Errorf("Disable cleared enabled for KillSwitchAlways, want it still enabled")
	}

	// ForceDisable must reset the mode and release the firewall state.
	if err := ks.ForceDisable(); err != nil {
		t.Fatalf("ForceDisable returned error: %v", err)
	}
	if ks.mode != KillSwitchOff {
		t.Errorf("ForceDisable left mode %q, want KillSwitchOff", ks.mode)
	}
	if ks.enabled {
		t.Errorf("ForceDisable left enabled=true, want false")
	}
	if releaseCalled != 1 {
		t.Errorf("ForceDisable called the daemon release %d times, want 1", releaseCalled)
	}
}
