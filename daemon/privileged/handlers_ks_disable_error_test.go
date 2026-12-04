package privileged

import (
	"errors"
	"testing"

	"github.com/yllada/vpn-manager/daemon"
)

// TestKillSwitchDisableHandlerErrorsOnCleanupFailure pins S4: when the
// firewall cleanup fails, the handler must return the error and must NOT
// clear the kill switch state, so the client cannot falsely report "off"
// while the block rules are still live.
func TestKillSwitchDisableHandlerErrorsOnCleanupFailure(t *testing.T) {
	cleanupErr := errors.New("iptables -F failed")
	installKillSwitchSeams(t, nil, cleanupErr)
	state := daemon.NewState()
	state.SetKillSwitch(daemon.KillSwitchState{
		Enabled:  true,
		Mode:     "auto",
		VPNIface: "tun0",
		Backend:  "iptables",
	})

	ctx := dnsCtx(t, state, nil)
	_, err := KillSwitchDisableHandler(state)(ctx)
	if err == nil {
		t.Fatal("disable returned nil error; want the firewall cleanup failure to propagate")
	}
	if !errors.Is(err, cleanupErr) {
		t.Fatalf("disable error = %v; want %v", err, cleanupErr)
	}

	ks := state.GetKillSwitch()
	if !ks.Enabled {
		t.Error("kill switch state cleared after a failed cleanup; want it left enabled")
	}
	if ks.Mode != "auto" {
		t.Errorf("mode = %q after failed cleanup, want %q", ks.Mode, "auto")
	}
	if ks.VPNIface != "tun0" {
		t.Errorf("VPNIface = %q after failed cleanup, want %q", ks.VPNIface, "tun0")
	}
}
