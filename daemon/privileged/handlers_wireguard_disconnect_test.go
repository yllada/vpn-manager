package privileged

import (
	"fmt"
	"testing"

	"github.com/yllada/vpn-manager/daemon"
	"github.com/yllada/vpn-manager/daemon/privileged/vpn"
)

// installWGSeam makes the handler use the wgDisconnect fallback (no manager),
// recording every name that actually reaches the privileged teardown path.
func installWGSeam(t *testing.T) *[]string {
	t.Helper()
	called := []string{}
	origG, origD := getWireGuardManager, wgDisconnect
	getWireGuardManager = func() *vpn.WireGuardManager { return nil }
	wgDisconnect = func(name string) error {
		called = append(called, name)
		return fmt.Errorf("teardown should not run for this test")
	}
	t.Cleanup(func() { getWireGuardManager, wgDisconnect = origG, origD })
	return &called
}

// TestWireGuardDisconnectHandler_RejectsInvalidBeforeTeardown is the S1
// boundary test: an unvalidated interface name must be rejected by the handler
// BEFORE any privileged teardown is reached. Without the validate.InterfaceName
// call, "wlan0; rm -rf /" would flow into wgDisconnect and (in production, via
// the real manager) into `ip link delete`. The seam is scripted to error, so a
// name that slips past validation makes the test fail.
func TestWireGuardDisconnectHandler_RejectsInvalidBeforeTeardown(t *testing.T) {
	called := installWGSeam(t)
	state := daemon.NewState()

	for _, bad := range []string{"", "-o", "a.b", "toolonginterfacenamex", "wlan0; rm -rf /"} {
		ctx := dnsCtx(t, state, map[string]string{"interface_name": bad})
		if _, err := WireGuardDisconnectHandler(state)(ctx); err == nil {
			t.Errorf("invalid name %q: expected an error, got nil", bad)
		}
	}
	if len(*called) != 0 {
		t.Errorf("teardown was reached for invalid names: %v", *called)
	}
}

// TestWireGuardDisconnectHandler_ValidNameReachesTeardown pins the preserved
// behavior: a valid interface name passes validation and is forwarded to the
// teardown path (one existing command the change touches).
func TestWireGuardDisconnectHandler_ValidNameReachesTeardown(t *testing.T) {
	called := installWGSeam(t)
	state := daemon.NewState()

	ctx := dnsCtx(t, state, map[string]string{"interface_name": "wg0"})
	// The seam errors on purpose; we only assert it was REACHED with the name.
	_, err := WireGuardDisconnectHandler(state)(ctx)
	if err == nil {
		t.Fatal("expected the scripted seam error, meaning the name reached teardown")
	}
	if len(*called) != 1 || (*called)[0] != "wg0" {
		t.Errorf("valid name did not reach teardown as expected: %v", *called)
	}
}
