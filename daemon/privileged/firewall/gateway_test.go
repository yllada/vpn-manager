package firewall

import (
	"errors"
	"testing"

	"github.com/yllada/vpn-manager/daemon/privileged/validate"
)

// TestLANGatewayRejectsLeadingDashInterface (S6, issue #61): a WiFi interface
// name with a leading dash must be rejected with the shared validator's
// ErrLeadingDash BEFORE any command runs. Previously the local
// isValidInterfaceName helper accepted names like "-o", which iptables then
// parsed as a flag (command injection through the privileged daemon).
func TestLANGatewayRejectsLeadingDashInterface(t *testing.T) {
	rec := captureCommands(t)
	params := LANGatewayParams{WiFiInterface: "-o", LANNetwork: "192.168.0.0/24"}

	err := EnableLANGateway(params)
	if err == nil {
		t.Fatal("EnableLANGateway accepted a leading-dash interface name")
	}
	if !errors.Is(err, validate.ErrLeadingDash) {
		t.Errorf("Enable error = %v, want ErrLeadingDash", err)
	}
	if len(*rec) != 0 {
		t.Errorf("validation must fail before any side effect; ran %d commands", len(*rec))
	}

	*rec = nil
	err = DisableLANGateway(params)
	if err == nil {
		t.Fatal("DisableLANGateway accepted a leading-dash interface name")
	}
	if !errors.Is(err, validate.ErrLeadingDash) {
		t.Errorf("Disable error = %v, want ErrLeadingDash", err)
	}
	if len(*rec) != 0 {
		t.Errorf("validation must fail before any side effect; ran %d commands", len(*rec))
	}
}

// TestLANGatewayStillAcceptsValidNames pins that legitimate names (e.g. "wlp1s0")
// pass the shared validator, so the stricter check does not over-reject.
func TestLANGatewayStillAcceptsValidNames(t *testing.T) {
	if err := validate.InterfaceName("wlp1s0"); err != nil {
		t.Fatalf("validate.InterfaceName(wlp1s0) = %v, want nil", err)
	}
	if err := validate.InterfaceName("eth0"); err != nil {
		t.Fatalf("validate.InterfaceName(eth0) = %v, want nil", err)
	}
}
