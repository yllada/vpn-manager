package apptunnel

import "testing"

// validParams returns a known-good EnableParams that passes validation, so
// each case below can mutate exactly one field.
func validParams() EnableParams {
	return EnableParams{
		Mode:         "include",
		VPNInterface: "tun0",
		VPNGateway:   "10.8.0.1",
		VPNDNS:       []string{"10.8.0.1"},
		SystemDNS:    "1.1.1.1",
	}
}

func TestValidateEnableParams(t *testing.T) {
	t.Run("valid include", func(t *testing.T) {
		if err := validateEnableParams(validParams()); err != nil {
			t.Errorf("expected nil, got %v", err)
		}
	})

	t.Run("valid exclude", func(t *testing.T) {
		p := validParams()
		p.Mode = "exclude"
		if err := validateEnableParams(p); err != nil {
			t.Errorf("expected nil, got %v", err)
		}
	})

	t.Run("invalid mode", func(t *testing.T) {
		p := validParams()
		p.Mode = "everything"
		if err := validateEnableParams(p); err == nil {
			t.Error("expected error for invalid mode")
		}
	})

	t.Run("empty interface", func(t *testing.T) {
		p := validParams()
		p.VPNInterface = ""
		if err := validateEnableParams(p); err == nil {
			t.Error("expected error for empty VPN interface")
		}
	})

	t.Run("bad interface", func(t *testing.T) {
		p := validParams()
		p.VPNInterface = "tun 0" // space is illegal
		if err := validateEnableParams(p); err == nil {
			t.Error("expected error for illegal interface character")
		}
	})

	t.Run("bad gateway", func(t *testing.T) {
		p := validParams()
		p.VPNGateway = "not-an-ip"
		if err := validateEnableParams(p); err == nil {
			t.Error("expected error for unparseable gateway")
		}
	})

	t.Run("bad vpn dns", func(t *testing.T) {
		p := validParams()
		p.VPNDNS = []string{"10.8.0.1", "999.999.999.999"}
		if err := validateEnableParams(p); err == nil {
			t.Error("expected error for invalid vpn dns entry")
		}
	})

	t.Run("bad system dns validated even when split disabled", func(t *testing.T) {
		// Regression pin: SystemDNS is validated unconditionally (the Enable
		// path stores it and Disable feeds it to iptables), so a bad value must
		// fail regardless of SplitDNSEnabled.
		p := validParams()
		p.SplitDNSEnabled = false
		p.SystemDNS = "999.999.999.999"
		if err := validateEnableParams(p); err == nil {
			t.Error("expected SystemDNS to be validated even when split DNS is disabled")
		}
	})

	t.Run("empty system dns allowed", func(t *testing.T) {
		p := validParams()
		p.SystemDNS = ""
		if err := validateEnableParams(p); err != nil {
			t.Errorf("expected nil for empty SystemDNS, got %v", err)
		}
	})
}
