package vpn

import (
	"testing"

	vpntypes "github.com/yllada/vpn-manager/internal/vpn/types"
)

// TestDisconnectAllDrainsOtherConns proves that DisconnectAll tears down
// non-OpenVPN connections (WireGuard via drainWG, Tailscale via drainTS) and
// unregisters them from the cross-protocol registry, rather than leaving them
// up after shutdown.
func TestDisconnectAllDrainsOtherConns(t *testing.T) {
	wgCalls, tsCalls := 0, 0
	oldWG, oldTS := drainWG, drainTS
	drainWG = func(iface string) error { wgCalls++; return nil }
	drainTS = func() error { tsCalls++; return nil }
	defer func() { drainWG, drainTS = oldWG, oldTS }()

	m := &Manager{
		connections: make(map[string]*Connection),
		otherConns: map[string]ActiveConnection{
			"wg-1": {ID: "wg-1", Protocol: vpntypes.ProtocolWireGuard, Iface: "vpn-wg0"},
			"ts-1": {ID: "ts-1", Protocol: vpntypes.ProtocolTailscale, Iface: "tailscale0"},
		},
	}

	if err := m.DisconnectAll(); err != nil {
		t.Fatalf("DisconnectAll returned unexpected error: %v", err)
	}

	if wgCalls != 1 {
		t.Errorf("expected drainWG called once, got %d", wgCalls)
	}
	if tsCalls != 1 {
		t.Errorf("expected drainTS called once, got %d", tsCalls)
	}
	if len(m.otherConns) != 0 {
		t.Errorf("expected otherConns to be empty after DisconnectAll, got %d", len(m.otherConns))
	}
}
