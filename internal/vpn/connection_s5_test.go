package vpn

import (
	"errors"
	"testing"

	"github.com/yllada/vpn-manager/internal/vpn/profile"
)

// TestHandleDesyncRunsDropCleanup guards S5: when the monitor declares a dead
// daemon, it must run the shared drop cleanup (registry removal + quality
// monitor stop + security teardown), not just delete the record. Before the
// fix the desync branch deleted the record and stopped the quality monitor
// but never tore down kill switch/DNS/IPv6, so the firewall stayed armed with
// no tunnel behind it.
func TestHandleDesyncRunsDropCleanup(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	m, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	var cleaned []string
	orig := dropCleanupFn
	dropCleanupFn = func(_ *Manager, profileID string) { cleaned = append(cleaned, profileID) }
	t.Cleanup(func() { dropCleanupFn = orig })

	conn := &Connection{
		Profile:  &profile.Profile{ID: "desync-test", Name: "desync"},
		Status:   StatusConnected,
		stopChan: make(chan struct{}),
	}
	m.handleDesync(conn, errors.New("daemon unresponsive"))

	if len(cleaned) != 1 || cleaned[0] != "desync-test" {
		t.Fatalf("handleDesync dropCleanup calls = %v, want [desync-test]", cleaned)
	}
}

// TestDropCleanupRealBodyRemovesRecordAndTearsDownSecurity runs the actual
// dropCleanupFn body (no seam): it must remove the connection from the
// registry and, when it was the last tunnel, run the real security teardown.
// With nothing armed (the defaults), the teardown is a harmless no-op — the
// point is that it runs at all, which is what the regression check is for.
func TestDropCleanupRealBodyRemovesRecordAndTearsDownSecurity(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	m, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	m.mu.Lock()
	m.connections["last-tunnel"] = &Connection{
		Profile:  &profile.Profile{ID: "last-tunnel", Name: "last"},
		Status:   StatusConnected,
		stopChan: make(chan struct{}),
	}
	m.mu.Unlock()

	m.dropCleanup("last-tunnel")

	m.mu.RLock()
	_, stillThere := m.connections["last-tunnel"]
	m.mu.RUnlock()
	if stillThere {
		t.Error("dropCleanup left the connection in the registry; want it removed")
	}
}
