package firewall

import (
	"os"
	"path/filepath"
	"testing"
)

// useTempIPv6StatePath redirects the restore-state file to a temp location so
// these tests run without root and never touch the real state dir.
func useTempIPv6StatePath(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	orig := ipv6RestoreStatePath
	ipv6RestoreStatePath = filepath.Join(dir, "ipv6-protection.state")
	t.Cleanup(func() { ipv6RestoreStatePath = orig })
}

// TestSaveLoadClearIPv6State pins the persistence round-trip that D9 added:
// restore data must survive (simulated) daemon restarts.
func TestSaveLoadClearIPv6State(t *testing.T) {
	useTempIPv6StatePath(t)

	// Missing file loads as an empty map, not an error.
	m, err := LoadIPv6State()
	if err != nil {
		t.Fatalf("LoadIPv6State on missing file: %v", err)
	}
	if len(m) != 0 {
		t.Fatalf("LoadIPv6State on missing file = %v, want empty", m)
	}

	want := map[string]string{"eth0.disable_ipv6": "0", "tun0.disable_ipv6": "0"}
	if err := SaveIPv6State(want); err != nil {
		t.Fatalf("SaveIPv6State: %v", err)
	}

	got, err := LoadIPv6State()
	if err != nil {
		t.Fatalf("LoadIPv6State after save: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("loaded %d entries, want %d", len(got), len(want))
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("loaded[%q] = %q, want %q", k, got[k], v)
		}
	}

	ClearIPv6State()
	if _, err := os.Stat(ipv6RestoreStatePath); !os.IsNotExist(err) {
		t.Errorf("file still present after ClearIPv6State (err=%v)", err)
	}
}

// TestDisableIPv6ProtectionFallsBackToStoredState pins D9's core failure mode:
// with the in-memory map lost (daemon restart), disable must restore from the
// persisted values and then consume them.
func TestDisableIPv6ProtectionFallsBackToStoredState(t *testing.T) {
	useTempIPv6StatePath(t)
	stored := map[string]string{"eth0.disable_ipv6": "0"}
	if err := SaveIPv6State(stored); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	var restored map[string]string
	origRestore := restoreIPv6Sysctl
	restoreIPv6Sysctl = func(m map[string]string) error {
		restored = m
		return nil
	}
	t.Cleanup(func() { restoreIPv6Sysctl = origRestore })

	var cleared bool
	origClear := clearIPv6State
	clearIPv6State = func() { cleared = true }
	t.Cleanup(func() { clearIPv6State = origClear })

	if err := DisableIPv6Protection(nil); err != nil {
		t.Fatalf("DisableIPv6Protection: %v", err)
	}
	if restored == nil {
		t.Fatal("restore never called")
	}
	if restored["eth0.disable_ipv6"] != "0" {
		t.Errorf("restored = %v, want the stored values", restored)
	}
	if !cleared {
		t.Error("stored restore data not consumed after disable")
	}
	if _, err := LoadIPv6State(); err != nil {
		t.Errorf("state file loadable after clear: %v", err)
	}
}

// TestDisableIPv6ProtectionKeepsExplicitMap pins that an in-memory map still
// wins when present (no spurious fallback read).
func TestDisableIPv6ProtectionKeepsExplicitMap(t *testing.T) {
	useTempIPv6StatePath(t)
	stored := map[string]string{"eth0.disable_ipv6": "0"}
	if err := SaveIPv6State(stored); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	var restored map[string]string
	origRestore := restoreIPv6Sysctl
	restoreIPv6Sysctl = func(m map[string]string) error {
		restored = m
		return nil
	}
	t.Cleanup(func() { restoreIPv6Sysctl = origRestore })

	explicit := map[string]string{"tun0.disable_ipv6": "1"}
	if err := DisableIPv6Protection(explicit); err != nil {
		t.Fatalf("DisableIPv6Protection: %v", err)
	}
	if restored["tun0.disable_ipv6"] != "1" {
		t.Errorf("restored = %v, want the explicit in-memory map", restored)
	}
	if _, ok := restored["eth0.disable_ipv6"]; ok {
		t.Errorf("stored value leaked into explicit restore: %v", restored)
	}
}
