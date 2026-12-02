package systray

import (
	"os"
	"path/filepath"
	"testing"
)

// TestExtractIconThemeWritesUserThemeDir pins the fix for SNI hosts that
// mis-resolve StatusNotifierItem IconThemePath (e.g. quickshell renders its
// magenta missing-image placeholder): the SVGs must land in the user icon
// theme so a plain icon-name lookup finds them.
func TestExtractIconThemeWritesUserThemeDir(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CACHE_HOME", "")

	appsDir := filepath.Join(tmp, "data", "icons", "hicolor", "scalable", "apps")

	if _, err := ExtractIconTheme(); err != nil {
		t.Fatalf("ExtractIconTheme: %v", err)
	}

	for _, name := range []string{
		IconNameConnected + ".svg",
		IconNameDisconnected + ".svg",
		IconNameConnecting + ".svg",
		IconNameError + ".svg",
	} {
		if _, err := os.Stat(filepath.Join(appsDir, name)); err != nil {
			t.Errorf("missing %s in user theme: %v", name, err)
		}
	}

	if _, err := os.Stat(filepath.Join(tmp, "data", "icons", "hicolor", "index.theme")); err != nil {
		t.Errorf("missing index.theme in user theme: %v", err)
	}
}

// TestExtractIconThemeKeepsExistingIndex guards against clobbering a
// pre-existing hicolor index.theme, which also describes other
// user-installed icons.
func TestExtractIconThemeKeepsExistingIndex(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("HOME", tmp)

	hicolor := filepath.Join(tmp, "data", "icons", "hicolor")
	if err := os.MkdirAll(filepath.Join(hicolor, "scalable", "apps"), 0o755); err != nil {
		t.Fatal(err)
	}
	original := []byte("[Icon Theme]\nName=Existing\nDirectories=scalable/apps\n")
	if err := os.WriteFile(filepath.Join(hicolor, "index.theme"), original, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := ExtractIconTheme(); err != nil {
		t.Fatalf("ExtractIconTheme: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(hicolor, "index.theme"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Errorf("existing index.theme was modified: %q", got)
	}
}

// TestExtractIconThemeDefaultPath covers the fallback to $HOME/.local/share
// when XDG_DATA_HOME is unset.
func TestExtractIconThemeDefaultPath(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_DATA_HOME", "")

	appsDir := filepath.Join(tmp, ".local", "share", "icons", "hicolor", "scalable", "apps")

	if _, err := ExtractIconTheme(); err != nil {
		t.Fatalf("ExtractIconTheme: %v", err)
	}

	if _, err := os.Stat(filepath.Join(appsDir, IconNameConnected+".svg")); err != nil {
		t.Errorf("missing icon under default XDG_DATA_HOME: %v", err)
	}
}
