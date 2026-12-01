package systray

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
)

// Themed tray icons: crisp vector SVGs the SNI host renders itself at panel
// size (via the StatusNotifierItem IconName property), instead of a fixed-size
// raster pixmap that the host has to resample. These are the source of the
// embedded PNG fallbacks in icons.go; keep the two in sync.
//
//go:embed theme/vpn-manager-connected.svg theme/vpn-manager-disconnected.svg theme/vpn-manager-connecting.svg theme/vpn-manager-error.svg
var themeSVGs embed.FS

// Icon-theme names published to the tray host. A host that supports themed
// icons looks these up in the icon theme chain (which always ends in
// hicolor, resolved from the user icon theme directory populated by
// ExtractIconTheme) and renders the SVG as a vector.
const (
	IconNameConnected    = "vpn-manager-connected"
	IconNameDisconnected = "vpn-manager-disconnected"
	IconNameConnecting   = "vpn-manager-connecting"
	IconNameError        = "vpn-manager-error"
)

// hicolorIndex is a minimal index.theme so a host's GtkIconTheme scans the
// scalable/apps directory of the extracted theme.
const hicolorIndex = `[Icon Theme]
Name=Hicolor
Comment=vpn-manager tray icons
Directories=scalable/apps

[scalable/apps]
Size=48
MinSize=16
MaxSize=512
Type=Scalable
Context=Applications
`

// userIconThemeBase returns the per-user icon theme directory, i.e.
// $XDG_DATA_HOME/icons (default $HOME/.local/share/icons). Every
// freedesktop GtkIconTheme / QIcon::fromTheme chain ends with the
// hicolor theme, which is resolved from this directory.
func userIconThemeBase() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locate home dir: %w", err)
	}
	base := filepath.Join(home, ".local", "share")
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		base = xdg
	}
	return filepath.Join(base, "icons"), nil
}

// ExtractIconTheme writes the embedded tray SVGs into the user icon theme
// (~/.local/share/icons/hicolor/scalable/apps), where every host that resolves
// StatusNotifierItem IconName via QIcon::fromTheme finds them — including
// quickshell, which ignores IconThemePath. A pre-existing hicolor index.theme
// is left untouched, since it also describes other user-installed icons.
func ExtractIconTheme() (string, error) {
	base, err := userIconThemeBase()
	if err != nil {
		return "", err
	}
	hicolor := filepath.Join(base, "hicolor")
	appsDir := filepath.Join(hicolor, "scalable", "apps")
	if err := os.MkdirAll(appsDir, 0o755); err != nil {
		return "", fmt.Errorf("create theme dir: %w", err)
	}

	if _, err := os.Stat(filepath.Join(hicolor, "index.theme")); os.IsNotExist(err) {
		if err := os.WriteFile(filepath.Join(hicolor, "index.theme"), []byte(hicolorIndex), 0o644); err != nil {
			return "", fmt.Errorf("write index.theme: %w", err)
		}
	}

	entries, err := themeSVGs.ReadDir("theme")
	if err != nil {
		return "", fmt.Errorf("read embedded theme: %w", err)
	}
	for _, e := range entries {
		data, err := themeSVGs.ReadFile("theme/" + e.Name())
		if err != nil {
			return "", fmt.Errorf("read embedded %s: %w", e.Name(), err)
		}
		if err := os.WriteFile(filepath.Join(appsDir, e.Name()), data, 0o644); err != nil {
			return "", fmt.Errorf("write %s: %w", e.Name(), err)
		}
	}
	return base, nil
}
