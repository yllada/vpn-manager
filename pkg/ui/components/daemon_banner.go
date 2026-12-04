// Package components provides reusable UI widgets for VPN Manager panels.
// This file contains the DaemonStatusBanner component that displays a warning
// when the vpn-managerd daemon is not running.
package components

import (
	"github.com/diamondburned/gotk4-adwaita/pkg/adw"
	"github.com/diamondburned/gotk4/pkg/gdk/v4"
	"github.com/diamondburned/gotk4/pkg/gtk/v4"
	"github.com/yllada/vpn-manager/internal/daemon"
	"github.com/yllada/vpn-manager/internal/logger"
)

// =============================================================================
// DAEMON STATUS BANNER
// =============================================================================

// DaemonStatusBanner displays a subtle inline warning when the daemon is not running.
// Uses AdwActionRow style consistent with the rest of the app.
type DaemonStatusBanner struct {
	*gtk.Box
	row           *adw.ActionRow
	checkCallback func(available bool)
	display       *gdk.Display
}

// NewDaemonStatusBanner creates a new daemon status banner.
// The checkCallback is called after checking daemon availability with the result.
func NewDaemonStatusBanner(checkCallback func(available bool)) *DaemonStatusBanner {
	b := &DaemonStatusBanner{
		Box:           gtk.NewBox(gtk.OrientationVertical, 0),
		checkCallback: checkCallback,
		display:       gdk.DisplayGetDefault(),
	}

	// Create a subtle inline banner using ActionRow style
	b.row = adw.NewActionRow()
	b.row.SetTitle("Daemon not running")
	b.row.SetSubtitle("OpenVPN, WireGuard, and security features require the daemon")

	// Warning icon prefix
	icon := gtk.NewImage()
	icon.SetFromIconName("dialog-warning-symbolic")
	icon.AddCSSClass("warning")
	b.row.AddPrefix(icon)

	// Refresh button - checks daemon status again
	refreshBtn := NewIconButton("view-refresh-symbolic", "Check daemon status")
	refreshBtn.SetVAlign(gtk.AlignCenter)
	refreshBtn.ConnectClicked(func() {
		b.checkDaemonStatus()
	})
	b.row.AddSuffix(refreshBtn)

	// Help button - shows instructions (main action)
	helpBtn := NewPillButton("", "How to Start")
	helpBtn.SetVAlign(gtk.AlignCenter)
	helpBtn.ConnectClicked(func() {
		b.showInstructions()
	})
	b.row.AddSuffix(helpBtn)

	// Wrap in a ListBox for proper styling
	listBox := gtk.NewListBox()
	listBox.SetSelectionMode(gtk.SelectionNone)
	listBox.AddCSSClass("boxed-list")
	listBox.Append(b.row)

	// Add margins
	b.SetMarginStart(12)
	b.SetMarginEnd(12)
	b.SetMarginTop(6)
	b.SetMarginBottom(6)
	b.Append(listBox)

	// Initial check
	b.checkDaemonStatus()

	return b
}

// checkDaemonStatus checks if the daemon is available and updates the banner.
func (b *DaemonStatusBanner) checkDaemonStatus() {
	available := daemon.IsDaemonAvailable()

	if available {
		b.SetVisible(false)
		logger.LogInfo("Daemon is available")
	} else {
		b.SetVisible(true)
		logger.LogWarn("Daemon is not available - privileged operations will fail")
	}

	if b.checkCallback != nil {
		b.checkCallback(available)
	}
}

// Refresh checks daemon status again and updates the banner.
func (b *DaemonStatusBanner) Refresh() {
	b.checkDaemonStatus()
}

// showInstructions shows a popover with daemon start instructions.
func (b *DaemonStatusBanner) showInstructions() {
	// Create popover content
	contentBox := gtk.NewBox(gtk.OrientationVertical, 8)
	contentBox.SetMarginTop(12)
	contentBox.SetMarginBottom(12)
	contentBox.SetMarginStart(12)
	contentBox.SetMarginEnd(12)

	// Title
	title := gtk.NewLabel("Start the Daemon")
	title.AddCSSClass("title-4")
	title.SetHAlign(gtk.AlignStart)
	contentBox.Append(title)

	// Command
	cmdBox := gtk.NewBox(gtk.OrientationHorizontal, 8)
	cmdLabel := gtk.NewLabel("sudo systemctl start vpn-managerd")
	cmdLabel.AddCSSClass("monospace")
	cmdLabel.SetSelectable(true)
	cmdBox.Append(cmdLabel)

	copyBtn := NewIconButton("edit-copy-symbolic", "Copy command")
	copyBtn.ConnectClicked(func() {
		if b.display != nil {
			clipboard := b.display.Clipboard()
			clipboard.SetText("sudo systemctl start vpn-managerd")
		}
	})
	cmdBox.Append(copyBtn)
	contentBox.Append(cmdBox)

	// Enable on boot hint
	hint := gtk.NewLabel("To auto-start on boot:")
	hint.AddCSSClass("dim-label")
	hint.SetHAlign(gtk.AlignStart)
	hint.SetMarginTop(8)
	contentBox.Append(hint)

	enableLabel := gtk.NewLabel("sudo systemctl enable vpn-managerd")
	enableLabel.AddCSSClass("monospace")
	enableLabel.AddCSSClass("dim-label")
	enableLabel.SetSelectable(true)
	enableLabel.SetHAlign(gtk.AlignStart)
	contentBox.Append(enableLabel)

	// Create and show popover
	popover := gtk.NewPopover()
	popover.SetChild(contentBox)
	popover.SetParent(b.row)
	popover.SetPosition(gtk.PosBottom)
	popover.Popup()
}
