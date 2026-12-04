// Package main provides the entry point for the VPN Manager application.
// VPN Manager is a modern GTK4-based VPN client for Linux that provides
// an intuitive interface for managing VPN connections.
//
// Features:
//   - Profile management for multiple VPN configurations
//   - Secure credential storage using the system keyring
//   - Real-time connection status monitoring
//   - Native GTK4 interface for GNOME integration
//   - Support for OpenVPN, WireGuard, and Tailscale
//
// Usage:
//
//	vpn-manager [options]
//
// Environment:
//
//	VPN tools can be installed after the app starts - panels show installation guidance.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/yllada/vpn-manager/internal/config"
	"github.com/yllada/vpn-manager/internal/logger"
	"github.com/yllada/vpn-manager/internal/resilience"
	"github.com/yllada/vpn-manager/pkg/ui"
)

// Build-time variables injected via ldflags (-X main.appVersion=x.y.z)
// Default values are used for local development builds
var (
	appVersion = "dev"
	buildTime  = "unknown"
	commitSHA  = "unknown"
)

var (
	// Application flags
	showVersion    = flag.Bool("version", false, "Show version and exit")
	verbose        = flag.Bool("verbose", false, "Enable verbose logging")
	showHelp       = flag.Bool("help", false, "Show help message")
	startMinimized = flag.Bool("minimized", false, "Start minimized to system tray (used for autostart)")
)

func main() {
	flag.Parse()

	// Handle help flag
	if *showHelp {
		printHelp()
		os.Exit(0)
	}

	// Handle version flag
	if *showVersion {
		fmt.Printf("VPN Manager v%s\n", appVersion)
		if buildTime != "unknown" {
			fmt.Printf("  Build:  %s\n", buildTime)
			fmt.Printf("  Commit: %s\n", commitSHA)
		}
		os.Exit(0)
	}

	// Initialize logger with structured logging and file output
	logLevel := logger.LevelInfo
	if *verbose {
		logLevel = logger.LevelDebug
	}

	if err := logger.InitLogger(logger.LogConfig{
		Level:       logLevel,
		EnableFile:  true,
		MaxFileSize: 5 * 1024 * 1024, // 5MB
		MaxBackups:  5,
	}); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Warning: Could not initialize file logging: %v\n", err)
	}
	defer func() { _ = logger.CloseLogger() }()

	// Handle shutdown signals (SIGINT, SIGTERM)
	setupSignalHandler()

	// Log OpenVPN availability (app continues regardless - panels show install guidance)
	if !checkOpenVPNInstalled() {
		logger.LogInfo("OpenVPN is not installed - OpenVPN tab will show installation guidance")
	}

	// Start the GTK application
	logger.LogInfo("Starting %s v%s", config.AppName, appVersion)
	application, err := ui.NewApplication(config.AppID, appVersion, *startMinimized)
	if err != nil {
		logger.LogError("Failed to initialize application: %v", err)
		_, _ = fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Only pass program name to GTK - all custom flags have been processed by flag.Parse().
	// Per GTK docs: "It is possible to pass NULL if argv is not available or
	// commandline handling is not required." We handle --minimized, --verbose, etc.
	// ourselves, so GTK doesn't need to see them (and would reject unknown flags).
	// See: https://docs.gtk.org/gio/method.Application.run.html
	exitCode := application.Run([]string{os.Args[0]})

	if exitCode != 0 {
		logger.LogWarn("Application exited with code %d", exitCode)
	}
	os.Exit(exitCode)
}

// printHelp prints usage information.
func printHelp() {
	fmt.Println("VPN Manager - GTK4 VPN Client for Linux")
	fmt.Println()
	fmt.Println("Usage: vpn-manager [options]")
	fmt.Println()
	fmt.Println("Options:")
	fmt.Println("  --version     Show version and exit")
	fmt.Println("  --verbose     Enable verbose logging")
	fmt.Println("  --minimized   Start minimized to system tray")
	fmt.Println("  --help        Show this help message")
	fmt.Println()
	fmt.Println("Supports OpenVPN, WireGuard, and Tailscale.")
}

// setupSignalHandler configures graceful shutdown on SIGINT/SIGTERM.
//
// On a signal it posts the teardown onto the GTK main thread via
// Application.QuitFromMainThread (glib.IdleAdd). That runs the ShutdownManager
// hooks — disconnect all VPNs incl. WireGuard/Tailscale, restore DNS/IPv6,
// force-release the kill switch — then gtk.App.Quit, so the GTK loop ends and
// main() returns cleanly with teardown already complete. Running GTK from a
// non-main goroutine would deadlock, and an async shutdown would be killed by
// main's os.Exit, so everything is serialized on the GTK thread and idempotent
// (Shutdown is sync.Once-guarded) — safe if the tray or Ctrl+Q also fired.
func setupSignalHandler() {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	resilience.SafeGoWithName("signal-handler", func() {
		sig := <-sigChan
		logger.LogInfo("Received signal %v, initiating graceful shutdown...", sig)
		if app := ui.CurrentApplication(); app != nil {
			app.QuitFromMainThread()
		}
	})
}

// checkOpenVPNInstalled verifies that OpenVPN is available on the system.
// It checks for both OpenVPN 3 (preferred) and classic OpenVPN.
// Returns true if either version is found in the system PATH.
func checkOpenVPNInstalled() bool {
	// Check for OpenVPN 3 (preferred for modern systems)
	if _, err := exec.LookPath("openvpn3"); err == nil {
		return true
	}

	// Fallback to classic OpenVPN
	if _, err := exec.LookPath("openvpn"); err == nil {
		return true
	}

	return false
}
