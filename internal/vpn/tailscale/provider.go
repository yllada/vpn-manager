// Package tailscale provides a VPN provider implementation for Tailscale.
// It wraps the Tailscale CLI to provide VPN functionality through the
// common VPNProvider interface.
package tailscale

import (
	"context"
	"fmt"
	"os/exec"
	"time"

	vpntypes "github.com/yllada/vpn-manager/internal/vpn/types"
)

// AvailabilityState represents Tailscale's installation/daemon state.
type AvailabilityState int

const (
	// StateNotInstalled means the Tailscale binary was not found.
	StateNotInstalled AvailabilityState = iota
	// StateDaemonStopped means the binary exists but the daemon is not running.
	StateDaemonStopped
	// StateReady means Tailscale is fully operational.
	StateReady
)

// String returns a human-readable description of the availability state.
func (s AvailabilityState) String() string {
	switch s {
	case StateNotInstalled:
		return "Not Installed"
	case StateDaemonStopped:
		return "Daemon Stopped"
	case StateReady:
		return "Ready"
	default:
		return "Unknown"
	}
}

// Provider implements app.VPNProvider for Tailscale.
type Provider struct {
	client *Client
	// onEstablished fires once a Tailscale connection is confirmed up, so the
	// host can arm the protocol-agnostic security features for it.
	onEstablished func(profileID, iface string)
}

// NewProvider creates a new Tailscale provider.
// Returns an error if the Tailscale binary cannot be found.
func NewProvider() (*Provider, error) {
	client, err := NewClient()
	if err != nil {
		return nil, err
	}

	return &Provider{
		client: client,
	}, nil
}

// EnsureOperator ensures the current user is configured as Tailscale operator.
// This allows running tailscale commands without admin password prompts.
// The function is idempotent - it only prompts for password if not already configured.
func (p *Provider) EnsureOperator() error {
	if p.client == nil {
		return fmt.Errorf("tailscale client not initialized")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	configured, err := p.client.EnsureOperator(ctx)
	if err != nil {
		return err
	}

	if configured {
		// Log that we configured it
		fmt.Println("[Tailscale] Configured current user as operator - future commands won't require password")
	}

	return nil
}

// IsOperator checks if the current user can run Tailscale commands without password.
func (p *Provider) IsOperator() bool {
	if p.client == nil {
		return false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return p.client.IsOperator(ctx)
}

// Type returns the provider type identifier.
func (p *Provider) Type() vpntypes.VPNProviderType {
	return vpntypes.ProviderTailscale
}

// Name returns a human-readable name for the provider.
func (p *Provider) Name() string {
	return "Tailscale"
}

// IsAvailable checks if Tailscale is installed and the daemon is running.
func (p *Provider) IsAvailable() bool {
	return p.AvailabilityState() == StateReady
}

// AvailabilityState returns detailed availability info.
// Use this instead of IsAvailable() when you need to distinguish between
// "not installed" and "daemon stopped" states.
func (p *Provider) AvailabilityState() AvailabilityState {
	// Check if client is nil (binary not found during NewProvider)
	if p.client == nil {
		return StateNotInstalled
	}

	// Check if binary works (version command)
	_, err := p.client.Version()
	if err != nil {
		return StateNotInstalled
	}

	// Check if daemon is running (status command)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err = p.client.Status(ctx)
	if err != nil {
		return StateDaemonStopped
	}

	return StateReady
}

// Version returns the installed Tailscale version.
func (p *Provider) Version() (string, error) {
	if p.client == nil {
		return "", fmt.Errorf("tailscale client not initialized")
	}
	return p.client.Version()
}

// SetOnEstablished registers the hook fired after a connection is confirmed up.
func (p *Provider) SetOnEstablished(fn func(profileID, iface string)) {
	p.onEstablished = fn
}

// runEstablished invokes the onEstablished hook (no-op when unset), passing
// the tunnel's own interface so the host can arm the kill switch / DNS
// firewall on the right device.
func (p *Provider) runEstablished(profileID, iface string) {
	if p.onEstablished == nil {
		return
	}
	p.onEstablished(profileID, iface)
}

// Connect initiates a Tailscale connection.
// For Tailscale, this typically means calling `tailscale up` with the
// appropriate options from the profile.
func (p *Provider) Connect(ctx context.Context, profile vpntypes.VPNProfile, auth vpntypes.AuthInfo) error {
	if p.client == nil {
		return fmt.Errorf("tailscale client not initialized")
	}

	// Cast to TailscaleProfile to get Tailscale-specific options
	tsProfile, ok := profile.(*Profile)
	if !ok {
		// If not a Tailscale profile, use default options
		tsProfile = &Profile{}
	}

	opts := UpOptions{
		ExitNode:     tsProfile.exitNode,
		AcceptRoutes: tsProfile.acceptRoutes,
		AcceptDNS:    tsProfile.acceptDNS,
		ShieldsUp:    tsProfile.shieldsUp,
		AuthKey:      auth.AuthKey,
	}

	if err := p.client.Up(ctx, opts); err != nil {
		return err
	}

	// The connection is confirmed up: let the host arm the protocol-agnostic
	// security features (kill switch/DNS/IPv6) for Tailscale too.
	p.runEstablished(vpntypes.ProtocolTailscale, "tailscale0")
	return nil
}

// Disconnect terminates the Tailscale connection.
func (p *Provider) Disconnect(ctx context.Context, profile vpntypes.VPNProfile) error {
	if p.client == nil {
		return fmt.Errorf("tailscale client not initialized")
	}

	return p.client.Down(ctx)
}

// Status returns the current Tailscale status.
func (p *Provider) Status(ctx context.Context) (*vpntypes.ProviderStatus, error) {
	if p.client == nil {
		return nil, fmt.Errorf("tailscale client not initialized")
	}

	status, err := p.client.Status(ctx)
	if err != nil {
		return statusError(err), nil
	}
	return providerStatusFromRaw(status), nil
}

// StatusBundle fetches the Tailscale status ONCE and returns both the shaped
// ProviderStatus and the raw status. Callers that need both (the panel's
// periodic refresh) must use this instead of calling Status + GetTailscaleStatus,
// which would fork `tailscale status --json` twice per refresh. On error it
// mirrors Status: the returned ProviderStatus carries the error, raw is nil, and
// the error is also returned for callers that branch on it.
func (p *Provider) StatusBundle(ctx context.Context) (*vpntypes.ProviderStatus, *Status, error) {
	if p.client == nil {
		return nil, nil, fmt.Errorf("tailscale client not initialized")
	}
	status, err := p.client.Status(ctx)
	if err != nil {
		return statusError(err), nil, err
	}
	return providerStatusFromRaw(status), status, nil
}

// statusError builds the "unknown/disconnected" ProviderStatus used when the
// status fetch fails.
func statusError(err error) *vpntypes.ProviderStatus {
	return &vpntypes.ProviderStatus{
		Provider:     vpntypes.ProviderTailscale,
		Connected:    false,
		BackendState: "Unknown",
		Error:        err.Error(),
	}
}

// providerStatusFromRaw shapes a raw Tailscale status into the generic
// ProviderStatus. Extracted so a single fetch can feed both shapes (StatusBundle).
func providerStatusFromRaw(status *Status) *vpntypes.ProviderStatus {
	providerStatus := &vpntypes.ProviderStatus{
		Provider:     vpntypes.ProviderTailscale,
		BackendState: status.BackendState,
		Connected:    status.BackendState == "Running",
	}

	// Add connection info if we have Self info (available even when stopped)
	if status.Self != nil {
		providerStatus.ConnectionInfo = &vpntypes.ConnectionInfo{
			TailscaleIPs: status.Self.TailscaleIPs,
			Hostname:     status.Self.HostName,
		}

		if len(status.Self.TailscaleIPs) > 0 {
			providerStatus.ConnectionInfo.LocalIP = status.Self.TailscaleIPs[0]
		}

		// Check for exit node
		if status.ExitNodeStatus != nil {
			providerStatus.ConnectionInfo.ExitNode = status.ExitNodeStatus.ID
		}
	}

	return providerStatus
}

// GetProfiles returns the Tailscale profile.
// Tailscale typically has a single "profile" representing the current account/network.
func (p *Provider) GetProfiles(ctx context.Context) ([]vpntypes.VPNProfile, error) {
	if p.client == nil {
		return nil, fmt.Errorf("tailscale client not initialized")
	}

	status, err := p.client.Status(ctx)
	if err != nil {
		return nil, err
	}

	// Create a profile representing the current Tailscale configuration
	profile := &Profile{
		id:        "tailscale-default",
		name:      "Tailscale",
		connected: status.BackendState == "Running",
		createdAt: time.Now(), // We don't have the actual creation time
	}

	// If connected, populate with current settings
	if status.Self != nil {
		profile.name = status.Self.HostName
	}

	if status.CurrentTailnet != nil {
		profile.name = fmt.Sprintf("Tailscale (%s)", status.CurrentTailnet.Name)
	}

	return []vpntypes.VPNProfile{profile}, nil
}

// SupportsFeature checks if Tailscale supports a specific feature.
func (p *Provider) SupportsFeature(feature vpntypes.ProviderFeature) bool {
	switch feature {
	case vpntypes.FeatureExitNode:
		return true
	case vpntypes.FeatureSplitTunnel:
		return true // Via exit nodes and route acceptance
	case vpntypes.FeatureAutoConnect:
		return true
	case vpntypes.FeatureMFA:
		return true // Via SSO providers
	case vpntypes.FeatureKillSwitch:
		return true // Armed on tailscale0 via the shared post-connect security path
	default:
		return false
	}
}

// ═══════════════════════════════════════════════════════════════════════════
// SETTINGS & CONFIGURATION
// ═══════════════════════════════════════════════════════════════════════════

// ApplySettings applies settings without disconnecting.
func (p *Provider) ApplySettings(ctx context.Context, opts SetOptions) error {
	if p.client == nil {
		return fmt.Errorf("tailscale client not initialized")
	}

	return p.client.Set(ctx, opts)
}

// SetShieldsUp enables/disables incoming connection blocking.
func (p *Provider) SetShieldsUp(ctx context.Context, enabled bool) error {
	return p.ApplySettings(ctx, SetOptions{ShieldsUp: &enabled})
}

// SetAdvertiseExitNode enables/disables advertising as exit node.
func (p *Provider) SetAdvertiseExitNode(ctx context.Context, enabled bool) error {
	return p.ApplySettings(ctx, SetOptions{AdvertiseExitNode: &enabled})
}

// ═══════════════════════════════════════════════════════════════════════════
// NETWORK DIAGNOSTICS
// ═══════════════════════════════════════════════════════════════════════════

// NetCheck runs network connectivity diagnostics.
func (p *Provider) NetCheck(ctx context.Context) (string, error) {
	if p.client == nil {
		return "", fmt.Errorf("tailscale client not initialized")
	}

	return p.client.NetCheck(ctx)
}

// Ping pings a Tailscale peer.
func (p *Provider) Ping(ctx context.Context, target string, count int) (string, error) {
	if p.client == nil {
		return "", fmt.Errorf("tailscale client not initialized")
	}

	return p.client.Ping(ctx, target, count)
}

// WhoIs returns information about a Tailscale node by IP.
func (p *Provider) WhoIs(ctx context.Context, target string) (string, error) {
	if p.client == nil {
		return "", fmt.Errorf("tailscale client not initialized")
	}

	return p.client.WhoIs(ctx, target)
}

// GetSSHCommand returns an exec.Cmd for SSH-ing to a Tailscale node.
func (p *Provider) GetSSHCommand(user, host string) *exec.Cmd {
	if p.client == nil {
		return nil
	}

	return p.client.SSHCommand(SSHTarget{User: user, Host: host})
}
