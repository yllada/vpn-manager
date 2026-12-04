// Package trust provides network trust management for automatic VPN control.
// This file tests the Coordinator event handling behavior.
package trust

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/yllada/vpn-manager/internal/eventbus"
	"github.com/yllada/vpn-manager/internal/vpn/profile"
	vpntypes "github.com/yllada/vpn-manager/internal/vpn/types"
)

// =============================================================================
// TEST FAKES
// =============================================================================

// fakeVPNConnector records Connect calls for assertions.
type fakeVPNConnector struct {
	mu       sync.Mutex
	connects []string
}

func (f *fakeVPNConnector) Connect(profileID, username, password string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.connects = append(f.connects, profileID)
	return nil
}

func (f *fakeVPNConnector) Disconnect(profileID string) error {
	return nil
}

func (f *fakeVPNConnector) connectedProfiles() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.connects...)
}

// fakeProfileProvider returns a fixed profile for any ID.
type fakeProfileProvider struct {
	prof *profile.Profile
}

func (f *fakeProfileProvider) GetProfile(id string) (*profile.Profile, error) {
	return f.prof, nil
}

// ---------------------------------------------------------------------------
// Fakes for connectViaProvider gate tests (S3)
// ---------------------------------------------------------------------------

// fakeProfile implements vpntypes.VPNProfile minimally.
type fakeProfile struct{ id string }

func (p fakeProfile) ID() string                     { return p.id }
func (p fakeProfile) Name() string                   { return p.id }
func (p fakeProfile) Type() vpntypes.VPNProviderType { return vpntypes.ProtocolWireGuard }
func (p fakeProfile) IsConnected() bool              { return false }
func (p fakeProfile) CreatedAt() time.Time           { return time.Time{} }
func (p fakeProfile) LastUsed() time.Time            { return time.Time{} }
func (p fakeProfile) AutoConnect() bool              { return false }

// fakeVPNProvider implements vpntypes.VPNProvider minimally.
type fakeVPNProvider struct {
	mu       sync.Mutex
	connects int
}

func (f *fakeVPNProvider) Type() vpntypes.VPNProviderType { return vpntypes.ProtocolWireGuard }
func (f *fakeVPNProvider) Name() string                   { return "fake" }
func (f *fakeVPNProvider) IsAvailable() bool              { return true }
func (f *fakeVPNProvider) Version() (string, error)       { return "1", nil }
func (f *fakeVPNProvider) Connect(ctx context.Context, p vpntypes.VPNProfile, a vpntypes.AuthInfo) error {
	f.mu.Lock()
	f.connects++
	f.mu.Unlock()
	return nil
}
func (f *fakeVPNProvider) Disconnect(ctx context.Context, p vpntypes.VPNProfile) error { return nil }
func (f *fakeVPNProvider) Status(ctx context.Context) (*vpntypes.ProviderStatus, error) {
	return nil, nil
}
func (f *fakeVPNProvider) GetProfiles(ctx context.Context) ([]vpntypes.VPNProfile, error) {
	return []vpntypes.VPNProfile{fakeProfile{id: "wg-x"}}, nil
}
func (f *fakeVPNProvider) SupportsFeature(feature vpntypes.ProviderFeature) bool { return false }

func (f *fakeVPNProvider) connectCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connects
}

// fakeProviderRegistry returns the wired provider for the asked type.
type fakeProviderRegistry struct {
	providers map[vpntypes.VPNProviderType]vpntypes.VPNProvider
}

func (f *fakeProviderRegistry) Get(t vpntypes.VPNProviderType) (vpntypes.VPNProvider, bool) {
	p, ok := f.providers[t]
	return p, ok
}

// fakeCrossProtocol records ActiveConnections list + RegisterConnection calls.
type fakeCrossProtocol struct {
	mu        sync.Mutex
	list      []vpntypes.ActiveConnection
	registerd []vpntypes.ActiveConnection
}

func (f *fakeCrossProtocol) ActiveConnections() []vpntypes.ActiveConnection {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]vpntypes.ActiveConnection(nil), f.list...)
}

func (f *fakeCrossProtocol) RegisterConnection(c vpntypes.ActiveConnection) {
	f.mu.Lock()
	f.registerd = append(f.registerd, c)
	f.mu.Unlock()
}

func TestCoordinatorConnectViaProviderGate(t *testing.T) {
	tests := []struct {
		name         string
		providerType vpntypes.VPNProviderType
		active       []vpntypes.ActiveConnection
		wantConnect  bool
		wantRegister int
	}{
		{
			name:         "no active tunnel allows connect",
			providerType: vpntypes.ProtocolWireGuard,
			active:       nil,
			wantConnect:  true,
			wantRegister: 1,
		},
		{
			name:         "another protocol connected blocks connect",
			providerType: vpntypes.ProtocolWireGuard,
			active: []vpntypes.ActiveConnection{{
				ID: string(vpntypes.ProtocolTailscale), Protocol: string(vpntypes.ProtocolTailscale), Status: vpntypes.StatusConnected,
			}},
			wantConnect:  false,
			wantRegister: 0,
		},
		{
			name:         "same protocol entry does not block (provider handles no-op)",
			providerType: vpntypes.ProtocolWireGuard,
			active: []vpntypes.ActiveConnection{{
				ID: "wg-old", Protocol: string(vpntypes.ProtocolWireGuard), Status: vpntypes.StatusConnected,
			}},
			wantConnect:  true,
			wantRegister: 1,
		},
		{
			name:         "another protocol connecting blocks connect",
			providerType: vpntypes.ProtocolTailscale,
			active: []vpntypes.ActiveConnection{{
				ID: "wg-x", Protocol: string(vpntypes.ProtocolWireGuard), Status: vpntypes.StatusConnecting,
			}},
			wantConnect:  false,
			wantRegister: 0,
		},
		{
			name:         "disconnected other protocol does not block",
			providerType: vpntypes.ProtocolWireGuard,
			active: []vpntypes.ActiveConnection{{
				ID: string(vpntypes.ProtocolTailscale), Protocol: string(vpntypes.ProtocolTailscale), Status: vpntypes.StatusDisconnected,
			}},
			wantConnect:  true,
			wantRegister: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cross := &fakeCrossProtocol{list: tt.active}
			provider := &fakeVPNProvider{}
			coord := &Coordinator{
				providerRegistry: &fakeProviderRegistry{providers: map[vpntypes.VPNProviderType]vpntypes.VPNProvider{
					vpntypes.ProtocolWireGuard: provider,
					vpntypes.ProtocolTailscale: provider,
				}},
				crossProtocol: cross,
			}

			err := coord.connectViaProvider(context.Background(), tt.providerType, "wg-x", &NetworkInfo{SSID: "x"})

			if tt.wantConnect {
				if err != nil {
					t.Fatalf("connectViaProvider error = %v; want nil", err)
				}
				if provider.connectCount() != 1 {
					t.Errorf("provider.Connect calls = %d, want 1", provider.connectCount())
				}
				if len(cross.registerd) != tt.wantRegister {
					t.Errorf("RegisterConnection calls = %d, want %d", len(cross.registerd), tt.wantRegister)
				}
			} else {
				if err == nil {
					t.Fatalf("connectViaProvider error = nil, want refusal (another tunnel active)")
				}
				if provider.connectCount() != 0 {
					t.Errorf("provider.Connect calls = %d, want 0 (blocked by gate)", provider.connectCount())
				}
				if len(cross.registerd) != 0 {
					t.Errorf("RegisterConnection calls = %d, want 0 (blocked by gate)", len(cross.registerd))
				}
			}
		})
	}
}

// =============================================================================
// TEST HELPERS
// =============================================================================

// newTestCoordinator builds a Coordinator directly, bypassing NewCoordinator
// so tests never read or write the real user trust config on disk.
func newTestCoordinator(cfg *TrustConfig, connector VPNConnector, provider ProfileProvider) *Coordinator {
	return &Coordinator{
		config:          cfg,
		trustMgr:        NewTrustManager(cfg),
		vpnConnector:    connector,
		profileProvider: provider,
	}
}

// untrustedNetworkConfig returns an enabled trust config with a single rule
// marking the given SSID as untrusted with an auto-connect VPN profile.
func untrustedNetworkConfig(t *testing.T, ssid, profileID string) *TrustConfig {
	t.Helper()

	cfg := DefaultTrustConfig()
	cfg.Enabled = true
	if err := cfg.AddRule(&TrustRule{
		SSID:       ssid,
		TrustLevel: TrustLevelUntrusted,
		VPNProfile: profileID,
	}); err != nil {
		t.Fatalf("AddRule() failed: %v", err)
	}
	return cfg
}

// =============================================================================
// HANDLE NETWORK CHANGED
// =============================================================================

func TestCoordinatorHandleNetworkChanged(t *testing.T) {
	const (
		ssid      = "public-cafe"
		profileID = "office-vpn"
	)

	tests := []struct {
		name        string
		eventData   interface{}
		wantConnect bool
	}{
		{
			// NetworkMonitor publishes *eventbus.NetworkChangedData on
			// EventNetworkChanged; the handler must accept this payload.
			name: "eventbus payload triggers auto-connect on untrusted network",
			eventData: &eventbus.NetworkChangedData{
				SSID:      ssid,
				BSSID:     "aa:bb:cc:dd:ee:ff",
				Type:      "wifi",
				Connected: true,
				Interface: "wlan0",
			},
			wantConnect: true,
		},
		{
			// Defensive fallback: direct *NetworkInfo payloads keep working.
			name: "trust NetworkInfo payload triggers auto-connect on untrusted network",
			eventData: &NetworkInfo{
				SSID:      ssid,
				BSSID:     "aa:bb:cc:dd:ee:ff",
				Type:      NetworkTypeWiFi,
				Connected: true,
				Interface: "wlan0",
			},
			wantConnect: true,
		},
		{
			name: "disconnected network takes no action",
			eventData: &eventbus.NetworkChangedData{
				SSID:      ssid,
				Type:      "wifi",
				Connected: false,
				Interface: "wlan0",
			},
			wantConnect: false,
		},
		{
			name:        "unexpected payload type takes no action",
			eventData:   "not-a-network-payload",
			wantConnect: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			connector := &fakeVPNConnector{}
			provider := &fakeProfileProvider{
				prof: &profile.Profile{
					ID:       profileID,
					Name:     "Office VPN",
					Username: "alice",
				},
			}
			coord := newTestCoordinator(untrustedNetworkConfig(t, ssid, profileID), connector, provider)

			event := eventbus.NewEvent(eventbus.EventNetworkChanged, "NetworkMonitor", tt.eventData)
			coord.handleNetworkChanged(event)

			connects := connector.connectedProfiles()
			if tt.wantConnect {
				if len(connects) != 1 || connects[0] != profileID {
					t.Fatalf("expected auto-connect to profile %q, got connects=%v", profileID, connects)
				}
			} else if len(connects) != 0 {
				t.Fatalf("expected no auto-connect, got connects=%v", connects)
			}
		})
	}
}
