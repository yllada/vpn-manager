// Package privileged implements handlers for privileged daemon operations.
// These handlers execute actual system commands (iptables, sysctl, etc.)
// and require root privileges to function.
package privileged

import (
	"fmt"
	"log"
	"sync"

	"github.com/yllada/vpn-manager/daemon"
	"github.com/yllada/vpn-manager/daemon/privileged/apptunnel"
	dnsresolver "github.com/yllada/vpn-manager/daemon/privileged/dns"
	"github.com/yllada/vpn-manager/daemon/privileged/firewall"
	"github.com/yllada/vpn-manager/daemon/privileged/validate"
	"github.com/yllada/vpn-manager/daemon/privileged/vpn"
)

// =============================================================================
// VPN MANAGERS (SINGLETONS)
// =============================================================================

var (
	openvpnManager   *vpn.OpenVPNManager
	wireguardManager *vpn.WireGuardManager
	appTunnelManager *apptunnel.Manager
	vpnManagersOnce  sync.Once
	appTunnelOnce    sync.Once

	dnsResolver     *dnsresolver.Resolver
	dnsResolverOnce sync.Once
)

// GetDNSResolver returns the privileged DNS resolver singleton. It assigns and
// restores the actual DNS servers on the VPN link as root, so no polkit prompt
// is triggered. Held for the daemon's lifetime so its restore backup survives
// across an enable/disable pair.
func GetDNSResolver() *dnsresolver.Resolver {
	dnsResolverOnce.Do(func() {
		dnsResolver = dnsresolver.NewResolver()
	})
	return dnsResolver
}

// dnsResolverOps is the subset of the resolver the DNS handlers depend on. It
// lets tests inject a resolver whose Apply/Restore can fail without touching the
// real system.
type dnsResolverOps interface {
	Apply(vpnInterface string, servers []string, mode string) error
	Restore() error
	Backend() dnsresolver.Backend
}

// Seams for the DNS handlers. Production values call the real resolver singleton
// and firewall functions; tests substitute them to assert the handler's
// enable-rollback and fail-closed-disable orchestration without root or iptables.
var (
	getDNSResolver = func() dnsResolverOps { return GetDNSResolver() }
	fwEnableDNS    = firewall.EnableDNSFirewall
	fwDisableDNS   = firewall.DisableDNSFirewall
	fwBlockDoT     = firewall.BlockDNSOverTLS
	fwUnblockDoT   = firewall.UnblockDNSOverTLS
	fwBlockDoH     = firewall.BlockDNSOverHTTPS
	fwUnblockDoH   = firewall.UnblockDNSOverHTTPS
	fwEnableIPv6   = firewall.EnableIPv6Protection
	fwDisableIPv6  = firewall.DisableIPv6Protection
	fwSaveIPv6     = firewall.SaveIPv6State
	fwEnableKS     = firewall.EnableKillSwitch
	fwDisableKS    = firewall.DisableKillSwitch
	fwBlockAll     = firewall.EnableBlockAll
)

// Seams for the WireGuard handlers. getWireGuardManager returns the singleton
// (nil in tests); wgDisconnect is the fallback used when no manager is
// available, so handler tests can script outcomes without a root daemon.
var (
	getWireGuardManager = func() *vpn.WireGuardManager { return GetWireGuardManager(log.Default()) }
	wgDisconnect        = func(name string) error { return nil }
)

// initVPNManagers initializes the VPN managers as singletons.
func initVPNManagers(logger *log.Logger) {
	vpnManagersOnce.Do(func() {
		openvpnManager = vpn.NewOpenVPNManager(logger)
		wireguardManager = vpn.NewWireGuardManager(logger)
	})
}

// GetOpenVPNManager returns the OpenVPN manager singleton.
func GetOpenVPNManager(logger *log.Logger) *vpn.OpenVPNManager {
	initVPNManagers(logger)
	return openvpnManager
}

// GetWireGuardManager returns the WireGuard manager singleton.
func GetWireGuardManager(logger *log.Logger) *vpn.WireGuardManager {
	initVPNManagers(logger)
	return wireguardManager
}

// GetAppTunnelManager returns the app tunnel manager singleton.
func GetAppTunnelManager() *apptunnel.Manager {
	appTunnelOnce.Do(func() {
		appTunnelManager = apptunnel.NewManager()
	})
	return appTunnelManager
}

// =============================================================================
// KILL SWITCH HANDLERS
// =============================================================================

// KillSwitchEnableParams contains parameters for enabling the kill switch.
type KillSwitchEnableParams struct {
	VPNInterface string   `json:"vpn_interface"`
	VPNServerIP  string   `json:"vpn_server_ip,omitempty"`
	AllowLAN     bool     `json:"allow_lan"`
	LANRanges    []string `json:"lan_ranges,omitempty"`
	Mode         string   `json:"mode,omitempty"` // "auto", "always"; state.get surfaces it to the Hero badge
}

// KillSwitchEnableHandler returns a handler that enables the kill switch.
func KillSwitchEnableHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		var params KillSwitchEnableParams
		if err := ctx.UnmarshalParams(&params); err != nil {
			return nil, err
		}

		ctx.Logger.Printf("Enabling kill switch for interface %s (allowLAN: %v)", params.VPNInterface, params.AllowLAN)

		// Execute actual firewall operations
		backend, err := fwEnableKS(firewall.KillSwitchParams{
			VPNInterface: params.VPNInterface,
			VPNServerIP:  params.VPNServerIP,
			AllowLAN:     params.AllowLAN,
			LANRanges:    params.LANRanges,
		})
		if err != nil {
			return nil, err
		}

		// Update state
		state.SetKillSwitch(daemon.KillSwitchState{
			Enabled:  true,
			VPNIface: params.VPNInterface,
			AllowLAN: params.AllowLAN,
			Backend:  string(backend),
			Mode:     params.Mode,
		})

		return map[string]any{
			"enabled": true,
			"backend": string(backend),
		}, nil
	}
}

// KillSwitchDisableHandler returns a handler that disables the kill switch.
func KillSwitchDisableHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		ctx.Logger.Printf("Disabling kill switch")

		// Execute actual firewall cleanup. If this fails the block rules may
		// still be live, so surface the error and leave the state as-is: a
		// best-effort "off" here would let the client report the kill switch
		// disabled while traffic is still being blocked.
		if err := fwDisableKS(); err != nil {
			ctx.Logger.Printf("kill switch disable failed; leaving state enabled: %v", err)
			return nil, fmt.Errorf("kill switch disable failed: %w", err)
		}

		// Update state. Replace the whole record so the stale Mode/VPNIface from
		// a previous arm does not outlive the teardown (state.get consumers).
		state.SetKillSwitch(daemon.KillSwitchState{
			Enabled: false,
			Mode:    "off",
		})

		return map[string]bool{"enabled": false}, nil
	}
}

// KillSwitchStatusHandler returns a handler that reports kill switch status.
func KillSwitchStatusHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		ksState := state.GetKillSwitch()

		// Also check if rules are actually active
		rulesActive := firewall.IsKillSwitchActive()

		return map[string]any{
			"enabled":      ksState.Enabled,
			"vpn_iface":    ksState.VPNIface,
			"allow_lan":    ksState.AllowLAN,
			"backend":      ksState.Backend,
			"rules_active": rulesActive,
		}, nil
	}
}

// KillSwitchBlockAllHandler returns a handler that enables a block-all kill switch.
// This is used when VPN connection fails on an untrusted network.
func KillSwitchBlockAllHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		ctx.Logger.Printf("Enabling block-all kill switch mode")

		// Execute actual firewall operations
		backend, err := fwBlockAll()
		if err != nil {
			return nil, err
		}

		// Update state
		state.SetKillSwitch(daemon.KillSwitchState{
			Enabled:  true,
			VPNIface: "lo", // Special marker for block-all mode
			AllowLAN: false,
			Backend:  string(backend),
			Mode:     "block_all",
		})

		return map[string]any{
			"enabled": true,
			"backend": string(backend),
			"mode":    "block_all",
		}, nil
	}
}

// =============================================================================
// DNS PROTECTION HANDLERS
// =============================================================================

// DNSEnableParams contains parameters for enabling DNS protection.
type DNSEnableParams struct {
	VPNInterface string   `json:"vpn_interface"`
	Servers      []string `json:"servers"`
	Mode         string   `json:"mode,omitempty"` // "off"/"auto"/"strict"/"custom"
	BlockDoT     bool     `json:"block_dot"`
	BlockDoH     bool     `json:"block_doh"`
	LeakBlocking bool     `json:"leak_blocking"`
}

// DNSEnableHandler returns a handler that enables DNS protection.
func DNSEnableHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		var params DNSEnableParams
		if err := ctx.UnmarshalParams(&params); err != nil {
			return nil, err
		}

		// Revalidate at the privilege boundary: VPNInterface is passed to iptables
		// as a standalone argv token ("-o <iface>"), so a malformed or dash-prefixed
		// value would be reinterpreted as a flag and corrupt the ruleset. Servers are
		// client-supplied addresses; reject any that is not a valid IP.
		if params.VPNInterface != "" {
			if err := validate.InterfaceName(params.VPNInterface); err != nil {
				return nil, fmt.Errorf("vpn_interface: %w", err)
			}
		}
		for _, server := range params.Servers {
			if err := validate.IP(server); err != nil {
				return nil, fmt.Errorf("dns server %q: %w", server, err)
			}
		}
		// Mode steers which resolver actions we take, so reject any value outside
		// the allow-list rather than letting it fall through to a default.
		if err := validate.DNSMode(params.Mode); err != nil {
			return nil, fmt.Errorf("mode: %w", err)
		}

		ctx.Logger.Printf("Enabling DNS protection for interface %s (mode: %q) with servers: %v",
			params.VPNInterface, params.Mode, params.Servers)

		// Enable DNS firewall enforcement if leak blocking requested
		if params.LeakBlocking && params.VPNInterface != "" {
			if err := fwEnableDNS(params.VPNInterface); err != nil {
				return nil, err
			}
		}

		// Block DNS-over-TLS if requested
		if params.BlockDoT {
			if err := fwBlockDoT(); err != nil {
				ctx.Logger.Printf("Warning: failed to block DoT: %v", err)
			}
		}

		// Block known DNS-over-HTTPS providers if requested
		if params.BlockDoH {
			if err := fwBlockDoH(); err != nil {
				ctx.Logger.Printf("Warning: failed to block DoH: %v", err)
			}
		}

		// Assign the actual DNS servers on the VPN link as root (was the polkit
		// prompt culprit when the GUI ran resolvectl/nmcli itself). No-op for
		// modes that assign nothing (off, or auto/custom with no servers).
		resolver := getDNSResolver()
		if err := resolver.Apply(params.VPNInterface, params.Servers, params.Mode); err != nil {
			// Roll back the firewall rules installed above so a resolver failure
			// does not leave orphaned leak-block / DoT-block rules behind: the
			// client stays disabled, so no later Disable would clean them up, and
			// they can otherwise force DNS through a tunnel that never came up.
			// Both calls are idempotent no-ops when their rules are absent.
			_ = fwDisableDNS()
			if params.BlockDoT {
				_ = fwUnblockDoT()
			}
			if params.BlockDoH {
				_ = fwUnblockDoH()
			}
			return nil, fmt.Errorf("resolver apply: %w", err)
		}

		// Update state
		state.SetDNSProtection(daemon.DNSProtectionState{
			Enabled:      true,
			Servers:      params.Servers,
			Mode:         params.Mode,
			Backend:      string(resolver.Backend()),
			BlockDoT:     params.BlockDoT,
			BlockDoH:     params.BlockDoH,
			LeakBlocking: params.LeakBlocking,
		})

		return map[string]bool{"enabled": true}, nil
	}
}

// DNSDisableHandler returns a handler that disables DNS protection.
func DNSDisableHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		ctx.Logger.Printf("Disabling DNS protection")

		// Disable DNS firewall
		if err := fwDisableDNS(); err != nil {
			ctx.Logger.Printf("Warning: DNS firewall disable had errors: %v", err)
		}

		// Unblock DoT
		if err := fwUnblockDoT(); err != nil {
			ctx.Logger.Printf("Warning: DoT unblock had errors: %v", err)
		}

		// Unblock DoH
		if err := fwUnblockDoH(); err != nil {
			ctx.Logger.Printf("Warning: DoH unblock had errors: %v", err)
		}

		// Restore the resolver to its pre-VPN configuration (reverts the DNS
		// servers assigned on the link). No-op if nothing was applied. If it
		// fails the DNS override may still be live, so surface the error instead
		// of reporting success: the resolver keeps its state for retry, the
		// daemon leaves protection marked enabled, and the client (which only
		// clears its flag on a successful disable) does not falsely report "off".
		if err := getDNSResolver().Restore(); err != nil {
			return nil, fmt.Errorf("resolver restore: %w", err)
		}

		// Update state
		state.SetDNSProtectionEnabled(false)

		return map[string]bool{"enabled": false}, nil
	}
}

// DNSStatusHandler returns a handler that reports DNS protection status.
func DNSStatusHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		dnsState := state.GetDNSProtection()

		// Check if firewall rules are actually active
		rulesActive := firewall.IsDNSFirewallActive()

		return map[string]any{
			"enabled":       dnsState.Enabled,
			"servers":       dnsState.Servers,
			"mode":          dnsState.Mode,
			"backend":       dnsState.Backend,
			"block_dot":     dnsState.BlockDoT,
			"block_doh":     dnsState.BlockDoH,
			"leak_blocking": dnsState.LeakBlocking,
			"rules_active":  rulesActive,
		}, nil
	}
}

// =============================================================================
// IPV6 PROTECTION HANDLERS
// =============================================================================

// IPv6EnableParams contains parameters for enabling IPv6 protection.
type IPv6EnableParams struct {
	Mode        string `json:"mode"` // "block", "allow", "auto"
	BlockWebRTC bool   `json:"block_webrtc"`
}

// IPv6EnableHandler returns a handler that enables IPv6 protection.
func IPv6EnableHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		var params IPv6EnableParams
		if err := ctx.UnmarshalParams(&params); err != nil {
			return nil, err
		}

		// Fail-closed: the mode is stored and reported in state, so an unrecognized
		// value must be rejected at the boundary rather than persisted verbatim.
		if err := validate.IPv6Mode(params.Mode); err != nil {
			return nil, fmt.Errorf("mode: %w", err)
		}

		ctx.Logger.Printf("Enabling IPv6 protection in mode: %s", params.Mode)

		// Enable IPv6 blocking
		originalSysctl, err := fwEnableIPv6()
		if err != nil {
			return nil, err
		}

		// Block WebRTC if requested
		if params.BlockWebRTC {
			if err := firewall.BlockWebRTCPorts(); err != nil {
				ctx.Logger.Printf("Warning: WebRTC blocking failed: %v", err)
			}
		}

		// Update state (store original sysctl for later restore)
		state.SetIPv6Protection(daemon.IPv6ProtectionState{
			Enabled:        true,
			Mode:           params.Mode,
			BlockWebRTC:    params.BlockWebRTC,
			OriginalSysctl: originalSysctl,
		})

		// Persist the restore data so a daemon restart cannot strand
		// disable_ipv6=1 (D9). A write failure degrades to the pre-fix
		// behavior (in-memory only), so it is logged, not fatal.
		if err := fwSaveIPv6(originalSysctl); err != nil {
			ctx.Logger.Printf("Warning: failed to persist IPv6 restore data: %v", err)
		}

		return map[string]bool{"enabled": true}, nil
	}
}

// IPv6DisableHandler returns a handler that disables IPv6 protection.
func IPv6DisableHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		ctx.Logger.Printf("Disabling IPv6 protection")

		// Get stored original sysctl values
		ipv6State := state.GetIPv6Protection()

		// Restore IPv6
		if err := fwDisableIPv6(ipv6State.OriginalSysctl); err != nil {
			ctx.Logger.Printf("Warning: IPv6 restore had errors: %v", err)
		}

		// Unblock WebRTC if it was blocked
		if ipv6State.BlockWebRTC {
			if err := firewall.UnblockWebRTCPorts(); err != nil {
				ctx.Logger.Printf("Warning: WebRTC unblock had errors: %v", err)
			}
		}

		// Update state
		state.SetIPv6ProtectionEnabled(false)

		return map[string]bool{"enabled": false}, nil
	}
}

// IPv6StatusHandler returns a handler that reports IPv6 protection status.
func IPv6StatusHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		return state.GetIPv6Protection(), nil
	}
}

// =============================================================================
// SPLIT TUNNEL HANDLERS
// =============================================================================

// TunnelSetupParams contains parameters for setting up split tunneling.
type TunnelSetupParams struct {
	Mode            string   `json:"mode"` // "include", "exclude"
	VPNInterface    string   `json:"vpn_interface"`
	VPNGateway      string   `json:"vpn_gateway"`
	SplitDNSEnabled bool     `json:"split_dns_enabled"`
	VPNDNS          []string `json:"vpn_dns,omitempty"`
	SystemDNS       string   `json:"system_dns,omitempty"`
}

// TunnelSetupHandler returns a handler that sets up split tunneling.
func TunnelSetupHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		var params TunnelSetupParams
		if err := ctx.UnmarshalParams(&params); err != nil {
			return nil, err
		}

		ctx.Logger.Printf("Setting up split tunnel in %s mode (interface: %s, gateway: %s)",
			params.Mode, params.VPNInterface, params.VPNGateway)

		manager := GetAppTunnelManager()
		result, err := manager.Enable(apptunnel.EnableParams{
			Mode:            params.Mode,
			VPNInterface:    params.VPNInterface,
			VPNGateway:      params.VPNGateway,
			SplitDNSEnabled: params.SplitDNSEnabled,
			VPNDNS:          params.VPNDNS,
			SystemDNS:       params.SystemDNS,
		})
		if err != nil {
			return nil, err
		}

		// Update state
		state.SetSplitTunnel(daemon.SplitTunnelState{
			Enabled:  true,
			Mode:     params.Mode,
			VPNIface: params.VPNInterface,
		})

		return result, nil
	}
}

// TunnelCleanupHandler returns a handler that cleans up split tunneling.
func TunnelCleanupHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		ctx.Logger.Printf("Cleaning up split tunnel")

		manager := GetAppTunnelManager()
		if err := manager.Disable(); err != nil {
			ctx.Logger.Printf("Warning: app tunnel cleanup had errors: %v", err)
		}

		// Update state
		state.SetSplitTunnelEnabled(false)

		return map[string]bool{"enabled": false}, nil
	}
}

// TunnelStatusHandler returns a handler that reports split tunnel status.
func TunnelStatusHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		manager := GetAppTunnelManager()
		status := manager.GetStatus()

		return map[string]any{
			"enabled":       status.Enabled,
			"mode":          status.Mode,
			"vpn_interface": status.VPNInterface,
			"cgroup_path":   status.CgroupPath,
		}, nil
	}
}

// =============================================================================
// LAN GATEWAY HANDLERS
// =============================================================================

// GatewayEnableParams contains parameters for enabling LAN gateway.
type GatewayEnableParams struct {
	WiFiInterface string `json:"wifi_interface,omitempty"` // Auto-detect if empty
	TailscaleIP   string `json:"tailscale_ip,omitempty"`
	LANNetwork    string `json:"lan_network,omitempty"` // Auto-detect if empty
}

// GatewayEnableHandler returns a handler that enables LAN gateway.
func GatewayEnableHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		var params GatewayEnableParams
		if err := ctx.UnmarshalParams(&params); err != nil {
			return nil, err
		}

		// Auto-detect if not provided
		if params.WiFiInterface == "" || params.LANNetwork == "" {
			detected, err := firewall.DetectLANGatewayConfig()
			if err != nil {
				return nil, err
			}
			if params.WiFiInterface == "" {
				params.WiFiInterface = detected.WiFiInterface
			}
			if params.LANNetwork == "" {
				params.LANNetwork = detected.LANNetwork
			}
		}

		ctx.Logger.Printf("Enabling LAN gateway on %s for network %s", params.WiFiInterface, params.LANNetwork)

		// Check if already active to avoid duplicate rules
		if firewall.IsLANGatewayActive() {
			ctx.Logger.Printf("LAN Gateway rules already active, skipping")
			return map[string]any{
				"enabled":        true,
				"wifi_interface": params.WiFiInterface,
				"lan_network":    params.LANNetwork,
				"already_active": true,
			}, nil
		}

		// Enable LAN gateway
		if err := firewall.EnableLANGateway(firewall.LANGatewayParams{
			WiFiInterface: params.WiFiInterface,
			TailscaleIP:   params.TailscaleIP,
			LANNetwork:    params.LANNetwork,
		}); err != nil {
			return nil, err
		}

		// Update state
		state.SetLANGateway(daemon.LANGatewayState{
			Enabled:     true,
			WiFiIface:   params.WiFiInterface,
			TailscaleIP: params.TailscaleIP,
			LANNetwork:  params.LANNetwork,
		})

		return map[string]any{
			"enabled":        true,
			"wifi_interface": params.WiFiInterface,
			"lan_network":    params.LANNetwork,
		}, nil
	}
}

// GatewayDisableHandler returns a handler that disables LAN gateway.
func GatewayDisableHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		ctx.Logger.Printf("Disabling LAN gateway")

		// Get current state for cleanup
		gwState := state.GetLANGateway()

		// If we have stored params, use them for cleanup
		if gwState.WiFiIface != "" && gwState.LANNetwork != "" {
			if err := firewall.DisableLANGateway(firewall.LANGatewayParams{
				WiFiInterface: gwState.WiFiIface,
				LANNetwork:    gwState.LANNetwork,
			}); err != nil {
				ctx.Logger.Printf("Warning: LAN gateway disable had errors: %v", err)
			}
		} else {
			// Try to auto-detect for cleanup
			detected, err := firewall.DetectLANGatewayConfig()
			if err != nil {
				ctx.Logger.Printf("Warning: could not detect config for cleanup: %v", err)
			} else {
				if err := firewall.DisableLANGateway(firewall.LANGatewayParams{
					WiFiInterface: detected.WiFiInterface,
					LANNetwork:    detected.LANNetwork,
				}); err != nil {
					ctx.Logger.Printf("Warning: LAN gateway disable had errors: %v", err)
				}
			}
		}

		// Update state
		state.SetLANGatewayEnabled(false)

		return map[string]bool{"enabled": false}, nil
	}
}

// GatewayStatusHandler returns a handler that reports LAN gateway status.
func GatewayStatusHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		gwState := state.GetLANGateway()

		// Check if rules are actually active
		rulesActive := firewall.IsLANGatewayActive()

		return map[string]any{
			"enabled":        gwState.Enabled,
			"wifi_interface": gwState.WiFiIface,
			"tailscale_ip":   gwState.TailscaleIP,
			"lan_network":    gwState.LANNetwork,
			"rules_active":   rulesActive,
		}, nil
	}
}

// =============================================================================
// OPENVPN HANDLERS
// =============================================================================

// OpenVPNConnectHandler returns a handler that starts an OpenVPN connection.
func OpenVPNConnectHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		var params vpn.OpenVPNConnectParams
		if err := ctx.UnmarshalParams(&params); err != nil {
			return nil, err
		}

		ctx.Logger.Printf("Starting OpenVPN connection for profile %s", params.ProfileID)

		manager := GetOpenVPNManager(ctx.Logger)
		result, err := manager.Connect(ctx.Context, params)
		if err != nil {
			return nil, err
		}

		return result, nil
	}
}

// OpenVPNDisconnectHandler returns a handler that stops an OpenVPN connection.
func OpenVPNDisconnectHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		var params struct {
			ProfileID string `json:"profile_id"`
		}
		if err := ctx.UnmarshalParams(&params); err != nil {
			return nil, err
		}

		ctx.Logger.Printf("Stopping OpenVPN connection for profile %s", params.ProfileID)

		manager := GetOpenVPNManager(ctx.Logger)
		if err := manager.Disconnect(params.ProfileID); err != nil {
			return nil, err
		}

		return map[string]bool{"disconnected": true}, nil
	}
}

// OpenVPNStatusHandler returns a handler that reports OpenVPN connection status.
func OpenVPNStatusHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		var params struct {
			ProfileID string `json:"profile_id"`
		}
		if err := ctx.UnmarshalParams(&params); err != nil {
			return nil, err
		}

		manager := GetOpenVPNManager(ctx.Logger)
		return manager.Status(params.ProfileID)
	}
}

// OpenVPNListHandler returns a handler that lists all OpenVPN connections.
func OpenVPNListHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		manager := GetOpenVPNManager(ctx.Logger)
		return manager.ListConnections(), nil
	}
}

// =============================================================================
// WIREGUARD HANDLERS
// =============================================================================

// WireGuardConnectHandler returns a handler that brings up a WireGuard interface.
func WireGuardConnectHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		var params vpn.WireGuardConnectParams
		if err := ctx.UnmarshalParams(&params); err != nil {
			return nil, err
		}

		ctx.Logger.Printf("Bringing up WireGuard interface with config %s", params.ConfigPath)

		manager := GetWireGuardManager(ctx.Logger)
		result, err := manager.Connect(ctx.Context, params)
		if err != nil {
			return nil, err
		}

		return result, nil
	}
}

// WireGuardDisconnectHandler returns a handler that brings down a WireGuard interface.
func WireGuardDisconnectHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		var params struct {
			InterfaceName string `json:"interface_name"`
		}
		if err := ctx.UnmarshalParams(&params); err != nil {
			return nil, err
		}

		if err := validate.InterfaceName(params.InterfaceName); err != nil {
			return nil, err
		}

		ctx.Logger.Printf("Bringing down WireGuard interface %s", params.InterfaceName)

		manager := getWireGuardManager()
		if manager == nil {
			if err := wgDisconnect(params.InterfaceName); err != nil {
				return nil, err
			}
		} else if err := manager.Disconnect(params.InterfaceName); err != nil {
			return nil, err
		}

		return map[string]bool{"disconnected": true}, nil
	}
}

// WireGuardStatusHandler returns a handler that reports WireGuard interface status.
func WireGuardStatusHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		var params struct {
			InterfaceName string `json:"interface_name"`
		}
		if err := ctx.UnmarshalParams(&params); err != nil {
			return nil, err
		}

		manager := GetWireGuardManager(ctx.Logger)
		return manager.Status(params.InterfaceName)
	}
}

// WireGuardListHandler returns a handler that lists all WireGuard interfaces.
func WireGuardListHandler(state *daemon.State) daemon.HandlerFunc {
	return func(ctx *daemon.HandlerContext) (any, error) {
		manager := GetWireGuardManager(ctx.Logger)
		return manager.ListInterfaces(), nil
	}
}
