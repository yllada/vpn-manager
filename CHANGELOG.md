# Changelog

All notable changes to VPN Manager will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.8.1] - 2026-12-04
### Fixed
- **WireGuard connection quality measured on the endpoint's real port.** `MeasureLatencyWithFallback` probed only 443/80/53, so a WireGuard endpoint on another port (e.g. 51820) was never reached and the quality bar sat at Poor. It now dials the port carried by the address; bare hosts (OpenVPN) keep the fallback list.
- **Kill switch disable no longer reports success when cleanup fails.** The daemon propagated the firewall error instead of clearing the state, so `state.get` can't claim "off" while the block rules are still live.
- **Unexpected OpenVPN drop and daemon desync now tear down security.** Both monitor paths delete the registry entry and run the shared teardown, so kill switch/DNS/IPv6 no longer stay armed behind a tunnel the GUI no longer tracks.
- **Trust auto-connect respects the single-tunnel rule.** Provider auto-connect for WireGuard/Tailscale refuses to start while another protocol is active and registers the tunnel it starts, so it is visible to the switch flow and the exclusion gate.
- **Failed WireGuard connect leaves no ghost entry.** `Provider.Connect` removes the record when `wg-quick up` fails, so the profile row no longer shows Error for a tunnel that never came up and a retry is not blocked.
- **Tray disconnect-all, WireGuard profile delete, and Tailscale protocol switch clean the registry and security.** The tray path unregisters the tunnels it tears down and restores shared security; deleting a connected WireGuard profile and switching protocols from the hero page unregister the entry and run the teardown, matching the primary panel disconnect paths.
- **WireGuard tunnels are drained on app exit.** The cross-protocol registry entry now carries the interface name, so `DisconnectAll` can bring the interface down via the daemon instead of failing validation with an empty name.

## [2.8.0] - 2026-12-04
### Added
- **Kill switch, DNS and IPv6 protection for all tunnel protocols (C1).** Security protections previously only armed for OpenVPN. WireGuard and Tailscale connections now enable the kill switch, DNS redirect and IPv6 block on their own interface (`wg0`/`tailscale0`), and symmetrically restore them on disconnect.
- **Cross-protocol single-tunnel guard (H1).** Connecting a second tunnel while another is active is now refused at the domain layer (`VPN-009`) with a friendly hint, and the tray quick-connect routes through the same exclusivity flow as the panels.
- **Real statistics for WireGuard and connection quality (M3/M4).** The stats panel now shows live throughput for WireGuard (via the kernel interface counters) and a functional quality indicator instead of the previously hardcoded 50% bar.
- **Two-factor/OTP fallback flow (M7).** Failed OpenVPN authentication with an active OTP hint now prompts for a fresh code instead of dead-ending.
- **Stats retention cleanup (M8).** Session stats older than 90 days are pruned at startup.
- **Behavioral tests for previously uncovered packages (L1):** `atomicfile` (atomicity, concurrent write/read), `apptunnel` validation (both client and daemon side), `stats` repository timestamp round-trip.
- **CI runs the race detector on pushes to `main`/`develop` as well as PRs (L3).**

### Fixed
- **WireGuard ghost connection (H3).** `Provider.Connect` is now synchronous: if `wg-quick up` fails, the UI gets the real error and the profile is not registered as connected.
- **Stale daemon state reported to the GUI (M5).** `state.get` no longer mirrors dead OpenVPN/WireGuard connection maps; the kill-switch mode is propagated so the hero badge matches reality.
- **IPv6 protection lost across daemon restarts (M6).** The original sysctl values are persisted under `/var/lib/vpn-manager/ipv6-protection.state` and restored on reconnect, so `disable_ipv6` no longer stays stuck after a daemon restart.
- **Duplicate auto-reconnect storms (M1).** The health checker's auto-reconnect is now guarded by an in-flight flag; repeated unhealthy ticks schedule a single reconnect instead of racing.
- **Daemon crash on handler panic (M2).** A panicking RPC handler is now recovered, logged with the caller's uid/pid, and answered as a JSON-RPC error instead of taking the daemon down.
- **Unbounded `nmcli connection up/down` (L2).** NetworkManager connect/disconnect calls now run under a 60-second context so a hung NM can no longer stall the connect flow.

### Changed
- **Removed dead code (H2, L5).** The GUI-side kill-switch reboot-recovery mechanism (state file, `--recover-killswitch`, systemd helper) never worked in production and is gone; dead UI symbols and the `Threats: Soon` placeholder were removed. The daemon-side kill switch is unchanged.
- **`state.get` public-scope assumption documented (L4).** The daemon socket group remains the authorization boundary; the snapshot contract is now documented in `daemon/server.go`.

## [2.7.1] - 2026-12-02
### Fixed
- **Tray icon on Quickshell/Omarchy hosts.** The system tray icon rendered as a missing-image placeholder because Quickshell resolves `IconName` via `QIcon::fromTheme` and builds a flat path from `IconThemePath`, ignoring the freedesktop theme hierarchy. Tray SVGs are now installed into the user icon theme (`~/.local/share/icons/hicolor/scalable/apps/`) and `IconThemePath` is no longer published; the `IconPixmap` fallback is unchanged. Existing `hicolor/index.theme` files are left untouched.
- **Arch tarball checksum not uploaded.** The release workflow did not upload `checksums-arch-sha256.txt`, so the one-liner installer skipped checksum verification for the Arch tarball. The asset is now uploaded alongside the Arch build.

### Changed
- **Removed the required-PR review on `main`** so the release workflow's `Update APT Repository` job can commit the generated APT metadata back to `main` directly with its own token (it previously hit the protected-branch `GH006` error and the APT repository was never updated).

## [2.7.0] - 2026-11-29
### Added
- **Arch Linux support.** VPN Manager now ships first-class support for Arch: an AUR `PKGBUILD` that compiles the GUI and daemon against the host's own GTK4/libadwaita (no ABI drift from a prebuilt binary), a `curl | bash` one-liner installer, and an Arch-native release tarball built on `archlinux:latest`. The one-liner and the installer both work on any GTK4 distro.
- **One-liner installer.** `curl -fsSL https://raw.githubusercontent.com/yllada/vpn-manager/main/scripts/install.sh | bash` resolves the latest release, verifies the sha256, extracts the tarball, and runs the bundled installer (GUI, daemon, systemd unit, desktop entry, socket group, daemon enable + restart).

### Fixed
- **WireGuard disconnect now validates the interface name at the IPC boundary.** A malicious or malformed `interface_name` could no longer reach the privileged `ip link delete` path; names are validated (1–15 chars, no leading dash) before any privileged action.
- **iptables kill switch, DNS firewall and IPv6 hooks are now idempotent.** Enabling twice leaves exactly one jump in the hook chain; disabling after any number of enables removes all of them.
- **Graceful shutdown actually runs.** SIGINT/SIGTERM on the GUI trigger the shutdown manager's hooks, the tray exit path tears down all active connections (not just the managed map), and the kill switch is force-disabled on full app exit.
- **Kill switch now blocks IPv6 on iptables-only hosts.** With no `nft`, IPv6 egress is no longer left open while the kill switch is enabled (best-effort `ip6tables` emission when available).
- **DoT/DoH DNS blocking works on nftables-only systems (issue #60).** A dedicated `inet vpn_dns_protect` table with `dns`/`dot`/`doh` chains emits the real firewall rules, so encrypted-DNS blocking is no longer silently inert where `nft` is the only backend.
- **Leading-dash LAN gateway interface names are rejected (issue #61).** `isValidInterfaceName` no longer accepts a leading dash, closing the argument-injection vector in `EnableLANGateway`.
- **OpenVPN 2.7 DCO connection detection via the kernel `tun` IP.** Connections using the DCO kernel module are now detected by reading the tun device's IP rather than relying on a userspace process that no longer exists.

## [2.6.0] - 2026-11-08
### Added
- **Multi-protocol hero status page.** A single at-a-glance status screen that spans the configured protocols instead of one card per connection.

### Fixed
- **Codec closes without blocking on an in-flight read** (audit S10).
- **APT repository GPG trust root pinned to the signing key** (audit S9).
- **Release artifacts (deb/rpm/tarball) are GPG-signed** (audit S8).
- **Profile import scans for dangerous directives** (audit S7).
- **Tailscale operator grants bound to the root caller** (audit S6).
- **Keyring fails closed and writes atomically** (audit S5).
- **`block_doh` enforced with real firewall rules** (audit S3).
- **IPv6 mode validated against an allow-list** (audit S4).
- **Kill switch rejects non-canonical LAN ranges** (audit S2).

### Changed
- **CI parallelizes lint/test/build and fixes the build-cache key** (the previous SHA made it always cold).
- Dropped the embedded Box selector (staticcheck QF1008).

## [2.5.0] - 2026-10-28
### Added
- **Live traffic graph on connected OpenVPN profiles.** While a profile is connected, the expanded row now shows a real-time RX/TX sparkline in the style of the macOS OpenVPN client: current download rate overlaid at the top-right, ↓/↑ chips below, and the line scrolling as new samples arrive (500 ms cadence, 30 s window). The static Uptime/Latency/Traffic/Profile Info rows return when the connection drops.

### Fixed
- **Pinned `gotk4` to v0.3.2 for GLib 2.80 compatibility.** `gotk4 v0.4.x` references GLib 2.82+ symbols (`g_get_monotonic_time_ns`, `g_log_get_always_fatal`, `g_markup_parse_context_get_offset`) that are absent on ubuntu-24.04 runners and most user systems, breaking both CI and local builds. Reverted to the version `gotk4-adwaita` already pins and added a dependabot ignore for `gotk4 0.4.x` until GLib 2.82 is viable.

## [Unreleased]

## [2.4.1] - 2026-07-09
### Fixed
- **OpenVPN split tunneling now works in "exclude" mode** — Exclude mode (send the listed networks around the tunnel, everything else through it) was applied by running `ip route` from the unprivileged GUI, which lacks the needed privileges and failed silently. It is now handled by the daemon through OpenVPN's own routing (`net_gateway`), with the pulled default route kept through the tunnel — mirroring how include mode already works.

### Changed
- **Simpler, more honest Security preferences.** Removed the **Block WebRTC** toggle: it only blocked STUN/TURN ports, which does not stop the real browser IP leak (and breaks legitimate video-call apps) — and with the VPN plus kill switch that traffic already goes through the tunnel. Merged **Block DNS-over-HTTPS** and **Block DNS-over-TLS** into one **Block apps' own encrypted DNS** switch (same concern, one decision). Reduced the IPv6 control from four options to three — **Automatic / Always block / Allow** (the old "Disable" was identical to "Block"). Plainer wording across the Network Trust and Security pages.
- **WireGuard profile settings are now a read-only info view.** The old settings dialog offered split-tunnel/mode/DNS/route/per-app controls that were never applied — WireGuard routing is defined entirely by the `AllowedIPs` field in the profile's `.conf`. It now shows the profile name, interface, and config path, and explains that routing is controlled by `AllowedIPs`.

### Removed
- **OpenVPN Per-Application Routing.** It built cgroup/firewall plumbing but never placed any process in the cgroup, so it captured no traffic — a setting that did nothing. Removed it along with the **Use VPN DNS** row, whose only effect ran through that dead path. Everything verified working stays: OTP, split tunneling with IP routes (include/exclude), and Use NetworkManager.

### Added
- **"Every option, explained" guide** on the website — a plain-language reference for every setting in the app (what it is, what it's for, how it works, and when to use it), doubling as light onboarding.

## [2.4.0] - 2026-07-09
### Added
- **Add any VPN type from the + button** — The header **+** (and Ctrl+N) used to open an OpenVPN-only file picker, so WireGuard and Tailscale were undiscoverable from it. It now opens a chooser: OpenVPN and WireGuard go to their import dialogs, and Tailscale switches to its (login-based) tab. Unavailable protocols degrade to an informative message instead of a broken action.
- **One VPN at a time — automatic protocol switching** — Connecting a VPN while another protocol was already active used to leave two tunnels fighting over the routing table with no single indicator. The app now tears the other protocol down first: switching away from an active protocol asks for confirmation, and the new connection proceeds **only if** the previous one actually disconnected, so two VPNs can never be live at once. This is built on a new cross-protocol connection registry — the app finally has a single source of truth across OpenVPN, WireGuard and Tailscale (previously only OpenVPN was tracked, so the tray and connection list could not see WireGuard).
- **Connecting and error states in the tray** — The tray icon previously showed only connected vs disconnected. It now also has a distinct **connecting** (amber) and **error** (red) state, so a mid-connect or a failed connection is visible at a glance. All three protocols report their state across the connect lifecycle; WireGuard drives the tray for the first time.

### Changed
- **The tray icon is now crisp on every panel** — It looked fuzzy and broken next to the panel's own icons because it was a small fixed-size bitmap the panel had to rescale. It is now published as a **themed vector icon** (the StatusNotifierItem `IconName` the desktop renders itself at the right size), so it stays sharp at any panel size or scale, on light or dark panels — the same mechanism the shell's own icons use. Connected is green, disconnected grey, connecting amber, error red. Verified on Cinnamon; the same applies on KDE, XFCE and GNOME (with the AppIndicator extension). A raster icon is still sent alongside as a fallback for hosts that don't support themed names, so no desktop is left without an icon.
- **Lower background load from the Tailscale panel** — Its 5-second status refresh forked three `tailscale` processes per tick — two of them running `tailscale status --json` for the very same data. It now forks one and caches the version (which only changes on a package upgrade).

### Security
- **Tailscale auth key no longer exposed on the process command line** — The client login path passed the auth key as a CLI argument, where it was readable by any local process via `/proc/<pid>/cmdline` (the same class of leak as the nmcli password fixed earlier). The client now writes the key to a private `0600` file and hands Tailscale a `--auth-key=file:` reference, removed after use.
- **State directory tightened to `0700`** — `/var/lib/vpn-manager` holds root-only state (kill-switch and DNS-restore data) but was world-readable at `0755`. It is now `0700`, set both when the daemon creates it and via the systemd unit's `StateDirectoryMode`.

## [2.3.3] - 2026-07-08

### Fixed
- **DNS protection no longer misreports its state on a daemon failure** — If the daemon failed to revert DNS on disconnect, the client cleared its enabled flag anyway, so it reported protection was off while the VPN's DNS override could still be active — with no retry or warning. It now changes state only after the daemon confirms: a failed disable keeps protection marked on (and returns an error to retry), and a failed enable stays off without recording a stale interface.
- **DNS revert survives a daemon restart** — The root daemon kept the pre-VPN DNS backup (which interface it configured, and the original `/etc/resolv.conf` on that backend) only in memory. If the daemon restarted while a VPN was connected — a crash, an update, or the machine coming back from sleep — that backup was lost, so disconnecting could no longer revert and the VPN's resolver stayed pinned. The resolver now persists its restore backup to the state directory on apply and clears it on restore, so a restarted daemon can still put DNS back the way it was.

### Removed
- **Taildrop auto-receive** — The daemon ran a background loop (`tailscale file get`) that pulled incoming Taildrop files to `~/Downloads/Taildrop`. Under the hardened systemd sandbox (`ProtectHome=read-only`) that write path was unavailable, so the feature was broken; even when it worked it wrote root-owned files into a location the desktop user couldn't easily reach. It has been removed, along with its config keys (`taildrop_auto_receive`, `taildrop_dir`) and the receive notification. **Sending files via Taildrop is unchanged** — right-click a peer → Send File still works. Existing configs that carry the old keys keep loading; the keys are now ignored.

### Fixed
- **The GUI adopts a VPN the daemon is already running** — Because the daemon outlives the GUI, restarting the app (or a crash) while a VPN stayed connected left the GUI showing nothing connected, and clicking Connect failed with "already connected". On startup the GUI now reconciles with the daemon's active connections: it registers each live one so the UI shows it connected, Disconnect works, and the connection monitor re-applies the security features and arms the drop-lock.

## [2.3.2] - 2026-07-06

### Fixed
- **DNS and IPv6 protection actually apply now** — Like the kill switch, the DNS Mode (System / Cloudflare / Google / Custom), DNS-over-HTTPS/TLS blocking, IPv6 Mode, and WebRTC-block settings were written to config but never applied to the runtime and never enabled on connect — the whole Security pane was cosmetic. All of them are now applied at startup and when Preferences are saved, enabled when a VPN connects, and restored when it disconnects. Cloudflare/Google/Custom force a specific resolver; **System** is passthrough — it uses whatever DNS the VPN/system configures rather than overriding it, so split-tunnel VPNs keep resolving corporate and LAN names. IPv6 is blocked by default to prevent leaks on IPv4-only tunnels. The privileged resolver assignment now runs inside the root daemon instead of the GUI, so it no longer triggers a password prompt (previously up to three polkit prompts per connect on systemd-resolved), disconnecting runs `resolvectl revert` to truly restore the prior resolver, and changing the DNS mode while connected re-applies (or reverts to System) immediately.

### Changed
- **Kill switch modes now behave as their labels promise** — "On Disconnect" and "Always On" previously did the same thing: both blocked all non-tunnel traffic the moment the VPN connected. That silently cut general internet on split-tunnel VPNs (which route only some traffic through the tunnel) and didn't match the UI's "block all traffic *when VPN disconnects*". They are now distinct, following the industry pattern (Mullvad's *kill switch* vs *lockdown*): **On Disconnect** is a network lock — it stays out of the way while the tunnel is healthy (so split tunnels keep working) and blocks all traffic only if the tunnel drops unexpectedly, clearing on reconnect; **Always On** remains full lockdown (only VPN traffic, the whole session). A user-requested disconnect never trips the lock.

### Fixed
- **Health check no longer fights the kill switch** — The connection health check pinged a public host (`8.8.8.8`) over the default route. On a split-tunnel VPN that route is the physical interface, which the (now-working) kill switch blocks — so the check reported false `degraded`/`unhealthy` states and could trigger reconnect loops even though the tunnel was perfectly fine. It never actually tested the tunnel either. It now probes the VPN server itself: reachable, permitted by the kill switch, and a genuine liveness signal (falls back to the public host when the server address is unknown).
- **Kill switch actually engages now** — Setting a kill switch mode in Preferences wrote `kill_switch_mode` to the config, but nothing ever applied it to the runtime kill switch, which stayed `off` — so no firewall rules were ever installed on connect and the feature silently did nothing regardless of the UI. The config vocabulary (`off`/`on-disconnect`/`always-on`) also never matched the runtime modes (`off`/`auto`/`always`). The configured mode and LAN setting are now applied to the runtime at startup and whenever Preferences are saved. Verified on a real system: connecting a VPN now installs a fail-closed ruleset (default-drop, only the tunnel/server/loopback accepted) with no DNS leak.
- **Audit log no longer floods with read-only polls** — The daemon's audit trail recorded every privileged call, including the read-only `.status`/`.list` queries the GUI polls every ~2 seconds. That buried the entries that matter (connect, enable, disconnect) under a stream of `openvpn.status` lines. Only state-mutating calls are audited now; read-only queries are still access-controlled but not logged.
- **No more spurious IPv6-restore warnings on disconnect** — Disabling IPv6 protection tried to restore the tunnel interface's sysctls after the interface had already been torn down, logging a warning per key on every disconnect. Those keys are now skipped when the interface is gone (there is nothing to restore).

## [2.3.1] - 2026-07-06

### Fixed
- **Daemon would not start under the new sandbox** — `2.3.0` shipped the hardened systemd unit with `ReadWritePaths=/var/lib/vpn-manager`, but that directory does not exist until the daemon creates it at runtime, so systemd failed to set up the mount namespace and the service died with `226/NAMESPACE` on every start. The unit now uses `StateDirectory=vpn-manager` (systemd pre-creates the directory before `ExecStart`) and marks the optional `/etc` paths so a missing one can't break sandbox setup. **This makes 2.3.1 the first release whose hardened daemon actually starts — 2.3.0 is broken and should be skipped.**
- **Daemon not enabled at boot on "degraded" systems** — The Debian post-install gated `systemctl enable` behind `systemctl is-system-running`, which returns non-zero whenever any unrelated unit has failed (the common "degraded" state), silently skipping both enable and start. The daemon then never came up after a reboot. Enable now runs unconditionally when booted under systemd (`/run/systemd/system`).
- **Taildrop receive loop flooded the journal** — Because the daemon starts the loop at boot but `tailscale file get` exits immediately until Tailscale is logged in, and the retry counter reset on every process start, the loop respawned every second forever logging `attempt 1/3`. It now uses capped exponential backoff (up to 1 minute), resets only after a genuinely healthy run so Taildrop recovers once Tailscale connects, and stays silent on steady capped retries instead of printing a line every minute.

## [2.3.0] - 2026-07-04

> ⚠ **Skip 2.3.0** — its hardened daemon fails to start (`226/NAMESPACE`). Use 2.3.1.

### Security
- **Boundary validation for the root daemon** — Added `daemon/privileged/validate`, a single package that revalidates every client-supplied value (IPs, CIDRs, interface names, config paths, config contents) at the privilege boundary. Root handlers no longer trust client-side validation, which an attacker speaking the socket protocol directly could bypass.
- **RCE via VPN config directives closed (C1), TOCTOU-safe** — Before starting OpenVPN/WireGuard the daemon rejects any config carrying a directive that executes code (`up`, `down`, `route-up`, `script-security`, `plugin`, `tls-verify`, … for OpenVPN; `PreUp`/`PostUp`/`PreDown`/`PostDown` for wg-quick), plus an `auth-user-pass`/`askpass` directive that carries a file argument (an arbitrary-file-read primitive). Crucially, the config is opened once with `O_NOFOLLOW`, scanned through that file descriptor, and executed from that *same* descriptor — OpenVPN reads it via `/proc/self/fd`, WireGuard runs `wg-quick` against a root-only staged copy — so a same-uid attacker cannot swap the file contents between the scan and the exec. OpenVPN is additionally launched with `--script-security 0` as defense in depth. Previously the daemon only checked that the file existed; validating merely by path left a symlink/content-swap window.
- **Command injection in split tunneling closed (C2)** — Rewrote `apptunnel` from a `bash -c` script built with client-interpolated values to argv-form `exec.Command` calls plus direct filesystem writes, with the VPN gateway/interface/DNS values validated as IPs/interface names first. No client input reaches a shell.
- **Real socket authorization (C3)** — The daemon socket is now owned `root:vpn-manager` with mode `0660` instead of world-accessible `0666`, so only root and members of the `vpn-manager` group can drive the root daemon (previously *any* local process could). The socket is created with a restrictive `umask` so there is no permissive window during startup. Packaging (deb/rpm and the install script) creates the group and adds the installing user to it. Privileged, state-mutating calls are recorded in an audit log with the caller's UID/PID. *Residual, by design of the group model: a process running as a group member is indistinguishable from the GUI; fully isolating same-user processes would require an additional caller-identity layer (GUI binary allowlist or per-session credential).*
- **Fail-closed kill switch and IPv6 protection** — If the kill switch cannot be fully applied and verified, the daemon now tears down the partial ruleset and falls back to block-all instead of leaking traffic while reporting success. IPv6 protection returns an error unless the kernel sysctl disable or a firewall drop is confirmed in place. Kill-switch inputs (interface, server IP, LAN ranges) are validated, and a `0.0.0.0/0` LAN range is rejected.
- **Tailscale secrets off the command line** — Auth keys are passed to `tailscale up`/`login` via a `0600` file (`--auth-key=file:`) instead of argv, so they no longer appear in world-readable `/proc/<pid>/cmdline`.
- **Taildrop confined to the caller's files, TOCTOU-safe** — `taildrop.send` validates the target, opens the file with `O_NOFOLLOW`, and checks ownership on that open descriptor, refusing to send a file not owned by the requesting user. The descriptor itself (not the path) is handed to the `tailscale` CLI, so a same-uid attacker cannot swap the path for a symlink to a root-only file (e.g. `/etc/shadow`) after the ownership check — preventing the root daemon from being used to exfiltrate root-only files.
- **Daemon resource limits** — Framed messages are capped at 10 MiB (`ErrMessageTooLarge`) so a client that never sends a newline can no longer OOM the root daemon, and concurrent connections are bounded globally (64) and per-UID (8) to prevent goroutine/FD exhaustion.
- **No hardcoded key material in the credential fallback** — When no system keyring (gnome-keyring/kwallet/pass) is available, credentials are stored in an encrypted local file. That file's key was previously derived with Argon2 from a *fixed password compiled into the binary* combined with a per-install salt, so the encryption's entire strength rested on a salt — a value not designed to be secret. The key is now a random 256-bit value generated with `crypto/rand` on first use and stored `0600` (`.keyring-key`), created with `O_EXCL` to avoid a concurrent-startup race. Existing credentials are transparently re-encrypted with the new key on upgrade (both the Argon2+salt scheme and the older SHA256 scheme are migrated, with a backup/restore on failure), and the fallback now logs a clear warning that a system keyring is the stronger option. *Note: file-based fallback is defense-in-depth against a leaked credentials file (backups, home-dir sync, discarded disks); it cannot protect against a live attacker running under the same UID — that requires a system keyring.*
- **Transient files moved off world-writable `/tmp`** — The root daemon wrote the OpenVPN `--auth-user-pass` credentials file under `os.TempDir()` (`/tmp/vpn-managerd/…`). Because `/tmp` is world-writable, a local attacker could pre-create or symlink-swap the parent directory before the daemon wrote into it. Credentials (and the Tailscale auth-key file, which already used it) now live under `/run/vpn-manager` — a root-owned, non-world-writable location — via a shared `paths.RuntimeDir` constant. The unprivileged GUI's `resolv.conf` backup no longer goes to a fixed `/tmp` path either: it now resolves under the per-user runtime directory (`$XDG_RUNTIME_DIR/vpn-manager`, owner-only) via `paths.UserRuntimeDir`, and is written `0600` instead of `0644`. Removed the unused `TempResolvConfPath`/`TempDirName` constants.
- **Boundary validation of DNS and Tailscale handler inputs** — The DNS-protection handler now revalidates its VPN interface name and DNS server addresses at the privilege boundary before use. The interface reaches `iptables` as a standalone argv token (`-o <iface>`), so a malformed or dash-prefixed value would have been reinterpreted as a flag and corrupted the ruleset; it is now checked with the same `InterfaceName` validator the rest of the daemon uses, and each DNS server must parse as an IP. The Tailscale `up`/`set`/`login`/`set-operator` handlers now revalidate their string inputs too: the coordination-server value must be an `http(s)` URL with a host (so the daemon can't be pointed at an unexpected control plane through a bad `--login-server`), and exit node, hostname, operator, and advertised tags are rejected if they contain a leading dash, whitespace, or control characters. Tailscale values are glued into single `--flag=value` argv tokens and run without a shell, so this is defense-in-depth that restores the daemon's fail-closed model rather than closing an injection hole. Added `validate.SafeArg` and `validate.HTTPURL`.
- **Kill switch no longer leaks DNS** — The kill switch (and its block-all fallback) accepted outbound port 53 to *any* destination on *any* interface, so with the kill switch "active" every DNS query could still leave outside the tunnel — revealing browsing activity and enabling DNS tunneling. The unrestricted DNS accepts are removed from both the iptables and nftables rule sets: DNS now flows only through the VPN interface (already accepted) or, when LAN access is allowed, to LAN resolvers. Nothing needed the removed hole — the VPN server address is always resolved to an IP literal before the kill switch is engaged, and the daemon rejects non-IP values at the boundary.
- **NetworkManager VPN password off the command line** — Saving a VPN password executed `nmcli connection modify … vpn.secrets.password <password>`, leaving the secret readable by any local user in `/proc/<pid>/cmdline` while nmcli ran. The password is now written over the NetworkManager D-Bus API (`Settings.Connection.Update` with the secret merged into the connection's `vpn.secrets`), so it never appears in any process's argv; only non-secret fields (username, `password-flags`) still go through nmcli.
- **Trust auto-connect actually fires** — The network-trust coordinator rejected every network-change event due to a payload type mismatch (it asserted the internal `NetworkInfo` type while the monitor publishes `NetworkChangedData`), so automatic VPN connection on untrusted networks silently never triggered. The handler now converts the event payload correctly, and the trust package gained its first regression tests covering the auto-connect path.
- **DNS protection no longer deadlocks on enable** — Every DNS-protection state change (enabling/disabling strict mode or firewall mode) called `SaveState()` while already holding the protection mutex, and `SaveState()` acquired that same non-reentrant mutex again — freezing the calling goroutine forever with the DNS lock held. The state snapshot is now taken by a lock-held internal helper. Found by the new regression tests added to the previously untested `internal/vpn/security` package (kill switch, DNS, IPv6) and `daemon/privileged/vpn` (config staging, credentials files, OpenVPN argv).

> ⚠ **Upgrade note:** the socket now requires group membership. After updating, log out and back in (or run `sudo usermod -aG vpn-manager $USER` then re-login) so the GUI can reach the daemon.

### Security
- **Sandboxed the root daemon's systemd unit** — `vpn-managerd` now runs with `NoNewPrivileges`, a `CapabilityBoundingSet` restricted to exactly what it uses (network administration, socket ownership, privilege-drop for spawned VPN tools, and cgroup management for split tunneling — not blanket root), a `RestrictAddressFamilies` allow-list, a `@system-service` seccomp filter, and the usual `LockPersonality`/`ProtectClock`/`ProtectHostname`/`ProtectKernelLogs`/`RestrictRealtime`/`RestrictSUIDSGID` restrictions. `ReadWritePaths` re-opens only the specific `/etc` locations the daemon must write. Every directive carries a comment explaining why it is set — or, for the kernel-tunable/module/cgroup protections that must stay off, why it cannot be tightened.

### Added
- **The tray can connect, not only disconnect** — A "Connect" submenu on the system tray lists saved OpenVPN profiles and connects to any of them without opening the main window: profiles with a stored password connect directly, and ones needing a password or OTP open the existing floating credential dialog. (The floating dialogs already existed but were never wired to a menu item.) The submenu reflects the profiles present at startup.
- **First-run daemon diagnosis** — When the GUI cannot reach the background service at startup it now explains *why* with a copyable fix, instead of silently looking broken: the service isn't running (`systemctl enable --now vpn-managerd`), the user isn't in the `vpn-manager` group yet (`usermod` command shown), or — the common post-install case — the group was assigned but the session hasn't picked it up, which just needs logging out and back in. A Retry button re-checks without restarting the app.

### Changed
- **Actionable connection error messages** — VPN connection, disconnection, and Tailscale login errors previously surfaced the raw Go/daemon error verbatim in the dialog (e.g. "error opening /dev/net/tun: Permission denied"). A new `components.ExplainError` helper recognizes the failures users actually hit — missing tunnel permission, the background service not running, rejected credentials, a missing VPN tool, an unsafe/rejected config, an unreachable server, an already-connected profile — and shows a plain-language explanation with the exact next step (e.g. the `systemctl`/`usermod` command to run), while still appending the raw error as "Technical details" for bug reports. Unrecognized errors fall back to their raw text unchanged, so nothing is hidden. The mapping is a single ordered table, so covering a new failure needs no call-site changes.
- **WireGuard errors are no longer silent** — WireGuard connect/import/delete/disconnect failures were reported only via desktop notification, and only when notifications were enabled; with them off, failures vanished without a trace. WireGuard now uses the same `ExplainError` + dialog path as OpenVPN and Tailscale, updates the shared status bar immediately, and keeps the notification as an extra channel.
- **No system tray? The app no longer disappears** — On desktops without a StatusNotifierItem host (GNOME ships none by default), the tray icon never appears, so "minimize to tray" and `--minimized` startup could hide the window with no way to get it back. The app now detects tray availability on the session bus: with no tray, closing the window quits normally (with a one-time notification explaining why) and `--minimized` shows the window instead of hiding it, and the Preferences toggle says so.
- **Dead code removed** — Deleted the never-invoked `CircuitBreaker` (constructed and exposed but nothing ever executed through it), six unused event-bus APIs (`SubscribeWithFilter`, `SubscribeAll`, `PublishSync`, `WaitForEvent`, `SubscribeTyped`, `SubscribeOnce`), and the daemon's `BroadcastEvent` push mechanism that no client consumed — ~670 lines of speculative infrastructure gone.
- **Packaging integration fixes** — The desktop file is renamed to `com.vpnmanager.app.desktop` so it matches the application ID (required for correct window↔launcher association under Wayland), the AppStream metainfo is now actually installed by the deb and rpm builds, `libnotify` is declared as a dependency (notifications shell out to `notify-send`), and the README's build command points at the real main package (`./cmd/vpn-manager`).

### Planned
- Multi-language support (i18n)
- Configuration export/import
- Bulk profile import

## [2.2.2] - 2026-04-15

### Fixed
- **Device Details Dialog — Last Activity** — "Last Seen" row now shows a human-readable relative time ("3 minutes ago", "Yesterday", etc.) instead of a raw timestamp. Uses WireGuard handshake time as primary source and Tailscale's LastSeen as fallback. Row is hidden entirely when neither field carries a valid timestamp.
- **Daemon auth bypass** — `isAuthorized()` now enforces UID-based access control via SO_PEERCRED. Allows root (UID 0) and regular users (UID ≥ 1000). Explicitly denies system service accounts (UID 1–999) and nobody/overflow UIDs (65534, 65535).
- **OpenVPN kill-all on disconnect** — Removed `killall -q openvpn` backup kill from `Disconnect()`. It was terminating every OpenVPN process on the system, not just the managed one.
- **Kill switch persistence broken** — `writeSystemdServiceFile`, `removeSystemdServiceFile`, and `runSystemctl` were stubs that returned errors, silently breaking kill switch persistence across reboots. All three are now implemented.
- **NetworkManager DNS backend no-op** — `enableNetworkManager` was never implemented; DNS protection had zero effect on NM-managed systems. Now writes a drop-in config to `/etc/NetworkManager/conf.d/` and reloads via `nmcli general reload`. DNS servers are validated with `net.ParseIP` before write to prevent injection.
- **DNS atomic write race** — Temp file for NetworkManager DNS config used a fixed `.tmp` suffix, allowing concurrent callers to race on the same temp path. Now uses `os.CreateTemp` with a randomized suffix, plus `Sync()` before rename to close the kernel-crash atomicity gap.
- **Daemon client singleton not retryable** — `DaemonClient()` used `sync.Once`, so a failed first call (daemon not running) permanently cached a nil client for the process lifetime. Replaced with a mutex-guarded nil-check pattern (DCL) so the client is recreated on next call after `CloseDaemonConnection()` or a failed attempt.
- **Daemon DCL resource leak** — When two goroutines raced through `DaemonClient()`, the losing client was silently discarded without being closed. The losing client is now closed immediately to free socket resources.
- **OpenVPN concurrent disconnect panic** — Non-thread-safe `select/close` on `stopChan` could panic if two goroutines called `Disconnect()` simultaneously. Replaced with `sync.Once` on the close operation.
- **Tailscale state missing from daemon snapshot** — `StateSnapshot` and `Snapshot()` did not include the Tailscale connection state, leaving daemon consumers blind to Tailscale status. Field added.

## [2.2.1] - 2026-04-15

### Changed
- **Device Details Dialog** — Replaced expandable device rows in Tailscale panel with a cleaner ActionRow + modal dialog pattern
  - Device list is now compact and scannable (no more inline expansion)
  - Click info button to open dedicated dialog with all device details
  - Copy IP and DNS to clipboard with one click
  - Taildrop "Send File" action moved to dialog with better context

### Fixed
- **Tray icon not syncing on startup** — Fixed bug where system tray showed "disconnected" icon even when a VPN (especially Tailscale) was already connected. The app now checks actual VPN state on startup and updates the tray icon accordingly.

## [2.2.0] - 2026-04-12

### Added
- **Network Diagnostics Dialogs** — Per-provider diagnostic tools accessible from each panel
  - **Tailscale**: NetCheck probe showing DERP regions, latencies, UDP status, NAT type
  - **WireGuard**: TCP, HTTP, and ICMP probes with automatic ICMP→TCP fallback when unprivileged
  - **OpenVPN**: TCP and HTTP connectivity probes
  - All dialogs feature async execution with spinner, re-run capability, and proper close button

## [2.1.0] - 2026-04-12

### Added
- **Security Preferences Page** — New dedicated page in Preferences for all security settings
  - **Kill Switch**: 3 modes (Off, Auto, Always-On) with Allow LAN Access toggle
  - **DNS Protection**: 4 modes (Off, VPN Only, Custom, System) with DoH/DoT blocking
  - **IPv6 Protection**: 4 modes (Off, Block All, VPN Only, Allow All) with WebRTC blocking
  - Daemon availability detection with banner notification
- **Tailscale Advanced Options** — New toggles in Preferences → Tailscale
  - Advertise as Exit Node (offer your machine as exit node for others)
  - Shields Up (block incoming connections)
  - SSH Server (enable Tailscale SSH)
- **Mullvad Exit Node Filter** — Checkbox in Exit Node popover to show only Mullvad nodes
- **Taildrop Send** — "Send File" button on peer device rows with native file dialog
- **Taildrop Auto-Receive** — Background loop receives files automatically to ~/Downloads/Taildrop
  - Desktop notifications when files arrive
  - Configurable via Preferences (TaildropAutoReceive, TaildropDir)
  - Crash recovery with exponential backoff

### Fixed
- **Taildrop receive loop crash** — Added panic recovery to prevent daemon crash if notification callback fails
- **Taildrop directory incorrect** — Fixed fallback home directory detection when daemon runs as root (was using /root instead of actual user home)
- **Taildrop retry on startup failure** — StdoutPipe and Start failures now retry with exponential backoff instead of giving up immediately

## [2.0.1] - 2026-04-11

### Fixed
- **Credentials not saving**: Fixed bug where "Save Credentials" checkbox wasn't persisting username/password across app restarts. Profile modifications now use `Update()` instead of `Save()` to correctly persist changes.
- **Notifications preference ignored**: Fixed bug where disabling "Show Notifications" in Preferences had no effect. Notifications are now properly suppressed when the setting is disabled.
- **OpenVPN process dying immediately**: Fixed daemon bug where OpenVPN connections would terminate instantly after starting. The process now correctly outlives the RPC request that initiated it.
- **VPN IP address not showing**: Fixed IP extraction for OpenVPN 2.6+ which uses `net_addr_v4_add:` log format instead of legacy `ifconfig` pattern.

## [2.0.0] - 2026-04-09

### ⚠️ BREAKING CHANGES

- **Daemon-only architecture**: All privileged operations now run through `vpn-managerd` daemon
  - Eliminated all `pkexec` prompts — no more password dialogs for VPN operations
  - Unix socket IPC between GUI client and daemon (`/var/run/vpn-manager/vpn-managerd.sock`)
  - Systemd service manages daemon lifecycle (auto-start on boot)
- **CLI and TUI removed**: Application is now GUI-only (GTK4)
  - Focused on Linux desktop VPN client use case
  - Removed `--tui`, `--list`, `--connect`, `--disconnect`, `--status` flags
  - JSON output (`--json`) also removed
- **Package import paths changed**: Internal restructuring affects Go imports

### Added
- **vpn-managerd daemon** — Privileged operations service running as root
  - Manages OpenVPN/WireGuard process lifecycle
  - Handles firewall rules (iptables/nftables)
  - Controls kill switch, DNS protection, IPv6 protection
  - Secure Unix socket communication with GUI
- **Systemd integration** — Daemon managed by systemd
  - `vpn-managerd.service` installed to `/lib/systemd/system/`
  - Auto-enabled and started on package installation
  - Graceful stop on package removal/upgrade

### Changed
- **Screaming Architecture** — Restructured `vpn/` package into domain-focused subpackages:
  - `vpn/health/` — Connection health monitoring with interface-based decoupling
  - `vpn/profile/` — Profile management
  - `vpn/security/` — KillSwitch, DNS protection, IPv6 protection
  - `vpn/network/` — NetworkManager backend, quality monitoring
  - `vpn/tunnel/` — Split tunneling (AppTunnel)
- **Eliminated god packages** — Extracted monolithic `app/` to focused internal packages:
  - `internal/errors/` — Error types and codes
  - `internal/logger/` — Structured logging
  - `internal/eventbus/` — Event system
  - `internal/paths/` — System paths
  - `internal/resilience/` — Panic recovery, circuit breaker
  - `internal/vpn/types/` — Shared VPN types
- **CI pipeline** — Now builds and verifies both GUI and daemon binaries

### Removed
- `pkg/cli/` — Command-line interface package
- `pkg/tui/` — Terminal UI package (Bubble Tea)
- `--tui`, `--list`, `--connect`, `--disconnect`, `--status`, `--json` flags
- All `pkexec` fallback code paths

### Migration Guide

**For users updating via APT:**
```bash
sudo apt update && sudo apt upgrade
# The postinst script automatically:
# - Installs vpn-managerd to /usr/bin/
# - Enables and starts vpn-managerd.service
# - No manual steps required
```

**For manual installations:**
```bash
# Download and extract the tarball
tar -xzf vpn-manager-2.0.0-linux-amd64.tar.gz
cd vpn-manager-2.0.0
sudo ./install.sh
```

## [1.15.0] - 2026-04-09

### Added
- **Tailscale LAN Gateway** — Share your VPN connection with other devices on your local network (contributed by [@JocLRojas](https://github.com/JocLRojas))
  - Enable when connected to an exit node to let other LAN devices route through Tailscale
  - Auto-detection of network interface and CIDR (supports /8, /16, /22, /24, etc.)
  - Single pkexec prompt for all required iptables/routing rules
  - Toggle in Preferences with real-time status indicator
  - Built-in help dialog with device configuration instructions
  - Automatic cleanup when disconnecting or disabling the feature
  - Configures IP forwarding, policy routing (table 52), iptables FORWARD rules, and NAT/MASQUERADE

### Security
- **Critical**: Fixed symlink attack vulnerability in temp file operations
  - Replaced hardcoded temp paths with `os.CreateTemp()` for random unpredictable names
  - Prevents privilege escalation via symlink race condition in pkexec mv operations
  - Affected files: killswitch.go, dnsprotection.go

### Changed
- **Dependencies**: Updated modernc.org/sqlite to latest version
- **CI**: Updated GitHub Actions to latest versions

## [1.14.2] - 2026-04-05

### Fixed
- **Autostart**: Fixed "Start with System" not working on login
  - GTK was rejecting custom `--minimized` flag passed via `os.Args`
  - Now only passes program name to GTK after Go's `flag.Parse()` processes our flags
  - Per [GTK docs](https://docs.gtk.org/gio/method.Application.run.html): safe to pass NULL/empty args
- **Tray**: Fixed app crashing when clicking "Open VPN Manager" from tray after starting minimized
  - GTK operations were called from systray goroutine instead of main GTK thread
  - Now dispatches `Present()` and panel refresh via `glib.IdleAdd()` for thread safety
- **Desktop Entry**: Improved XDG autostart reliability and compatibility
  - Now uses absolute executable path via `os.Executable()` instead of relying on PATH
  - Implemented atomic write pattern (temp file + rename) to prevent corruption on disk full
  - Fixed error handling in `IsAutostartEnabled()` to distinguish "disabled" from "error"
  - Fixed TOCTOU race in `DisableAutostart()` with idempotent removal pattern
  - Added `TryExec` with absolute path to validate executable exists before launch
  - Added `X-MATE-Autostart-Delay=10` for MATE desktop support
  - Added `X-KDE-autostart-after=panel` for KDE Plasma support
  - Increased delay from 5s to 10s for better session stability

### Added
- **Preferences**: New "System" section with "Start with System" and "Minimize to Tray" toggles

## [1.14.0] - 2026-04-03

### Security
- **Critical**: Fixed command injection vulnerabilities in app tunneling (cgroup path, shell script execution)
- **Critical**: Fixed command injection in Tailscale taildrop file transfers (filePath, target validation)
- **Critical**: Fixed command injection in Tailscale ping/whois commands (target validation)
- **Critical**: Fixed potential panic from double-close on shutdown channel
- **Critical**: Fixed race condition in circuit breaker half-open state
- **Critical**: Fixed data race in health check reconnection (pointer passed to goroutine without sync)
- **Critical**: Fixed log rotation race condition (rotation check outside lock)
- **Critical**: Fixed potential panic from double-close in WireGuard provider disconnect
- **Critical**: Fixed goroutine leak in Tailscale pkexec authentication (pipes not closed after kill)

### Changed
- App tunneling now validates all inputs (interface names, IPs, paths) before shell execution
- Taildrop validates file paths exist and are regular files before transfer
- Ping/WhoIs validate targets match safe hostname/IP patterns
- Added `sync.Once` guards for channel closures across the codebase
- Health monitor now re-fetches connection data under lock inside goroutines
- Log rotation check moved inside mutex-protected section

## [1.13.3] - 2026-04-01

### Fixed
- **APT Repository**: Fixed .deb packages not being included in the APT pool (gitignore issue)
- **CI**: APT repo now triggers GitHub Pages deployment automatically after release

## [1.13.2] - 2026-04-01

### Fixed
- **System Tray**: Disconnect button now properly disconnects Tailscale and WireGuard connections, not just OpenVPN profiles

## [1.13.1] - 2026-03-30

### Added
- **Statistics**: Provider badge in session history cards — Shows OpenVPN/Tailscale/WireGuard label with color-coded styling for quick identification

## [1.13.0] - 2026-03-30

### Added
- **Multi-Provider Statistics** — Traffic stats now track all VPN providers
  - Sessions tagged with provider type (OpenVPN, Tailscale, WireGuard)
  - Provider-specific icons in stats panel UI
  - Automatic stats collection for Tailscale connections
- **Tailscale Exit Node Aliasing** — Set custom names for exit nodes
  - Alias persisted in config, shown in UI
  - Edit button in exit node popover
- **Tailscale Tray Sync** — Tray indicator updates on external state changes
  - Detects CLI connects/disconnects and updates icon

### Changed
- **Tailscale Exit Node UX** — Replaced scrollable list with compact popover selector
  - "Change" button opens popover with all exit nodes
  - "Suggest Best" option uses Tailscale's built-in suggestion
  - Cleaner main panel showing only active exit node
- **Tailscale Device Separation** — Exit nodes and regular devices now in separate sections
  - Exit Nodes section with gateway controls
  - Devices section for other tailnet members

### Technical
- SQLite migration adds `provider_type` column (idempotent, safe for existing DBs)
- Stats Collector and Manager APIs updated to accept provider type parameter
- Interface detection: `tun0` (OpenVPN), `tailscale0` (Tailscale), `wg0` (WireGuard)

## [1.12.1] - 2026-03-29

### Fixed
- **Statistics**: "Today" section now shows correct daily usage (was showing zeros due to UTC/local timezone mismatch in date comparison)
- **Statistics**: Recent Sessions now display correct timestamps and durations (was showing "Jan 1, 00:00" due to timestamp format mismatch with modernc.org/sqlite driver)

## [1.12.0] - 2026-03-29

### Added
- **TUI**: Tailscale OAuth authentication flow with browser-based login
- **TUI**: Polling mechanism for OAuth completion detection

### Fixed
- **SECURITY**: Command injection vulnerability in CLI cgroup execution - now uses `exec.Command` directly instead of shell
- **SECURITY**: Reduced credential file exposure window from 30s to 5s
- **CONCURRENCY**: ProfileManager now thread-safe with `sync.RWMutex` (prevents data races)
- **TUI**: Stats tab now accessible via Tab key navigation (was unreachable)
- **TUI**: Dashboard now updates correctly after VPN connects (was frozen)
- **TUI**: Disconnect action now works (was silently failing due to nil Connection)
- **TUI**: Signal handler goroutine leak fixed with proper cleanup channel

### Changed
- ProfileManager getters now return copies to prevent data races after lock release

## [1.11.2] - 2026-03-29

### Fixed
- **CLI**: Now prompts for password interactively when no saved credentials (instead of failing)
- **CLI**: Now prompts for OTP code when profile requires 2FA
- **TUI**: OAuth handlers now properly connected to message switch

### Added
- **TUI**: OAuth prompt component for Tailscale browser-based authentication
- **TUI**: Tailscale auth messages (URL, complete, cancelled, status updates)
- **Dependency**: `golang.org/x/term` for secure password input

## [1.11.1] - 2026-03-29

### Fixed
- **TUI**: VPN connection not working — EventBus events were never emitted in `vpn/connection.go`

### Enhanced
- **TUI Visual Overhaul**:
  - Responsive ASCII banner (full/compact/minimal based on terminal width)
  - Connection progress bar with animated indeterminate mode
  - Bandwidth sparklines with real-time visualization (▁▂▃▅▇█)
  - Health gauge showing connection quality based on latency
  - Toast notifications for connection events
  - Confirmation dialogs for destructive actions (disconnect)
  - Enhanced status indicators (🔒 🔓 ✗ ◐)
  - Improved color palette with gradients and better contrast

## [1.11.0] - 2026-03-28

### Added
- **Interactive TUI** (`--tui` flag) — Terminal-based interface built with Bubble Tea
  - Dashboard view with real-time connection status
  - Profile selector with fuzzy search filtering
  - Connection spinner with visual feedback
  - Keyboard-driven navigation (Elm architecture)
- **TUI Keyboard Shortcuts**:
  - `c` - Connect to selected profile
  - `d` - Disconnect
  - `Tab` - Switch between Dashboard and Profiles views
  - `j/k` or arrows - Navigate list
  - `/` - Filter profiles (fuzzy search)
  - `?` - Toggle help
  - `q` - Quit
  - `Enter` - Select profile
  - `Esc` - Cancel/back
- **JSON Output** (`--json` flag) — Machine-readable output for scripting and automation
- **Colorized CLI Output** — Enhanced terminal output using Lip Gloss styling
  - ANSI fallback for terminals without color support
  - Respects `NO_COLOR` environment variable

### Technical
- Bubble Tea framework with bubbles/list component
- Lip Gloss for consistent terminal styling

## [1.10.0] - 2026-03-28

### Added
- **Guided Empty States**: All VPN tabs now always visible with helpful install guidance
  - Shows distro-specific installation command (auto-detected)
  - Copy-to-clipboard button for quick command copying
  - Direct links to official documentation
  - "Check Again" button to refresh availability after installation
- **Distro Detection**: Automatic detection of Linux distribution family
  - Supports Debian/Ubuntu, Fedora/RHEL, Arch, and openSUSE families
  - Graceful fallback for unknown distributions
- **Tailscale 3-State Handling**: Distinguishes between not installed, daemon stopped, and ready states

### Changed
- **App Startup**: OpenVPN is no longer required to launch the application
  - App now starts with any combination of VPN tools (or none)
  - Each panel shows appropriate install guidance when its tool is missing

### Technical
- New `internal/distro` package for Linux distribution detection
- Reusable `NotInstalledView` component using libadwaita's StatusPage
- `AvailabilityState` enum for fine-grained Tailscale status

## [1.9.2] - 2026-03-28

### Fixed
- **Split Tunnel UI**: Routes now appear immediately after adding (no manual refresh needed)
- **Split Tunnel UI**: Fixed GTK widget hierarchy errors when refreshing routes list
- **Split Tunnel UI**: Added confirmation dialogs before deleting routes and apps
- **Split Tunnel UI**: Quick Add row now consistently appears at the end of the list

## [1.9.1] - 2026-03-27

### Fixed
- **UI**: Empty state panels now display correctly without double card borders (WireGuard, OpenVPN, Tailscale)
- **Statistics**: NetworkManager connections now properly start traffic statistics collection
- **NetworkManager**: Feature parity with direct OpenVPN connections
  - Kill switch enablement
  - Per-app tunneling configuration
  - Split tunnel routes application

### Changed
- Refactored post-connection feature enablement into shared helper method

## [1.9.0] - 2026-03-26

### Added
- **DNS Leak Protection** — systemd-resolved strict mode with firewall fallback
- **IPv6 Leak Protection** — Extended sysctl parameters and nftables inet rules
- **Enterprise Kill Switch** — State persistence and crash recovery
  - systemd service for boot-persistent protection
  - LAN access toggle while kill switch is enabled
  - Pause/resume mode for captive portal authentication
- **Traffic Statistics** — SQLite-based history with 90-day retention
  - Real-time connection quality indicators (latency, jitter, bandwidth)
  - Live bandwidth graph with Cairo rendering
  - Weekly traffic bar chart visualization
  - Session history with detailed metrics
- **CLI flags**: `--recover-killswitch`, `--disable-killswitch`

### Technical
- Pure Go SQLite via modernc.org/sqlite (no CGO required)
- Thread-safe implementations throughout
- Atomic file writes for state persistence

## [1.8.0] - 2026-03-26

### Added
- Modern libadwaita UI foundation (AdwApplicationWindow, AdwToolbarView)
- Responsive navigation with AdwViewSwitcher and AdwViewSwitcherBar (adapts to window width)
- Action buttons in header bar (Add Profile, Refresh)
- Menu icons for all menu items
- AdwStatusPage for empty states with icons and descriptions
- Theme-aware colors using libadwaita CSS variables (@accent_color, @success_color, etc.)

### Changed
- Migrated all dialogs to AdwDialog and AdwAlertDialog
- Migrated preferences to AdwPreferencesDialog with AdwSwitchRow, AdwComboRow
- Migrated profile cards to AdwExpanderRow with progressive disclosure
- Migrated file dialogs from FileChooserNative to gtk.FileDialog (async API)
- Migrated About dialog to AdwAboutDialog
- Replaced manual section headers with AdwPreferencesGroup
- All icons now use -symbolic suffix for proper theming
- Colors adapt to system theme and user accent color

### Removed
- Redundant panel headers (ViewSwitcher already shows panel name)
- 65% of custom CSS (now using native libadwaita styling)
- Deprecated CreatePanelHeader helper

### Technical
- Requires libadwaita 1.5+ and GTK4 4.14+
- Uses gotk4-adwaita adw-1.5 branch

## [1.7.0] - 2026-03-26

### Added
- **Network Trust Rules** - Automatic VPN management based on network trust levels
  - Auto-connect VPN on untrusted networks (public WiFi)
  - Auto-disconnect on trusted networks (home/office)
  - Prompt for unknown networks
  - Evil twin detection (warns about suspicious access points)
  - Kill switch integration when VPN fails on untrusted networks
- **Network Trust UI** in Preferences
- **Trust Rules management dialog**
- **Quick trust/untrust actions** in system tray

### Fixed
- **Critical split tunneling bugs**: mode handling, routing, and DNS resolution

## [1.6.0] - 2026-03-25

### Added
- **WireGuard test suite**: 70+ tests covering provider functionality
- **Composite GitHub Action**: Reusable action for Go builds with GTK dependencies

### Changed
- **Refactored god objects**: Split monolithic components for better maintainability
- **Centralized constants**: Configuration values now managed in single location
- **Improved logging**: Structured log format for better debugging
- **CI/CD improvements**: Enhanced linting configuration and build timeouts

### Fixed
- **App stability**: No longer crashes after extended runtime (panic recovery added)
- **Quit button**: Now properly closes app instead of minimizing to tray
- **Single password prompt**: Disconnect no longer asks for password twice
- **Tray state sync**: VPN status now updates correctly when showing window from tray
- **Theme changes**: Apply immediately without requiring app restart
- **Resource management**: Improved error handling and cleanup throughout codebase
- **CodeQL alert**: Removed useless assignment in VPN provider

### Security
- **Go 1.26.1 upgrade**: Fixes vulnerability GO-2026-4602

## [1.5.0] - 2026-03-23

### Fixed
- **Tailscale**: Exit node selection error "invalid value for --exit-node" (was using internal ID instead of DNSName/HostName)
- **Tailscale**: Peers list scroll jumping every 5 seconds (added signature-based cache to prevent unnecessary rebuilds)
- **Tailscale**: Gateway selection from peers list (same DNSName bug)

### Changed
- **Tailscale Panel Simplification**:
  - Removed unused Server tab (Headscale support not wired)
  - Removed unused Features tab (Exit node dropdown, Taildrop, Settings)
  - Reduced code from 1542 to 867 lines (44% reduction)
  - Cleaner layout: Profile card + Devices list only

### Technical
- Added `lastPeersSignature` cache field to TailscalePanel
- `setExitNodeFromPeer` now uses DNSName with HostName fallback

## [1.4.0] - 2026-03-23

### Fixed
- Memory leak: panels now properly cleanup goroutines on app exit
- Race condition in ProviderRegistry with thread-safe RWMutex
- Improved error handling: no longer silently ignoring critical errors
- `StopUpdates()` now idempotent (safe to call multiple times)

### Added
- New `panel_base.go` with shared helpers for consistent UI
- `Cleanup()` method to Application for graceful shutdown

### Changed
- Reduced code duplication across OpenVPN/WireGuard/Tailscale panels
- WireGuard now correctly reports Split Tunnel support
- ProviderRegistry now uses `sync.RWMutex` for concurrent access

## [1.0.2] - 2026-02-17

### Added
- **Command-line interface (CLI)** for scripting and automation
  - `--list` - List all configured VPN profiles
  - `--connect NAME` - Connect to a profile by name
  - `--disconnect` - Disconnect active connections
  - `--status` - Show current connection status
- **Connection health monitoring** with auto-reconnect
- **Real-time connection statistics** in UI (uptime, latency)
- **Structured logging** with automatic log rotation

### Changed
- Better error handling and user feedback
- Improved health state visualization
- Desktop notifications for health events

### Technical
- Added unit tests for core components
- Refactored logging system with rotation support
- Modular CLI package for extensibility

## [1.0.1] - 2026-02-15

### Fixed
- Minor bug fixes and improvements

## [1.0.0] - 2026-02-14

### Added
- Initial release
- **GTK4/libadwaita** modern interface
- **System tray** integration with quick actions
- **Secure credential storage** using system keyring (libsecret)
- **Split tunneling** support (include/exclude modes)
- **OpenVPN provider** with full `.ovpn` import support
- **WireGuard provider** with native integration
- **Tailscale provider** with device management
- **OTP support** for two-factor authentication
- **Auto-reconnect** on connection loss
- Light/Dark theme support
- Native desktop notifications
- YAML-based configuration

[Unreleased]: https://github.com/yllada/vpn-manager/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/yllada/vpn-manager/compare/v1.15.0...v2.0.0
[1.15.0]: https://github.com/yllada/vpn-manager/compare/v1.14.2...v1.15.0
[1.14.2]: https://github.com/yllada/vpn-manager/compare/v1.14.0...v1.14.2
[1.14.0]: https://github.com/yllada/vpn-manager/compare/v1.13.3...v1.14.0
[1.13.3]: https://github.com/yllada/vpn-manager/compare/v1.13.2...v1.13.3
[1.13.2]: https://github.com/yllada/vpn-manager/compare/v1.13.1...v1.13.2
[1.13.1]: https://github.com/yllada/vpn-manager/compare/v1.13.0...v1.13.1
[1.13.0]: https://github.com/yllada/vpn-manager/compare/v1.12.1...v1.13.0
[1.12.1]: https://github.com/yllada/vpn-manager/compare/v1.12.0...v1.12.1
[1.12.0]: https://github.com/yllada/vpn-manager/compare/v1.11.2...v1.12.0
[1.11.2]: https://github.com/yllada/vpn-manager/compare/v1.11.1...v1.11.2
[1.11.1]: https://github.com/yllada/vpn-manager/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/yllada/vpn-manager/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/yllada/vpn-manager/compare/v1.9.2...v1.10.0
[1.9.2]: https://github.com/yllada/vpn-manager/compare/v1.9.1...v1.9.2
[1.9.1]: https://github.com/yllada/vpn-manager/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/yllada/vpn-manager/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/yllada/vpn-manager/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/yllada/vpn-manager/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/yllada/vpn-manager/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/yllada/vpn-manager/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/yllada/vpn-manager/compare/v1.0.2...v1.4.0
[1.0.2]: https://github.com/yllada/vpn-manager/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/yllada/vpn-manager/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/yllada/vpn-manager/releases/tag/v1.0.0
