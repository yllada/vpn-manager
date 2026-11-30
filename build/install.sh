#!/usr/bin/env bash
# Install VPN Manager from a release tarball (GUI + daemon).
#
# Usage: extract the tarball, cd into it, then:
#   sudo ./install.sh
#
# Works from any directory: all paths resolve relative to this script.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Overridable for tests; defaults match the daemon (pkg/protocol).
INSTALL_BIN="${VPN_MANAGER_INSTALL_BIN:-/usr/bin}"
INSTALL_UNIT="${VPN_MANAGER_INSTALL_UNIT:-/usr/lib/systemd/system}"
INSTALL_APPS="${VPN_MANAGER_INSTALL_APPS:-/usr/share/applications}"
INSTALL_ICONS="${VPN_MANAGER_INSTALL_ICONS:-/usr/share/icons}"
SOCKET_PATH="${VPN_MANAGER_SOCKET_PATH:-/var/run/vpn-manager/vpn-managerd.sock}"

# --- Root check (re-elevates when sudo is available) ------------------------
if [[ $EUID -ne 0 && -z "${VPN_MANAGER_INSTALLER_ELEVATED:-}" ]]; then
  INSTALLER="${BASH_SOURCE[0]}"
  if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    echo "Needs root privileges — re-running with sudo..."
    export VPN_MANAGER_INSTALLER_ELEVATED=1
    exec sudo --preserve-env=SUDO_USER,VPN_MANAGER_INSTALLER_ELEVATED "$INSTALLER"
  elif command -v sudo >/dev/null 2>&1; then
    echo "Needs root privileges. Re-running with sudo (you may be asked a password)."
    export VPN_MANAGER_INSTALLER_ELEVATED=1
    exec sudo --preserve-env=VPN_MANAGER_INSTALLER_ELEVATED "$INSTALLER"
  fi
  echo "ERROR: this installer needs root. Run: sudo $0"
  exit 1
fi

echo "VPN Manager installer"
echo "====================="

# --- 1. System dependencies -------------------------------------------------
# The daemon (firewall, DNS, IPv6) and the VPN backends are the privileged
# half of the app. The GUI needs the GTK4 runtime that the binary was built
# against — check for it, and if it is missing tell the user what to install.

if ! command -v systemctl >/dev/null 2>&1; then
  echo "ERROR: systemd is required (the daemon runs as vpn-managerd.service)."
  exit 1
fi

# Firewall backends: at least one is needed for the kill switch / DNS hooks.
if command -v nft >/dev/null 2>&1; then
  echo "[ok] nftables firewall backend"
elif command -v iptables >/dev/null 2>&1; then
  echo "[ok] iptables firewall backend"
else
  echo "WARNING: neither nftables nor iptables is installed."
  echo "         The daemon works, but kill switch / DNS protection need one:"
  echo "         Arch:    sudo pacman -S nftables"
  echo "         Debian:  sudo apt install nftables"
fi

# Optional VPN clients.
for tool in openvpn wg tailscale; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "[ok] $tool"
  fi
done

# GTK4 runtime (the GUI binary is linked against it).
if ! ldconfig -p 2>/dev/null | grep -q 'libgtk-4'; then
  echo "WARNING: libgtk-4 was not found. The GUI will not start until you install it:"
  echo "         Arch:    sudo pacman -S gtk4 libadwaita"
  echo "         Debian:  sudo apt install libgtk-4-1 libadwaita-1-0"
  echo "         The daemon still installs; install GTK and run 'vpn-manager'."
fi

# --- 2. Binaries ------------------------------------------------------------
echo
echo "Installing binaries..."
install -Dm755 "$SCRIPT_DIR/vpn-manager"  "$INSTALL_BIN/vpn-manager"
install -Dm755 "$SCRIPT_DIR/vpn-managerd" "$INSTALL_BIN/vpn-managerd"

echo "  $INSTALL_BIN/vpn-manager"
echo "  $INSTALL_BIN/vpn-managerd"

# --- 3. Systemd unit --------------------------------------------------------
if [[ ! -f "$SCRIPT_DIR/systemd/vpn-managerd.service" ]]; then
  echo "ERROR: systemd/vpn-managerd.service not found next to this script."
  exit 1
fi
install -Dm644 "$SCRIPT_DIR/systemd/vpn-managerd.service" "$INSTALL_UNIT/vpn-managerd.service"
echo "Installed $INSTALL_UNIT/vpn-managerd.service"

# --- 4. Socket group (authorization boundary) -------------------------------
# The daemon socket is root:vpn-manager (0660). The group is what lets the
# unprivileged GUI talk to the daemon.
groupadd -f vpn-manager
echo "Group vpn-manager ensured."

# Add the calling user to the group (skip when run directly as root).
INSTALL_USER="${SUDO_USER:-$(logname 2>/dev/null || echo '')}"
if [[ -n "$INSTALL_USER" && "$INSTALL_USER" != "root" ]]; then
  if id -nG "$INSTALL_USER" 2>/dev/null | tr ' ' '\n' | grep -qx 'vpn-manager'; then
    echo "  $INSTALL_USER is already in vpn-manager."
  else
    usermod -aG vpn-manager "$INSTALL_USER"
    echo "  Added $INSTALL_USER to vpn-manager."
    echo "  (Log out and back in for the group to take effect.)"
  fi
fi

# --- 5. Desktop entry + icon -------------------------------------------------
if [[ -f "$SCRIPT_DIR/assets/com.vpnmanager.app.desktop" ]]; then
  install -Dm644 "$SCRIPT_DIR/assets/com.vpnmanager.app.desktop" \
    "$INSTALL_APPS/com.vpnmanager.app.desktop"
  echo "Installed desktop entry."
fi
if [[ -d "$SCRIPT_DIR/assets/icons" ]]; then
  cp -r "$SCRIPT_DIR/assets/icons/." "$INSTALL_ICONS/" 2>/dev/null || true
  gtk-update-icon-cache "$INSTALL_ICONS/hicolor" 2>/dev/null || true
fi

# --- 6. Enable + start daemon ------------------------------------------------
systemctl daemon-reload
systemctl enable vpn-managerd
systemctl restart vpn-managerd

# Give the daemon a moment to create the socket, then verify.
for _ in $(seq 1 10); do
  if [[ -S "$SOCKET_PATH" ]]; then
    break
  fi
  sleep 0.5
done

if systemctl is-active --quiet vpn-managerd; then
  echo "Daemon vpn-managerd is running."
else
  echo "WARNING: vpn-managerd is not active. Check: journalctl -u vpn-managerd"
fi

echo
echo "Done. Start the app with: vpn-manager"
