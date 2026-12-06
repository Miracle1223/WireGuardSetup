#!/usr/bin/env bash
#
# wg-client-manager.sh
# WireGuard and OpenVPN client config manager for a multi-VPS family setup.
#
# Usage:
#   1. Run this manager on each VPS. It asks before installing a missing protocol.
#      Keep this script beside both installers, or clone this repository.
#   2. Copy THIS script to each VPS.
#   3. Edit VPS_NAME below to match this VPS (e.g. "vps1-nyc"). Different per VPS.
#   4. Edit USERNAMES below ONCE with your full family/device list. Same on every VPS.
#   5. Run:  sudo ./wg-client-manager.sh
#   6. Choose the protocol, then pick a username to generate its client profile.
#   7. Repeat for every device and protocol that should use THIS VPS.
#   8. Run the same script on each of your other VPS (just change VPS_NAME).
#
# Output: profiles land in /root/wg-client-manager/configs-<vps_name>/
#
# Notes / limitations:
#   - WireGuard client addresses are allocated from the configured IPv4 subnet.
#   - WireGuard peers do not use PresharedKey.
#   - OpenVPN server/certificate operations use the bundled OpenVPN installer.
#   - Missing protocol servers are installed only after confirmation.
#   - This script does NOT configure multiple VPS at once. Run it on each VPS.
#

set -euo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
INSTALLER_URL="https://raw.githubusercontent.com/Miracle1223/WireGuardSetup/e9f9caebfc8321f67b7f14e0a40d2e3643c716dd/wireguard-install.sh"

# ======================== CONFIGURATION ========================
# Edit per VPS. Alphanumeric + dash/underscore only. No spaces.
VPS_NAME="W-Kansas-1"

# Edit ONCE with your full family/device list. Same list on every VPS.
# Naming convention: <person>-<device>, e.g. dad-laptop, mom-phone.
USERNAMES=(
  "AAA"
  "Akira"
  "Alpha"
  "Bismarck"
  "Draco"
  "Gru"
  "Hiss"
  "Incredible"
  "Max"
  "Miracle"
  "Navi"
  "Orion"
  "Pie"
  "Pig"
  "Proteus"
  "Shark"
  "Teddy"
  "Tiger"
  "Tom"
  "XXX"
)
# ===============================================================

# ---- Derived / overridable ----
WG_IFACE="${WG_IFACE:-wg0}"
WG_CONF="/etc/wireguard/${WG_IFACE}.conf"
CONFIGS_DIR="/root/wg-client-manager/configs-${VPS_NAME}"
OPENVPN_INSTALLER="${SCRIPT_DIR}/openvpn-install.sh"

# ---- Safety checks ----
if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: Run as root (sudo ./wg-client-manager.sh)" >&2
  exit 1
fi

if ! [[ "$VPS_NAME" =~ ^[A-Za-z0-9_-]+$ ]]; then
  echo "ERROR: VPS_NAME must be alphanumeric + dash/underscore only." >&2
  exit 1
fi

if [ ${#USERNAMES[@]} -eq 0 ]; then
  echo "ERROR: USERNAMES list is empty. Edit the script and add your family list." >&2
  exit 1
fi

for username in "${USERNAMES[@]}"; do
  if [[ ! "$username" =~ ^[A-Za-z0-9_-]+$ ]]; then
    echo "ERROR: Invalid USERNAMES entry '${username}'. Use letters, numbers, dash, or underscore." >&2
    exit 1
  fi
done

if [ -L "/root/wg-client-manager" ]; then
  echo "ERROR: Refusing to use symlinked directory: /root/wg-client-manager" >&2
  exit 1
fi
mkdir -p "/root/wg-client-manager"
chmod 700 "/root/wg-client-manager"
if [ -L "$CONFIGS_DIR" ]; then
  echo "ERROR: Refusing to use symlinked config directory: ${CONFIGS_DIR}" >&2
  exit 1
fi
mkdir -p "$CONFIGS_DIR"
chmod 700 "$CONFIGS_DIR"

ensure_wireguard() {
  local installer temp_dir
  if ! command -v wg >/dev/null 2>&1 || [ ! -f "$WG_CONF" ]; then
    echo "WireGuard is not installed or configured for ${WG_IFACE}."
    read -rp "Run this repository's WireGuard installer now? [y/N] " install_confirm
    if [[ ! "$install_confirm" =~ ^[Yy]$ ]]; then
      echo "Cancelled."
      return 1
    fi

    installer="${SCRIPT_DIR}/wireguard-install.sh"
    if [ ! -f "$installer" ]; then
      if ! command -v curl >/dev/null 2>&1; then
        echo "ERROR: curl is required to download the WireGuard installer." >&2
        return 1
      fi
      temp_dir="$(mktemp -d)"
      trap 'rm -rf -- "$temp_dir"' EXIT
      installer="${temp_dir}/wireguard-install.sh"
      echo "Downloading the pinned WireGuardSetup installer..."
      curl --fail --location --proto '=https' --tlsv1.2 \
        --output "$installer" "$INSTALLER_URL"
    fi
    chmod 700 "$installer"
    if ! bash "$installer"; then
      echo "ERROR: WireGuard installer failed." >&2
      return 1
    fi
  fi

  if ! command -v wg >/dev/null 2>&1 || [ ! -f "$WG_CONF" ]; then
    echo "ERROR: WireGuard is not installed or configured for ${WG_IFACE}." >&2
    return 1
  fi
  if ! wg show "$WG_IFACE" >/dev/null 2>&1; then
    echo "ERROR: WireGuard interface ${WG_IFACE} is not running." >&2
    echo "Start it with: systemctl start wg-quick@${WG_IFACE}" >&2
    return 1
  fi
  return 0
}

ensure_openvpn() {
  if [ -f /etc/openvpn/server/server.conf ]; then
    return 0
  fi
  if [ ! -f "$OPENVPN_INSTALLER" ]; then
    echo "ERROR: OpenVPN installer is missing: ${OPENVPN_INSTALLER}" >&2
    return 1
  fi

  echo "OpenVPN is not installed."
  read -rp "Install and configure OpenVPN now? [y/N] " install_confirm
  if [[ ! "$install_confirm" =~ ^[Yy]$ ]]; then
    echo "Cancelled."
    return 1
  fi

  echo "The installer will run its setup wizard and skip creating an extra client."
  if ! bash "$OPENVPN_INSTALLER" install --interactive --no-client; then
    echo "ERROR: OpenVPN installer failed." >&2
    return 1
  fi
  if [ ! -f /etc/openvpn/server/server.conf ]; then
    echo "ERROR: OpenVPN installation did not create its server configuration." >&2
    return 1
  fi
  return 0
}

# ---- Helpers to read server config ----

get_server_public_key() {
  wg show "$WG_IFACE" public-key
}

get_server_subnet() {
  # Returns "10.66.66" from Address = 10.66.66.1/24,...
  awk -F' *= *' '/^\[Interface\]/{f=1} /^\[Peer\]/{f=0} f && /^Address/{
    n = split($2, parts, ",")
    print parts[1]
  }' "$WG_CONF" | sed -E 's|^([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+/[0-9]+.*|\1|' | tail -1
}

get_listen_port() {
  awk -F' *= *' '/^\[Interface\]/{f=1} /^\[Peer\]/{f=0} f && /^ListenPort/{print $2}' "$WG_CONF" | tail -1
}

get_used_client_ips() {
  # Print IPv4 addresses currently assigned to peers
  awk -F' *= *' '/^\[Peer\]/{f=1; next} /^\[Interface\]/{f=0} f && /^AllowedIPs/{
    n = split($2, parts, ",")
    print parts[1]
  }' "$WG_CONF" | sed 's|/32||' | sed 's|[[:space:]]||g'
}

get_next_client_ip() {
  local subnet="$1"
  local used
  used=$(get_used_client_ips)
  local i
  for i in $(seq 2 254); do
    local candidate="${subnet}.${i}"
    if ! echo "$used" | grep -qx "$candidate"; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

get_server_public_ip() {
  local ip=""
  ip=$(curl -s4 --max-time 5 https://ifconfig.me 2>/dev/null || true)
  if [ -z "$ip" ]; then
    ip=$(curl -s4 --max-time 5 https://icanhazip.com 2>/dev/null || true)
  fi
  if [ -z "$ip" ]; then
    ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  fi
  echo "$ip" | tr -d '[:space:]'
}

# ---- Actions ----

list_existing_configs() {
  echo
  echo "=== Existing WireGuard configs on ${VPS_NAME} ==="
  local found=0
  shopt -s nullglob
  for f in "$CONFIGS_DIR"/*.conf; do
    echo "  $(basename "$f")"
    found=1
  done
  shopt -u nullglob
  if [ "$found" -eq 0 ]; then
    echo "  (none yet)"
  fi
}

show_server_info() {
  ensure_wireguard || return
  echo
  echo "=== Server info: ${VPS_NAME} ==="
  echo "  Interface:       ${WG_IFACE}"
  echo "  Config file:     ${WG_CONF}"
  echo "  Server pubkey:   $(get_server_public_key)"
  echo "  Subnet (IPv4):   $(get_server_subnet).x"
  echo "  Listen port:     $(get_listen_port)"
  echo "  Public IP:       $(get_server_public_ip)"
  echo
  echo "  Used client IPs:"
  local used
  used=$(get_used_client_ips)
  if [ -z "$used" ]; then
    echo "    (none)"
  else
    echo "$used" | sed 's/^/    /'
  fi
}

add_client_config() {
  ensure_wireguard || return
  echo
  echo "=== Add a client config on ${VPS_NAME} ==="
  echo "Pick a username from the list:"

  PS3="Enter number (or 0 to cancel): "
  local username
  select username in "${USERNAMES[@]}"; do
    if [ -z "$username" ]; then
      if [ "${REPLY:-}" = "0" ] || [ "${REPLY:-}" = "q" ]; then
        echo "Cancelled."
        return
      fi
      echo "Invalid choice, try again."
      continue
    fi
    break
  done

  local out_file="${CONFIGS_DIR}/${username}-${VPS_NAME}.conf"

  if [ -f "$out_file" ]; then
    echo
    echo "Config already exists: ${out_file}"
    read -rp "Overwrite (will revoke old peer)? [y/N] " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
      echo "Cancelled."
      return
    fi
    local old_pubkey
    old_pubkey=$(awk -F' *= *' '/^\[Peer\]/{f=1; next} f && /^PublicKey/{print $2; exit}' "$out_file")
    if [ -n "$old_pubkey" ]; then
      remove_peer_from_server "$old_pubkey" || true
    fi
    rm -f "$out_file"
  fi

  # Generate fresh keypair
  local client_priv client_pub
  client_priv=$(wg genkey)
  client_pub=$(echo "$client_priv" | wg pubkey)

  # Read server values
  local subnet server_pubkey listen_port server_ip
  subnet=$(get_server_subnet)
  server_pubkey=$(get_server_public_key)
  listen_port=$(get_listen_port)
  server_ip=$(get_server_public_ip)

  if [ -z "$subnet" ] || [ -z "$server_pubkey" ] || [ -z "$listen_port" ] || [ -z "$server_ip" ]; then
    echo "ERROR: could not read server config. Run 'Show server info' to debug." >&2
    exit 1
  fi

  local client_ip
  if ! client_ip=$(get_next_client_ip "$subnet"); then
    echo "ERROR: no free IP in subnet ${subnet}.0/24" >&2
    exit 1
  fi

  # Append peer block to server config file (persistent across reboots)
  {
    echo ""
    echo "# ${username}-${VPS_NAME}"
    echo "[Peer]"
    echo "PublicKey = ${client_pub}"
    echo "AllowedIPs = ${client_ip}/32"
  } >> "$WG_CONF"

  # Apply live WITHOUT dropping existing clients
  wg set "$WG_IFACE" peer "$client_pub" allowed-ips "${client_ip}/32"

  # Generate client config file
  {
    echo "[Interface]"
    echo "PrivateKey = ${client_priv}"
    echo "Address = ${client_ip}/32"
    echo "DNS = 1.1.1.1, 1.0.0.1"
    echo ""
    echo "[Peer]"
    echo "PublicKey = ${server_pubkey}"
    echo "Endpoint = ${server_ip}:${listen_port}"
    echo "AllowedIPs = 0.0.0.0/0, ::/0"
    echo "PersistentKeepalive = 25"
  } > "$out_file"
  chmod 600 "$out_file"

  echo
  echo "Created: ${out_file}"
  echo "  Username:    ${username}"
  echo "  Client IP:   ${client_ip}"
  echo "  Endpoint:    ${server_ip}:${listen_port}"
  echo "  Server key:  ${server_pubkey}"
}

add_openvpn_client_config() {
  ensure_openvpn || return

  echo
  echo "=== Add an OpenVPN client config on ${VPS_NAME} ==="
  echo "Pick a username from the list:"

  PS3="Enter number (or 0 to cancel): "
  local username
  select username in "${USERNAMES[@]}"; do
    if [ -z "$username" ]; then
      if [ "${REPLY:-}" = "0" ] || [ "${REPLY:-}" = "q" ]; then
        echo "Cancelled."
        return
      fi
      echo "Invalid choice, try again."
      continue
    fi
    break
  done

  local out_file="${CONFIGS_DIR}/${username}-${VPS_NAME}.ovpn"
  if [ -e "$out_file" ]; then
    echo "ERROR: OpenVPN config already exists: ${out_file}" >&2
    echo "Revoke the existing OpenVPN client before creating another one." >&2
    return 1
  fi

  if ! bash "$OPENVPN_INSTALLER" client add "$username" --output "$out_file"; then
    echo "ERROR: Failed to create the OpenVPN client config for ${username}." >&2
    return 1
  fi
  if [ ! -f "$out_file" ]; then
    echo "ERROR: OpenVPN did not create the expected profile: ${out_file}" >&2
    return 1
  fi
  chmod 600 "$out_file"
  echo "Created: ${out_file}"
}

list_openvpn_clients() {
  if [ ! -f /etc/openvpn/server/server.conf ]; then
    echo "OpenVPN is not installed. Choose 'Add an OpenVPN client config' to install it."
    return
  fi
  bash "$OPENVPN_INSTALLER" client list
}

remove_peer_from_server() {
  local pubkey="$1"

  # Remove from live interface (no dropping other peers)
  wg set "$WG_IFACE" peer "$pubkey" remove 2>/dev/null || true

  # Remove the [Peer] block (and preceding # comment line) from config file
  python3 - "$WG_CONF" "$pubkey" <<'PY'
import sys
conf_path, pubkey = sys.argv[1], sys.argv[2]
with open(conf_path) as f:
    lines = f.readlines()
out = []
i = 0
while i < len(lines):
    line = lines[i]
    if line.strip() == '[Peer]':
        block = [line]
        j = i + 1
        while j < len(lines) and lines[j].strip() not in ('[Peer]', '[Interface]'):
            block.append(lines[j])
            j += 1
        block_text = ''.join(block)
        if pubkey in block_text:
            # Drop preceding comment line if present
            if out and out[-1].lstrip().startswith('#'):
                out.pop()
            i = j
            continue
        else:
            out.extend(block)
            i = j
            continue
    else:
        out.append(line)
        i += 1
with open(conf_path, 'w') as f:
    f.writelines(out)
PY
}

remove_client_config() {
  ensure_wireguard || return
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 required to safely edit the WireGuard server config." >&2
    echo "Install with: apt install -y python3" >&2
    return 1
  fi

  echo
  echo "=== Revoke a WireGuard client on ${VPS_NAME} ==="
  local files=()
  shopt -s nullglob
  for f in "$CONFIGS_DIR"/*.conf; do
    files+=("$(basename "$f")")
  done
  shopt -u nullglob

  if [ ${#files[@]} -eq 0 ]; then
    echo "  No configs to remove."
    return
  fi

  echo "Pick a config to remove:"
  PS3="Enter number (or 0 to cancel): "
  local choice
  select choice in "${files[@]}"; do
    if [ -z "$choice" ]; then
      if [ "${REPLY:-}" = "0" ] || [ "${REPLY:-}" = "q" ]; then
        echo "Cancelled."
        return
      fi
      echo "Invalid choice, try again."
      continue
    fi
    break
  done

  local target="${CONFIGS_DIR}/${choice}"
  local pubkey
  pubkey=$(awk -F' *= *' '/^\[Peer\]/{f=1; next} f && /^PublicKey/{print $2; exit}' "$target")

  if [ -n "$pubkey" ]; then
    remove_peer_from_server "$pubkey"
    echo "  Revoked peer (live + config)."
  else
    echo "  Warning: could not find pubkey in client config; will delete file only."
  fi
  rm -f "$target"
  echo "  Deleted: ${choice}"
}

remove_openvpn_client_config() {
  if [ ! -f /etc/openvpn/server/server.conf ]; then
    echo "OpenVPN is not installed."
    return
  fi

  echo
  echo "=== Revoke an OpenVPN client on ${VPS_NAME} ==="
  bash "$OPENVPN_INSTALLER" client list
  echo
  echo "Pick the username to revoke:"

  PS3="Enter number (or 0 to cancel): "
  local username
  select username in "${USERNAMES[@]}"; do
    if [ -z "$username" ]; then
      if [ "${REPLY:-}" = "0" ] || [ "${REPLY:-}" = "q" ]; then
        echo "Cancelled."
        return
      fi
      echo "Invalid choice, try again."
      continue
    fi
    break
  done

  read -rp "Revoke OpenVPN access for ${username}? [y/N] " confirm
  if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
    echo "Cancelled."
    return
  fi

  if bash "$OPENVPN_INSTALLER" client revoke "$username" --force; then
    rm -f -- "${CONFIGS_DIR}/${username}-${VPS_NAME}.ovpn"
    echo "Revoked OpenVPN client: ${username}"
  else
    echo "ERROR: Failed to revoke OpenVPN client ${username}." >&2
    return 1
  fi
}

package_configs() {
  echo
  echo "=== Package configs into an encrypted GPG archive ==="
  shopt -s nullglob
  local count=0
  for f in "$CONFIGS_DIR"/*.conf "$CONFIGS_DIR"/*.ovpn; do
    [ -f "$f" ] && count=$((count+1))
  done
  shopt -u nullglob

  if [ "$count" -eq 0 ]; then
    echo "  No configs to package."
    return
  fi
  echo "  Found ${count} config(s) in ${CONFIGS_DIR}/"

  if ! command -v gpg >/dev/null 2>&1; then
    echo "  'gpg' not installed. Install with: apt install -y gpg"
    return
  fi

  local gpgfile="${CONFIGS_DIR}.tar.gpg"
  local zippass zippass2 archive
  read -rsp "  Set archive password: " zippass
  echo
  read -rsp "  Confirm password: " zippass2
  echo
  if [ "$zippass" != "$zippass2" ]; then
    echo "  Passwords do not match. Cancelled."
    return
  fi
  if [ -z "$zippass" ]; then
    echo "  Empty password not allowed. Cancelled."
    return
  fi

  archive="$(mktemp)"
  tar -C "$(dirname "$CONFIGS_DIR")" -cf "$archive" "$(basename "$CONFIGS_DIR")"
  rm -f "$gpgfile"
  gpg --batch --yes --symmetric --cipher-algo AES256 \
    --pinentry-mode loopback --passphrase-fd 3 \
    --output "$gpgfile" "$archive" 3<<<"$zippass"
  rm -f "$archive"
  chmod 600 "$gpgfile"
  echo
  echo "  Created: ${gpgfile}"
  echo "  Share the archive via Signal/WhatsApp/etc."
  echo "  Share the PASSWORD via a DIFFERENT channel (phone call / SMS)."
}

# ---- Main menu ----

main() {
  while true; do
    echo
    echo "================================================"
    echo "  VPN client manager"
    echo "  VPS: ${VPS_NAME}    Interface: ${WG_IFACE}"
    echo "================================================"
    echo "  1) Add a WireGuard client config"
    echo "  2) List WireGuard configs"
    echo "  3) Revoke a WireGuard client"
    echo "  4) Package configs into an encrypted GPG archive"
    echo "  5) Show WireGuard server info"
    echo "  6) Add an OpenVPN client config"
    echo "  7) List OpenVPN clients"
    echo "  8) Revoke an OpenVPN client"
    echo "  9) Quit"
    echo "================================================"
    read -rp "Choice: " choice
    case "$choice" in
      1) add_client_config ;;
      2) list_existing_configs ;;
      3) remove_client_config ;;
      4) package_configs ;;
      5) show_server_info ;;
      6) add_openvpn_client_config ;;
      7) list_openvpn_clients ;;
      8) remove_openvpn_client_config ;;
      9) echo "Bye."; exit 0 ;;
      *) echo "Invalid choice." ;;
    esac
  done
}

main
