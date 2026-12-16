#!/usr/bin/env bash
#
# wg-client-manager.sh
# WireGuard and OpenVPN client config manager for a multi-VPS family setup.
#
# Usage:
#   1. Clone this repository on each VPS.
#   2. Copy wg-client-manager.conf.example to wg-client-manager.local.conf and
#      set this VPS's name. This local file is ignored by Git.
#   3. Run: sudo ./wg-client-manager.sh
#   4. Choose the protocol and create profiles from the preset list or, for
#      WireGuard, enter a client name.
#
# Output: profiles land in /root/wg-client-manager/configs-<vps_name>/
#
# Notes / limitations:
#   - WireGuard client addresses are allocated from the configured IPv4 subnet.
#   - WireGuard peers use unique PresharedKey values for newly generated profiles.
#   - OpenVPN server/certificate operations use the bundled OpenVPN installer.
#   - Missing protocol servers are installed only after confirmation.
#   - This script does NOT configure multiple VPS at once. Run it on each VPS.
#

set -euo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# ======================== CONFIGURATION ========================
# Values that differ per VPS live in wg-client-manager.local.conf.
VPS_NAME=""
CONFIGS_DIR_OVERRIDE=""
SELECTED_CLIENT_NAME=""

# Default preset list; override it in the local config as a comma-separated
# list. New WireGuard clients can also be named interactively.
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

MANAGER_CONFIG="${WG_CLIENT_MANAGER_CONFIG:-${SCRIPT_DIR}/wg-client-manager.local.conf}"
if [ -L "$MANAGER_CONFIG" ]; then
  echo "ERROR: refusing to read symlinked manager config: ${MANAGER_CONFIG}" >&2
  exit 1
fi

if [ -f "$MANAGER_CONFIG" ]; then
  declare -A CONFIG_KEYS=()
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*$ || "$line" =~ ^[[:space:]]*# ]] && continue
    if [[ "$line" != *=* ]]; then
      echo "ERROR: invalid line in ${MANAGER_CONFIG}; expected KEY=VALUE." >&2
      exit 1
    fi
    key="${line%%=*}"
    value="${line#*=}"
    if [[ -n "${CONFIG_KEYS[$key]+x}" ]]; then
      echo "ERROR: duplicate ${key} setting in ${MANAGER_CONFIG}." >&2
      exit 1
    fi
    CONFIG_KEYS["$key"]=1
    case "$key" in
      VPS_NAME)
        VPS_NAME="$value"
        ;;
      USERNAMES)
        if [[ ! "$value" =~ ^[A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*$ ]]; then
          echo "ERROR: USERNAMES in ${MANAGER_CONFIG} must be comma-separated names using letters, numbers, dash, or underscore." >&2
          exit 1
        fi
        IFS=',' read -r -a USERNAMES <<< "$value"
        ;;
      CONFIGS_DIR)
        CONFIGS_DIR_OVERRIDE="$value"
        ;;
      *)
        echo "ERROR: unsupported setting '${key}' in ${MANAGER_CONFIG}." >&2
        exit 1
        ;;
    esac
  done < "$MANAGER_CONFIG"
fi

if [ -z "$VPS_NAME" ]; then
  echo "ERROR: set VPS_NAME in ${MANAGER_CONFIG}." >&2
  echo "Copy ${SCRIPT_DIR}/wg-client-manager.conf.example to that path and edit it." >&2
  exit 1
fi

# ---- Derived / overridable ----
WG_IFACE="${WG_IFACE:-wg0}"
WG_CONF="/etc/wireguard/${WG_IFACE}.conf"
CONFIGS_DIR="${CONFIGS_DIR_OVERRIDE:-/root/wg-client-manager/configs-${VPS_NAME}}"
if [[ "$CONFIGS_DIR" != /root/wg-client-manager/configs-* ||
      "$CONFIGS_DIR" == *"/../"* || "$CONFIGS_DIR" == *"/.." ||
      "$CONFIGS_DIR" == *
OPENVPN_INSTALLER="${SCRIPT_DIR}/openvpn-install.sh"
LOCK_FILE="/run/wireguard-${WG_IFACE}.lock"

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
  echo "ERROR: USERNAMES list is empty. Add at least one preset to ${MANAGER_CONFIG}." >&2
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

require_command() {
  local command_name="$1"
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${command_name}" >&2
    return 1
  fi
}

valid_endpoint_host() {
  [[ ${1:-} =~ ^[A-Za-z0-9_.:-]+$ ]]
}

acquire_lock() {
  require_command flock || return 1
  exec 200>"$LOCK_FILE"
  flock -x 200
}

refuse_symlink() {
  local path="$1"
  if [ -L "$path" ]; then
    echo "ERROR: refusing to use symlinked path: ${path}" >&2
    return 1
  fi
}

atomic_install_file() {
  local temp_file="$1" final_file="$2"
  refuse_symlink "$final_file" || return 1
  chmod 600 "$temp_file"
  mv -f -- "$temp_file" "$final_file"
}

get_client_public_key_from_config() {
  local config_file="$1"
  local private_key
  private_key=$(awk -F' *= *' '
    /^\[Interface\]/{interface=1; peer=0; next}
    /^\[Peer\]/{peer=1; interface=0; next}
    interface && /^PrivateKey/{print $2; exit}
  ' "$config_file")
  if [ -z "$private_key" ]; then
    return 1
  fi
  printf '%s\n' "$private_key" | wg pubkey
}

peer_exists_live() {
  local pubkey="$1"
  wg show "$WG_IFACE" peers 2>/dev/null | grep -qxF "$pubkey"
}

peer_exists_in_config() {
  local pubkey="$1"
  awk -F' *= *' -v key="$pubkey" '/^\[Peer\]/{in_peer=1; next} /^\[Interface\]/{in_peer=0} in_peer && /^PublicKey/ && $2 == key { found=1 } END { exit !found }' "$WG_CONF"
}

ensure_wireguard() {
  local installer
  if ! command -v wg >/dev/null 2>&1 || [ ! -f "$WG_CONF" ]; then
    echo "WireGuard is not installed or configured for ${WG_IFACE}."
    read -rp "Run this repository's WireGuard installer now? [y/N] " install_confirm
    if [[ ! "$install_confirm" =~ ^[Yy]$ ]]; then
      echo "Cancelled."
      return 1
    fi

    installer="${SCRIPT_DIR}/wireguard-install.sh"
    if [ ! -f "$installer" ]; then
      echo "ERROR: WireGuard installer is missing locally: ${installer}" >&2
      echo "Install from a complete, reviewed repository checkout that includes wireguard-install.sh and wireguard-firewall.sh." >&2
      return 1
    fi
    if [ ! -f "${SCRIPT_DIR}/wireguard-firewall.sh" ]; then
      echo "ERROR: WireGuard firewall helper is missing locally: ${SCRIPT_DIR}/wireguard-firewall.sh" >&2
      return 1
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

get_server_ipv6_prefix() {
  local address
  address=$(awk -F' *= *' '/^\[Interface\]/{f=1} /^\[Peer\]/{f=0} f && /^Address/{
    n = split($2, parts, ",")
    for (i = 1; i <= n; i++) {
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", parts[i])
      if (parts[i] ~ /:/) print parts[i]
    }
  }' "$WG_CONF" | tail -1)
  [ -n "$address" ] || return 1
  address="${address%%/*}"
  if [[ "$address" == *::* ]]; then
    printf '%s\n' "${address%%::*}"
  else
    awk -F: '{print $1":"$2":"$3":"$4}' <<<"$address"
  fi
}

get_listen_port() {
  awk -F' *= *' '/^\[Interface\]/{f=1} /^\[Peer\]/{f=0} f && /^ListenPort/{print $2}' "$WG_CONF" | tail -1
}

get_used_client_ips() {
  # Print IPv4 addresses currently assigned to peers
  {
  awk -F' *= *' '/^\[Peer\]/{f=1; next} /^\[Interface\]/{f=0} f && /^AllowedIPs/{
    n = split($2, parts, ",")
    print parts[1]
  }' "$WG_CONF" | sed 's|/32||' | sed 's|[[:space:]]||g'
  wg show "$WG_IFACE" allowed-ips 2>/dev/null | awk '{for (i=2; i<=NF; i++) if ($i ~ /^[0-9.]+\/32$/) { sub(/\/32$/, "", $i); print $i }}'
  } | sort -u
}

get_used_client_ipv6_suffixes() {
  {
  awk -F' *= *' '/^\[Peer\]/{f=1; next} /^\[Interface\]/{f=0} f && /^AllowedIPs/{
    n = split($2, parts, ",")
    for (i=1; i<=n; i++) {
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", parts[i])
      if (parts[i] ~ /:/) print parts[i]
    }
  }' "$WG_CONF"
  wg show "$WG_IFACE" allowed-ips 2>/dev/null | awk '{for (i=2; i<=NF; i++) if ($i ~ /:/) print $i}'
  } | sed -E 's|/128$||' | awk -F: '{print $NF}' | sort -u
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

get_next_client_ipv6() {
  local prefix="$1"
  local used
  used=$(get_used_client_ipv6_suffixes)
  local i
  for i in $(seq 2 254); do
    if ! echo "$used" | grep -qx "$i"; then
      echo "${prefix}::${i}"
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
  ip=$(echo "$ip" | tr -d '[:space:]')
  if ! valid_endpoint_host "$ip"; then
    return 1
  fi
  echo "$ip"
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

add_peer_to_server_config() {
  local username="$1" pubkey="$2" psk="$3" allowed_ips="$4"
  require_command python3 || return 1
  python3 - "$WG_CONF" "$username" "$pubkey" "$psk" "$allowed_ips" <<'PY'
import os
import stat
import sys
import tempfile

conf_path, username, pubkey, psk, allowed_ips = sys.argv[1:6]
new_allowed = {part.strip() for part in allowed_ips.split(",") if part.strip()}
with open(conf_path, encoding="utf-8") as f:
    lines = f.readlines()

in_peer = False
current_pub = None
current_allowed = set()
for line in lines + ["[Interface]\n"]:
    stripped = line.strip()
    if stripped == "[Peer]" or stripped == "[Interface]":
        if current_pub == pubkey:
            print("duplicate public key", file=sys.stderr)
            sys.exit(2)
        if current_allowed & new_allowed:
            print("duplicate allowed IP assignment", file=sys.stderr)
            sys.exit(3)
        in_peer = stripped == "[Peer]"
        current_pub = None
        current_allowed = set()
        continue
    if not in_peer or "=" not in line:
        continue
    key, value = [part.strip() for part in line.split("=", 1)]
    if key == "PublicKey":
        current_pub = value
    elif key == "AllowedIPs":
        current_allowed.update(part.strip() for part in value.split(",") if part.strip())

if lines and lines[-1].strip():
    lines.append("\n")
lines.extend([
    f"# WG-CLIENT {username}\n",
    "[Peer]\n",
    f"PublicKey = {pubkey}\n",
    f"PresharedKey = {psk}\n",
    f"AllowedIPs = {allowed_ips}\n",
])

directory = os.path.dirname(conf_path)
fd, temp_path = tempfile.mkstemp(prefix=".wg-conf.", dir=directory)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(lines)
    os.chmod(temp_path, stat.S_IRUSR | stat.S_IWUSR)
    os.replace(temp_path, conf_path)
finally:
    if os.path.exists(temp_path):
        os.unlink(temp_path)
PY
}

remove_peer_from_server() {
  local pubkey="$1"
  require_command python3 || return 1

  python3 - "$WG_CONF" "$pubkey" <<'PY'
import os
import stat
import sys
import tempfile

conf_path, pubkey = sys.argv[1], sys.argv[2]
with open(conf_path, encoding="utf-8") as f:
    lines = f.readlines()

out = []
i = 0
removed = False
while i < len(lines):
    if lines[i].strip() == "[Peer]":
        block = [lines[i]]
        j = i + 1
        while j < len(lines) and lines[j].strip() not in ("[Peer]", "[Interface]"):
            block.append(lines[j])
            j += 1
        block_pub = None
        for line in block:
            if "=" not in line:
                continue
            key, value = [part.strip() for part in line.split("=", 1)]
            if key == "PublicKey":
                block_pub = value
                break
        if block_pub == pubkey:
            while out and (
                out[-1].startswith("# WG-CLIENT ")
                or out[-1].startswith("### Client ")
            ):
                out.pop()
            removed = True
            i = j
            continue
        out.extend(block)
        i = j
        continue
    out.append(lines[i])
    i += 1

if not removed:
    print("public key not found in persistent config", file=sys.stderr)
    sys.exit(2)

directory = os.path.dirname(conf_path)
fd, temp_path = tempfile.mkstemp(prefix=".wg-conf.", dir=directory)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(out)
    os.chmod(temp_path, stat.S_IRUSR | stat.S_IWUSR)
    os.replace(temp_path, conf_path)
finally:
    if os.path.exists(temp_path):
        os.unlink(temp_path)
PY

  if ! wg set "$WG_IFACE" peer "$pubkey" remove; then
    wg syncconf "$WG_IFACE" <(wg-quick strip "$WG_IFACE") || true
  fi
  wg syncconf "$WG_IFACE" <(wg-quick strip "$WG_IFACE")
  if peer_exists_live "$pubkey"; then
    echo "ERROR: peer still exists in live WireGuard interface after removal." >&2
    return 1
  fi
  if peer_exists_in_config "$pubkey"; then
    echo "ERROR: peer still exists in persistent WireGuard config after removal." >&2
    return 1
  fi
}

select_wireguard_client_name() {
  local mode username
  while true; do
    echo
    echo "How would you like to name this WireGuard client?"
    echo "  1) Choose a preset username"
    echo "  2) Enter a client name"
    echo "  0) Cancel"
    if ! read -rp "Choice: " mode; then
      return 1
    fi
    case "$mode" in
      1)
        echo "Pick a username from the preset list:"
        PS3="Enter number (or 0 to cancel): "
        select username in "${USERNAMES[@]}"; do
          if [ -z "$username" ]; then
            if [ "${REPLY:-}" = "0" ] || [ "${REPLY:-}" = "q" ]; then
              echo "Cancelled."
              return 1
            fi
            echo "Invalid choice, try again."
            continue
          fi
          SELECTED_CLIENT_NAME="$username"
          return 0
        done
        ;;
      2)
        while true; do
          if ! read -rp "Client name (1-32 letters, numbers, dash, or underscore; 0 to cancel): " username; then
            return 1
          fi
          if [ "$username" = "0" ]; then
            echo "Cancelled."
            return 1
          fi
          if [[ "$username" =~ ^[A-Za-z0-9_-]{1,32}$ ]]; then
            SELECTED_CLIENT_NAME="$username"
            return 0
          fi
          echo "ERROR: enter 1-32 letters, numbers, dash, or underscore."
        done
        ;;
      0|q|Q)
        echo "Cancelled."
        return 1
        ;;
      *)
        echo "Invalid choice."
        ;;
    esac
  done
}

add_client_config() {
  ensure_wireguard || return
  echo
  echo "=== Add a client config on ${VPS_NAME} ==="

  select_wireguard_client_name || return
  local username="$SELECTED_CLIENT_NAME"

  local out_file="${CONFIGS_DIR}/${username}-${VPS_NAME}.conf"
  acquire_lock || return 1
  refuse_symlink "$out_file" || return 1

  if [ ! -f "$out_file" ] && grep -Fqx -- "# WG-CLIENT ${username}-${VPS_NAME}" "$WG_CONF"; then
    echo "ERROR: a WireGuard peer named ${username}-${VPS_NAME} already exists in ${WG_CONF}." >&2
    echo "Audit the existing peer or choose a different client name." >&2
    return 1
  fi

  if [ -f "$out_file" ]; then
    echo
    echo "Config already exists: ${out_file}"
    read -rp "Overwrite (will revoke old peer)? [y/N] " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
      echo "Cancelled."
      return
    fi
    local old_pubkey
    if ! old_pubkey=$(get_client_public_key_from_config "$out_file"); then
      echo "ERROR: could not derive the old client public key; refusing to overwrite unsafely." >&2
      return 1
    fi
    if [ -n "$old_pubkey" ]; then
      remove_peer_from_server "$old_pubkey" || return 1
    fi
    rm -f "$out_file"
  fi

  # Generate fresh keypair
  local client_priv client_pub client_psk
  client_priv=$(wg genkey)
  client_pub=$(echo "$client_priv" | wg pubkey)
  client_psk=$(wg genpsk)

  # Read server values
  local subnet ipv6_prefix server_pubkey listen_port server_ip
  subnet=$(get_server_subnet)
  ipv6_prefix=$(get_server_ipv6_prefix || true)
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

  local client_ipv6="" client_address="${client_ip}/32" server_allowed="${client_ip}/32" client_allowed="0.0.0.0/0"
  if [ -n "$ipv6_prefix" ]; then
    if ! client_ipv6=$(get_next_client_ipv6 "$ipv6_prefix"); then
      echo "ERROR: no free IPv6 address in WireGuard IPv6 subnet" >&2
      return 1
    fi
    client_address="${client_address},${client_ipv6}/128"
    server_allowed="${server_allowed},${client_ipv6}/128"
    client_allowed="0.0.0.0/0, ::/0"
  fi

  add_peer_to_server_config "${username}-${VPS_NAME}" "$client_pub" "$client_psk" "$server_allowed" || return 1
  if ! wg-quick strip "$WG_IFACE" >/dev/null; then
    remove_peer_from_server "$client_pub" >/dev/null 2>&1 || true
    echo "ERROR: updated WireGuard config did not validate; rolled back new peer." >&2
    return 1
  fi

  # Apply live WITHOUT dropping existing clients
  wg set "$WG_IFACE" peer "$client_pub" preshared-key <(printf '%s\n' "$client_psk") allowed-ips "$server_allowed"

  # Generate client config file
  local temp_out
  temp_out=$(mktemp "${CONFIGS_DIR}/.client.XXXXXX")
  {
    echo "[Interface]"
    echo "PrivateKey = ${client_priv}"
    echo "Address = ${client_address}"
    echo "DNS = 1.1.1.1, 1.0.0.1"
    if [ -z "$ipv6_prefix" ]; then
      echo "# IPv4-only profile: disable native IPv6 on the client or use a dual-stack VPN profile to avoid IPv6 bypass while connected."
    fi
    echo ""
    echo "[Peer]"
    echo "PublicKey = ${server_pubkey}"
    echo "PresharedKey = ${client_psk}"
    echo "Endpoint = ${server_ip}:${listen_port}"
    echo "AllowedIPs = ${client_allowed}"
    echo "PersistentKeepalive = 25"
  } > "$temp_out"
  if ! atomic_install_file "$temp_out" "$out_file"; then
    rm -f -- "$temp_out"
    remove_peer_from_server "$client_pub" >/dev/null 2>&1 || true
    echo "ERROR: failed to write client config; rolled back new peer." >&2
    return 1
  fi

  echo
  echo "Created: ${out_file}"
  echo "  Username:    ${username}"
  echo "  Client IP:   ${client_address}"
  echo "  Endpoint:    ${server_ip}:${listen_port}"
  echo "  Server key:  ${server_pubkey}"
  if [ -z "$ipv6_prefix" ]; then
    echo "  IPv6 note:   This profile routes IPv4 only; disable native IPv6 on the client if privacy requires it."
  fi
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
  refuse_symlink "$out_file" || return 1
  if [ -e "$out_file" ]; then
    echo "ERROR: OpenVPN config already exists: ${out_file}" >&2
    echo "Revoke the existing OpenVPN client before creating another one." >&2
    return 1
  fi

  local temp_out
  temp_out=$(mktemp "${CONFIGS_DIR}/.openvpn.XXXXXX")
  if ! bash "$OPENVPN_INSTALLER" client add "$username" --output "$temp_out"; then
    rm -f -- "$temp_out"
    echo "ERROR: Failed to create the OpenVPN client config for ${username}." >&2
    return 1
  fi
  if [ ! -f "$temp_out" ]; then
    rm -f -- "$temp_out"
    echo "ERROR: OpenVPN did not create the expected profile: ${out_file}" >&2
    return 1
  fi
  atomic_install_file "$temp_out" "$out_file" || return 1
  echo "Created: ${out_file}"
}

list_openvpn_clients() {
  if [ ! -f /etc/openvpn/server/server.conf ]; then
    echo "OpenVPN is not installed. Choose 'Add an OpenVPN client config' to install it."
    return
  fi
  bash "$OPENVPN_INSTALLER" client list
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
  acquire_lock || return 1
  refuse_symlink "$target" || return 1
  local pubkey
  if ! pubkey=$(get_client_public_key_from_config "$target"); then
    echo "ERROR: could not derive client public key from ${choice}; refusing unsafe deletion." >&2
    return 1
  fi

  if [ -n "$pubkey" ]; then
    remove_peer_from_server "$pubkey" || return 1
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

audit_wireguard_peers() {
  ensure_wireguard || return
  echo
  echo "=== WireGuard peer audit on ${VPS_NAME} ==="
  echo "This is read-only. Unknown peers are never removed automatically."

  declare -A managed_keys=()
  declare -A config_keys=()
  declare -A live_keys=()
  local f name key

  shopt -s nullglob
  for f in "$CONFIGS_DIR"/*.conf; do
    name="$(basename "$f")"
    if key=$(get_client_public_key_from_config "$f" 2>/dev/null); then
      managed_keys["$key"]="$name"
    else
      echo "  WARNING: cannot derive client public key from managed config ${name}"
    fi
  done
  shopt -u nullglob

  while IFS= read -r key; do
    [ -n "$key" ] && config_keys["$key"]=1
  done < <(awk -F' *= *' '/^\[Peer\]/{f=1; next} /^\[Interface\]/{f=0} f && /^PublicKey/{print $2}' "$WG_CONF")

  while IFS= read -r key; do
    [ -n "$key" ] && live_keys["$key"]=1
  done < <(wg show "$WG_IFACE" peers 2>/dev/null || true)

  echo
  echo "Managed configs:"
  if [ ${#managed_keys[@]} -eq 0 ]; then
    echo "  (none)"
  else
    for key in "${!managed_keys[@]}"; do
      echo "  ${managed_keys[$key]} -> ${key}"
    done
  fi

  echo
  echo "Persistent peers not matched to a managed config:"
  local found=0
  for key in "${!config_keys[@]}"; do
    if [ -z "${managed_keys[$key]+x}" ]; then
      echo "  ${key}"
      found=1
    fi
  done
  [ "$found" -eq 1 ] || echo "  (none)"

  echo
  echo "Live peers not matched to persistent config:"
  found=0
  for key in "${!live_keys[@]}"; do
    if [ -z "${config_keys[$key]+x}" ]; then
      echo "  ${key}"
      found=1
    fi
  done
  [ "$found" -eq 1 ] || echo "  (none)"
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
  local zippass zippass2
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
  if [ "${#zippass}" -lt 12 ]; then
    echo "  Password must be at least 12 characters. Cancelled."
    return
  fi

  local temp_gpg
  temp_gpg="$(mktemp "${CONFIGS_DIR}.tar.gpg.XXXXXX")"
  if ! tar -C "$(dirname "$CONFIGS_DIR")" -cf - "$(basename "$CONFIGS_DIR")" | gpg --batch --yes --symmetric --cipher-algo AES256 \
    --pinentry-mode loopback --passphrase-fd 3 \
    --output "$temp_gpg" 3<<<"$zippass"; then
    rm -f -- "$temp_gpg"
    echo "  ERROR: failed to create encrypted archive." >&2
    return 1
  fi
  chmod 600 "$temp_gpg"
  mv -f -- "$temp_gpg" "$gpgfile"
  echo
  echo "  Created: ${gpgfile}"
  echo "  Administrative archive only: do not share this bulk file with customers."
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
    echo "  9) Audit WireGuard peers"
    echo "  10) Quit"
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
      9) audit_wireguard_peers ;;
      10) echo "Bye."; exit 0 ;;
      *) echo "Invalid choice." ;;
    esac
  done
}

main
\n'* ]]; then
  echo "ERROR: CONFIGS_DIR must be a direct configs-* directory under /root/wg-client-manager." >&2
  exit 1
fi
OPENVPN_INSTALLER="${SCRIPT_DIR}/openvpn-install.sh"
LOCK_FILE="/run/wireguard-${WG_IFACE}.lock"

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
  echo "ERROR: USERNAMES list is empty. Add at least one preset to ${MANAGER_CONFIG}." >&2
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

require_command() {
  local command_name="$1"
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${command_name}" >&2
    return 1
  fi
}

valid_endpoint_host() {
  [[ ${1:-} =~ ^[A-Za-z0-9_.:-]+$ ]]
}

acquire_lock() {
  require_command flock || return 1
  exec 200>"$LOCK_FILE"
  flock -x 200
}

refuse_symlink() {
  local path="$1"
  if [ -L "$path" ]; then
    echo "ERROR: refusing to use symlinked path: ${path}" >&2
    return 1
  fi
}

atomic_install_file() {
  local temp_file="$1" final_file="$2"
  refuse_symlink "$final_file" || return 1
  chmod 600 "$temp_file"
  mv -f -- "$temp_file" "$final_file"
}

get_client_public_key_from_config() {
  local config_file="$1"
  local private_key
  private_key=$(awk -F' *= *' '
    /^\[Interface\]/{interface=1; peer=0; next}
    /^\[Peer\]/{peer=1; interface=0; next}
    interface && /^PrivateKey/{print $2; exit}
  ' "$config_file")
  if [ -z "$private_key" ]; then
    return 1
  fi
  printf '%s\n' "$private_key" | wg pubkey
}

peer_exists_live() {
  local pubkey="$1"
  wg show "$WG_IFACE" peers 2>/dev/null | grep -qxF "$pubkey"
}

peer_exists_in_config() {
  local pubkey="$1"
  awk -F' *= *' -v key="$pubkey" '/^\[Peer\]/{in_peer=1; next} /^\[Interface\]/{in_peer=0} in_peer && /^PublicKey/ && $2 == key { found=1 } END { exit !found }' "$WG_CONF"
}

ensure_wireguard() {
  local installer
  if ! command -v wg >/dev/null 2>&1 || [ ! -f "$WG_CONF" ]; then
    echo "WireGuard is not installed or configured for ${WG_IFACE}."
    read -rp "Run this repository's WireGuard installer now? [y/N] " install_confirm
    if [[ ! "$install_confirm" =~ ^[Yy]$ ]]; then
      echo "Cancelled."
      return 1
    fi

    installer="${SCRIPT_DIR}/wireguard-install.sh"
    if [ ! -f "$installer" ]; then
      echo "ERROR: WireGuard installer is missing locally: ${installer}" >&2
      echo "Install from a complete, reviewed repository checkout that includes wireguard-install.sh and wireguard-firewall.sh." >&2
      return 1
    fi
    if [ ! -f "${SCRIPT_DIR}/wireguard-firewall.sh" ]; then
      echo "ERROR: WireGuard firewall helper is missing locally: ${SCRIPT_DIR}/wireguard-firewall.sh" >&2
      return 1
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

get_server_ipv6_prefix() {
  local address
  address=$(awk -F' *= *' '/^\[Interface\]/{f=1} /^\[Peer\]/{f=0} f && /^Address/{
    n = split($2, parts, ",")
    for (i = 1; i <= n; i++) {
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", parts[i])
      if (parts[i] ~ /:/) print parts[i]
    }
  }' "$WG_CONF" | tail -1)
  [ -n "$address" ] || return 1
  address="${address%%/*}"
  if [[ "$address" == *::* ]]; then
    printf '%s\n' "${address%%::*}"
  else
    awk -F: '{print $1":"$2":"$3":"$4}' <<<"$address"
  fi
}

get_listen_port() {
  awk -F' *= *' '/^\[Interface\]/{f=1} /^\[Peer\]/{f=0} f && /^ListenPort/{print $2}' "$WG_CONF" | tail -1
}

get_used_client_ips() {
  # Print IPv4 addresses currently assigned to peers
  {
  awk -F' *= *' '/^\[Peer\]/{f=1; next} /^\[Interface\]/{f=0} f && /^AllowedIPs/{
    n = split($2, parts, ",")
    print parts[1]
  }' "$WG_CONF" | sed 's|/32||' | sed 's|[[:space:]]||g'
  wg show "$WG_IFACE" allowed-ips 2>/dev/null | awk '{for (i=2; i<=NF; i++) if ($i ~ /^[0-9.]+\/32$/) { sub(/\/32$/, "", $i); print $i }}'
  } | sort -u
}

get_used_client_ipv6_suffixes() {
  {
  awk -F' *= *' '/^\[Peer\]/{f=1; next} /^\[Interface\]/{f=0} f && /^AllowedIPs/{
    n = split($2, parts, ",")
    for (i=1; i<=n; i++) {
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", parts[i])
      if (parts[i] ~ /:/) print parts[i]
    }
  }' "$WG_CONF"
  wg show "$WG_IFACE" allowed-ips 2>/dev/null | awk '{for (i=2; i<=NF; i++) if ($i ~ /:/) print $i}'
  } | sed -E 's|/128$||' | awk -F: '{print $NF}' | sort -u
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

get_next_client_ipv6() {
  local prefix="$1"
  local used
  used=$(get_used_client_ipv6_suffixes)
  local i
  for i in $(seq 2 254); do
    if ! echo "$used" | grep -qx "$i"; then
      echo "${prefix}::${i}"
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
  ip=$(echo "$ip" | tr -d '[:space:]')
  if ! valid_endpoint_host "$ip"; then
    return 1
  fi
  echo "$ip"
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

add_peer_to_server_config() {
  local username="$1" pubkey="$2" psk="$3" allowed_ips="$4"
  require_command python3 || return 1
  python3 - "$WG_CONF" "$username" "$pubkey" "$psk" "$allowed_ips" <<'PY'
import os
import stat
import sys
import tempfile

conf_path, username, pubkey, psk, allowed_ips = sys.argv[1:6]
new_allowed = {part.strip() for part in allowed_ips.split(",") if part.strip()}
with open(conf_path, encoding="utf-8") as f:
    lines = f.readlines()

in_peer = False
current_pub = None
current_allowed = set()
for line in lines + ["[Interface]\n"]:
    stripped = line.strip()
    if stripped == "[Peer]" or stripped == "[Interface]":
        if current_pub == pubkey:
            print("duplicate public key", file=sys.stderr)
            sys.exit(2)
        if current_allowed & new_allowed:
            print("duplicate allowed IP assignment", file=sys.stderr)
            sys.exit(3)
        in_peer = stripped == "[Peer]"
        current_pub = None
        current_allowed = set()
        continue
    if not in_peer or "=" not in line:
        continue
    key, value = [part.strip() for part in line.split("=", 1)]
    if key == "PublicKey":
        current_pub = value
    elif key == "AllowedIPs":
        current_allowed.update(part.strip() for part in value.split(",") if part.strip())

if lines and lines[-1].strip():
    lines.append("\n")
lines.extend([
    f"# WG-CLIENT {username}\n",
    "[Peer]\n",
    f"PublicKey = {pubkey}\n",
    f"PresharedKey = {psk}\n",
    f"AllowedIPs = {allowed_ips}\n",
])

directory = os.path.dirname(conf_path)
fd, temp_path = tempfile.mkstemp(prefix=".wg-conf.", dir=directory)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(lines)
    os.chmod(temp_path, stat.S_IRUSR | stat.S_IWUSR)
    os.replace(temp_path, conf_path)
finally:
    if os.path.exists(temp_path):
        os.unlink(temp_path)
PY
}

remove_peer_from_server() {
  local pubkey="$1"
  require_command python3 || return 1

  python3 - "$WG_CONF" "$pubkey" <<'PY'
import os
import stat
import sys
import tempfile

conf_path, pubkey = sys.argv[1], sys.argv[2]
with open(conf_path, encoding="utf-8") as f:
    lines = f.readlines()

out = []
i = 0
removed = False
while i < len(lines):
    if lines[i].strip() == "[Peer]":
        block = [lines[i]]
        j = i + 1
        while j < len(lines) and lines[j].strip() not in ("[Peer]", "[Interface]"):
            block.append(lines[j])
            j += 1
        block_pub = None
        for line in block:
            if "=" not in line:
                continue
            key, value = [part.strip() for part in line.split("=", 1)]
            if key == "PublicKey":
                block_pub = value
                break
        if block_pub == pubkey:
            while out and (
                out[-1].startswith("# WG-CLIENT ")
                or out[-1].startswith("### Client ")
            ):
                out.pop()
            removed = True
            i = j
            continue
        out.extend(block)
        i = j
        continue
    out.append(lines[i])
    i += 1

if not removed:
    print("public key not found in persistent config", file=sys.stderr)
    sys.exit(2)

directory = os.path.dirname(conf_path)
fd, temp_path = tempfile.mkstemp(prefix=".wg-conf.", dir=directory)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(out)
    os.chmod(temp_path, stat.S_IRUSR | stat.S_IWUSR)
    os.replace(temp_path, conf_path)
finally:
    if os.path.exists(temp_path):
        os.unlink(temp_path)
PY

  if ! wg set "$WG_IFACE" peer "$pubkey" remove; then
    wg syncconf "$WG_IFACE" <(wg-quick strip "$WG_IFACE") || true
  fi
  wg syncconf "$WG_IFACE" <(wg-quick strip "$WG_IFACE")
  if peer_exists_live "$pubkey"; then
    echo "ERROR: peer still exists in live WireGuard interface after removal." >&2
    return 1
  fi
  if peer_exists_in_config "$pubkey"; then
    echo "ERROR: peer still exists in persistent WireGuard config after removal." >&2
    return 1
  fi
}

select_wireguard_client_name() {
  local mode username
  while true; do
    echo
    echo "How would you like to name this WireGuard client?"
    echo "  1) Choose a preset username"
    echo "  2) Enter a client name"
    echo "  0) Cancel"
    if ! read -rp "Choice: " mode; then
      return 1
    fi
    case "$mode" in
      1)
        echo "Pick a username from the preset list:"
        PS3="Enter number (or 0 to cancel): "
        select username in "${USERNAMES[@]}"; do
          if [ -z "$username" ]; then
            if [ "${REPLY:-}" = "0" ] || [ "${REPLY:-}" = "q" ]; then
              echo "Cancelled."
              return 1
            fi
            echo "Invalid choice, try again."
            continue
          fi
          SELECTED_CLIENT_NAME="$username"
          return 0
        done
        ;;
      2)
        while true; do
          if ! read -rp "Client name (1-32 letters, numbers, dash, or underscore; 0 to cancel): " username; then
            return 1
          fi
          if [ "$username" = "0" ]; then
            echo "Cancelled."
            return 1
          fi
          if [[ "$username" =~ ^[A-Za-z0-9_-]{1,32}$ ]]; then
            SELECTED_CLIENT_NAME="$username"
            return 0
          fi
          echo "ERROR: enter 1-32 letters, numbers, dash, or underscore."
        done
        ;;
      0|q|Q)
        echo "Cancelled."
        return 1
        ;;
      *)
        echo "Invalid choice."
        ;;
    esac
  done
}

add_client_config() {
  ensure_wireguard || return
  echo
  echo "=== Add a client config on ${VPS_NAME} ==="

  select_wireguard_client_name || return
  local username="$SELECTED_CLIENT_NAME"

  local out_file="${CONFIGS_DIR}/${username}-${VPS_NAME}.conf"
  acquire_lock || return 1
  refuse_symlink "$out_file" || return 1

  if [ ! -f "$out_file" ] && grep -Fqx -- "# WG-CLIENT ${username}-${VPS_NAME}" "$WG_CONF"; then
    echo "ERROR: a WireGuard peer named ${username}-${VPS_NAME} already exists in ${WG_CONF}." >&2
    echo "Audit the existing peer or choose a different client name." >&2
    return 1
  fi

  if [ -f "$out_file" ]; then
    echo
    echo "Config already exists: ${out_file}"
    read -rp "Overwrite (will revoke old peer)? [y/N] " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
      echo "Cancelled."
      return
    fi
    local old_pubkey
    if ! old_pubkey=$(get_client_public_key_from_config "$out_file"); then
      echo "ERROR: could not derive the old client public key; refusing to overwrite unsafely." >&2
      return 1
    fi
    if [ -n "$old_pubkey" ]; then
      remove_peer_from_server "$old_pubkey" || return 1
    fi
    rm -f "$out_file"
  fi

  # Generate fresh keypair
  local client_priv client_pub client_psk
  client_priv=$(wg genkey)
  client_pub=$(echo "$client_priv" | wg pubkey)
  client_psk=$(wg genpsk)

  # Read server values
  local subnet ipv6_prefix server_pubkey listen_port server_ip
  subnet=$(get_server_subnet)
  ipv6_prefix=$(get_server_ipv6_prefix || true)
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

  local client_ipv6="" client_address="${client_ip}/32" server_allowed="${client_ip}/32" client_allowed="0.0.0.0/0"
  if [ -n "$ipv6_prefix" ]; then
    if ! client_ipv6=$(get_next_client_ipv6 "$ipv6_prefix"); then
      echo "ERROR: no free IPv6 address in WireGuard IPv6 subnet" >&2
      return 1
    fi
    client_address="${client_address},${client_ipv6}/128"
    server_allowed="${server_allowed},${client_ipv6}/128"
    client_allowed="0.0.0.0/0, ::/0"
  fi

  add_peer_to_server_config "${username}-${VPS_NAME}" "$client_pub" "$client_psk" "$server_allowed" || return 1
  if ! wg-quick strip "$WG_IFACE" >/dev/null; then
    remove_peer_from_server "$client_pub" >/dev/null 2>&1 || true
    echo "ERROR: updated WireGuard config did not validate; rolled back new peer." >&2
    return 1
  fi

  # Apply live WITHOUT dropping existing clients
  wg set "$WG_IFACE" peer "$client_pub" preshared-key <(printf '%s\n' "$client_psk") allowed-ips "$server_allowed"

  # Generate client config file
  local temp_out
  temp_out=$(mktemp "${CONFIGS_DIR}/.client.XXXXXX")
  {
    echo "[Interface]"
    echo "PrivateKey = ${client_priv}"
    echo "Address = ${client_address}"
    echo "DNS = 1.1.1.1, 1.0.0.1"
    if [ -z "$ipv6_prefix" ]; then
      echo "# IPv4-only profile: disable native IPv6 on the client or use a dual-stack VPN profile to avoid IPv6 bypass while connected."
    fi
    echo ""
    echo "[Peer]"
    echo "PublicKey = ${server_pubkey}"
    echo "PresharedKey = ${client_psk}"
    echo "Endpoint = ${server_ip}:${listen_port}"
    echo "AllowedIPs = ${client_allowed}"
    echo "PersistentKeepalive = 25"
  } > "$temp_out"
  if ! atomic_install_file "$temp_out" "$out_file"; then
    rm -f -- "$temp_out"
    remove_peer_from_server "$client_pub" >/dev/null 2>&1 || true
    echo "ERROR: failed to write client config; rolled back new peer." >&2
    return 1
  fi

  echo
  echo "Created: ${out_file}"
  echo "  Username:    ${username}"
  echo "  Client IP:   ${client_address}"
  echo "  Endpoint:    ${server_ip}:${listen_port}"
  echo "  Server key:  ${server_pubkey}"
  if [ -z "$ipv6_prefix" ]; then
    echo "  IPv6 note:   This profile routes IPv4 only; disable native IPv6 on the client if privacy requires it."
  fi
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
  refuse_symlink "$out_file" || return 1
  if [ -e "$out_file" ]; then
    echo "ERROR: OpenVPN config already exists: ${out_file}" >&2
    echo "Revoke the existing OpenVPN client before creating another one." >&2
    return 1
  fi

  local temp_out
  temp_out=$(mktemp "${CONFIGS_DIR}/.openvpn.XXXXXX")
  if ! bash "$OPENVPN_INSTALLER" client add "$username" --output "$temp_out"; then
    rm -f -- "$temp_out"
    echo "ERROR: Failed to create the OpenVPN client config for ${username}." >&2
    return 1
  fi
  if [ ! -f "$temp_out" ]; then
    rm -f -- "$temp_out"
    echo "ERROR: OpenVPN did not create the expected profile: ${out_file}" >&2
    return 1
  fi
  atomic_install_file "$temp_out" "$out_file" || return 1
  echo "Created: ${out_file}"
}

list_openvpn_clients() {
  if [ ! -f /etc/openvpn/server/server.conf ]; then
    echo "OpenVPN is not installed. Choose 'Add an OpenVPN client config' to install it."
    return
  fi
  bash "$OPENVPN_INSTALLER" client list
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
  acquire_lock || return 1
  refuse_symlink "$target" || return 1
  local pubkey
  if ! pubkey=$(get_client_public_key_from_config "$target"); then
    echo "ERROR: could not derive client public key from ${choice}; refusing unsafe deletion." >&2
    return 1
  fi

  if [ -n "$pubkey" ]; then
    remove_peer_from_server "$pubkey" || return 1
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

audit_wireguard_peers() {
  ensure_wireguard || return
  echo
  echo "=== WireGuard peer audit on ${VPS_NAME} ==="
  echo "This is read-only. Unknown peers are never removed automatically."

  declare -A managed_keys=()
  declare -A config_keys=()
  declare -A live_keys=()
  local f name key

  shopt -s nullglob
  for f in "$CONFIGS_DIR"/*.conf; do
    name="$(basename "$f")"
    if key=$(get_client_public_key_from_config "$f" 2>/dev/null); then
      managed_keys["$key"]="$name"
    else
      echo "  WARNING: cannot derive client public key from managed config ${name}"
    fi
  done
  shopt -u nullglob

  while IFS= read -r key; do
    [ -n "$key" ] && config_keys["$key"]=1
  done < <(awk -F' *= *' '/^\[Peer\]/{f=1; next} /^\[Interface\]/{f=0} f && /^PublicKey/{print $2}' "$WG_CONF")

  while IFS= read -r key; do
    [ -n "$key" ] && live_keys["$key"]=1
  done < <(wg show "$WG_IFACE" peers 2>/dev/null || true)

  echo
  echo "Managed configs:"
  if [ ${#managed_keys[@]} -eq 0 ]; then
    echo "  (none)"
  else
    for key in "${!managed_keys[@]}"; do
      echo "  ${managed_keys[$key]} -> ${key}"
    done
  fi

  echo
  echo "Persistent peers not matched to a managed config:"
  local found=0
  for key in "${!config_keys[@]}"; do
    if [ -z "${managed_keys[$key]+x}" ]; then
      echo "  ${key}"
      found=1
    fi
  done
  [ "$found" -eq 1 ] || echo "  (none)"

  echo
  echo "Live peers not matched to persistent config:"
  found=0
  for key in "${!live_keys[@]}"; do
    if [ -z "${config_keys[$key]+x}" ]; then
      echo "  ${key}"
      found=1
    fi
  done
  [ "$found" -eq 1 ] || echo "  (none)"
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
  local zippass zippass2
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
  if [ "${#zippass}" -lt 12 ]; then
    echo "  Password must be at least 12 characters. Cancelled."
    return
  fi

  local temp_gpg
  temp_gpg="$(mktemp "${CONFIGS_DIR}.tar.gpg.XXXXXX")"
  if ! tar -C "$(dirname "$CONFIGS_DIR")" -cf - "$(basename "$CONFIGS_DIR")" | gpg --batch --yes --symmetric --cipher-algo AES256 \
    --pinentry-mode loopback --passphrase-fd 3 \
    --output "$temp_gpg" 3<<<"$zippass"; then
    rm -f -- "$temp_gpg"
    echo "  ERROR: failed to create encrypted archive." >&2
    return 1
  fi
  chmod 600 "$temp_gpg"
  mv -f -- "$temp_gpg" "$gpgfile"
  echo
  echo "  Created: ${gpgfile}"
  echo "  Administrative archive only: do not share this bulk file with customers."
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
    echo "  9) Audit WireGuard peers"
    echo "  10) Quit"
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
      9) audit_wireguard_peers ;;
      10) echo "Bye."; exit 0 ;;
      *) echo "Invalid choice." ;;
    esac
  done
}

main
