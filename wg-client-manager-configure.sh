#!/usr/bin/env bash
# Interactive, shared setup for the per-VPS WireGuard client-manager config.
set -euo pipefail
umask 077

CONFIG_FILE="${WG_CLIENT_MANAGER_CONFIG:-${1:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/wg-client-manager.local.conf}}"
DEFAULT_VPS_NAME="Kansas-1"
DEFAULT_USERNAMES="AAA,Akira,Alpha,Bismarck,Draco,Gru,Hiss,Incredible,Max,Miracle,Navi,Orion,Pie,Pig,Proteus,Shark,Teddy,Tiger,Tom,XXX"
DEFAULT_CONFIGS_DIR="/root/wg-client-manager/configs-W-Kansas-1"

if [[ $(id -u) -ne 0 ]]; then
  echo "ERROR: run this configuration setup as root." >&2
  exit 1
fi
if [[ -L "$CONFIG_FILE" ]]; then
  echo "ERROR: refusing to read or replace symlinked config: $CONFIG_FILE" >&2
  exit 1
fi

current_value() {
  local key="$1" file="$2"
  awk -F= -v wanted="$key" '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    {
      key=$1
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
      if (key == wanted) {
        sub(/^[^=]*=/, "")
        print
        found++
      }
    }
    END { if (found > 1) exit 2 }
  ' "$file"
}

read_setting() {
  local key="$1" default="$2" existing="$3" value=""
  echo
  echo "$key"
  if [[ -n "$existing" ]]; then
    echo "Current value: $existing"
  else
    echo "Default value: $default"
  fi
  read -r -e -i "${existing:-$default}" -p "New value (Enter to preserve/displayed value): " value
  SETTING_RESULT="${value:-${existing:-$default}}"
}

mkdir -p "$(dirname -- "$CONFIG_FILE")"

if [[ -f "$CONFIG_FILE" ]]; then
  echo "Existing local configuration detected: $CONFIG_FILE"
  echo
  echo "Current configuration:"
  echo "----------------------"
  cat -- "$CONFIG_FILE"
  echo "----------------------"
  echo
  read -r -p "Do you want to update this configuration? [y/N] " update_existing
  if [[ ! "$update_existing" =~ ^[Yy]$ ]]; then
    echo "Keeping the existing configuration unchanged."
    exit 0
  fi

  echo
  echo "Review each setting. Press Enter to preserve its current value."
  old_vps="$(current_value VPS_NAME "$CONFIG_FILE")" || { echo "ERROR: duplicate VPS_NAME entries." >&2; exit 1; }
  old_users="$(current_value USERNAMES "$CONFIG_FILE")" || { echo "ERROR: duplicate USERNAMES entries." >&2; exit 1; }
  old_dir="$(current_value CONFIGS_DIR "$CONFIG_FILE")" || { echo "ERROR: duplicate CONFIGS_DIR entries." >&2; exit 1; }
else
  echo "No local configuration found."
  echo "Review the defaults below; press Enter to accept each value."
  old_vps=""
  old_users=""
  old_dir=""
fi

read_setting VPS_NAME "$DEFAULT_VPS_NAME" "$old_vps"
VPS_NAME="$SETTING_RESULT"
read_setting USERNAMES "$DEFAULT_USERNAMES" "$old_users"
USERNAMES="$SETTING_RESULT"
read_setting CONFIGS_DIR "$DEFAULT_CONFIGS_DIR" "$old_dir"
CONFIGS_DIR="$SETTING_RESULT"

if [[ ! "$VPS_NAME" =~ ^[A-Za-z0-9_-]+$ ]]; then
  echo "ERROR: VPS_NAME must contain only letters, numbers, dash, or underscore." >&2
  exit 1
fi
if [[ ! "$USERNAMES" =~ ^[A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*$ ]]; then
  echo "ERROR: USERNAMES must be comma-separated names using letters, numbers, dash, or underscore." >&2
  exit 1
fi
case "$CONFIGS_DIR" in
  /root/wg-client-manager/configs-*) ;;
  *) echo "ERROR: CONFIGS_DIR must be under /root/wg-client-manager and start with configs-." >&2; exit 1 ;;
esac
suffix="${CONFIGS_DIR#/root/wg-client-manager/configs-}"
if [[ -z "$suffix" || "$suffix" == */* || "$suffix" == *..* ]]; then
  echo "ERROR: CONFIGS_DIR must identify one direct configs-* directory." >&2
  exit 1
fi

echo
echo "Configuration to save:"
printf 'VPS_NAME=%s\nUSERNAMES=%s\nCONFIGS_DIR=%s\n' "$VPS_NAME" "$USERNAMES" "$CONFIGS_DIR"
read -r -p "Save this configuration? [Y/n] " confirm
if [[ "$confirm" =~ ^[Nn]$ ]]; then
  echo "Configuration not saved; stopping."
  exit 1
fi

tmp="$(mktemp "${CONFIG_FILE}.XXXXXX")"
trap 'rm -f -- "$tmp"' EXIT
{
  printf 'VPS_NAME=%s\n' "$VPS_NAME"
  printf 'USERNAMES=%s\n' "$USERNAMES"
  printf 'CONFIGS_DIR=%s\n' "$CONFIGS_DIR"
} > "$tmp"
chown root:root "$tmp"
chmod 600 "$tmp"
mv -f -- "$tmp" "$CONFIG_FILE"
trap - EXIT
echo "Saved local manager configuration: $CONFIG_FILE"
