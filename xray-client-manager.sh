#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
[[ $(id -u) == 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
exec 9>/run/lock/xray-backup.lock
flock -n 9 || { echo 'Another Xray operation is running.' >&2; exit 1; }
action() {
    local name yes
    case "$1" in
        add|export)
            read -rp 'Client name: ' name
            python3 xray-config.py "$1" "$name" ;;
        list|export-all|purge-all) python3 xray-config.py "$1" ;;
        revoke)
            read -rp 'Client name: ' name
            read -rp "Revoke $name [y/N]? " yes
            if [[ $yes == y || $yes == Y ]]; then python3 xray-config.py revoke "$name"; fi ;;
        status) systemctl status xray-backup.service --no-pager ;;
        bulk) python3 xray-config.py bulk "${WG_CLIENT_MANAGER_CONFIG:-wg-client-manager.local.conf}" ;;
        *) echo 'Invalid option.' >&2; return 1 ;;
    esac
}
# Single-action mode used by the unified VPN Manager.
if (($#)); then
    [[ $# == 1 ]] || { echo 'Expected one action.' >&2; exit 1; }
    action "$1"
    exit
fi
while true; do
    printf '\nXray backup client manager\n1) Add client\n2) List clients\n3) Revoke client\n4) Export client link\n5) Show service status\n6) Generate missing preset clients\n7) Exit\n8) Refresh all profile aliases and filenames\n9) Remove ALL Xray clients\n'
    read -rp 'Select: ' choice || exit 0
    case "$choice" in
        1) action add || true ;;
        2) action list || true ;;
        3) action revoke || true ;;
        4) action export || true ;;
        5) action status || true ;;
        6) action bulk || true ;;
        7) exit 0 ;;
        8) action export-all || true ;;
        9) action purge-all || true ;;
        *) echo 'Invalid option.' ;;
    esac
done
