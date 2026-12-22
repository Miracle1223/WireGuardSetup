#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
[[ $(id -u) == 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
exec 9>/run/lock/xray-backup.lock
flock -n 9 || { echo 'Another Xray operation is running.' >&2; exit 1; }
while true; do
    printf '\nXray backup client manager\n1) Add client\n2) List clients\n3) Revoke client\n4) Export client link\n5) Show service status\n6) Generate missing preset clients\n7) Exit\n'
    read -rp 'Select: ' choice || exit 0
    case "$choice" in
        1) read -rp 'Client name: ' name; python3 xray-config.py add "$name" || true ;;
        2) python3 xray-config.py list || true ;;
        3) read -rp 'Client name: ' name; read -rp "Revoke $name [y/N]? " yes; [[ $yes != y && $yes != Y ]] || python3 xray-config.py revoke "$name" || true ;;
        4) read -rp 'Client name: ' name; python3 xray-config.py export "$name" || true ;;
        5) systemctl status xray-backup.service --no-pager || true ;;
        6) python3 xray-config.py bulk "${WG_CLIENT_MANAGER_CONFIG:-wg-client-manager.local.conf}" || true ;;
        7) exit 0 ;;
        *) echo 'Invalid option.' ;;
    esac
done
