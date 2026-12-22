#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
[[ $(id -u) == 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
[[ -d /run/systemd/system ]] || { echo 'Requires a systemd host.' >&2; exit 1; }
exec 9>/run/lock/xray-backup.lock
flock -n 9 || { echo 'Another Xray operation is running.' >&2; exit 1; }
state=/etc/xray-backup
unit=/etc/systemd/system/xray-backup.service
[[ ! -e $state && ! -e $unit ]] || { echo 'Existing or partial installation found; use manager or inspect before reinstalling.' >&2; exit 1; }
read -rp 'Public endpoint (IPv4 or DNS name): ' endpoint
read -rp 'Xray TCP port [443]: ' port
port=${port:-443}
[[ $port =~ ^[0-9]{1,5}$ ]] && ((10#$port >= 1 && 10#$port <= 65535)) || { echo 'Invalid port.' >&2; exit 1; }
port=$((10#$port))
if [[ -n $(ss -H -ltn "sport = :$port") ]]; then
    echo "TCP $port already has a listener. Choose another port; no services changed." >&2
    exit 1
fi
read -rp 'REALITY target TLS hostname (public DNS name, port 443): ' target
read -rp 'First customer name: ' customer
python3 xray-config.py validate "$endpoint" "$target" "$customer"
server_name=$(python3 xray-config.py server-name)
echo "Xray profile alias: ${customer}-${server_name}"
echo "Will install a separate Xray service on TCP $port; WireGuard and OpenVPN are not changed."
read -rp 'Continue [y/N]? ' answer
[[ $answer == y || $answer == Y ]] || exit 0
apt-get update
apt-get install -y curl ca-certificates python3 iptables openssl
# Reuse an existing binary without touching its services. Otherwise use the
# official upstream installer; review its contents and pin a ref if desired.
if [[ ! -x /usr/local/bin/xray ]]; then
    if systemctl cat xray.service >/dev/null 2>&1; then
        echo 'Existing upstream Xray unit but no binary; inspect manually.' >&2; exit 1
    fi
    tmp=$(mktemp)
    trap 'rm -f -- "$tmp"' EXIT
    ref=${XRAY_INSTALL_REF:-main}
    [[ $ref =~ ^[A-Za-z0-9._-]+$ ]] || exit 1
    curl --fail --location --proto '=https' "https://raw.githubusercontent.com/XTLS/Xray-install/$ref/install-release.sh" -o "$tmp"
    bash "$tmp" install --manually-restart-later
    systemctl disable --now xray.service
fi
# Dedicated service account, distinct from any upstream Xray service.
if id xraybackup >/dev/null 2>&1; then echo 'Unexpected existing xraybackup user; inspect manually.' >&2; exit 1; fi
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin xraybackup
install -d -o root -g xraybackup -m 0750 "$state"
install -d -o root -g root -m 0700 /root/xray-client-manager
install -m 0755 -o root -g root xray-firewall.sh /usr/local/sbin/xray-backup-firewall
python3 xray-config.py init "$endpoint" "$port" "$target" "$customer" "$server_name"
cat >"$unit" <<'UNIT'
[Unit]
Description=Independent Xray backup proxy
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=xraybackup
Group=xraybackup
ExecStartPre=+/usr/local/sbin/xray-backup-firewall
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStart=/usr/local/bin/xray run -config /etc/xray-backup/config.json
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "$unit"
systemctl daemon-reload
systemctl enable --now xray-backup.service
systemctl is-active --quiet xray-backup.service
echo "Xray is running. Allow TCP $port in your existing host and provider firewalls if required."
echo 'Client profile: /root/xray-client-manager/ (secret; share individually).'
echo 'Test connectivity and private-address isolation from a real client before rollout.'
