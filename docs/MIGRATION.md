# Migration Guide

This procedure is for existing VPS servers. Do not run it blindly on production.
Work one VPS at a time during a maintenance window and keep provider console
access available.

## 1. Back Up

```bash
sudo install -d -m 700 /root/vpn-migration-backup
sudo cp -a /etc/wireguard /root/vpn-migration-backup/wireguard.$(date +%Y%m%d-%H%M%S)
sudo wg show all dump > /root/vpn-migration-backup/wg-live.$(date +%Y%m%d-%H%M%S).txt
sudo iptables-save > /root/vpn-migration-backup/iptables.$(date +%Y%m%d-%H%M%S).rules
sudo ip6tables-save > /root/vpn-migration-backup/ip6tables.$(date +%Y%m%d-%H%M%S).rules 2>/dev/null || true
sudo nft list ruleset > /root/vpn-migration-backup/nft.$(date +%Y%m%d-%H%M%S).txt 2>/dev/null || true
```

Protect these backups. They may contain private infrastructure details.

## 2. Dry-Run Audit

```bash
sudo bash -n wireguard-install.sh wg-client-manager.sh wireguard-firewall.sh openvpn-install.sh
sudo wg show wg0 peers
sudo wg show wg0 allowed-ips
sudo grep -n '^\[Peer\]\|^PublicKey\|^AllowedIPs\|^#\|^###' /etc/wireguard/wg0.conf
sudo ./wg-client-manager.sh
```

In the manager, choose `Audit WireGuard peers`. Record any persistent or live
peers that are not matched to a managed config. Do not remove unknown peers
until the administrator has mapped them to customers or confirmed they are
revoked/orphaned.

## 3. Install Updated Helper

Copy the repository to the VPS and install the helper:

```bash
sudo install -m 700 -o root -g root wireguard-firewall.sh /etc/wireguard/wg-firewall.sh
sudo chmod 700 /etc/wireguard
sudo find /etc/wireguard -type f -name '*.conf' -exec chmod 600 {} \;
sudo chmod 600 /etc/wireguard/params
```

The helper now tags its IPv4 rules and refuses to replace an existing
`WGF_<iface>` or `WGI_<iface>` chain if it contains untagged rules. It also
does not automatically delete untagged direct rules or legacy
`WG_INSTALL_*` chains: older versions did not mark rule ownership, so identical
administrator rules cannot be distinguished safely. Before applying the
updated helper, inspect and back up those legacy entries, then remove only
rules you have confirmed were created by the old helper. The updated helper
will fail closed rather than flush ambiguous chains.

Edit `/etc/wireguard/wg0.conf` during the maintenance window and replace old
broad `PostUp`/`PostDown` firewall lines with helper calls. Example:

```ini
PostUp = /etc/wireguard/wg-firewall.sh up wg0 eth0 51820 10.66.66.0/24 fd42:42:42::/64
PostDown = /etc/wireguard/wg-firewall.sh down wg0 eth0 51820 10.66.66.0/24 fd42:42:42::/64
```

For IPv4-only servers, omit the IPv6 CIDR.

## 4. Apply Safely

```bash
sudo wg-quick strip wg0 >/dev/null
sudo /etc/wireguard/wg-firewall.sh up wg0 eth0 51820 10.66.66.0/24 fd42:42:42::/64
sudo wg syncconf wg0 <(sudo wg-quick strip wg0)
```

Adjust interface, port, and CIDRs to the server. Confirm SSH remains connected
through the public interface before ending the maintenance window.

## 5. Verify

```bash
sudo iptables -S INPUT
sudo iptables -S FORWARD
sudo iptables -t nat -S POSTROUTING
sudo ip6tables -S INPUT 2>/dev/null || true
sudo ip6tables -S FORWARD 2>/dev/null || true
sudo wg show wg0 peers
```

After a successful helper run, verify that the temporary guard has no active
references. Its private reject chain may remain unused for reuse:

```bash
if sudo iptables -C INPUT -i wg0 -s 10.66.66.0/24 \
  -m comment --comment WG_HELPER_WGG4_wg0 -j WGG4_wg0; then
  echo "Temporary WireGuard INPUT guard is still active" >&2
  exit 1
fi
if sudo iptables -C FORWARD -i wg0 -s 10.66.66.0/24 \
  -m comment --comment WG_HELPER_WGG4_wg0 -j WGG4_wg0; then
  echo "Temporary WireGuard egress guard is still active" >&2
  exit 1
fi
if sudo iptables -C FORWARD -o wg0 -d 10.66.66.0/24 \
  -m comment --comment WG_HELPER_WGG4_wg0 -j WGG4_wg0; then
  echo "Temporary WireGuard ingress guard is still active" >&2
  exit 1
fi
sudo iptables -C FORWARD -o wg0 -d 10.66.66.0/24 \
  -m comment --comment 'WG_PERMANENT_4_IN_WGF_wg0' -j REJECT
```

Repeat the `up` command to verify that it is idempotent and that guard cleanup
does not remove the permanent incoming-forwarding denial.

From isolated test clients, verify internet egress, DNS, server ping,
WireGuard-to-WireGuard isolation, WireGuard-to-OpenVPN isolation, and blocked
access to private/link-local/metadata addresses.

Expected WireGuard chain names are interface-specific, for example `WGF_wg0`,
`WGI_wg0`, `WG6F_wg0`, and `WG6I_wg0`. Legacy `WG_INSTALL_*` chains should not
remain referenced after a successful helper run.

If helper replacement fails, tagged temporary reject guards may remain in
INPUT or FORWARD for the managed VPN CIDRs. Leave them in place until the
ruleset is audited; they are intended to fail closed rather than expose
customers through a permissive host policy. The guard chain is never flushed
while active; new reject policy is inserted ahead of existing entries.

For OpenVPN upgrades, reinstall or regenerate firewall policy in staging first.
This hardening profile does not support `client-to-client`; clients requiring
mutual reachability need separate trusted infrastructure or an administrator
approved exception outside this profile.

## Rollback

If connectivity fails:

```bash
sudo /etc/wireguard/wg-firewall.sh down wg0 eth0 51820 10.66.66.0/24 fd42:42:42::/64 || true
sudo cp /root/vpn-migration-backup/wireguard.TIMESTAMP/wg0.conf /etc/wireguard/wg0.conf
sudo wg syncconf wg0 <(sudo wg-quick strip wg0)
```

As a last resort from provider console:

```bash
sudo systemctl restart wg-quick@wg0
```

Do not restore backups that contain credentials for intentionally revoked peers
unless the administrator has accepted that access will be restored.
