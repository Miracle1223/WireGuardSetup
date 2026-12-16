# WireGuard Setup

Secure VPN setup and client management scripts for Linux VPS hosts.

This repository provides:

- `wireguard-install.sh`: installs and configures a WireGuard server.
- `wireguard-firewall.sh`: server-side WireGuard firewall policy used by wg-quick.
- `openvpn-install.sh`: installs and manages an OpenVPN server and certificates.
- `wg-client-manager.sh`: manages WireGuard and OpenVPN client profiles.

The target deployment is a VPS used by multiple independent VPN customers or
devices. VPN clients are treated as untrusted peers.

## Security Model

The WireGuard installer now installs scoped firewall rules through
`/etc/wireguard/wg-firewall.sh`. The policy:

- allows client internet egress through the configured public interface;
- allows established and related return traffic;
- blocks WireGuard client-to-client forwarding;
- blocks WireGuard-to-OpenVPN and OpenVPN-to-WireGuard forwarding from both
  generated firewall policies;
- explicitly rejects unsolicited forwarded traffic toward VPN clients after
  established/related return traffic;
- blocks access from VPN clients to private, link-local, loopback, carrier NAT,
  and metadata-style networks by default;
- allows VPN clients to ping the VPN server;
- denies other VPN-originated access to local VPS services unless explicitly
  allowed in `/etc/wireguard/wg-firewall.env`;
- scopes NAT to the WireGuard VPN source subnet and public egress interface.

OpenVPN client-to-client mode is unsupported in this hardened multi-customer
profile. Use separate trusted infrastructure when clients are intended to reach
each other.

## Ubuntu VPS Setup

Ubuntu 22.04 and 24.04 are recommended.

```bash
ssh root@YOUR_VPS_IP
apt-get update
apt-get install -y curl git
git clone https://github.com/Miracle1223/WireGuardSetup.git
cd WireGuardSetup
chmod 700 wireguard-install.sh wireguard-firewall.sh openvpn-install.sh wg-client-manager.sh
```

Install WireGuard:

```bash
sudo ./wireguard-install.sh
```

The installer writes:

- `/etc/wireguard/wg0.conf`
- `/etc/wireguard/params`
- `/etc/wireguard/wg-firewall.sh`
- `/root/wireguard-clients/*.conf`

New installs no longer duplicate the server private key in
`/etc/wireguard/params`.

IPv4-only WireGuard profiles route IPv4 only. They do not prevent a client
device with native IPv6 from using its non-VPN IPv6 path; disable IPv6 on that
client or use a tested dual-stack profile when IPv6 privacy is required.

## Client Manager

Set per-server manager values in an ignored local config file instead of
editing `wg-client-manager.sh`:

```bash
cp wg-client-manager.conf.example wg-client-manager.local.conf
```

Edit `VPS_NAME` for this VPS and, optionally, set `USERNAMES` to a
comma-separated preset list. `wg-client-manager.local.conf` is ignored by Git,
so `git pull` updates the scripts without overwriting your VPS-specific values.
Alternatively, set `WG_CLIENT_MANAGER_CONFIG` to a separate config path.

Then run:

```bash
sudo ./wg-client-manager.sh
```

WireGuard profiles are stored in:

```text
/root/wg-client-manager/configs-<VPS_NAME>/
```

When adding a WireGuard profile, choose either a preset username or enter a
new client name. Manually entered names must be 1-32 characters containing
only letters, numbers, dashes, or underscores. OpenVPN add/revoke continues to
use the configured preset list.

The manager now derives the client public key from the profile private key for
revocation, removes peers from live and persistent state, and verifies removal
before deleting the profile. The audit option lists unknown or orphaned peers
without removing them.

## Firewall Exceptions

Create `/etc/wireguard/wg-firewall.env` only when VPN clients need explicit
server-side access. Supported data keys:

```bash
WG_ALLOWED_SERVER_TCP_PORTS=53,8080
WG_ALLOWED_SERVER_UDP_PORTS=53
WG_ALLOWED_IPV4_DESTINATIONS=203.0.113.10/32
WG_ALLOWED_IPV6_DESTINATIONS=2001:db8:1234::/64
WG_BLOCK_OPENVPN_CROSS_TRAFFIC=yes
```

Do not add SSH, database, Docker API, or monitoring ports unless the clients
are trusted for that service.

## Encrypted Archives

The manager can create an encrypted GPG archive for administrators. It streams
the tar archive directly into GPG and enforces a minimum 12-character password.
Do not share bulk archives with customers; export and deliver one profile per
customer/device.

## Documentation

- `SECURITY.md`: security policy and operational expectations.
- `docs/SECURITY-REMEDIATION.md`: finding-by-finding remediation record.
- `docs/MIGRATION.md`: upgrade, dry-run, rollback, and verification process.
- `docs/TESTING.md`: tests run and tests that require isolated Linux VMs.
