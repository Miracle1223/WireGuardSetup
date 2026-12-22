# WireGuard Setup

Install, upgrade and manage a multi-customer WireGuard VPN on a Linux VPS.
OpenVPN remains available as an optional backup. VPN clients are untrusted.

## 1. Install on a new VPS

Ubuntu 22.04 and 24.04 are recommended. Connect as root using SSH or the provider console.

```bash
apt-get update
apt-get install -y curl git
git clone https://github.com/Miracle1223/WireGuardSetup.git
cd WireGuardSetup
bash wireguard-install.sh
```

Follow the installer prompts for the public endpoint, interface, VPN addresses,
UDP port, DNS and client settings. Allow the selected UDP port in the provider
firewall. Review the manager configuration when prompted. The installer creates
the server configuration, parameters and firewall helper under /etc/wireguard.
Installer-generated client profiles are separate from manager-generated profiles.

## 2. Reinstall or upgrade an existing VPS

Run as root from the existing repository checkout, outside business hours.
Do not run another installer or client manager concurrently. Use a provider
console or an SSH connection independent of the VPN.

```bash
cd ~/WireGuardSetup
git status --short
git pull --ff-only origin master
bash wireguard-install.sh
```

If Git reports local tracked edits or divergent history, stop and review them;
do not discard customized settings. Older inline manager settings must be
entered into the interactive local configuration, including the existing
profile directory.

Select **1) Reinstall/upgrade WireGuard and firewall (preserve existing peers)**,
then confirm with y. Do not choose uninstall. The installer restarts WireGuard
and replaces its firewall hooks while retaining server keys, addresses, port,
peer entries and existing client profile files. Existing manager settings can
be retained unchanged. Clients disconnect briefly during the restart.

If the installer reports a legacy firewall helper, exit the installer and
close other manager sessions. From an independent SSH session or provider
console, run (for wg0):

```bash
systemctl stop wg-quick@wg0
bash wireguard-install.sh
```

Select option 1 again. This avoids the old helper taking the same lock as
the installer. If stopping fails, inspect the journal before proceeding.

## 3. Client manager

```bash
cd ~/WireGuardSetup
bash vpn-manager.sh
```

Choose option 1 for an individual WireGuard client, 2 for all missing standard
WireGuard profiles, 3 to list profiles, 4 to revoke, 5 for an encrypted
administrative archive, 6 for server information, or 11 to audit peers.
Options 7–10 manage OpenVPN. Options 12–19 manage Xray, and option 24 exits. The old wg-client-manager.sh command is a compatibility wrapper. Bulk generation does not replace
existing profiles. Review orphaned peers before revoking anything.

### Local configuration

The ignored file wg-client-manager.local.conf stores VPS_NAME, USERNAMES
(comma-separated) and CONFIGS_DIR (the actual client profile directory).
The shared helper runs on installation, reinstallation and manager startup.
If the file exists, its contents are displayed: answer y to edit, or n/Enter
to keep it unchanged. During editing, Enter retains each displayed value.
On a new VPS the helper presents defaults and asks for confirmation before saving.
Use the actual existing CONFIGS_DIR when upgrading; changing it does not move
old profiles. The example file documents the format. WG_CLIENT_MANAGER_CONFIG
can select a different local configuration path.

## 4. Verify

```bash
systemctl status wg-quick@wg0 --no-pager -l
wg show wg0
iptables -S FORWARD
iptables -t nat -S POSTROUTING
```

Confirm the service is active, expected peers remain, and a real client can
handshake and access the internet. Test client isolation and blocked private
destinations from separate clients. IPv4-only profiles do not prevent native
IPv6 traffic from bypassing the VPN.

## 5. Troubleshooting

```bash
journalctl -u wg-quick@wg0 -n 40 --no-pager -l
ls -ld /etc/wireguard
ls -l /etc/wireguard/wg-firewall.sh
bash -n /etc/wireguard/wg-firewall.sh
```

The directory and executable helper should be mode 700; wg0.conf and params
should be mode 600. For the known bad-interpreter error on an older installed
helper, verify Bash works and correct the interpreter:

```bash
/bin/bash -c 'echo Bash OK'
chmod 700 /etc/wireguard /etc/wireguard/wg-firewall.sh
chmod 600 /etc/wireguard/wg0.conf /etc/wireguard/params
sed -i '1c\#!/bin/bash' /etc/wireguard/wg-firewall.sh
systemctl start wg-quick@wg0
```

If SSH disconnects, reconnect independently or use the provider console.
Inspect the installer process and locks with ps and lslocks. Terminate only
the identified abandoned installer if necessary; do not delete active lock
files or flush iptables. Check service state and logs before retrying.
If startup fails, retain the fail-closed firewall guards and investigate the
journal. Do not remove firewall hooks to make the service start.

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

## Development and security

- SECURITY.md: security policy.
- CHANGELOG.md: change history.
- docs/SECURITY-REMEDIATION.md: audit history.
- docs/TESTING.md: staging and regression tests.

Run syntax checks and the firewall regression suite on an isolated test VPS:

```bash
for script in wireguard-install.sh wireguard-firewall.sh vpn-manager.sh wg-client-manager.sh wg-client-manager-configure.sh openvpn-install.sh; do
  bash -n "$script" || exit 1
done
bash tests/test-wireguard-firewall.sh
```

## Optional Xray backup (experimental)

See [XRAY-README.md](XRAY-README.md) for the separate VLESS + REALITY installer, client manager, security model and staging checklist. Existing WireGuard and OpenVPN installation paths are unchanged.

The unified VPN Manager reads the existing local VPS_NAME and uses it for Xray profile aliases (`username-servername`) and filenames (`username-servername.txt`). Use option 18 to refresh existing Xray links and migrate matching legacy filenames without changing credentials or restarting Xray.

## Change the WireGuard UDP port

Connect through direct SSH or the provider console (not through WireGuard), and
run `sudo bash vpn-manager.sh`, option **20**. It shows the current port,
successful changes recorded for this interface, and a suggested locally
available port in 20000–29999 not previously recorded. Older history cannot be
reconstructed; it starts when this feature is used. Press Enter to accept the
suggestion or enter a different port. The suggestion is not a guarantee of
external reachability or firewall acceptance.

Allow the new UDP port in the VPS provider firewall before confirming. The
repository's managed PostDown/PostUp hooks remove the old host firewall rule
and install the new one. The transaction checks the active service and port,
updates ListenPort, both hooks, installer params and matching saved WireGuard
profiles, then starts WireGuard and verifies the new listener. It does not
change server/client keys, peer IPs, OpenVPN or Xray. Profiles are selected by
matching the server public key, in the manager's CONFIGS_DIR and the installer's
WG_CLIENT_EXPORT_DIR (default /root/wireguard-clients). Other servers' profiles
and non-WireGuard files are untouched. Client profiles elsewhere, archived
copies, and already-imported client connections are not automatically updated;
redistribute/reimport the refreshed files.

Private backups are stored under /etc/wireguard/port-backups/ and successful
port-change history under /etc/wireguard/port-history/. A detected failure
attempts to restore configuration files and restart the old port; an incomplete
rollback requires manual inspection using the backup manifest. Legacy or
custom firewall hooks, mismatched live settings, occupied ports and SaveConfig
are rejected rather than guessed. Only the repository's managed systemd
WireGuard service with a simple interface name is supported.

Offline regression: `python3 tests/test-wireguard-port.py`. Staging verification
with real systemd, WireGuard and firewall hooks is required before production
use; do not interrupt the operation or reboot while it runs.

## Remove all clients for one VPN protocol

**Destructive:** use a direct SSH/provider console and run `sudo bash vpn-manager.sh`.
Choose option **21** (WireGuard), **22** (OpenVPN), or **23** (Xray). Each action
shows its scope and requires typing the exact confirmation phrase (e.g.
`REMOVE ALL WIREGUARD`). Choosing an option alone does not remove anything.

- WireGuard: remove all configured and live peers (including unmanaged peers)
  and matching single-peer profiles from the manager and installer profile
  directories. Keep the interface, server key, port, firewall and parameters.
  If live synchronization fails, restart the no-peer configuration; stop the
  service if revocation cannot be verified.
- OpenVPN: repository-managed **PKI/CRL mode only**. Stop the OpenVPN service,
  revoke all valid client certificates (not the server certificate), publish
  the regenerated CRL, delete matching inline-certificate profiles, known
  client private keys/requests and client IP assignments, then restart.
  Preserve the CA, server certificate, public certificate records and CRL so
  revoked clients cannot reconnect. On partial failure, OpenVPN stays stopped
  until the operator reviews the PKI and CRL. Fingerprint/custom auth mode is
  refused rather than guessed.
- Xray: clear all client UUIDs, restart only Xray using the existing rollback
  implementation and delete matching saved VLESS links. Retain server keys.

No other VPN service is intentionally stopped or changed. Existing GPG archives,
port backups, logs, revoked certificate records, external copies, custom output
directories and downloaded client profiles are not erased. Historical copies
may contain credentials or client names: keep protected or review separately.
Deleting files is not secure disk erasure. The preset username list is retained
for creating new clients. Do not run separate installers/renewals concurrently.

Run offline tests with `python3 tests/test-vpn-client-purge.py`. Test all three
actions on a disposable staging VPS, verifying zero authorized clients,
failed reconnection of old profiles and successful creation of new clients
before using in production.
