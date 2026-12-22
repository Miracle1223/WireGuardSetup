# Xray backup (VLESS + REALITY)

Experimental, standalone companion to WireGuardSetup for Ubuntu 22.04/24.04
with systemd. It does not replace or restart WireGuard or OpenVPN. Do not deploy
directly to a production machine until the staging checklist below passes.

## Install

Use an independent SSH session or provider console, and check host/provider
firewalls first. Take a VPS snapshot. Review all scripts and upstream installer.

```bash
sudo ss -tulnp
sudo wg show
cd ~/WireGuardSetup
sudo bash xray-install.sh
```

The installer asks for a public IPv4 endpoint or hostname, an available TCP
port (default 443), a separate public TLS target hostname, and an initial
client name. The installer reads the shared VPS_NAME from the existing manager config, or asks for a server name if it does not exist. Choose a target you are authorized to use, which supports TLS 1.3
and HTTP/2. It must be reachable from the server. The installer does not change
existing host/provider inbound rules; explicitly allow the selected TCP port
where required, without changing the SSH, WireGuard or OpenVPN rules.

The official Xray installer is downloaded over HTTPS if no Xray binary exists.
To pin a reviewed upstream installer revision, use
`sudo env XRAY_INSTALL_REF=<reviewed-commit-sha> bash xray-install.sh`.
This pins the installer, not the Xray binary version selected by it.
If upstream Xray is already installed, the separate service reuses the binary.
Do not run multiple installers at once. Installation refuses a conflicting
TCP listener or existing/partial managed installation. Partial failures may
leave a service account, configuration or files; investigate manually rather
than deleting existing files or rerunning blindly. Reinstallation/upgrade and
uninstall automation are deliberately not included in this initial version.

## Manage users

```bash
sudo bash vpn-manager.sh
```

Options 12–19 add, list, revoke, export a client link, inspect service status, refresh aliases and filenames, install Xray, or generate all
missing usernames from the existing `wg-client-manager.local.conf`. Bulk generation
reads the USERNAMES field without executing the file and doesn't replace existing
users. Add/revoke/bulk validate the proposed Xray configuration and restart only
Xray; connected Xray users may briefly disconnect. If restart fails, the previous
configuration is restored and another restart is attempted.

The Xray connection alias is now `username-servername`, using the existing
`VPS_NAME` (for example `miracle-Kansas-1`). On an already-installed server,
option 18 re-exports every existing profile with the corrected alias and
filename (`username-servername.txt`); it preserves UUIDs, server keys and the
running service. Matching legacy filenames are removed only after the new
profile is written successfully. A conflicting unrelated file is not overwritten.
Users must reimport the refreshed URI (or rename their existing profile
locally). If no shared manager config exists and the server has no saved name,
the Xray helper prompts for it. Standalone manager remains available as
`sudo bash xray-client-manager.sh`.

Profiles are private VLESS URIs saved separately in
`/root/xray-client-manager/<username>-<servername>.txt`. Import the URI into an up-to-date
REALITY-compatible client; use its system-wide TUN mode if required. Never
commit client links, server keys or generated configuration. Share individual
links through a secure channel. Revoking a profile removes its UUID and the
matching locally exported links (including legacy filenames); clients cannot reconnect using them.

## Security and operations

The dedicated systemd service runs as an unprivileged `xraybackup` account with
minimal binding capability, independent configuration under `/etc/xray-backup`,
and firewall rules scoped to that account's outbound traffic. The Xray routing
filter and IPv4/IPv6 OUTPUT guard deny new connections to local, private,
link-local and other protected destinations. The guard permits responses to
established connections and DNS to the local systemd-resolved stub; client
routing separately blocks direct private IP requests. This is not a security
audit or full isolation guarantee. Verify firewall ordering, local services,
IPv6, DNS-based private-address access, provider metadata addresses and
fallback behavior on your exact environment before using untrusted clients.
The guard must remain present when a firewall manager reloads rules.
Restrict the chosen target to an authorized endpoint; REALITY can forward
unauthenticated connections to the target, with a per-connection limit here.

```bash
sudo systemctl status xray-backup --no-pager
sudo journalctl -u xray-backup -n 50 --no-pager
sudo iptables -S XRAYBK_OUT
sudo ip6tables -S XRAYBK_OUT
sudo iptables -S OUTPUT
sudo ip6tables -S OUTPUT
```

To stop the backup without touching other services:
`sudo systemctl disable --now xray-backup.service`. Do not flush global rules.
Account and firewall rules remain for inspection. Use a separate VPS if an
entire server/IP outage must not affect both protocols.

## Tests and staging

```bash
for script in vpn-manager.sh wg-client-manager.sh xray-install.sh xray-firewall.sh xray-client-manager.sh; do
  bash -n "$script" || exit 1
done
python3 tests/test-xray-config.py
bash tests/test-xray-firewall.sh
```

These are offline unit and mock tests, not an actual VPN installation.
On a disposable Ubuntu VPS with WireGuard and OpenVPN installed, verify:

- Occupied TCP port is rejected before changes; existing clients remain connected.
- Real Xray service and clients connect; add/export/revoke/bulk work.
- WireGuard and OpenVPN remain running and retain their configurations.
- A failed Xray config/restart restores the previous config.
- Xray cannot reach local services, VPN subnets, cloud metadata, or private
  destinations through literal addresses or DNS names, including IPv6.
- Both firewall address families are active after restart and firewall reload.
- Unauthenticated fallback cannot be abused beyond the intended rate policy.
- Actual connectivity from intended client networks and performance are suitable.

## Remove every Xray client

In `sudo bash vpn-manager.sh`, select option 23 (or option 9 in the standalone
Xray manager), then type `REMOVE ALL XRAY`. The operation clears the client
list, validates/restarts only Xray, and deletes saved VLESS links matching the
server's public key. The server key, port, alias metadata and other VPNs remain.
Existing backups/logs and copies on user devices remain; their credentials are
no longer usable after successful revocation. If Xray restart fails the prior
configuration is restored and profile files are not removed.
