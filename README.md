# WireGuard Setup

This repository provides:

- `wireguard-install.sh`: installs and configures a WireGuard server.
- `openvpn-install.sh`: installs and manages an OpenVPN server and its client certificates.
- `wg-client-manager.sh`: manages WireGuard and OpenVPN client configurations.

The documented setup targets Ubuntu VPS hosts. Run the scripts as root or with
`sudo`.

## Ubuntu VPS setup

Ubuntu 22.04 and 24.04 are recommended.

### 1. Connect to the VPS

```bash
ssh root@YOUR_VPS_IP
```

### 2. Download the repository scripts

```bash
apt-get update
apt-get install -y curl git
git clone https://github.com/Miracle1223/WireGuardSetup.git
cd WireGuardSetup
chmod 700 wireguard-install.sh openvpn-install.sh wg-client-manager.sh
```

### 3. Install and configure WireGuard (optional)

If you plan to create WireGuard profiles, install the server now:

```bash
sudo ./wireguard-install.sh
```

Follow the prompts. The installer will create an initial client profile. If
you only plan to use OpenVPN, skip this step; the manager can install OpenVPN
when you first choose its client option.

The server configuration is stored at:

- `/etc/wireguard/wg0.conf`
- `/etc/wireguard/params`

The generated client private-key file is created with owner-only permissions.

### 4. Edit the client manager

```bash
nano wg-client-manager.sh
```

Set `VPS_NAME` to a unique name for this server, for example `W-Kansas-1`. Set
`USERNAMES` to the family or device names that should be available in the menu.
Names may contain only letters, numbers, dashes, and underscores.

### 5. Manage WireGuard and OpenVPN clients

```bash
sudo ./wg-client-manager.sh
```

Choose **Add a WireGuard client config** or **Add an OpenVPN client config**.
You can create either or both types for the same username. The first OpenVPN
client request asks before installing OpenVPN and launches its setup wizard;
the wizard skips creating an extra unmanaged client. WireGuard is only required
when choosing a WireGuard action.

Both kinds of client profiles are stored under:

```text
/root/wg-client-manager/configs-<VPS_NAME>/
```

The directory and generated `.conf` and `.ovpn` profiles use owner-only
permissions. The manager's encrypted archive includes both types.

The bundled OpenVPN installer is from upstream commit
`856a8f54350f4e4bd26ffba034275fd5f981a1a6` and is distributed under the MIT
license in `OPENVPN-MIT-LICENSE.txt`. Its Easy-RSA download is pinned and
SHA-256 verified by the installer.

## OpenVPN firewall

OpenVPN's setup wizard defaults to UDP port 1194. If your VPS provider has a
separate firewall, allow inbound UDP on the OpenVPN port selected during setup.

## Manager behavior when WireGuard is missing

When you choose a WireGuard action and WireGuard is not installed or configured,
the manager asks before running this repository's WireGuard installer. Keep the
installer scripts and MIT license file alongside the manager.

## Windows VPS or Windows client

The Bash installer and manager require a Linux server. On a Windows VPS, use
one of these supported designs:

1. Run Ubuntu in WSL2 and configure an Ubuntu WireGuard service there.
2. Use an Ubuntu VM or container.
3. If the VPS is Windows-native, use a manually reviewed native WireGuard setup
   instead of these Bash scripts.

For a Windows computer or Windows VPS acting as a client:

1. For a WireGuard `.conf` profile, install the official WireGuard app:
   <https://www.wireguard.com/install/>
2. For an OpenVPN `.ovpn` profile, install OpenVPN Connect:
   <https://openvpn.net/client/>
3. Copy the generated profile to the Windows computer using a secure transfer
   method.
4. Import it into the matching app and activate the tunnel.

Do not send private-key configuration files over an untrusted channel.

### Compare OpenVPN performance from a Windows laptop

The benchmark runs from the laptop while an OpenVPN profile is connected. It
uses Ookla Speedtest CLI and runs one test per invocation. Results are saved
after each successful test and the report shows median download, upload,
latency, and jitter for each VPS. Use the same Speedtest server ID for every
VPS so the results are comparable.

1. Download Ookla Speedtest CLI for Windows from
   <https://www.speedtest.net/apps/cli>. Put `speedtest.exe` in this repository
   folder or add it to `PATH`.
2. Find a Speedtest server ID to use for all VPSs. Run the matching command:

   ```powershell
   # speedtest.exe is in this folder
   .\speedtest.exe --servers
   # or it is on PATH
   speedtest.exe --servers
   ```

3. Connect the laptop to one OpenVPN profile, then run:

   ```bat
   vpn-benchmark.bat W-Kansas-1 SPEEDTEST_SERVER_ID
   ```

   Replace the server name and ID with your own. Run once after connecting to
   each VPS, using the same Speedtest server ID each time. Avoid other downloads
   or speed tests during a run. For more reliable medians, test every VPS the
   same number of times; each invocation adds one sample. To start a fresh
   comparison, delete `%LOCALAPPDATA%\WireGuardSetup\vpn-benchmark-results.csv`.

The script asks for confirmation before accepting Ookla's CLI license/privacy
flags and sending test traffic. Tests use bandwidth, and Ookla receives the
connection's public egress IP. Results are saved locally in
`%LOCALAPPDATA%\WireGuardSetup\vpn-benchmark-results.csv`; the scripts do not
send the results to this repository. The reported balanced score equally
weights normalized download, upload, latency, and jitter. It is relative to
the VPSs tested with that Speedtest server ID, not an absolute quality rating.
Check that each recorded egress IP belongs to the expected VPN before comparing.

## Optional encrypted transfer

The client manager menu can create a password-protected GPG archive:

```bash
sudo apt-get install -y gpg
sudo ./wg-client-manager.sh
# Choose option 4
```

The archive is created with AES-256 symmetric encryption at:

```text
/root/wg-client-manager/configs-<VPS_NAME>.tar.gpg
```

Transfer the archive and password through separate channels. On Ubuntu, decrypt
it with:

```bash
gpg --decrypt configs-<VPS_NAME>.tar.gpg > configs.tar
tar -xf configs.tar
```

On Windows, use Gpg4win if it is available:

<https://www.gpg4win.org/>

## Server firewall

The installer attempts to open UDP for the selected WireGuard port and configure
NAT/forwarding. If a cloud provider has a separate firewall, allow inbound UDP
on the selected WireGuard port.

Check status:

```bash
sudo systemctl status wg-quick@wg0
sudo wg show
```
