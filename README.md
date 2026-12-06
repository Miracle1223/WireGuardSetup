# WireGuard Setup

This repository provides:

- `wireguard-install.sh`: installs and configures a WireGuard server.
- `wg-client-manager.sh`: adds, lists, and removes managed client configurations.

The scripts support Ubuntu and Debian VPS hosts. Run them as root or with `sudo`.

## Ubuntu VPS setup

Ubuntu 22.04 and 24.04 are recommended.

### 1. Connect to the VPS

```bash
ssh root@YOUR_VPS_IP
```

### 2. Download both scripts

```bash
apt-get update
apt-get install -y curl
git clone https://github.com/Miracle1223/WireGuardSetup.git
cd WireGuardSetup
chmod 700 wireguard-install.sh wg-client-manager.sh
```

If Git is not installed:

```bash
apt-get install -y git
git clone https://github.com/Miracle1223/WireGuardSetup.git
cd WireGuardSetup
```

### 3. Install and configure WireGuard

```bash
sudo ./wireguard-install.sh
```

Follow the prompts. At the end, enter the name of the first client.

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

### 5. Run the client manager

```bash
sudo ./wg-client-manager.sh
```

Use menu option 1 to add a client. Configurations are stored under:

```text
/root/wg-client-manager/configs-<VPS_NAME>/
```

The directory and generated client files use owner-only permissions.

## Manager behavior when WireGuard is missing

When `wg-client-manager.sh` is run as root and WireGuard is not installed, the
script asks before running the repository's local `wireguard-install.sh`.

If the manager is copied alone, it downloads the installer from this repository
and asks for confirmation before execution. It is strongly recommended to keep
both scripts together and install from a pinned release or verified Git commit.

## Windows VPS or Windows client

The Bash installer and manager require a Linux server. On a Windows VPS, use
one of these supported designs:

1. Run Ubuntu in WSL2 and configure an Ubuntu WireGuard service there.
2. Use an Ubuntu VM or container.
3. If the VPS is Windows-native, use a manually reviewed native WireGuard setup
   instead of these Bash scripts.

On a Windows 10/11 computer or Windows VPS acting as a client:

1. Install the official WireGuard app:
   <https://www.wireguard.com/install/>
2. Copy the generated `.conf` file to the Windows computer using a secure
   transfer method.
3. Open the WireGuard app and choose **Add Tunnel** -> **Add from file**.
4. Activate the tunnel.

Do not send private-key configuration files over an untrusted channel.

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
