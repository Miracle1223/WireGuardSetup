#!/usr/bin/env python3
"""Configuration and profile management for the independent Xray backup service."""
import grp
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
from urllib.parse import urlencode, quote, urlsplit, parse_qs, unquote
import uuid

STATE = Path("/etc/xray-backup")
CONFIG = STATE / "config.json"
META = STATE / "metadata.json"
PROFILES = Path("/root/xray-client-manager")
XRAY = "/usr/local/bin/xray"
SERVICE = "xray-backup.service"
os.environ.setdefault("XRAY_LOCATION_ASSET", "/usr/local/share/xray")
NAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
DNS = re.compile(r"(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
KEY = re.compile(r"[A-Za-z0-9_-]{43}\Z")


def validate_name(name):
    if not NAME.fullmatch(name):
        raise ValueError("Client name must be 1–64 letters, digits, underscores or hyphens.")


def validate(endpoint, target, name):
    try:
        addr = ipaddress.ip_address(endpoint)
    except ValueError:
        if not DNS.fullmatch(endpoint):
            raise ValueError("Endpoint must be an IPv4 address or DNS hostname.")
    else:
        if addr.version != 4:
            raise ValueError("This installer supports IPv4 endpoints only.")
    if not DNS.fullmatch(target) or endpoint.lower() == target.lower():
        raise ValueError("Target must be a separate public TLS DNS hostname.")
    validate_name(name)


def validate_server_name(name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ValueError("Server name must be 1–64 letters, digits, underscores or hyphens.")
    return name


def manager_config():
    return Path(os.environ.get("WG_CLIENT_MANAGER_CONFIG") or
                Path(__file__).resolve().with_name("wg-client-manager.local.conf"))


def resolve_server_name(meta, path=None):
    """Prefer the shared VPS name; never source the configuration as shell code."""
    path = Path(path) if path is not None else manager_config()
    if path.is_symlink():
        raise ValueError(f"Refusing symlinked manager configuration: {path}")
    if path.is_file():
        entries = [line.split("=", 1)[1] for line in path.read_text().splitlines()
                   if line.startswith("VPS_NAME=")]
        if len(entries) != 1:
            raise ValueError("Expected exactly one VPS_NAME= line in manager configuration.")
        return validate_server_name(entries[0])
    if meta.get("server_name"):
        return validate_server_name(meta["server_name"])
    print("Server name for Xray profile aliases and filenames (e.g. Kansas-1): ", end="", file=sys.stderr, flush=True)
    return validate_server_name(input().strip())


def ensure_server_name(meta):
    name = resolve_server_name(meta)
    if meta.get("server_name") != name:
        meta["server_name"] = name
        atomic_write(META, dump(meta))
    return name


def parse_keys(output):
    result = {}
    for line in output.splitlines():
        label, colon, value = line.partition(":")
        if not colon:
            continue
        label = label.strip().lower().replace(" ", "")
        value = value.strip()
        if label == "privatekey":
            result["private"] = value
        elif label in ("publickey", "password", "password(publickey)"):
            result["public"] = value
    if set(result) != {"private", "public"} or not all(KEY.fullmatch(v) for v in result.values()):
        raise ValueError("Unrecognized Xray x25519 output; no configuration written.")
    return result["private"], result["public"]


def client(name):
    validate_name(name)
    return {"id": str(uuid.uuid4()), "email": name, "flow": "xtls-rprx-vision"}


def build_config(port, target, private_key, short_id, first):
    # The routing filter is defense in depth; the service-UID OUTPUT guard
    # independently protects local addresses, including DNS-resolved destinations.
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "0.0.0.0", "port": port, "protocol": "vless",
            "settings": {"clients": [first], "decryption": "none"},
            "streamSettings": {"network": "tcp", "security": "reality",
                "realitySettings": {
                    "target": target + ":443", "serverNames": [target],
                    "privateKey": private_key, "shortIds": [short_id],
                    "limitFallbackUpload": {"afterBytes": 0, "bytesPerSec": 16384, "burstBytesPerSec": 32768},
                    "limitFallbackDownload": {"afterBytes": 0, "bytesPerSec": 16384, "burstBytesPerSec": 32768},
                }},
        }],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "blocked"},
        ],
        "routing": {"domainStrategy": "IPOnDemand", "rules": [
            {"type": "field", "ip": ["geoip:private", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10"], "outboundTag": "blocked"},
        ]},
    }


def profile_alias(meta, item):
    validate_name(item["email"])
    return f"{item['email']}-{validate_server_name(meta['server_name'])}"


def link(cfg, meta, item):
    inbound = cfg["inbounds"][0]
    reality = inbound["streamSettings"]["realitySettings"]
    query = urlencode({
        "encryption": "none", "security": "reality", "type": "tcp",
        "flow": item["flow"], "sni": reality["serverNames"][0],
        "fp": "chrome", "pbk": meta["public_key"], "sid": reality["shortIds"][0],
    })
    alias = profile_alias(meta, item)
    return f"vless://{item['id']}@{meta['endpoint']}:{inbound['port']}?{query}#{quote(alias, safe='')}"


def atomic_write(path, data, mode=0o600, group=0):
    if path.is_symlink():
        raise ValueError(f"Refusing symlink: {path}")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".xray-")
    try:
        with os.fdopen(fd, "w") as stream:
            os.fchmod(stream.fileno(), mode)
            os.fchown(stream.fileno(), 0, group)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def dump(obj):
    return json.dumps(obj, indent=2) + "\n"


def check_config(cfg):
    # Validate a temporary file instead of overwriting the live configuration.
    fd, name = tempfile.mkstemp(dir=STATE, prefix=".check-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(dump(cfg))
        subprocess.run([XRAY, "run", "-test", "-config", name], check=True)
    finally:
        os.unlink(name)


def profile_uri(path):
    if path.is_symlink() or not path.is_file():
        return None
    try:
        uri = urlsplit(path.read_text().strip())
        return uri if uri.scheme == "vless" else None
    except (UnicodeError, ValueError):
        return None


def matches_client(uri, meta, item):
    return (uri is not None and uri.username == item["id"]
            and parse_qs(uri.query).get("pbk") == [meta["public_key"]])


def export_path(meta, item):
    filename = PROFILES / (profile_alias(meta, item) + ".txt")
    if filename.is_symlink() or (filename.exists()
            and not matches_client(profile_uri(filename), meta, item)):
        raise ValueError(f"Profile filename already occupied by another file: {filename}")
    return filename


def client_profile_paths(meta, item, managed_only=False):
    for path in PROFILES.glob("*.txt"):
        uri = profile_uri(path)
        if matches_client(uri, meta, item):
            if not managed_only or path.stem in (item["email"], unquote(uri.fragment)):
                yield path


def export(cfg, meta, item):
    filename = export_path(meta, item)
    old_paths = list(client_profile_paths(meta, item, managed_only=True))
    atomic_write(filename, link(cfg, meta, item) + "\n")
    # Only remove verified exports after the new file is safely written.
    for old_path in old_paths:
        if old_path != filename:
            old_path.unlink()
            print(f"Replaced old profile: {old_path}")
    print(f"Profile written: {filename}")


def live_update(old, new):
    check_config(new)
    gid = grp.getgrnam("xraybackup").gr_gid
    atomic_write(CONFIG, dump(new), 0o640, gid)
    try:
        subprocess.run(["systemctl", "restart", SERVICE], check=True)
        subprocess.run(["systemctl", "is-active", "--quiet", SERVICE], check=True)
    except subprocess.CalledProcessError:
        atomic_write(CONFIG, dump(old), 0o640, gid)
        subprocess.run(["systemctl", "restart", SERVICE], check=True)
        raise RuntimeError("Xray restart failed; restored previous Xray configuration.")


def load():
    return json.loads(CONFIG.read_text()), json.loads(META.read_text())


def main(args):
    cmd, *values = args
    if cmd == "validate":
        validate(*values)
        return
    if cmd == "server-name":
        print(resolve_server_name({}))
        return
    if os.geteuid() != 0:
        raise PermissionError("Run as root.")
    if cmd == "init":
        endpoint, port, target, name, server_name = values
        validate_server_name(server_name)
        validate(endpoint, target, name)
        port = int(port)
        if not 1 <= port <= 65535:
            raise ValueError("Invalid port.")
        if CONFIG.exists() or META.exists():
            raise ValueError("Refusing to overwrite existing configuration.")
        private, public = parse_keys(subprocess.check_output([XRAY, "x25519"], text=True))
        item = client(name)
        cfg = build_config(port, target, private, secrets.token_hex(8), item)
        meta = {"endpoint": endpoint, "public_key": public, "server_name": server_name}
        export_path(meta, item)
        check_config(cfg)
        atomic_write(CONFIG, dump(cfg), 0o640, grp.getgrnam("xraybackup").gr_gid)
        atomic_write(META, dump(meta))
        export(cfg, meta, item)
        return
    cfg, meta = load()
    clients = cfg["inbounds"][0]["settings"]["clients"]
    if cmd == "list":
        for item in clients:
            print(item["email"])
        return
    if cmd == "purge-all":
        files = []
        for path in PROFILES.glob("*.txt"):
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Unsafe profile path: {path}")
            uri = urlsplit(path.read_text().strip())
            if uri.scheme == "vless" and parse_qs(uri.query).get("pbk") == [meta["public_key"]]:
                files.append(path)
        print(f"Xray clients: {len(clients)}; matching saved profiles: {len(files)}.")
        print("All Xray clients will be revoked and disconnected; backups and other protocols remain unchanged.")
        if input("Type REMOVE ALL XRAY to continue: ") != "REMOVE ALL XRAY":
            print("Cancelled.")
            return
        old = json.loads(json.dumps(cfg))
        clients.clear()
        live_update(old, cfg)
        for path in files:
            path.unlink()
        print(f"All Xray clients revoked; deleted {len(files)} matching profile(s).")
        return
    if cmd == "export-all":
        ensure_server_name(meta)
        # Migrate longer legacy usernames first to avoid collisions with shorter
        # users whose new filename equals another user's old filename.
        for item in sorted(clients, key=lambda item: len(item["email"]), reverse=True):
            export(cfg, meta, item)
        print("All client links and filenames refreshed without changing credentials or restarting Xray.")
        return
    if cmd == "bulk":
        filename, = values
        lines = Path(filename).read_text().splitlines()
        entries = [line.split("=", 1)[1] for line in lines if line.startswith("USERNAMES=")]
        if len(entries) != 1:
            raise ValueError("Expected exactly one USERNAMES= line in the existing manager configuration.")
        names = entries[0].split(",")
        for name in names:
            validate_name(name)
        if len(set(names)) != len(names):
            raise ValueError("Duplicate usernames.")
        old = json.loads(json.dumps(cfg))
        known = {item["email"] for item in clients}
        added = [client(name) for name in names if name not in known]
        if not added:
            print("No missing clients.")
            return
        ensure_server_name(meta)
        for item in added:
            export_path(meta, item)
        clients.extend(added)
        live_update(old, cfg)
        for item in added:
            export(cfg, meta, item)
        return
    name, = values
    validate_name(name)
    found = next((item for item in clients if item["email"] == name), None)
    if cmd == "export":
        if found is None:
            raise ValueError("Unknown client.")
        ensure_server_name(meta)
        export(cfg, meta, found)
        return
    old = json.loads(json.dumps(cfg))
    if cmd == "add":
        if found is not None:
            raise ValueError("Client exists; use export instead.")
        ensure_server_name(meta)
        item = client(name)
        export_path(meta, item)
        clients.append(item)
        live_update(old, cfg)
        export(cfg, meta, item)
    elif cmd == "revoke":
        if found is None:
            raise ValueError("Unknown client.")
        paths = list(client_profile_paths(meta, found))
        clients.remove(found)
        live_update(old, cfg)
        for path in paths:
            path.unlink()
        print("Client revoked.")
    else:
        raise ValueError("Unknown operation.")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (ValueError, OSError, EOFError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"Xray operation failed: {exc}", file=sys.stderr)
        sys.exit(1)
