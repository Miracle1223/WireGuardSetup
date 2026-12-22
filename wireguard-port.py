#!/usr/bin/env python3
"""Transactional port change for the repository's managed WireGuard installation."""
import datetime
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile

WG = Path("/etc/wireguard")
HELPER = WG / "wg-firewall.sh"
HISTORY = WG / "port-history"
KEY = re.compile(r"[A-Za-z0-9+/]{43}=\Z")
KEY_LINE = re.compile(r"^[ \t]*([^=\s]+)[ \t]*=[ \t]*(.*?)[ \t]*$")


def command(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE).stdout.strip()


def settings(text):
    result = {}
    for line in text.splitlines():
        match = KEY_LINE.fullmatch(line.split("#", 1)[0])
        if match:
            key, value = match.groups()
            if key in result:
                raise ValueError(f"Duplicate setting: {key}")
            result[key] = value
    return result


def port_number(value):
    if not re.fullmatch(r"[0-9]{1,5}", str(value)):
        raise ValueError("Port must be between 1 and 65535.")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    return port


def sections(text):
    groups = []
    for line in text.splitlines(keepends=True):
        tag = re.fullmatch(r"\s*\[([^]]+)\]\s*(?:#.*)?", line)
        if tag or not groups:
            groups.append((tag.group(1) if tag else "", []))
        groups[-1][1].append(line)
    return groups


def value_lines(lines, key):
    pattern = re.compile(r"^([ \t]*" + re.escape(key) + r"[ \t]*=[ \t]*)([^#\r\n]*?)([ \t]*(?:#[^\r\n]*)?)(\r?\n)?$")
    return [(i, m) for i, line in enumerate(lines) if (m := pattern.fullmatch(line))]


def replace_value(lines, key, expected, new):
    found = value_lines(lines, key)
    if len(found) != 1 or (expected is not None and found[0][1].group(2) != str(expected)):
        raise ValueError(f"Expected exactly one matching {key} setting.")
    index, match = found[0]
    lines[index] = match.group(1) + str(new) + match.group(3) + (match.group(4) or "")


def server_config(text, iface, public_iface, old, new):
    groups = sections(text)
    iface_groups = [lines for tag, lines in groups if tag == "Interface"]
    if len(iface_groups) != 1:
        raise ValueError("Expected one Interface section.")
    lines = iface_groups[0]
    save = value_lines(lines, "SaveConfig")
    if save and (len(save) != 1 or save[0][1].group(2).lower() != "false"):
        raise ValueError("SaveConfig must be absent or false; port change refused.")
    replace_value(lines, "ListenPort", old, new)
    for key, action in (("PostUp", "up"), ("PostDown", "down")):
        found = value_lines(lines, key)
        if len(found) != 1:
            raise ValueError(f"Expected one repository-managed {key} hook; customized hooks require manual review.")
        _, m = found[0]
        fields = m.group(2).split()
        if len(fields) not in (6, 7) or fields[:5] != [str(HELPER), action, iface, public_iface, str(old)]:
            raise ValueError(f"Unexpected {key} hook; run the repository's firewall upgrade first.")
        for network in fields[5:]:
            ipaddress.ip_network(network, strict=False)
        fields[4] = str(new)
        replace_value(lines, key, m.group(2), " ".join(fields))
    if value_lines(lines, "PreUp") or value_lines(lines, "PreDown"):
        raise ValueError("Custom PreUp/PreDown hooks require manual review.")
    return "".join(line for _, group in groups for line in group)


def client_config(text, public_key, new):
    """Only change an endpoint in a Peer section with this server's public key."""
    groups = sections(text)
    changed = False
    for tag, lines in groups:
        if tag != "Peer":
            continue
        keys = value_lines(lines, "PublicKey")
        if not any(m.group(2) == public_key for _, m in keys):
            continue
        endpoints = value_lines(lines, "Endpoint")
        if len(keys) != 1 or len(endpoints) != 1:
            raise ValueError("Ambiguous matching client peer or missing endpoint.")
        _, m = endpoints[0]
        current = m.group(2)
        endpoint = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+):([0-9]{1,5})", current)
        if not endpoint:
            raise ValueError("Unsupported endpoint in a matching client profile.")
        old = port_number(endpoint.group(2))
        if old != new:
            replace_value(lines, "Endpoint", current, f"{endpoint.group(1)}:{new}")
            changed = True
    return "".join(line for _, group in groups for line in group), changed


def secure_dir(path, create=False):
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError(f"Refusing non-canonical or symlinked directory: {path}")
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError(f"Directory must be root-owned and not writable by others: {path}")
    return path


def read_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1:
        raise ValueError(f"Unsafe file (not a regular, private root-owned file): {path}")
    return path.read_bytes().decode("utf-8")


def atomic(path, text, mode=0o600):
    fd, temp = tempfile.mkstemp(prefix=".wg-port-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), mode)
            out.write(text.encode("utf-8"))
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def history_read(path):
    if not path.exists() and not path.is_symlink():
        return []
    data = json.loads(read_file(path))
    if not isinstance(data, list):
        raise ValueError("Invalid port history.")
    for row in data:
        if not isinstance(row, dict) or not isinstance(row.get("time"), str):
            raise ValueError("Invalid port history entry.")
        port_number(row["old"])
        port_number(row["new"])
    return data


def free_port(port):
    return not command("ss", "-H", "-aun", "sport", "=", f":{port}")


def suggest_port(current, history):
    seen = {current} | {row[k] for row in history for k in ("old", "new")}
    for _ in range(100):
        candidate = 20000 + secrets.randbelow(10000)
        if candidate not in seen and free_port(candidate):
            return candidate
    raise ValueError("Could not suggest a free, unused UDP port; choose one manually.")


def change(iface, manager_dir, export_dir):
    if not re.fullmatch(r"[A-Za-z0-9]{1,15}", iface):
        raise ValueError("Only simple repository-managed interface names such as wg0 are supported.")
    secure_dir(WG)
    if "/run/wireguard-firewall-" not in read_file(HELPER):
        raise ValueError("Legacy firewall helper; upgrade WireGuard before changing ports.")
    conf, params = WG / f"{iface}.conf", WG / "params"
    raw_conf, raw_params = read_file(conf), read_file(params)
    data = settings(raw_params)
    if data.get("SERVER_WG_NIC") != iface:
        raise ValueError("Installer parameters do not match the selected interface.")
    current = port_number(data["SERVER_PORT"])
    public_iface, key = data["SERVER_PUB_NIC"], data["SERVER_PUB_KEY"]
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", public_iface) or not KEY.fullmatch(key):
        raise ValueError("Invalid interface or server public key in parameters.")
    unit = f"wg-quick@{iface}.service"
    command("systemctl", "is-active", "--quiet", unit)
    if command("wg", "show", iface, "listen-port") != str(current) or command("wg", "show", iface, "public-key") != key:
        raise ValueError("Live WireGuard port or public key differs from saved settings.")
    server_config(raw_conf, iface, public_iface, current, current)
    history_dir = secure_dir(HISTORY, create=True)
    history_file = history_dir / f"{iface}.json"
    history = history_read(history_file)
    print(f"Current WireGuard UDP port: {current}")
    if history:
        print("Recorded successful port changes (UTC):")
        for row in history:
            print(f"  {row['time']}  {row['old']} -> {row['new']}")
    else:
        print("No previous changes recorded. Ports used before this feature are unknown.")
    suggestion = suggest_port(current, history)
    print(f"Suggested locally available, not previously recorded UDP port: {suggestion}")
    new = port_number(input(f"New UDP port [{suggestion}]: ").strip() or suggestion)
    if new == current:
        print("Port unchanged; nothing to do.")
        return
    if not free_port(new):
        raise ValueError("Requested UDP port already has a local listener.")
    if any(new in (row["old"], row["new"]) for row in history):
        print("Note: the selected port was used previously.")
    new_conf = server_config(raw_conf, iface, public_iface, current, new)
    param_lines = raw_params.splitlines(keepends=True)
    replace_value(param_lines, "SERVER_PORT", current, new)
    edits = {conf: (raw_conf, new_conf), params: (raw_params, "".join(param_lines))}
    dirs = set()
    for directory in (manager_dir, export_dir):
        if directory.exists() or directory.is_symlink():
            dirs.add(secure_dir(directory))
    for directory in sorted(dirs):
        for path in sorted(directory.glob("*.conf")):
            raw = read_file(path)
            updated, changed = client_config(raw, key, new)
            if changed:
                edits[path] = (raw, updated)
    print(f"Will update port {current} -> {new} and {len(edits)-2} stored client profile(s).")
    print("Allow the new UDP port in the provider firewall first. Keep direct SSH/provider console available.")
    print("WireGuard connections will disconnect briefly; downloaded profiles must be reimported.")
    if input("Continue [y/N]? ").strip().lower() != "y":
        print("Cancelled.")
        return
    # Check again immediately before the transaction.
    if not free_port(new):
        raise ValueError("Requested UDP port became occupied.")
    backup_root = secure_dir(WG / "port-backups", create=True)
    backup = Path(tempfile.mkdtemp(prefix=f"{iface}-{current}-to-{new}-", dir=backup_root))
    manifest = []
    for idx, (path, (original, _)) in enumerate(edits.items()):
        filename = f"{idx}.bak"
        atomic(backup / filename, original)
        manifest.append({"path": str(path), "backup": filename})
    old_history = read_file(history_file) if history_file.exists() else None
    if old_history is not None:
        atomic(backup / "history.json", old_history)
    atomic(backup / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    print(f"Private backups: {backup}")
    wrote = False
    history_written = False
    try:
        command("systemctl", "stop", unit)
        # Run old PostDown before editing; new PostUp opens new UDP port.
        wrote = True
        for path, (_, updated) in edits.items():
            atomic(path, updated)
        command("wg-quick", "strip", iface)
        command("systemctl", "start", unit)
        command("systemctl", "is-active", "--quiet", unit)
        if command("wg", "show", iface, "listen-port") != str(new):
            raise RuntimeError("WireGuard did not bind the new port.")
        history.append({"time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                        "old": current, "new": new})
        atomic(history_file, json.dumps(history, indent=2) + "\n")
        history_written = True
    except (Exception, KeyboardInterrupt) as exc:
        print(f"Port change failed: {exc}. Attempting rollback.", file=sys.stderr)
        try:
            if wrote:
                # Stop new service before restoring old firewall hooks.
                command("systemctl", "stop", unit)
                for path, (original, _) in edits.items():
                    atomic(path, original)
            if history_written:
                if old_history is None:
                    history_file.unlink()
                else:
                    atomic(history_file, old_history)
            command("systemctl", "start", unit)
            command("systemctl", "is-active", "--quiet", unit)
            if command("wg", "show", iface, "listen-port") != str(current):
                raise RuntimeError("Old port not active.")
        except Exception as rollback:
            raise RuntimeError(f"Rollback incomplete: {rollback}. Inspect service; backups: {backup}") from exc
        raise RuntimeError(f"Original port restored. Backups: {backup}") from exc
    print(f"Success: {iface} listens on {new}/UDP. Updated {len(edits)-2} saved client profile(s).")
    print("OpenVPN and Xray were not restarted. Redistribute the updated WireGuard profiles.")


def main():
    if os.geteuid() != 0:
        raise PermissionError("Run as root.")
    iface, manager, export = sys.argv[1:]
    if not re.fullmatch(r"[A-Za-z0-9]{1,15}", iface):
        raise ValueError("Invalid or unsupported WireGuard interface.")
    lock = Path(f"/run/wireguard-{iface}.lock")
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        change(iface, Path(manager), Path(export))


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print(f"WireGuard port change failed: {exc}", file=sys.stderr)
        sys.exit(1)
