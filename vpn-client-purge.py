#!/usr/bin/env python3
"""Explicit bulk client revocation for the repository-managed VPN services."""
import fcntl
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys

spec = importlib.util.spec_from_file_location("wg_port", Path(__file__).with_name("wireguard-port.py"))
wgport = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wgport)
WG = Path("/etc/wireguard")
OVPN = Path("/etc/openvpn/server")
NAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
SERIAL = re.compile(r"[A-Fa-f0-9]+\Z")


def confirm(protocol, server, count, files):
    print(f"Server: {server}. Protocol: {protocol}. Active/persistent client entries: {count}.")
    print(f"Matching stored profile files: {len(files)}.")
    print("This permanently revokes all clients of this protocol, including clients not in the preset list.")
    print("Existing encrypted archives, backups, downloaded profiles, logs and PKI revocation records are retained.")
    print("Use a direct SSH/provider console. Do not run other installers or managers concurrently.")
    expected = f"REMOVE ALL {protocol}"
    return input(f"Type {expected} to continue: ") == expected


def run(*args, input_text=None, cwd=None, env=None):
    return subprocess.run(args, input=input_text, cwd=cwd, env=env, text=True,
                          check=True, stdout=subprocess.PIPE).stdout


def wg_server_without_peers(raw):
    groups = wgport.sections(raw)
    if len([1 for tag, _ in groups if tag == "Interface"]) != 1:
        raise ValueError("Expected one WireGuard Interface section.")
    if any(tag not in ("", "Interface", "Peer") for tag, _ in groups):
        raise ValueError("Unexpected WireGuard section.")
    for tag, lines in groups:
        if tag == "Interface":
            save = wgport.value_lines(lines, "SaveConfig")
            if save and (len(save) != 1 or save[0][1].group(2).lower() != "false"):
                raise ValueError("SaveConfig must be absent or false.")
    peers = [lines for tag, lines in groups if tag == "Peer"]
    for lines in peers:
        keys = wgport.value_lines(lines, "PublicKey")
        if len(keys) != 1 or not wgport.KEY.fullmatch(keys[0][1].group(2)):
            raise ValueError("Malformed WireGuard peer.")
    out = "".join(line for tag, lines in groups if tag != "Peer" for line in lines
                  if not re.match(r"^\s*(# WG-CLIENT |### Client )", line))
    return out, len(peers)


def wg_profile_matches(raw, key):
    peers = [lines for tag, lines in wgport.sections(raw) if tag == "Peer"]
    matches = [lines for lines in peers if any(m.group(2) == key for _, m in wgport.value_lines(lines, "PublicKey"))]
    if matches and len(peers) != 1:
        raise ValueError("Mixed-peer profile found; refusing to delete it automatically.")
    return bool(matches)


def delete_paths(paths):
    for path in paths:
        path.unlink(missing_ok=True)


def purge_wg(iface, manager, export, server):
    conf = WG / f"{iface}.conf"
    raw = wgport.read_file(conf)
    candidate, _ = wg_server_without_peers(raw)
    unit = f"wg-quick@{iface}.service"
    run("systemctl", "is-active", "--quiet", unit)
    key = run("wg", "show", iface, "public-key").strip()
    if not wgport.KEY.fullmatch(key):
        raise ValueError("Invalid live WireGuard server public key.")
    private = [m.group(2) for tag, lines in wgport.sections(raw) if tag == "Interface"
               for _, m in wgport.value_lines(lines, "PrivateKey")]
    if len(private) != 1 or run("wg", "pubkey", input_text=private[0]+"\n").strip() != key:
        raise ValueError("Persistent server key does not match the live interface.")
    live = run("wg", "show", iface, "peers").split()
    profiles = set()
    for directory in {manager, export}:
        if directory.exists() or directory.is_symlink():
            wgport.secure_dir(directory)
            for path in directory.glob("*.conf"):
                if wg_profile_matches(wgport.read_file(path), key):
                    profiles.add(path)
    if not confirm("WIREGUARD", server, len(set(live) | {m.group(2) for tag, lines in wgport.sections(raw) if tag == "Peer" for _, m in wgport.value_lines(lines, "PublicKey")}), profiles):
        print("Cancelled.")
        return
    # Persist revocation first. Never restore access automatically after a deletion.
    wgport.atomic(conf, candidate)
    try:
        stripped = run("wg-quick", "strip", iface)
        run("wg", "syncconf", iface, "/dev/stdin", input_text=stripped)
        if run("wg", "show", iface, "peers").strip():
            raise RuntimeError("Live peers remain.")
    except Exception:
        # Reload the no-peer configuration; if that fails, stop this service.
        try:
            run("systemctl", "restart", unit)
            run("systemctl", "is-active", "--quiet", unit)
            if run("wg", "show", iface, "peers").strip():
                raise RuntimeError("Live peers remain after restart.")
        except Exception:
            run("systemctl", "stop", unit)
            raise RuntimeError("WireGuard stopped to prevent access; inspect and restart the no-peer configuration.")
    delete_paths(sorted(profiles))
    print(f"All WireGuard peers removed; deleted {len(profiles)} matching profile(s). Server configuration and keys retained.")


def parse_index(raw, server_name):
    """Read all records, including the first line, without treating CA/server as clients."""
    records = []
    server_found = False
    for line in raw.splitlines():
        if not line:
            continue
        fields = line.split("\t")
        if len(fields) != 6 or fields[0] not in ("V", "R", "E") or not SERIAL.fullmatch(fields[3]):
            raise ValueError("Unsupported Easy-RSA index format; inspect manually.")
        subject = re.fullmatch(r"/CN=([A-Za-z0-9_-]{1,64})", fields[5])
        if subject is None:
            raise ValueError("Unsupported PKI certificate subject; inspect manually.")
        name = subject.group(1)
        if name == server_name:
            server_found |= fields[0] == "V"
            continue
        if name.startswith("server_") or name.lower() == "ca":
            raise ValueError("Unexpected additional server/CA certificate; inspect manually.")
        records.append((fields[0], name, fields[3]))
    if not server_found:
        raise ValueError("Active server certificate missing from PKI index.")
    active = [name for state, name, _ in records if state == "V"]
    if len(active) != len(set(active)):
        raise ValueError("Multiple valid certificates for one name; revoke manually.")
    return records


def ovpn_matches(path, ca, serials):
    # Only delete recognizable inline client certificates belonging to this CA.
    if path.is_symlink() or not path.is_file() or path.resolve() != path:
        return False
    raw = path.read_text()
    match = re.search(r"(?ms)^<cert>\s*(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)\s*</cert>", raw)
    if not match:
        return False
    pem = match.group(1) + "\n"
    try:
        serial = run("openssl", "x509", "-noout", "-serial", input_text=pem).strip().partition("=")[2]
        if not serial or int(serial, 16) not in serials:
            return False
        run("openssl", "verify", "-no_check_time", "-no-CApath", "-no-CAstore", "-CAfile", str(ca), "/dev/stdin", input_text=pem)
        return True
    except (subprocess.CalledProcessError, ValueError):
        return False


def purge_openvpn(manager, server):
    conf = OVPN / "server.conf"
    raw = wgport.read_file(conf)
    easy = OVPN / "easy-rsa"
    pki = easy / "pki"
    mode_file = easy / "AUTH_MODE_GENERATED"
    mode = wgport.read_file(mode_file).strip() if mode_file.exists() else "pki"
    if mode != "pki":
        raise ValueError("Bulk OpenVPN removal currently supports repository-managed PKI/CRL authentication only.")
    server_name = wgport.read_file(easy / "SERVER_NAME_GENERATED").strip()
    if not NAME.fullmatch(server_name) or not server_name.startswith("server_"):
        raise ValueError("Unexpected server certificate name.")
    if not re.search(rf"(?m)^cert[ \t]+{re.escape(server_name)}\.crt[ \t]*$", raw):
        raise ValueError("Server certificate does not match installer metadata.")
    if not re.search(r"(?m)^crl-verify[ \t]+crl\.pem[ \t]*$", raw) or not re.search(r"(?m)^ca[ \t]+ca\.crt[ \t]*$", raw):
        raise ValueError("Expected repository CA and CRL settings; refusing customized configuration.")
    if re.search(r"(?m)^\s*(verify-client-cert\s+(none|optional)|client-cert-not-required|auth-user-pass-verify|plugin|peer-fingerprint)\b", raw):
        raise ValueError("Non-standard client authentication requires manual review.")
    index = pki / "index.txt"
    records = parse_index(wgport.read_file(index), server_name)
    active = sorted(name for state, name, _ in records if state == "V")
    names = {name for _, name, _ in records}
    serials = {int(serial, 16) for _, _, serial in records}
    profiles = set()
    candidates = set()
    if manager.exists():
        wgport.secure_dir(manager)
        candidates.update(manager.glob("*.ovpn"))
    for name in names:
        candidates.add(Path("/root") / (name + ".ovpn"))
        candidates.update(Path("/home").glob("*/" + name + ".ovpn"))
    for path in candidates:
        if ovpn_matches(path, OVPN / "ca.crt", serials):
            profiles.add(path)
    # Known private keys and requests only; revocation index and public certs stay.
    secret_paths = set()
    for name in names:
        secret_paths.update((pki/"private"/(name+".key"), pki/"reqs"/(name+".req"),
                             pki/"inline"/"private"/(name+".inline")))
        if name != "DEFAULT":
            secret_paths.add(OVPN/"ccd"/name)
    for _, _, serial in records:
        secret_paths.update((pki/"revoked"/"private_by_serial"/(serial+".key"),
                             pki/"revoked"/"reqs_by_serial"/(serial+".req")))
    # Check known paths before revoking; missing files are normal.
    for path in secret_paths:
        if path.exists() or path.is_symlink():
            if path.is_symlink() or not path.is_file() or path.resolve() != path:
                raise ValueError(f"Unsafe PKI credential path: {path}")
    unit = "openvpn-server@server.service"
    run("systemctl", "is-active", "--quiet", unit)
    if not confirm("OPENVPN", server, len(active), profiles):
        print("Cancelled.")
        return
    # Stop OpenVPN before irreversible revocation, so existing sessions end and
    # a partial failure cannot continue accepting credentials using an old CRL.
    run("systemctl", "stop", unit)
    try:
        env = {**os.environ, "EASYRSA_CRL_DAYS": "5475"}
        for name in active:
            run(str(easy/"easyrsa"), "--batch", "revoke-issued", name, cwd=easy, env=env)
        remaining = parse_index(wgport.read_file(index), server_name)
        if any(state == "V" for state, _, _ in remaining):
            raise RuntimeError("Valid client certificates remain; OpenVPN will stay stopped.")
        run(str(easy/"easyrsa"), "--batch", "gen-crl", cwd=easy, env=env)
        crl = pki/"crl.pem"
        run("openssl", "crl", "-in", str(crl), "-CAfile", str(OVPN/"ca.crt"), "-verify", "-noout")
        wgport.atomic(OVPN/"crl.pem", wgport.read_file(crl), mode=0o644)
        ipp = OVPN/"ipp.txt"
        if ipp.exists():
            wgport.read_file(ipp)
            wgport.atomic(ipp, "")
        # Easy-RSA may move client material into revoked/ during revocation.
        for path in secret_paths:
            if path.exists() or path.is_symlink():
                if path.is_symlink() or not path.is_file() or path.resolve() != path:
                    raise ValueError(f"Unsafe credential path after revocation: {path}")
        delete_paths(sorted(secret_paths))
        delete_paths(sorted(profiles))
        run("systemctl", "start", unit)
        run("systemctl", "is-active", "--quiet", unit)
    except (Exception, KeyboardInterrupt) as exc:
        run("systemctl", "stop", unit)
        raise RuntimeError(f"OpenVPN remains stopped after a partial bulk revocation: {exc}. Inspect PKI/CRL before restarting.") from exc
    print(f"All OpenVPN PKI clients revoked; deleted {len(profiles)} matching profile(s) and known client private material.")
    print("CA, server certificate, CRL, and revocation records retained.")


def main():
    if os.geteuid() != 0:
        raise PermissionError("Run as root.")
    protocol, iface, manager, export, server = sys.argv[1:]
    if protocol not in ("wireguard", "openvpn") or not re.fullmatch(r"[A-Za-z0-9]{1,15}", iface):
        raise ValueError("Unsupported protocol or interface.")
    lock = Path(f"/run/wireguard-{iface}.lock" if protocol == "wireguard" else "/run/lock/vpn-manager-openvpn.lock")
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if protocol == "wireguard":
            purge_wg(iface, Path(manager), Path(export), server)
        else:
            purge_openvpn(Path(manager), server)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print(f"Bulk removal failed: {exc}", file=sys.stderr)
        sys.exit(1)
