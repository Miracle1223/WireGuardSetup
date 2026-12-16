#!/usr/bin/env python3
"""Safely migrate legacy inline wg-client-manager settings to a local config.

This deliberately parses only the two static settings used by the legacy
manager. It never sources or executes the old shell script.
"""
import argparse
import os
import re
import shlex
import stat
import sys
from pathlib import Path

NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")
VPS_RE = re.compile(
    r"^[ \t]*(?:export[ \t]+)?VPS_NAME[ \t]*=[ \t]*(.*?)[ \t]*(?:\#.*)?$",
    re.MULTILINE,
)
ARRAY_RE = re.compile(
    r"^[ \t]*USERNAMES[ \t]*=[ \t]*\((.*?)\)[ \t]*(?:\#.*)?$",
    re.MULTILINE | re.DOTALL,
)


def fail(message):
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def extract_settings(source):
    try:
        text = source.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        fail(f"cannot read legacy manager {source}: {exc}")

    vps_matches = VPS_RE.findall(text)
    if len(vps_matches) != 1:
        fail("expected exactly one static VPS_NAME assignment in the legacy manager")
    try:
        vps_parts = shlex.split(vps_matches[0], comments=False, posix=True)
    except ValueError as exc:
        fail(f"cannot parse VPS_NAME safely: {exc}")
    if len(vps_parts) != 1 or not NAME_RE.fullmatch(vps_parts[0]):
        fail("VPS_NAME must be one static name using letters, numbers, dash, or underscore")
    vps_name = vps_parts[0]

    array_matches = ARRAY_RE.findall(text)
    if len(array_matches) != 1:
        fail("expected exactly one USERNAMES=(...) array in the legacy manager")
    try:
        usernames = shlex.split(array_matches[0], comments=True, posix=True)
    except ValueError as exc:
        fail(f"cannot parse USERNAMES safely: {exc}")
    if not usernames:
        fail("legacy USERNAMES array is empty")
    for username in usernames:
        if not NAME_RE.fullmatch(username):
            fail(f"invalid or non-static username entry: {username!r}")
    if len(set(usernames)) != len(usernames):
        fail("legacy USERNAMES array contains duplicate entries")
    return vps_name, usernames


def main():
    parser = argparse.ArgumentParser(
        description="Migrate VPS_NAME and USERNAMES from the old manager script."
    )
    parser.add_argument(
        "--source", default=str(Path(__file__).resolve().with_name("wg-client-manager.sh")),
        help="legacy manager script (default: sibling wg-client-manager.sh)",
    )
    parser.add_argument(
        "--output", default=str(Path(__file__).resolve().with_name("wg-client-manager.local.conf")),
        help="destination local config (default: sibling wg-client-manager.local.conf)",
    )
    parser.add_argument(
        "--configs-dir", default=None,
        help="preserve an existing /root/wg-client-manager/configs-* directory",
    )
    args = parser.parse_args()
    source = Path(args.source)
    output = Path(args.output)

    if source.is_symlink():
        fail(f"refusing to read symlinked source: {source}")
    if output.is_symlink():
        fail(f"refusing to write symlinked destination: {output}")
    if output.exists():
        print(f"SKIP: {output} already exists; it was not modified.")
        return 0
    if not source.is_file():
        fail(f"legacy manager not found: {source}")

    vps_name, usernames = extract_settings(source)
    configs_dir = args.configs_dir
    if configs_dir is not None:
        prefix = "/root/wg-client-manager/configs-"
        suffix = configs_dir[len(prefix):] if configs_dir.startswith(prefix) else ""
        if not suffix or "/" in suffix or not NAME_RE.fullmatch(suffix):
            fail("CONFIGS_DIR must be a direct configs-* directory under /root/wg-client-manager")
        if not Path(configs_dir).is_dir() or Path(configs_dir).is_symlink():
            fail(f"existing CONFIGS_DIR does not exist as a real directory: {configs_dir}")

    content = (
        "# Migrated from the legacy wg-client-manager.sh; review before use.\n"
        f"VPS_NAME={vps_name}\n"
        f"USERNAMES={','.join(usernames)}\n"
        + (f"CONFIGS_DIR={configs_dir}\n" if configs_dir else "")
    )

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(output, flags, 0o600)
    except FileExistsError:
        print(f"SKIP: {output} already exists; it was not modified.")
        return 0
    except OSError as exc:
        fail(f"cannot create {output}: {exc}")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(output, 0o600)
    except OSError as exc:
        try:
            output.unlink()
        except OSError:
            pass
        fail(f"failed writing {output}: {exc}")

    print(f"Migrated settings to {output}")
    print(f"VPS_NAME: {vps_name}")
    print(f"USERNAMES: {len(usernames)} entries (order preserved)")
    print("Permissions: 600")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
