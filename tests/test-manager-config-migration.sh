#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
MIGRATOR="$ROOT/migrate-wg-client-manager-config.py"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

cat >"$TMP/legacy.sh" <<'LEGACY'
#!/usr/bin/env bash
VPS_NAME="W-Kansas-1"
USERNAMES=(
  "AAA"
  "Akira"
  "Alpha"
  "Miracle"
  "XXX"
)
LEGACY

python3 "$MIGRATOR" --source "$TMP/legacy.sh" --output "$TMP/local.conf"
[[ "$(stat -c '%a' "$TMP/local.conf")" == 600 ]] || fail "config permissions are not 600"
grep -qx 'VPS_NAME=W-Kansas-1' "$TMP/local.conf" || fail "VPS_NAME was not migrated"
grep -qx 'USERNAMES=AAA,Akira,Alpha,Miracle,XXX' "$TMP/local.conf" || fail "usernames/order were not preserved"

# Repeated execution must leave an administrator-edited local file untouched.
printf '\n# administrator change\n' >>"$TMP/local.conf"
before="$(sha256sum "$TMP/local.conf")"
python3 "$MIGRATOR" --source "$TMP/legacy.sh" --output "$TMP/local.conf" >/dev/null
after="$(sha256sum "$TMP/local.conf")"
[[ "$before" == "$after" ]] || fail "existing local config was overwritten"

# Unsafe shell expressions and malformed entries must be rejected.
sed 's/VPS_NAME="W-Kansas-1"/VPS_NAME="$(touch '"$TMP"'\/executed)"/' "$TMP/legacy.sh" >"$TMP/unsafe.sh"
if python3 "$MIGRATOR" --source "$TMP/unsafe.sh" --output "$TMP/unsafe.conf" >/dev/null 2>&1; then
  fail "unsafe VPS_NAME expression was accepted"
fi
[[ ! -e "$TMP/executed" ]] || fail "legacy script content was executed"

cat >"$TMP/invalid-user.sh" <<'INVALID'
VPS_NAME="server-1"
USERNAMES=("valid" "$(id)")
INVALID
if python3 "$MIGRATOR" --source "$TMP/invalid-user.sh" --output "$TMP/invalid.conf" >/dev/null 2>&1; then
  fail "non-static username was accepted"
fi
[[ ! -e "$TMP/invalid.conf" ]] || fail "invalid migration created an output file"

ln -s "$TMP/local.conf" "$TMP/symlink.conf"
if python3 "$MIGRATOR" --source "$TMP/legacy.sh" --output "$TMP/symlink.conf" >/dev/null 2>&1; then
  fail "symlink destination was accepted"
fi

echo "All manager configuration migration tests passed."
