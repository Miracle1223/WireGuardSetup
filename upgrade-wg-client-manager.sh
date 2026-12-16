#!/usr/bin/env bash
# Upgrade an existing repository checkout while preserving legacy manager settings.
set -euo pipefail

ROOT_ARG="${1:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)}"
REMOTE="${2:-origin}"
REF="${3:-master}"
ROOT="$(cd -- "$ROOT_ARG" && pwd)"

fail() { echo "ERROR: $*" >&2; exit 1; }

command -v git >/dev/null 2>&1 || fail "git is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"
git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1 ||
  fail "run this script from inside a Git checkout"

git -C "$ROOT" remote get-url "$REMOTE" >/dev/null 2>&1 ||
  fail "Git remote '$REMOTE' does not exist"

# Permit only the expected legacy inline customization in the manager file.
# Any other local edits must be reviewed before an automated upgrade.
while IFS= read -r status; do
  [[ -z "$status" ]] && continue
  path="${status:3}"
  [[ "$path" == "wg-client-manager.sh" ]] ||
    fail "working tree has unrelated local changes ($path); commit or review them first"
done < <(git -C "$ROOT" status --porcelain)

# Fetch target without changing the working tree.
git -C "$ROOT" fetch --no-tags "$REMOTE" "$REF" ||
  fail "could not fetch $REMOTE/$REF"

tmpdir="$(mktemp -d)"
trap 'rm -rf -- "$tmpdir"' EXIT

# Obtain the migrator from the fetched revision, not from the old checkout.
git -C "$ROOT" show FETCH_HEAD:migrate-wg-client-manager-config.py \
  > "$tmpdir/migrate-wg-client-manager-config.py" ||
  fail "target revision does not contain the manager config migrator"
chmod 700 "$tmpdir/migrate-wg-client-manager-config.py"

legacy_manager="$ROOT/wg-client-manager.sh"
local_config="$ROOT/wg-client-manager.local.conf"

# Preserve the existing customer-profile directory when there is exactly one.
# Ambiguous layouts are not guessed: stop and ask for an explicit migration.
configs_dir_args=()
shopt -s nullglob
existing_config_dirs=(/root/wg-client-manager/configs-*/)
shopt -u nullglob
if [[ ${#existing_config_dirs[@]} -eq 1 ]]; then
  configs_dir="${existing_config_dirs[0]%/}"
  configs_dir_args=(--configs-dir "$configs_dir")
elif [[ ${#existing_config_dirs[@]} -gt 1 ]]; then
  fail "multiple configs-* directories found; refusing to guess which one belongs to this VPS"
fi

# Migrate BEFORE changing the old manager file.
python3 "$tmpdir/migrate-wg-client-manager-config.py" \
  --source "$legacy_manager" --output "$local_config" "${configs_dir_args[@]}" ||
  fail "legacy manager settings could not be migrated; checkout was not updated"

# If the legacy manager was locally modified, its settings are now safely
# stored in the ignored local config. Discard only that expected old file edit.
if ! git -C "$ROOT" diff --quiet -- wg-client-manager.sh; then
  git -C "$ROOT" restore --source=HEAD --worktree -- wg-client-manager.sh ||
    fail "could not reset the legacy manager after successful migration"
fi

# Fast-forward only: never rewrite or discard repository history.
git -C "$ROOT" merge --ff-only FETCH_HEAD ||
  fail "migration succeeded, but checkout could not fast-forward; local config is preserved"

# Confirm the new manager and local config are present.
[[ -f "$ROOT/wg-client-manager.sh" ]] || fail "updated manager is missing"
[[ -f "$local_config" ]] || fail "migrated local config is missing"
bash -n "$ROOT/wg-client-manager.sh" || fail "updated manager syntax check failed"

echo "Manager upgrade completed."
echo "Local settings preserved in: $local_config"
echo "Review it with: sudo cat '$local_config'"
