# Legacy Manager Configuration Migration

The manager now reads VPS-specific settings from
`wg-client-manager.local.conf` instead of requiring edits to the tracked
`wg-client-manager.sh`.

## Existing server upgrade

The old checkout does not contain the upgrade script yet, so first download
the bootstrap script to a temporary location. Then pass the existing checkout
path explicitly. Do this before manually running `git pull` or replacing
`wg-client-manager.sh`:

```bash
curl -fsSL https://raw.githubusercontent.com/Miracle1223/WireGuardSetup/feature/manager-config-auto-migration/upgrade-wg-client-manager.sh -o /tmp/upgrade-wg-client-manager.sh
chmod 700 /tmp/upgrade-wg-client-manager.sh
sudo /tmp/upgrade-wg-client-manager.sh /path/to/WireGuardSetup origin feature/manager-config-auto-migration
```

The upgrade script fetches the requested revision without changing the
working tree, obtains the migrator from that fetched revision, and extracts
the legacy `VPS_NAME` and `USERNAMES` values **before** updating the manager.
It then fast-forwards the checkout. The local config is ignored by Git and is
not overwritten by later updates.

If you are upgrading to a specific reviewed commit instead of the default
branch, pass that commit/ref as the second argument:

```bash
sudo ./upgrade-wg-client-manager.sh origin <reviewed-commit-or-branch>
```

The script allows only the expected local edit to `wg-client-manager.sh`.
It stops if other tracked or untracked changes are present, or if the checkout
cannot fast-forward. If migration succeeds but the Git update fails, the
generated local config is retained; fix the Git issue and rerun the upgrade.
Rerunning will preserve the already-created local config rather than
overwriting it.

## Migration behavior

The migrator reads only the static `VPS_NAME="..."` assignment and quoted
`USERNAMES=(...)` entries. It does not source or execute the legacy manager.

- Existing local config: skipped without modification.
- Symlinked source or destination: rejected.
- Missing, duplicate, malformed, or non-static settings: rejected.
- Names must contain only letters, numbers, dash, or underscore.
- Username order is preserved.
- New config is created exclusively with permissions 600.

If migration reports an error, the Git checkout is not advanced. Review the
legacy settings and resolve the issue before updating.

## New server

New installations do not need migration. Copy
`wg-client-manager.conf.example` to `wg-client-manager.local.conf` and edit
the server name and optional preset username list.
