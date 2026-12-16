# Legacy Manager Configuration Migration

The manager now reads VPS-specific settings from
`wg-client-manager.local.conf` instead of requiring edits to the tracked
`wg-client-manager.sh`. Existing servers can migrate automatically before
updating the checkout.

## Existing server upgrade

**Run the migration before pulling or replacing the old manager script.** The
old script contains the only copy of the inline `VPS_NAME` and `USERNAMES`
values, so those values must be extracted first.

From the existing repository checkout:

```bash
cd /path/to/WireGuardSetup
python3 migrate-wg-client-manager-config.py
```

The migrator reads the sibling `wg-client-manager.sh`, extracts only the
static `VPS_NAME="..."` assignment and quoted `USERNAMES=(...)` entries,
then creates `wg-client-manager.local.conf` with mode 600. It does not source
or execute the legacy manager.

After the migration succeeds, verify the local file:

```bash
sudo cat wg-client-manager.local.conf
sudo chmod 600 wg-client-manager.local.conf
```

Then update the repository and run the new manager:

```bash
git pull --ff-only
sudo ./wg-client-manager.sh
```

The local file is ignored by Git and is not replaced by repository updates.

## Safety behavior

- If the local config already exists, migration skips it without modifying it.
- Symlinked source or destination paths are rejected.
- Missing, duplicate, malformed, or non-static settings are rejected.
- Only letters, numbers, dash, and underscore are accepted in names.
- Username order is preserved.
- The old manager is never executed to read its settings.
- The migrator creates the destination exclusively and sets permissions to 600.

If migration reports an error, do not pull over or replace the old manager
until the settings have been reviewed and copied into the local config
manually.

## New server

New installations do not need migration. Copy
`wg-client-manager.conf.example` to `wg-client-manager.local.conf` and edit
the server name and optional preset username list.
