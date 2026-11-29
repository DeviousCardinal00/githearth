# Upgrade

Before upgrading: read the release notes for the supported upgrade window.  
Upgrades are forward-only; an older binary refuses a newer schema.

The M4.2 Git baseline upgrades to Hybrid. Existing Git-backed installations use Hybrid. The server reads a configuration
without `installation_mode` as Hybrid. If you rerun setup, it checks the storage
root and records the mode there while preserving your configuration and Git
repositories. Backups created before installation modes restore as Hybrid.
Scion only upgrades in place with its existing `scion_only` marker,
configuration, database and installation key. A service that previously used
`serve-scion-preview` can use `serve` with the same configuration. The preview
command remains available. Whole-site conversion has its own qualification
gate. [Phase 12.2](../plan/08-delivery-backlog.md#task-12-2)

## Steps

1. **Fence writes for the backup**
   ```
   systemctl stop githearth-server   # or your process manager
   ```
   Alternatively enter maintenance mode
   (`githearth-server maintenance start`) and wait for it to report drained.
   No push may be acknowledged from this point until the backup is complete.
   A `warn lifecycle` line from `doctor` later is fine: the reconciler retries
   those repositories when the server starts again.

2. **Back up**
   Follow the [backup runbook](backup-restore.md). For this planned
   maintenance window, set `GITHEARTH_BACKUP_SNAPSHOT_MODE=fence` for the
   backup command. It proves and prints the `not-running` or `maintenance`
   fence. Keep the old binary alongside the encrypted archive.

3. **Stop any old process and install the new binary**
   If you used maintenance mode for the backup, stop the server now and wait
   for it to exit before replacing the binary. Keep the server stopped
   through migration.

4. **Preflight check**
   ```
   githearth-server doctor --config /path/to/config.toml
   ```
   Expect `fail schema: N pending migrations` when the release adds migrations
   (`ok schema` when it adds none). Every other check must be `ok` or `warn`.
   `serve` refuses to start until the schema matches the binary.

5. **Run the migrations**
   ```
   githearth-server migrate --config /path/to/config.toml
   ```
   Rerun `doctor`; all checks must read `ok` or `warn` (0 failed).
   The release that adds token subjects (migration 0055) must not be applied
   while any old `serve` process is still running: that process has no
   `subject_kind` predicate and would accept a new scoped account token as an
   unconfined account credential. Drained processes still serve reads and
   Git fetches. Wait for every old process to exit before this migration.

6. **Start and verify**
   ```
   systemctl start githearth-server
   ```
   Check `/health/ready` and `/api/v1/capabilities`. In Hybrid, clone a
   repository and push a change, and check the web login. In Scion only, read
   a known typed revision and publish an edit with the expected branch tip.
   Use the [client round trips](install.md#first-client-round-trip) for the
   corresponding commands. For an offline Git storage check in Hybrid, use
   `githearth check <storage-root>`.

## Rollback

Migrations cannot be reversed, and the old binary refuses to start against the
migrated database (`database schema does not match this binary: ... newer than
this binary`). Roll back by restoring the pre-upgrade backup
([backup-restore.md](backup-restore.md)) and running the old binary on it.

## Not covered

- No expand/contract online upgrade (a maintenance window is required).
