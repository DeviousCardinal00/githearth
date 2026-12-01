# Upgrade

Before upgrading: read the release notes for the supported upgrade window.  
Upgrades are forward-only; an older binary refuses a newer schema.

The M4.2 Git baseline upgrades to Hybrid, which remains the default when
`installation_mode` is absent. Migration 0079 pairs the configured database
with its original storage root. It records the profile and a shared storage
UUID. Preserve both `.githearth-installation-mode` and `.githearth-storage-id`
when moving the storage tree. Backups created before installation modes
restore as Hybrid.

Scion only upgrades in place with the original preview storage, database,
configuration and installation key. Scion preflight skips SMTP checks.
Before writing the binding, migration checks repository IDs against the
storage inventory in both directions. Hybrid checks the Git repository
directories and trash, and requires a published directory for each active
repository. Scion checks the preview mode marker, native repository directories
and database history, and verifies the digest of every blob referenced by a
manifest. A missing blob or mismatch stops migration before it records an
identity or applies schema changes. Empty Git directories from preview
startup can remain in place.

For a cutover rehearsal at schema 0083, run `migrate` with the configuration
that matches the storage mode marker, or with the Hybrid configuration if
the original Hybrid root had no marker. Hybrid can retain a verified Scion
projection after catch-up or reversal. Scion can retain Git repositories
when PostgreSQL has the switch baseline and storage has the switch report.
If an unmarked root has a committed switch baseline and no evidence of Scion
writes after that baseline or of reversal, `migrate` records a pending switch.
Finish or reverse it before starting either service. If a marker or report
conflicts with the database, recover the original matching database and
storage before retrying.
If a handoff started with an installation identity, resume it with the binary
that started it before upgrading. See the [cutover runbook](scion-cutover.md)
for recovery.

Scion preview repositories with no published edits may have no storage
directory. Use the [offline binding procedure](#bind-a-preview-with-empty-repositories)
for these installations. A service that used `serve-scion-preview` can use
`serve` with the same configuration after migration.

Changing the profile requires the whole-site conversion path, which has its
own qualification gate. [Phase 12.2](../plan/08-delivery-backlog.md#task-12-2)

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
   (`ok schema` when it adds none). Doctor skips the installation identity check
   while migrations are pending. All other checks must be `ok` or `warn`.
   `serve` refuses to start until the schema matches the binary.

5. **Run the migrations**
   ```
   githearth-server migrate --config /path/to/config.toml
   ```
   For a Scion preview with empty repositories, use the command below in
   place of plain `migrate`. Rerun `doctor` and confirm it reports
   `ok   installation identity` and 0 failures.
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

## Bind a preview with empty repositories

1. Stop every preview server that uses the database or storage. Complete the
   pre-upgrade backup and keep those servers stopped through migration.
2. Use the original service configuration and deployment records to confirm
   the effective PostgreSQL host and database name, the original storage
   directory or volume, and the installation key. Check any service
   environment overrides before running the command. Empty repositories may
   have no on-disk IDs, so an empty marked storage tree by itself cannot prove
   the pairing.
3. Run the offline migration after confirming those settings.

   ```sh
   githearth-server migrate --config /path/to/config.toml --confirm-original-scion-preview-pairing
   ```

   The confirmation supplies provenance for repositories without history.
   The command still checks for Git push history, rejects unknown on-disk
   Scion IDs, requires a storage directory for every repository with Scion
   history, and verifies every manifest-referenced blob. It records the shared
   identity without creating changesets.
   Rerun `doctor` with the same configuration before starting `serve`.

## Rollback

Migrations cannot be reversed, and the old binary refuses to start against the
migrated database (`database schema does not match this binary: ... newer than
this binary`).

1. Stop every server and worker that could use the rollback destination, and
   isolate the rollback host from client networks, including HTTP and SSH.
   Use the current `restore` command with the
   [pre-upgrade backup and fresh destinations](backup-restore.md#restore-on-a-fresh-host).
   Preserve the restored schema for the rollback binary.
2. While isolated, reconcile post-snapshot revocations, erasures,
   permissions and visibility as described in
   [Recover access before serving](backup-restore.md#recover-access-before-serving).
   A pre-gate binary can accept restored credentials even while
   `restore_access_pending` is set. Keep every server and worker stopped
   until credential invalidation commits.
3. If the rollback binary supports the gate and recovery command, use that
   binary to run `recover-restored-access --confirm-access-reviewed` against
   the restored pair. For the pre-gate 0079 schema from `57dfee1`, run the
   following transaction against the restored database with
   `psql -X -v ON_ERROR_STOP=1`. Verify the effective database and storage
   paths before proceeding. For other pre-gate schemas, keep the host
   isolated until a schema-appropriate invalidation has been verified.

   ```sql
   BEGIN;
   UPDATE accounts SET suspended = true, must_change_password = true;
   UPDATE service_accounts SET disabled_at = clock_timestamp() WHERE disabled_at IS NULL;
   DELETE FROM sessions;
   UPDATE access_tokens SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
   UPDATE ssh_keys SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
   UPDATE ci_runners SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
   DELETE FROM password_reset_tokens;
   DELETE FROM email_verifications;
   DELETE FROM email_changes;
   DELETE FROM email_intents;
   UPDATE invitations SET expires_at = statement_timestamp()
     WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > statement_timestamp();
   DELETE FROM restore_access_pending;
   COMMIT;
   ```

4. After successful invalidation, use the rollback binary's
   `reset-admin --username VERIFIED_ADMIN` with the restored configuration.
   Start the rollback binary while still isolated and redeem the new
   single-use credential. Confirm that restored credentials are refused and
   that the new administrator can access the intended repositories before
   reconnecting the host. Reissue credentials only for verified identities.

## Not covered

- No expand/contract online upgrade (a maintenance window is required).
