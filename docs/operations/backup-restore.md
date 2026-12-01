# Backup and restore

`githearth-server backup` writes one encrypted archive; `githearth-server
restore` proves it on a fresh host before it publishes anything. A backup is
only proven by restoring it. The M4 manual dump/tar procedure did not stop
writes and is replaced by these commands (see the correction in
[m4-qualification.md](../verification/m4-qualification.md)).

Backup format 5 records PostgreSQL journal checkpoints in the encrypted
manifest. Restore checks them against the database dump and verifies the complete
journal chains. The checkpoints and recovery bytes travel with PostgreSQL.
For legacy installations, follow the first-start upgrade procedure before
taking a format 5 backup. [Journal checkpoint ADR](../decisions/0017-journal-checkpoints.md)

Backup format 4 records the installation mode in the manifest and the
configuration inside the encrypted archive. Restore reads older Git-backed
archives as Hybrid and records the mode in the restored configuration and
storage. For rollback to an earlier server binary, use the backup created
before upgrading.

## Which path `backup` takes

`backup` probes the storage filesystem for copy-on-write cloning before it
writes anything. On a filesystem that supports it, the **online** path is used:
the command briefly gates the running server, drains the writers already in
flight, records a PostgreSQL snapshot position and one journal position per
repository, clones the storage root, and releases the gate. The database dump
imports the exported snapshot before full journal and ref verification starts.
The dump, verification, storage tar and encryption run while writers continue. There is no operator
maintenance window.

On a filesystem without copy-on-write (or with `backup_snapshot_mode =
"fence"`), `backup` falls back to the M4.1 fence. It refuses to run unless it
has proved that **no writer can acknowledge a commit**. It names the path it
used in its output and records it in `manifest.fence` and `manifest.snapshot`:

- `online-snapshot` — the filesystem probe succeeded; the running server was
  briefly gated for the position and clone and released;
- `not-running` — both the HTTP bind and, when SSH is enabled, the SSH bind
  refuse a connection; or
- `maintenance` — the running server reports `drained` with zero writes in
  flight over the authenticated, loopback-only maintenance control endpoint.

A running server is refused on the fallback path unless it is drained. The
fence path proves the fence again after the database dump, immediately before
the storage snapshot, so stopping maintenance mode during the dump cannot
produce a racing snapshot.

Use the exported PostgreSQL snapshot and the repository journal positions as
the online restore point. The gate waits for admitted writers to finish, so
their successfully acknowledged writes appear in the restore. A writer
arriving while the gate is closed receives `503` and can retry after it opens.
The server accepts writes again during the dump, tar and encryption steps.
Those later writes belong to subsequent backups, including writes acknowledged
before this archive finishes. The archive completion timestamp is therefore
later than the recovery point. See the [online backup decision](../decisions/0014-platform-slice.md#single-node-online-backup-snapshot-mechanism-and-verification-depth-open-item-5).

`backup` creates its staging directory before requesting the gate. If the
command fails or is interrupted, it attempts to release any gate it started.
If a killed process or an unavailable control endpoint leaves writes fenced,
check `githearth-server maintenance status` and run
`githearth-server maintenance stop` when it is safe to resume writes.
Maintenance that the operator started stays in effect until the operator ends it.

Immediately before `pg_dump`, `backup` re-runs the same start-up secret check
the command ran first (every wrapped data key opens, no plaintext audit IP key
remains), so a mixed-version writer that admits a plaintext audit key during
the dump window cannot put it in the archive.

The fence covers every path that can acknowledge a write:

- the JSON API and browser handlers, through middleware that refuses a write
  with `503` while fenced and counts an admitted write until it finishes;
- Git Smart HTTP: fetches (`git-upload-pack`, reads) continue, while
  `receive-pack` takes a permit that is held until the journal replay has
  committed — not merely until the response headers are written;
- Git over SSH, which takes the same permit before running a write command;
- the background writers that touch the storage tree: the reconciler's
  mutating pass, the merge worker and the housekeeping job handler. Each takes
  the permit for its whole unit of work, so `maintenance start` waits for one it
  interrupted and the worker pauses while the fence is up.

`maintenance start` waits up to `maintenance_drain_timeout_seconds` (default
300) and exits non-zero with the number of writes still in flight if they do
not finish. `maintenance status` shows the phase and count. The control endpoint is
cryptographically authenticated and answers only a loopback client; with an
explicit non-loopback `bind`, stop the server and use the `not-running` fence
instead.

## What the archive holds

One archive contains:

- `database.dump` — a PostgreSQL custom-format dump;
- `storage.tar` — the storage root, excluding `run/` (sockets, the control
  token and maintenance state), `tmp/` (scratch directories) and `hooks/`
  (regenerated by `serve`);
- `config.toml` — the effective configuration, including `database_url`; it
  holds credentials, which is why the archive is encrypted;
- `ssh_host_key` — the private host key when SSH is enabled;
- `manifest.json` — a SHA-256 checksum for each part, one journal position per
  repository, the PostgreSQL position and exported snapshot id, the fence kind
  and detail, the snapshot mode and mechanism, the excluded paths, and the
  encryption record. It also lists each per-account and per-organization data
  key by id, owner, algorithm and wrap method (and whether it was shredded);
  it never carries an owner key or a wrapped key. The key files themselves live
  in operator custody outside the archive.

`manifest.postgres.dump_lsn` is the WAL position read inside the exported
repeatable-read transaction, and `manifest.postgres.exported_snapshot` names
the snapshot `pg_dump --snapshot` used, so the dump is exactly the recorded
position. Database-to-storage consistency is additionally proved by the
per-repository journal positions in the manifest.

`manifest.snapshot` records `mode` (`copy-on-write` or `maintenance-fence`),
the mechanism (`clonefile`, `reflink` or `whole-root-tar`) and
`refs_verified`. `manifest.repositories[].refs_digest` is a SHA-256 digest of
the whole client-visible ref set read from the live repository at the recorded
position, before the snapshot. `backup` requires the clone, the archive it just
wrote and the staged tree before `restore` publishes it to reproduce that
digest, and separately replays each journal to its recorded position. A ref
that disappears from the snapshot therefore refuses the backup even when no
journal record names it (a pre-0005 ref, an import or a fork). An archive
written before `refs_digest` existed is verified against the journal only.

After repository trash expires, format 5 archives the journal and its
PostgreSQL prefix rows. The retained journal has no Git refs or objects.
Backup and restore authenticate its complete chain against the recorded head.

For a [cutover rehearsal](scion-cutover.md), the storage snapshot includes the
independent Git side store inside each live or retained repository. Both Hybrid
and Scion backups carry those refs and objects, including detached history
needed for reversal.

The archive is encrypted with AES-256-GCM under an Argon2id-derived key
(64 MiB of memory, 3 iterations, a fresh salt and nonce per archive). The
manifest records the key id, `AES-256-GCM`, the Argon2id parameters and the
`argon2id-symmetric` wrap method. It never contains the key. Losing the key
means the archive cannot be decrypted; there is no recovery path by design.

`backup` re-reads the archive it just wrote, decrypts it, verifies every part,
extracts the storage snapshot and runs the same `Storage::check` that `restore`
runs. Only then does it publish the output path. A backup that cannot be
restored is not left behind.

## Take a backup

With a copy-on-write filesystem, no maintenance step is needed:

```sh
# Encrypted backup. The key is read from a file or stdin, never an argument.
githearth-server --config /etc/githearth/config.toml backup \
  --output /srv/backups/githearth-20261115.ghbackup \
  --key-file /etc/githearth/backup.key
```

The command prints:

```
fence: online-snapshot (server at 127.0.0.1:8080 drained with 0 writes in flight and was gated only for the recorded position and the copy-on-write snapshot)
snapshot: copy-on-write (probed on the storage filesystem)
backup written: /srv/backups/githearth-20261115.ghbackup (… bytes, N repositories, advisory dump LSN …, key sha256:…)
manifest: key id sha256:…, AES-256-GCM, Argon2id wrap; the key is not in the archive
fence used: online-snapshot (…)
storage snapshot: copy-on-write
```

On a filesystem without copy-on-write, stop accepting writes and wait until
in-flight pushes, API writes and background work (merge, reconcile and
housekeeping) finish:

```sh
githearth-server --config /etc/githearth/config.toml maintenance start
githearth-server --config /etc/githearth/config.toml maintenance status

githearth-server --config /etc/githearth/config.toml backup \
  --output /srv/backups/githearth-20261115.ghbackup \
  --key-file /etc/githearth/backup.key

githearth-server --config /etc/githearth/config.toml maintenance stop
```

The fallback prints `fence: maintenance`, `snapshot: maintenance fence`,
`fence used: maintenance` and `storage snapshot: maintenance-fence`. With the
server stopped it prints `fence: not-running` and names both refused listeners.

`--key-file` reads a file; `--key-stdin` reads the piped key (stdin must not be
a terminal, so a key is never echoed). Without either flag, `backup_key_file`
from the configuration is used. There is deliberately no key argument.

Configuration keys:

| TOML key | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `backup_directory` | `GITHEARTH_BACKUP_DIRECTORY` | `backups` | Directory used when `--output` is omitted |
| `backup_key_file` | `GITHEARTH_BACKUP_KEY_FILE` | empty | Key read when neither `--key-file` nor `--key-stdin` is given |
| `backup_snapshot_mode` | `GITHEARTH_BACKUP_SNAPSHOT_MODE` | `auto` | `auto` probes for copy-on-write; `fence` keeps the maintenance-window path |
| `maintenance_drain_timeout_seconds` | `GITHEARTH_MAINTENANCE_DRAIN_TIMEOUT_SECONDS` | `300` | How long `maintenance start` (and the online gate) waits for in-flight writes |

## Restore on a fresh host

`restore` needs no running server: it reads the archive, creates a fresh
database and publishes storage, configuration and the host key directly. Put
the destination database URL in the environment; it is never an argument.

```sh
export GITHEARTH_DATABASE_URL='postgres://githearth:PASSWORD@127.0.0.1:5432/githearth'

githearth-server --config /etc/githearth/config.toml restore \
  --archive /srv/backups/githearth-20261115.ghbackup \
  --key-file /etc/githearth/backup.key \
  --storage-root /var/lib/githearth/repositories \
  --ssh-host-key-path /etc/githearth/ssh_host_key
```

The destination database must be a new name. The PostgreSQL role in the URL
must be able to connect to the `postgres` database and create the destination
database. `restore` also refuses an existing configuration file, an existing
host key and a non-empty storage root. `--storage-root` and
`--ssh-host-key-path` override the paths recorded in the archive. The
published configuration names the destination database, storage root and
host key.

Give the restore account dedicated parent directories for the storage root,
configuration file and SSH host key. On Unix, restore sets each parent to
mode `0700` when publishing. For a container bind mount, make the parent
directory inside the mount owned by the container's GitHearth user. A
directory owned by another user can allow file writes but still reject
the permission change.

Before publishing anything, `restore`:

1. verifies every manifest checksum and that the manifest key id matches the
   archive header;
2. restores the database into the new name;
3. extracts and checks the storage snapshot;
4. verifies every repository's journal position and its client-visible refs,
   and that the metadata does not run past it, and that the database and
   storage agree.

A failed restore cleans up the database and published files or storage
that it created. A parent directory already set to `0700` can retain that
mode after a failure.

The four archive-key refusals are distinct:

| Condition | Message starts |
| --- | --- |
| wrong key | `wrong backup key for this archive (archive key id …)` |
| missing key | `no backup key supplied; pass --key-file or --key-stdin` |
| corrupted archive | `backup archive is corrupt: …` |
| incomplete archive | `backup archive is incomplete: expected … bytes, found …` |

The installation key is separate from the archive key and each failure mode is
also distinct:

| Condition | Message contains |
| --- | --- |
| installation key file absent | `installation key file … is missing` |
| key file readable by group/others | `group or others could read it` |
| wrong key | `wrong installation key: the archive records key id …, but the supplied key is …` |
| key id not in the archive | the same `wrong installation key` refusal |
| a wrapped data key cannot be opened | `the restored database's secrets do not match the installation key` |
| a per-owner data key is missing without a tombstone | `is missing from …; restore the operator-custody key, or record the deletion` |
| a per-owner data key was shredded | `owner data key(s) that were shredded: …`; restore refuses by default and names the keys |
| the same archive with `--accept-shredded` | restore succeeds, prints the shredded-key count, and its secrets stay unreadable by design |

A shredded key is a completed deletion, not a lost key, so `restore` will not
silently publish a database whose secrets are unreadable. Naming the keys is the
signal that the archive covers a period in which an account or organization was
deleted; `--accept-shredded` is the operator saying that outcome is intended.

A pre-key archive (one taken before per-account keys existed) has no
`data_keys`; it restores as plaintext-shaped secrets under the installation key
and **cannot be shredded at all**, because the key that would be destroyed did
not exist when the backup was taken. Retention is the only control for that
archive; the same is true of the plaintext profile columns in any older backup.
Keep `data_key_directory` with the installation key off-host; a tombstone in
that directory is what distinguishes a completed shred from a lost key.

None of these publishes storage or configuration, and none leaves a database
behind. `restore` never starts a server; `serve` repeats the same check at
start-up and refuses to listen with unreadable secrets.

### Recover access before serving

The restored database starts with an isolation gate. The server refuses to
start while the gate is set. Keep the restored host off client networks
throughout recovery, including any validation after the gate is cleared.

While isolated, reconcile the snapshot with any retained post-snapshot
revocation and erasure records. Apply later tombstones for accounts,
organizations and repositories, and reconcile grants, memberships, service
identities and repository visibility. Where history is missing, establish
current access from a trusted source. Keep any unverified identity disabled
and any unverified organization, repository or public visibility quarantined.
Review restored recovery addresses and external identity links before enabling
their accounts. Key custody protects stored secrets. The access review covers
permissions and plaintext identity records restored from the archive.

After that review, run the local recovery command. Run `migrate` first if
the archive predates the installed schema.

```sh
githearth-server --config /etc/githearth/config.toml recover-restored-access \
  --confirm-access-reviewed
githearth-server --config /etc/githearth/config.toml reset-admin --username VERIFIED_ADMIN
```

The recovery command atomically invalidates all restored sessions, API tokens
(including service and run tokens), password reset codes, email challenges and
pending invitations as it clears the gate. It revokes restored SSH keys and
workflow runner credentials, disables restored service accounts and suspends
restored user accounts pending password reset and access review. Re-enroll
validated SSH keys and issue new credentials.
Create replacement service accounts and grant only their verified permissions.
Select a verified administrator for `reset-admin`, then start `serve` with the
published configuration on the isolated host. For a Hybrid archive in format 4
or earlier, keep all legacy writers and their Git and hook children stopped and
start with `serve --legacy-writers-stopped` to anchor the restored journals before
accepting traffic. The migrations run before recovery include 0072 through 0074.
See the [journal checkpoint upgrade procedure](../decisions/0017-journal-checkpoints.md#upgrade).

Redeem the new single-use credential. Enable other accounts
and issue password resets after verifying their identities and permissions.

Before exposing the host to clients, confirm that old credentials are refused
and use newly issued credentials to clone a Hybrid repository or read a Scion
revision. The Hybrid reconciler replays journal records newer than the metadata
position. Repositories created after the backup appear under `orphans/`.

## Off-host copy

An off-host recovery set consists of the encrypted archive and separately
protected copies of the archive key, installation key and current owner data
keys.

1. Copy the archive to the backup host and compare its SHA-256 on both ends:

   ```sh
   sha256sum githearth-20261115.ghbackup
   scp -i /etc/githearth/backup-key \
     githearth-20261115.ghbackup \
     githearth-backup@backuphost.example.com:/srv/backups/githearth/
   ssh -i /etc/githearth/backup-key githearth-backup@backuphost.example.com \
     sha256sum /srv/backups/githearth/githearth-20261115.ghbackup
   ```

2. Keep the archive decryption key, installation key and
   `data_key_directory` off the backup host and out of the backup account's
   reach. The `scp -i` and `ssh -i` examples use the backup host's SSH
   credential. The owner key directory holds the per-account and
   per-organization keys required to recover stored secrets.
   A shred is only as strong as the custody copies you discard. Keep only
   the current directory or a copy with every shredded key removed. In particular,
   never restore a custody copy that predates a deletion, because an
   old copy has neither the tombstone nor the removal and would make the older
   archive readable again. After a shred, remove the key from every retained
   copy, and verify a restored archive against the **current** directory.

3. Fetch the archive back to the new primary host, check its SHA-256 again, and
   run `restore` as above. A remote copy is not a backup until it has been
   restored at least once.

The archive contains the configuration file (including the database URL and
its password) and the SSH host key, so its key is as sensitive as those files.
`restore` decrypts them; nothing else on the backup host needs the key.

### Retention

Keep N most-recent generations (for example `N=7` for a daily backup) and prune
older archives. Retain the key separately for every archive still kept. Backup
retention also bounds IP retention: raw IPs pruned from the live database and
old audit keys still exist inside older encrypted archives — see
[audit-retention.md](audit-retention.md).

## Scope and verification

- **Single-node snapshots.** Online mode requires copy-on-write support and a
  reachable loopback maintenance control endpoint while the server is running.
  Other filesystems use the stopped-server or maintenance fence.
- **Key custody.** Restore encrypted installation data using the key files
  held outside the archive. Follow the [key custody rules](secrets-at-rest.md).
- **Rotated journals** (`journal.<first>`): format 5 backup and restore verify the
  complete chain across archived and live frames. Retain every segment with the
  corresponding database checkpoint. Search indexes are rebuilt after restore.
- **The advisory PostgreSQL LSN.** It is recorded, not compared.
- **Original macOS drill.** On 2026-11-16, with Docker
  Desktop 4.97.0 (Engine 29.9.2) on macOS 26.6 arm64, both harnesses ran to
  completion against the release builds:
  - `scripts/verify-offhost-backup.py` — **5/5 scenarios**. It exercised the
    `maintenance` and `not-running` fences (printed and recorded in the
    manifest), the encrypted archive and its manifest (key id, AES-256-GCM,
    Argon2id with 64 MiB / 3 iterations, and no key), the four distinct restore
    refusals, the off-host copy (one file, SHA-256 equal on both ends) and the
    disaster restore. The 2026-11-15 attempt stopped at `backup host sshd not
    reachable within 30 s`; the harness now publishes the backup host's sshd
    port on the host loopback when the platform is Darwin and keeps
    `--network host` on Linux. That is harness plumbing only — no assertion
    changed. See [offhost-backup.md](../verification/offhost-backup.md).
  - `scripts/verify-m4.py` — **13/13 scenarios**, including
    `s4_backup_restore` and `s5_upgrade_drill`.
  - A very long `$TMPDIR` breaks a legitimate step: the restored storage root
    would put the hook socket over the product's 107-byte Unix limit, and
    `restore` refuses it correctly. Use a short temp root (`/tmp` on Linux, and
    the harness moves itself under `/tmp` on Darwin).
  - Both harnesses work in a temporary directory. On this machine a shared
    `/tmp` was being pruned by another session mid-run, which produced spurious
    failures (a `cargo` build losing its object files, then `SSH listening log
    line not seen within 30s`); the passing runs used a private temp root. This
    is an environment hazard, not a product defect.

  U20's clause — both harnesses use `backup`/`restore` and pass — is met.

The [November 27 follow-up](../verification/m4-2-followup.md#candidate-e34105d)
records a maintenance-fenced ARM recovery on ext4 and the online backup suite
on Btrfs.

The manual `pg_dump` / `tar` / `SHA256SUMS` / `rsync` procedure in older
releases did not fence writers. Do not combine it with these commands; use
`backup` and `restore`.

## Scion-only preview

Use the same `backup`, `maintenance` and `restore` commands against an
explicitly marked Scion-only installation. Configure a loopback `bind` and
`ssh_enabled = false`. Complete the
[access recovery steps](#recover-access-before-serving) before starting
`serve` with the restored configuration. Redeem the reset credential through
`POST /api/v1/password-reset/redeem`.

The online gate drains sparse writes and scheduled sweeps before exporting
the PostgreSQL snapshot and cloning storage. The archive checks the
repository-bound manifest hashes and each SHA-256 file payload named by
canonical Scion manifests. `scion` in the backup manifest records this
inventory and the digest of the ordered revision IDs. Branch tips, operation
receipts, permissions, protection rules, fork relationships, review rows and
pins come from the same database snapshot. Restore checks the inventory
against the restored database and staged files before publishing the
destination. This works even when a committed rebuild marker fences a
derived index. Resume that rebuild with `rebuild-scion-index`.

The offline rebuild and housekeeping commands share a filesystem lock with
backup. If one is running when backup tries to capture the position, retry
after it finishes. Later edits, deletions and reclamation on the running
installation do not change the cloned snapshot. The
[online integration drill](../../crates/githearth-server/tests/changesets/operations.rs)
holds the gate open to test refusal, then applies an edit and reclaims a fork
before the dump. Restore recovers the earlier fork, its detached reviewed
bytes and the original permissions and protection rules.

Use [portable export and import](interchange-fidelity.md) when the recipient
needs the portable data contract.

## Portable export and import

Use `githearth-server export --archive EXPORT_DIR` for a portable v3 snapshot
in either installation mode.
If the source has historical username reservations, export also requires
`--reservation-key-file NEW_PRIVATE_FILE`. The exporter creates that file
with mode 0600 at a new path outside the archive. Keep it in separate
operator custody. Share the archive and key through separate channels
when moving an installation.

Use `githearth-server import --archive EXPORT_DIR --storage-root STORAGE_DIR`
with `GITHEARTH_DATABASE_URL` set to the fresh destination. Supply the matching
`--reservation-key-file PRIVATE_FILE` when the archive records historical
reservations. A missing or mismatched key stops import before it creates
the database or storage. Regenerate pre-release Hybrid v3 archives with the
updated exporter. Earlier Scion v3 archives carry native history and the
identity records available when they were exported.

V3 preserves required federation. Import also suspends those organizations
pending administrator review because this release cannot admit federated
credentials. `reset-admin` restores local administration and leaves those
organizations closed. Review federation readiness and the suspension before
reopening an imported organization.
