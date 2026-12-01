# ADR 0017 — Authenticate push journals with PostgreSQL checkpoints

Date 2026-11-30

## Context

CRC-32C detects accidental damage to a frame. A writer with access to the journal file can also calculate the CRC for fabricated records. Two fabricated committed updates from A to B and back to A can pass ref-history checks while leaving the live ref at A.

## Decision

Store the sequence and SHA-256 chain head for each repository in PostgreSQL. Each link hashes a versioned domain, the repository UUID, the previous digest and the exact framed bytes, including the length and CRC. The genesis digest is 32 zero bytes. Consecutive sequences are required. The repository UUID binds the chain to one repository.

This is a keyless construction. PostgreSQL supplies the trusted checkpoint, with no signing key to provision, escrow or rotate. Protect the database and backup credentials using the existing operational controls. A writer with PostgreSQL privileges to change checkpoints, or control of the server or hooks, is outside the journal-file threat model.

### Publication and recovery

HTTP, SSH, merges and suggestions pass a short-lived capability to their Git child. The reference-transaction hook sends the transaction to the server over its existing local socket. The capability binds the repository, operation, actor and origin. The server checks that a reported outcome matches the preparation for that capability. In-flight callbacks hold the repository lock and maintenance write permit through their final write, including after cancellation or a publication timeout. Closing the capability rejects queued callbacks and bounds the wait for the in-flight callback.

If closing the capability times out, publication skips inline replay. The reconciler acquires the repository lock after the callback releases it, so recovery and the callback cannot both append the same frame.

Each callback checks out a connection from a dedicated, lazy pool with up
to four connections. It returns the connection after the checkpoint commits,
before appending the frame on disk or waiting for Git. Replay and delete
repair also use this pool. The repository guard precedes checkpoint
acquisition. The merge evidence fence uses its own connection. Status and
review writers can wait on that fence using the general pool while the Git
callback commits through the checkpoint pool, including with a one-slot
general pool.

Each online checkpoint transaction sets `SET LOCAL synchronous_commit = on` and updates the head, the prefix index and the exact bytes of the new final frame in one SQL statement. The server authenticates the live segment once per frame, commits the checkpoint, then appends and syncs the frame using the same open journal under the repository guard. The prepared hook must receive success before Git publishes the refs. The committed or aborted callback runs after Git decides the outcome. PostgreSQL and Git use separate transactions. An authenticated preparation is the durable intent across that boundary, and replay can infer its outcome from the refs and checkpoint a recovery marker. The transaction uses a five-second PostgreSQL statement timeout, a three-second lock timeout, a ten-second idle transaction timeout and an eight-second client deadline. The client discards the connection if checkpointing fails. After an ambiguous commit, the next attempt locks the PostgreSQL head and repairs the final frame before assigning a new sequence. Replay resolves a preparation whose hook could not acknowledge it using the observed refs.

The merge worker keeps the full lease backoff on database errors. Migration 0073 separates the monotonic lease claim counter from the budget for recorded execution failures and retargets. Existing intents start with a fresh failure budget because historical lease claims do not identify which failures were chargeable. The worker removes stale Git ref locks under the repository guard before replay.

If PostgreSQL commits before the disk write finishes, replay verifies the preceding chain and reconstructs the final frame from PostgreSQL. Replay can discard a torn suffix after authenticating the surviving prefix. An unexpected complete frame, a modified frame, a gap in required history or the loss of more than the final frame fails closed. Restore storage and metadata from a matching backup if the required bytes cannot be recovered.

Before replacing the PostgreSQL recovery frame, the writer ensures the
previous head's bytes and live directory entry are durable. A successful
append in the same publication establishes that durability. The next callback
can reuse the authenticated journal when the live file matches the verified
bytes and the locked PostgreSQL head matches the cached checkpoint. A writer
without that evidence authenticates the chain and syncs the live file and its
directory, since an earlier process can die with complete frames still in page
cache or a new entry still awaiting directory sync.

### Rotation and backup

The writer can rotate the applied prefix when the live journal exceeds 4 MiB. Rotation preserves the exact bytes, syncs the archive and its directory entry before replacing the live journal, and syncs the directory again after the live rename. A prefix digest indexed by sequence lets replay authenticate the live segment and any archived suffix it uses. One digest row per frame keeps this work bounded by the retained live journal in ordinary pushes.

Repository deletion and delete reconciliation repair any checkpointed tail
under the repository guard before moving storage to trash. A resumed delete
can also repair a directory that already moved. At trash expiry, reconciliation authenticates the full chain, moves the journal
directory to `retained-journals/<repository-id>/githearth`, and syncs that
move before reclaiming the Git objects. The journal's new location also
records expiry if the purge stops partway through. Journal frames count
toward repository and organization quotas throughout the live, trash and
retained stages. Rotation and expiry preserve the charge.

Migration 0074 adds incremental byte counts to checkpoint heads. Startup
initializes older authenticated journals from the verified chain and counts
legacy journals during re-anchoring. Each new checkpoint charges the exact
encoded frame size, including a final frame recoverable from PostgreSQL.
Pre-receive reserves space for the combined object and journal charge before
Git can migrate quarantine. It reserves each proposed ref update as a separate
frame with a 512-byte outcome allowance. The frame limit applies to each actual
prepared transaction. A short PostgreSQL transaction takes the organization
quota lock and persists the reservation.
The lock is released before Git migrates quarantine and publishes refs.
Server-created ref updates reserve space at prepare. Quota checks use the
reserved object projection until the first preparation confirms migration,
then charge the permanent objects on disk. Each preparation consumes its
allocation in the checkpoint transaction. Outcomes and recovery markers
replace the 512-byte charge with their encoded size. Finishing the operation
releases any unused reservation, and the expiry bounds the charge if the
operation cannot clean up. Quota checks read PostgreSQL counters without
scanning journals.

A repository that reaches quota can spend up to 4 MiB of additional journal
capacity on ref deletions and non-fast-forward updates whose destination
objects are already reachable, provided they introduce no quarantine bytes.
The checkpoint records this charge in PostgreSQL, including outcome space.
The allowance starts unused at cutover and resets when a preparation fits
within the normal quotas.

Keep archived frames and their PostgreSQL prefix rows together until backup
and restore support authenticated pruning that preserves pending recovery
marker targets.

Backup format 5 records the PostgreSQL head from the exported dump snapshot in the encrypted manifest. While writers are stopped or drained, backup authenticates the complete journal chain with any missing final frame from that head before repairing a short or torn live tail. Backup repairs the journal under the repository lock before the snapshot, so it can proceed after PostgreSQL recovers even when maintenance has paused reconciliation. Backup hashes the complete archive and live chain, including journals in repository trash and retained journals, after `pg_dump` finishes and the exporting transaction closes. The 10-second pool idle timeout is disabled locally on the exporter during snapshot capture and dump import. Expired repositories have journal evidence and no Git refs to replay. Restore compares the manifest heads against the restored PostgreSQL heads before publishing storage. The database dump includes the prefix index and recovery frame. Keep it with the matching storage snapshot. Formats 1–4 retain their historical verification rules and need the upgrade procedure after restore.

### Upgrade

1. Take the installation offline on every host that can write its storage. Disable automatic restarts for old services and drain or stop every writer, including SSH sessions, merge workers, standalone writers and their Git and hook children. A Git child that already passed the legacy prepared hook can still publish, so verify all such children have exited. Take a backup with the old version under this fence and verify the integrity and provenance of its journals and archives.
2. Run the new binary's migration against the database while keeping the offline fence. Migration 0072 marks only existing repositories as eligible for re-anchoring. New repositories get an empty trusted checkpoint. Older servers reject the migrated schema on startup.
3. Run `githearth-server serve --legacy-writers-stopped`. The flag confirms the offline checks, including on hosts that share storage but expose no local socket. Startup rejects active legacy hook sockets even with the flag. It atomically replaces the shared hook wrappers, strips the variables required by legacy file-only hooks, and uses a versioned checkpoint request and a capability from the upgraded service. A legacy Git child that has yet to prepare cannot pass the upgraded hook.
4. Before accepting traffic, the server reads each eligible repository's live and archived frames, checks sequence continuity and the metadata high-water mark, and removes a torn live tail. It removes a redundant legacy rotation archive only when its surviving bytes match the intact live prefix. It stores the chain head and prefix index and clears eligibility in the same durable transaction. Reuse the flag on restart if eligible repositories remain. Complete legacy frames are trusted at this boundary because earlier versions recorded no independent proof.
5. Take a format 5 backup after startup. For a rollback to the old binary, restore the pre-upgrade backup as a matched database and storage pair.

## Consequences

Publication adds PostgreSQL checkpoint writes to Git's prepared and outcome callbacks. Pushes read the bounded live segment, plus any archive suffix needed by a pending recovery marker. Backup and the one-time upgrade read the full history. Retain all journal frames and their PostgreSQL prefix rows together. Trash pending legacy re-anchoring waits for cutover before expiry. Pruning requires backup support for a trusted retained-history boundary that preserves the preparations targeted by pending markers.

### HTTP push benchmark

Run `TMPDIR=/tmp/ghja scripts/benchmark-journal-push.sh f1c7308` with
`GITHEARTH_TEST_DATABASE_URL` pointing to a disposable PostgreSQL instance
and `/tmp/ghja` created. The script extracts the main revision into a temporary
directory and compiles the same harness against both revisions. The two build
profiles keep the embedded hook executable paths separate in a shared
`CARGO_TARGET_DIR`. The script prebuilds both profiles and alternates main
and branch three times by default.

The harness runs real Git smart HTTP pushes with an access token. Each writer
fast-forwards its own repository by one empty commit per push, in a separate
organization. Writers share a general pool of two prewarmed PostgreSQL
connections. The branch also uses its dedicated checkpoint pool. The harness
performs eight warmup pushes and measures 100 pushes per writer. Push latency
runs from starting `git push` to its successful exit. Throughput uses elapsed
wall time across all writers. Pool wait is SQLx acquisition latency, including
its connection health check, sampled across requests, replay, and checkpoint
acquisitions during the measurement window.

The round-6 measurements used an Apple M5 with macOS 26.6, Git 2.50.1,
debug Rust builds and PostgreSQL 17.12 in Docker. Main and the branch ran in
alternation three times each. Other builds and tests on the shared host
affected individual runs. The table reports the median of each metric
across its three runs.

| Revision | Writers | Push p50 / p99 (ms) | Pushes/s | Pool wait p50 / p99 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Main `f1c7308` | 1 | 155.12 / 189.21 | 6.27 | 0.399 / 1.859 |
| Checkpoint branch | 1 | 132.87 / 191.23 | 6.89 | 0.299 / 1.003 |
| Main `f1c7308` | 4 | 288.26 / 391.09 | 13.53 | 0.743 / 8.774 |
| Checkpoint branch | 4 | 286.64 / 391.90 | 13.75 | 0.584 / 8.670 |

At four writers, the branch met the 20% throughput target. Main measured
12.96–18.85 pushes/s and the branch measured 13.42–14.71 pushes/s across
individual runs.
