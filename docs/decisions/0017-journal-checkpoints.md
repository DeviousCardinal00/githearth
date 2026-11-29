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

Publication reserves one pooled PostgreSQL connection for both checkpoints. HTTP and SSH pushes reserve it after pre-receive admission, before Git locks refs. Suggestions reserve it before starting the ref update. Merges reserve it before taking the advisory lock that fences required status and review writes. Those writes may wait on the advisory lock while holding a pool connection. The merge holds the lock on a separate connection so publication works with a one-slot pool.

Each online checkpoint transaction sets `SET LOCAL synchronous_commit = on` and updates the head, the prefix index and the exact bytes of the new final frame together. The server authenticates the live segment once per frame, commits the checkpoint, then appends and syncs the frame using the same open journal under the repository guard. The prepared hook must receive success before Git publishes the refs. The committed or aborted callback runs after Git decides the outcome. PostgreSQL and Git use separate transactions. An authenticated preparation is the durable intent across that boundary, and replay can infer its outcome from the refs and checkpoint a recovery marker. The transaction uses a five-second PostgreSQL statement timeout, a three-second lock timeout, a ten-second idle transaction timeout and an eight-second client deadline. The client discards the connection if checkpointing fails. After an ambiguous commit, the next attempt locks the PostgreSQL head and repairs the final frame before assigning a new sequence. Replay resolves a preparation whose hook could not acknowledge it using the observed refs.

The merge worker keeps the full lease backoff on database errors. Migration 0071 separates the monotonic lease claim counter from the budget for recorded execution failures and retargets. Existing intents start with a fresh failure budget because historical lease claims do not identify which failures were chargeable. The worker removes stale Git ref locks under the repository guard before replay.

If PostgreSQL commits before the disk write finishes, replay verifies the preceding chain and reconstructs the final frame from PostgreSQL. Replay can discard a torn suffix after authenticating the surviving prefix. An unexpected complete frame, a modified frame, a gap in required history or the loss of more than the final frame fails closed. Restore storage and metadata from a matching backup if the required bytes cannot be recovered.

Before committing a new checkpoint, the server syncs the previous head's live file and its directory under the PostgreSQL head row lock. A process crash can leave complete frames in page cache or leave a newly created or renamed live file visible before its directory entry is durable. The next writer syncs both even when it repaired a missing frame or performed no rotation itself. If a host crashes before the next checkpoint commits, PostgreSQL still has the previous frame's recovery bytes. If the host crashes after the commit, both the previous frame and the directory entry leading to it are durable, and PostgreSQL has the new frame's recovery bytes.

### Rotation and backup

The writer can rotate the applied prefix when the live journal exceeds 4 MiB. Rotation preserves the exact bytes, syncs the archive and its directory entry before replacing the live journal, and syncs the directory again after the live rename. A prefix digest indexed by sequence lets replay authenticate the live segment and any archived suffix it uses. One digest row per frame keeps this work bounded by the retained live journal in ordinary pushes.

Repository deletion and delete reconciliation repair any checkpointed tail under the repository guard before moving storage to trash. A resumed delete can also repair a directory that already moved.

Backup format 5 records the PostgreSQL head from the exported dump snapshot in the encrypted manifest. While writers are stopped or drained, backup authenticates the complete journal chain with any missing final frame from that head before repairing a short or torn live tail. Backup repairs the journal under the repository lock before the snapshot, so it can proceed after PostgreSQL recovers even when maintenance has paused reconciliation. Backup hashes the complete archive and live chain, including journals in repository trash, after `pg_dump` finishes and the exporting transaction closes. The 10-second pool idle timeout is disabled locally on the exporter during snapshot capture and dump import. Restore compares the manifest heads against the restored PostgreSQL heads before publishing storage. The database dump includes the prefix index and recovery frame. Keep it with the matching storage snapshot. Formats 1–4 retain their historical verification rules and need the upgrade procedure after restore.

### Upgrade

1. Take the installation offline on every host that can write its storage. Disable automatic restarts for old services and drain or stop every writer, including SSH sessions, merge workers, standalone writers and their Git and hook children. A Git child that already passed the legacy prepared hook can still publish, so verify all such children have exited. Take a backup with the old version under this fence and verify the integrity and provenance of its journals and archives.
2. Run the new binary's migration against the database while keeping the offline fence. Migration 0070 marks only existing repositories as eligible for re-anchoring. New repositories get an empty trusted checkpoint. Older servers reject the migrated schema on startup.
3. Run `githearth-server serve --legacy-writers-stopped`. The flag confirms the offline checks, including on hosts that share storage but expose no local socket. Startup rejects active legacy hook sockets even with the flag. It atomically replaces the shared hook wrappers, strips the variables required by legacy file-only hooks, and uses a versioned checkpoint request and a capability from the upgraded service. A legacy Git child that has yet to prepare cannot pass the upgraded hook.
4. Before accepting traffic, the server reads each eligible repository's live and archived frames, checks sequence continuity and the metadata high-water mark, and removes a torn live tail. It removes a redundant legacy rotation archive only when its surviving bytes match the intact live prefix. It stores the chain head and prefix index and clears eligibility in the same durable transaction. Reuse the flag on restart if eligible repositories remain. Complete legacy frames are trusted at this boundary because earlier versions recorded no independent proof.
5. Take a format 5 backup after startup. For a rollback to the old binary, restore the pre-upgrade backup as a matched database and storage pair.

## Consequences

Publication adds PostgreSQL checkpoint writes to Git's prepared and outcome callbacks. Pushes read the bounded live segment, plus any archive suffix needed by a pending recovery marker. Backup and the one-time upgrade read the full history. Retain all journal frames and their PostgreSQL prefix rows together, including journals in repository trash. Trash with a nonempty checkpoint or pending re-anchoring is exempt from expiry. Pruning requires backup support for a trusted retained-history boundary that preserves the preparations targeted by pending markers.

### HTTP push benchmark

Run `TMPDIR=/tmp/ghja scripts/benchmark-journal-push.sh f1c7308` with
`GITHEARTH_TEST_DATABASE_URL` pointing to a disposable PostgreSQL instance
and `/tmp/ghja` created. The script extracts the main revision into a temporary
directory and compiles the same harness against both revisions. The two build
profiles keep the embedded hook executable paths separate in a shared
`CARGO_TARGET_DIR`.

The harness runs real Git smart HTTP pushes with an access token. Each writer
fast-forwards its own repository by one empty commit per push, in a separate
organization. Writers share two prewarmed PostgreSQL connections. The harness
performs eight warmup pushes and measures 100 pushes per writer. Push latency
runs from starting `git push` to its successful exit. Throughput uses elapsed
wall time across all writers. Pool wait is SQLx acquisition latency, including
its connection health check, sampled across requests and replay during the
measurement window.

The round-5 run used an Apple M5 with macOS 26.6, Git 2.50.1, debug Rust
builds and PostgreSQL 17.12 in Docker. The checkpoint branch includes
directory syncs and retains a pool slot through publication. The host was
also running CI, so these measurements reflect host load as well as code
differences.

| Revision | Writers | Push p50 / p99 (ms) | Pushes/s | Pool wait p50 / p99 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Main `f1c7308` | 1 | 142.74 / 449.71 | 5.25 | 0.384 / 1.813 |
| Checkpoint branch | 1 | 195.83 / 317.51 | 4.85 | 0.411 / 1.546 |
| Main `f1c7308` | 4 | 395.14 / 585.40 | 10.33 | 0.827 / 14.474 |
| Checkpoint branch | 4 | 609.08 / 1475.40 | 5.54 | 7.870 / 172.966 |
