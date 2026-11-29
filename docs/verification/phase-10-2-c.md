# Phase 10.2.c protected merge recovery

The recovery suite uses real Git repositories and PostgreSQL. Each pull request
requires an approval and a successful `ci` status bound to the prepared
candidate. The candidate differs from both branch tips. Restart simulations
construct a new server state over the same Git and PostgreSQL data. The tests
advance lease deadlines in PostgreSQL to exercise reclaim without waiting for
the configured timeout.

| Interruption | Verification |
| --- | --- |
| Restart after successful candidate preparation response | A fresh server returns the original preparation through both the idempotency receipt and the candidate API. The target stays at its original tip without protected evidence. |
| Restart after successful approval and check responses | Replayed writes return the original receipts and leave a single review and check. Merge admission binds their candidate ID and commit. An interruption after the worker persists the candidate leaves the target unchanged. Lease reclaim publishes that exact commit. |
| After Git publication, before the metadata commit | A deferred PostgreSQL trigger rolls back merge metadata after the real journal hook commits the ref. Backup rejects a contradictory late abort and accepts a valid one even after a later update moves the same ref. Reconciliation on both the source and restored installations completes the same intent against the already-published commit. |
| During journal replay | A failed cursor update stops replay after merge metadata commits. Restart reuses the recovered marker at the journal tail. The cursor stops at the merge preparation while the intervening transaction's metadata write is blocked. Two reconciliations leave a single merge audit event, outbox event and target ref update. |
| During auto-merge queue drain | An interrupted trigger-to-intent commit leaves the trigger durable and the target unchanged. A fresh worker uses the committed evidence to create the intent. After a second interruption, a failing check makes the recovered intent stale. Fresh successful evidence permits one publication of the tested commit. |

Replay and backup journal verification now match a recovered marker to its
prepared record even when another transaction intervenes. Both check the
retained ref history for late and sequence-bound outcomes, including markers
immediately after their preparation. The regression test covers an aborted
`A→B` attempt with a forged adjacent commit marker followed by a genuine
`A→C` commit. Replay rejects the journal before changing push metadata or
advancing the cursor, and backup rejects the snapshot. Replay follows physical
record order and avoids duplicate recovery markers when the database cursor
write fails.

The source API reads Git objects directly, so index rebuild parity is
inapplicable. The revision-pinned tree response is identical across restart
and encrypted backup/restore, and the restored review still names its tested
candidate ID and commit. [Source API](../../crates/githearth-server/src/browse.rs)

Run all six tests against a disposable PostgreSQL database with
`GITHEARTH_TEST_DATABASE_URL` set and PostgreSQL client tools available.
[Test source](../../crates/githearth-server/tests/merge_interruption.rs)

```sh
cargo test --locked -p githearth-server --test merge_interruption -- --ignored
```

On 2026-11-29, all six tests passed against Docker PostgreSQL 17.12 with
Git 2.50.1 on commit `1b77b35999aee2ec3449553a9b07b152afa277b5` plus the
round 3 working-tree changes. The targeted server run passed 149 tests,
including those six. All 23 Git journal tests, formatting, and workspace Clippy
with warnings denied also passed.

## Repairing ambiguous legacy markers

Replay and backup verification stop when a legacy UUID-only outcome marker
could belong to multiple preparations with the same operation UUID. Stop the
server and preserve the repository, its live and rotated journals, and the
matching PostgreSQL state before attempting repair.

Find the marker at the reported sequence and use its operation UUID to identify
the candidate preparations. Compare their ref updates with evidence such as
retained reflogs, known-good snapshots, and PostgreSQL push and ref-update
records. The current ref tip alone may match several histories. If the outcome
can be established for each attempt, have the journal repaired offline on a
copy. Re-encode the affected frames with valid checksums. Keep one outcome
marker per proven preparation and set its `prepared_sequence` field to that
preparation's sequence. Preserve the preparation sequences, the journal's last
sequence, and the ordering of the remaining records. Reconcile affected
metadata with the verified history before resuming writes.

If the mapping cannot be proven, restore a known-good matching PostgreSQL and
storage backup into a fresh destination, then reapply independently verified
changes. Verify replay and a fresh backup before reopening the repository for
writes. [Backup and restore procedure](../operations/backup-restore.md)
