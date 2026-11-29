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
prepared record even when another transaction intervenes. Both validate the
late outcome against the ref values at that transaction's boundary. Replay
follows physical record order and avoids duplicate recovery markers when the
database cursor write fails.

The source API reads Git objects directly, so index rebuild parity is
inapplicable. The revision-pinned tree response is identical across restart
and encrypted backup/restore, and the restored review still names its tested
candidate ID and commit. [Source API](../../crates/githearth-server/src/browse.rs)

Run the [four scenarios](../../crates/githearth-server/tests/merge_interruption.rs)
against a disposable PostgreSQL database with `GITHEARTH_TEST_DATABASE_URL` set
and PostgreSQL client tools available.

```sh
cargo test --locked -p githearth-server --test merge_interruption -- --ignored
```

The four recovery tests passed against Docker PostgreSQL 17.12 with Git 2.50.1.
The full server suite, including PostgreSQL tests, passed all 1,556 tests.
Formatting and workspace Clippy with warnings denied also passed.
