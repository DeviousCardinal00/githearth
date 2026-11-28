# ADR 0006: Durable job execution

Date: 2026-11-07.

**Accepted for phase 5** in PR #63 on 2026-11-07. The M4.1 outbox relay supersedes two statements in the Constraints below and changes the attempt budget, both recorded at the end of this document; the rest of the jobs design is unchanged.

Domain handlers enqueue work in the application transaction. The runner claims jobs, retries failures and recovers expired leases. The [phase 5 delivery backlog](../plan/08-delivery-backlog.md#delivery-5) records the acceptance checks.

## Constraints

- **Single binary.** Jobs run inside `githearth-server`, on its PostgreSQL pool. This is for in-process consumers (notifications and search indexing first, webhooks later), not CI runners.
- **The outbox is never delivered.** `outbox_events` rows (migration `0001_foundation.sql`) are written in the domain transaction by `crate::event`, `pushes.rs` (`repository.pushed`) and `merge_intents.rs` (`pull_request.merged`). Nothing reads them and nothing sets `delivered_at`.
- **Fencing.** The [qualification matrix](../plan/07-qualification-and-decisions.md) Jobs row requires fencing and "no stale winning result". `merge_worker.rs` already has the pattern this ADR generalizes:
  - an atomic `FOR UPDATE SKIP LOCKED` claim;
  - a per-process lease holder;
  - fenced updates on (holder, attempt);
  - an attempt cap.

  Issue #56 is the lesson that a claim query needs its own index.

## Decision: a `jobs` table

The claim loop polls a new `jobs` table, not `outbox_events`.

**Why not claim outbox rows directly:**
- The outbox is the audit-linked integration log. One domain event can need zero, one or several jobs.
- Retries, scheduling and dead jobs need columns the log shouldn't carry.

`outbox_events` is unchanged. Whether a future external relay sets `delivered_at` is out of scope.

| Column | Meaning |
| --- | --- |
| `id` | Primary key |
| `organization_id` | Scope, nullable; `REFERENCES organizations ON DELETE CASCADE`, so deleting an organization leaves no orphan jobs |
| `kind` | Handler key, e.g. `notification.merged` |
| `payload` | `jsonb` handler input: IDs only, never content (see the handler contract) |
| `dedupe_key` | Unique per `kind` while `pending` or `running` |
| `state` | `pending`, `running`, `done` or `dead` |
| `not_before` | Earliest time the job may run |
| `attempt`, `max_attempts` | Attempts so far; the limit (default 5, overridden per `enqueue` by a kind that needs a longer budget) |
| `lease_holder`, `lease_expires_at` | The current claim |
| `last_error` | Last failure reason, kept on `dead` |
| `created_at`, `updated_at` | Timestamps |

The indexes:
- **Claim:** `jobs_claimable` on `(not_before) WHERE state = 'pending'`.
- **Recovery:** `jobs_running_expiry` on `(lease_expires_at) WHERE state = 'running'`.
- **Dedupe:** a unique index on `(kind, dedupe_key) WHERE state IN ('pending','running')`.

## Component responsibilities

| Domain handlers | Job runner |
| --- | --- |
| `jobs::enqueue` calls in domain transactions | `jobs` migration (columns and indexes above) and `jobs::enqueue` |
| Real handlers per `kind`, idempotent (below) | Runner: claim loop, leases, fencing, recovery, backoff, dead jobs |
| Choosing which domain events get jobs | Handler registry, concurrency, per-job timeout, shutdown |
| | `doctor` `jobs` check; retention sweep of `done`; test handlers |

The jobs module defines the table, runs its queries and exposes the interface used by domain handlers.

## Narrow interface

The domain handler enqueues the job inside the domain transaction. The job and the domain change commit together.

```rust
jobs::enqueue(tx: &mut PgConnection, kind: &str, payload: serde_json::Value,
              dedupe_key: &str, delay: Option<Duration>) -> Result<(), sqlx::Error>
```

- **Duplicates:** a duplicate `(kind, dedupe_key)` that is still active is a no-op (`ON CONFLICT DO NOTHING`), not an error.
- **Scheduling:** `delay` sets `not_before = now() + delay`; `None` means now. The server has no time crate, so delays stay intervals in SQL.

The application registers one handler per `kind` at startup.

```rust
type Handler = fn(&AppState, &Job) -> BoxFuture<'_, JobOutcome>;
enum JobOutcome { Done, Retry { after: Duration, reason: String }, Failed { reason: String } }
```

**Runner outcomes**
- **`Done`:** the job is finished.
- **`Retry`:** the job runs again after at least `after`.
- **`Failed`:** a permanent failure. The job goes straight to `dead`, without more attempts.

**Errors without an outcome:** the runner treats a handler panic or a per-job timeout as `Retry` with its configured backoff and a recorded reason. There are no other error types.

## Claim, lease and fencing

```sql
UPDATE jobs SET state = 'running', attempt = attempt + 1, lease_holder = $1,
       lease_expires_at = now() + $2 * interval '1 second', updated_at = now()
WHERE id = (SELECT id FROM jobs WHERE state = 'pending' AND not_before <= now()
            ORDER BY not_before FOR UPDATE SKIP LOCKED LIMIT 1)
RETURNING *
```

**Lease length:** the lease is `2 × job_timeout_seconds`. A live worker always finishes, or abandons the job at the timeout, before its lease expires. So a job is claimed again only when its process has died.

**Fenced writes:** every write after the claim is fenced on `id`, `state = 'running'`, `lease_holder` and `attempt`. A worker whose lease expired and whose job was claimed again changes nothing: there's no stale winning result.

**Lease holder:** one UUID per process, as in `merge_worker.rs`.

**Recovery:** a `running` job whose lease expired goes back to `pending`, keeping its `attempt` count. That happens in a fenced update in the same poll, using `jobs_running_expiry`.

**Poison pills:** the claim increments `attempt`, so a job that kills its process reaches `attempt = max_attempts` and then has its lease expire. Recovery therefore sends it to `dead` with `last_error = 'lease expired'` when `attempt >= max_attempts`. A crash loop ends after `max_attempts` claims instead of claiming forever.

## Retry and dead jobs

| Event | Result |
| --- | --- |
| `Done` | `state = 'done'` |
| `Retry`, panic or timeout, with `attempt < max_attempts` | `state = 'pending'`, `not_before = now() + delay` |
| The same, with `attempt = max_attempts`, or `Failed` | `state = 'dead'`, `last_error` kept |
| Lease expired (process died), `attempt < max_attempts` | Back to `pending` |
| Lease expired, `attempt >= max_attempts` | `state = 'dead'`, `last_error = 'lease expired'` |

- **Delay:** `max(after, base × 2^(attempt−1))`, with ±25% jitter, capped at 10 minutes. `base` is 1 s.
- **Dead jobs:** kept until an operator deletes them, and never claimed again.
- **Dedupe after a job ends:** `done` and `dead` jobs are outside the dedupe index, so the same key can be enqueued again later.

**Handler contract.**
- **Idempotent, because delivery is at-least-once.** A job can run more than once: after a crash, after a timeout whose handler had already done the work, or after a retry. A second run with the same payload must have the same effect as one run.
- **Stable keys.** Any side effect is keyed on a stable ID in the payload, such as the outbox event ID or the merge's `journal_sequence`.
- **IDs, not content.** Payloads carry identifiers, for example the outbox event ID and the pull request ID, never content. `dead` jobs are kept indefinitely, so they mustn't retain private data. The handler loads current data when it runs.

## Bounds and shutdown

- **Concurrency:** `job_concurrency` slots (default 4), separate from `git_slots`.
- **Timeout:** each handler runs under `job_timeout_seconds` (default 60).
- **Polling, not LISTEN/NOTIFY:** the loop polls every `job_poll_interval_ms` (default 500), and right away again while it keeps finding work. LISTEN/NOTIFY needs a dedicated connection and catch-up logic after a reconnect, and polling an indexed partial predicate is cheap at this scale. Revisit if measurement shows poll load.
- **Shutdown:** stop claiming and wait for in-flight handlers up to their timeout. Return any job still running to `pending` with a fenced update, so a restart doesn't wait for its lease.

## Merge worker

`merge_worker.rs` keeps its own loop for now. Its lease is tied to Git execution (`git_timeout_seconds`), its claim is scoped by repository, and `merged` is owned by `record_merge_result`. Moving it onto the generic runner would add abstraction for one consumer. Revisit when a second Git-backed job appears.

## Observability

`doctor` gains a read-only `jobs` check:
- **Warns** when any job is `dead`.
- **Warns** when the oldest due `pending` job is more than a minute late.
- **Fails** when a `running` job's lease expired more than `2 × job_timeout_seconds` ago. Recovery should have returned it to `pending`, so the runner isn't running.

**Retention:** the runner deletes `done` jobs older than `job_retention_days` (default 7) in a periodic sweep. `doctor` never writes.

## Tests (the phase 5 gate)

`tests/jobs.rs` runs against a real database with test handlers.
- **Duplicate workers:** two concurrent loops run each of N jobs exactly once.
- **Crash mid-job:** a process dies with a job running; after the lease expires, another loop runs it.
- **Poison pill:** a job that crashes its runner every time ends `dead` with `last_error = 'lease expired'` after `max_attempts` claims.
- **Stale completion:** a completion with the old attempt or holder after a reclaim changes nothing.
- **Backoff:** `Retry` and timeouts advance `not_before` within the jitter bounds, and the test observes the next attempt time rather than only the final state.
- **Attempt cap and `Failed`:** the job ends `dead` with `last_error`, and isn't claimed again.
- **Dedupe:** an active duplicate key is a no-op; after `done`, the same key enqueues.
- **Shutdown:** no new claims; a job still running goes back to `pending`.
- **Idempotent redelivery:** a handler that ran but timed out runs again, and its effect is applied once (the test handler's own key).

## Consequences

- Delivery never blocks a domain transaction beyond one `INSERT`.
- Handlers carry the idempotence burden; this ADR states it as their contract.
- Polling costs one indexed query per interval while idle.

## Revision for M4.1: the outbox is delivered

The constraints above say "the outbox is never delivered" and "`outbox_events`
is unchanged. Whether a future external relay sets `delivered_at` is out of
scope." M4.1 supersedes both. The job runner is still not the outbox consumer,
which is the part of this ADR that stands: a relay reads committed outbox rows
and **enqueues one job per registered consumer**, deduplicated on
`(event_id, consumer_id)`.

What changes:

- `outbox_events` gains `(chain, seq)` from the audit chain, unique and indexed
  for the undelivered scan. The `audit_events` sequence is per chain (one per
  organization plus the site chain), so a cutover watermark is one value per
  chain, not one value.
- A `consumers` table holds each consumer's name, job kind, attempt budget and
  event filter, and one position row per chain records its start position. A
  consumer registered after the cutover starts at its registration position and
  receives nothing older; an upgrade writes one watermark per chain, so nothing
  from before the upgrade is delivered. A chain created after a consumer
  registers has no position row and is delivered from its own first event.
- A per-consumer delivery row records attempts, next attempt time and state
  (`pending`, `delivering`, `delivered`, `dead`), so `delivered_at` on the event
  means "the fan-out committed", not "every consumer succeeded". The job key is
  deterministic per `(event, consumer)`, `outbox-deliver:<event>:<consumer>`, so
  two consumers sharing a job kind cannot absorb each other's job.
- The retry budget is a per-enqueue parameter, and the outbox delivery job
  uses a budget that spans hours. The relay enqueues one job per
  `(event, consumer)` with the delivery row's `max_attempts` (default 30) and
  the consumer's backoff cap (default 10 minutes), so the default span is more
  than three hours with a base of 1 s doubling. An ordinary SMTP outage must
  not lose notifications: a 30-minute outage is absorbed inside the budget. A
  consumer that exhausts its budget goes `dead` on its delivery row rather than
  only on the job, the `doctor` command reports it, and an operator can
  `jobs requeue` it; the requeue enqueues a new job from the delivery row under
  a new job key, so the five-attempt default of the generic runner can never be
  the reason an outbox event is lost. One consumer's dead deliveries never
  prevent another consumer from receiving the same event.
- The relay filters by event kind; session events are not fanned out to every
  consumer at scale.
- The three pre-M4.1 notification job kinds stay registered for one release so
  a job queued by the previous release drains after an upgrade. Nothing enqueues
  them any more: the outbox event is the only input to a notification.
- A consumer must have a handler. `outbox::register` refuses one with no job
  kind, so every delivery is enqueued as a job that can run and the event's
  `delivered_at` always has a consumer that can reach it. The schema keeps
  `job_kind` nullable for a consumer that never runs a handler (an audit-only
  record), but registering one is refused: that would be an unbounded queue
  nothing drains, and it would hold `delivered_at` for every future event. The
  notification keys are the source rows the events name (the merge intent's
  `operation_id`, the `review_id`, the `request_id`), not the event id, because
  one source row can produce more than one event (a replayed journal entry) and
  the handler must write one notification for it. This holds for every row this
  release writes, **not** for rows a pre-`0050` release wrote: those keep the
  audit event id in `notifications.event_id`, are not backfilled, and their
  uniqueness is still one notification per event, not per source row. Two
  releases of a merge can therefore still notify twice for a replay that
  happened before the upgrade. A backfill is a follow-up, not part of U12.

A defect found while building M4.1 is recorded here as a requirement: the
`Retry` outcome's reschedule used a PostgreSQL `make_interval(millis => …)`
parameter that does not exist, so the fenced update failed and a retry stayed
`running` until its lease expired. Backoff was therefore never exercised. Any
retry path must have a test that observes the next attempt time, not only the
job's final state.

## Notification handlers and payloads

1. **First jobs:** `pull_request.merged` and review-requested notifications. The handler writes an in-app notification keyed on (event ID, recipient).
2. **`max_attempts`:** 5 for every kind was the phase-5 position and is no
   longer true. It is a per-`enqueue` parameter; the outbox delivery kinds use
   30 attempts with a 10-minute backoff cap, which is the hours-long budget the
   roadmap requires. Other kinds keep 5 until one needs more.
3. **Merge worker:** stays on its own loop for phase 5.
