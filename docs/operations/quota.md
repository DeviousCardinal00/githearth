# Storage quota

`repository_quota_bytes` (env: `GITHEARTH_REPOSITORY_QUOTA_BYTES`) sets a
per-repository on-disk size limit and `organization_quota_bytes` (env:
`GITHEARTH_ORGANIZATION_QUOTA_BYTES`) sets the total for one organization. Defaults: 5 GiB and 50 GiB. `0` disables a
quota. Valid range: `0` or `1 MiB`–`1 TiB`, and a non-zero repository quota may
not exceed the organization quota.

**What is counted.** Repository usage includes regular files under `objects/`,
objects staged in push quarantine, and all authenticated journal frames,
including archived segments. Symlinks are never followed. Organization usage
includes the object trees of its non-deleted repositories and the journal
frames of all its repositories, including those in trash or retained after
expiry. Expiry reclaims Git objects and preserves the existing journal charge.
The object store's large objects use their own per-organization ledger
(ADR 0014 §1).

**When it is checked.** The pre-receive hook measures the target's Git objects
and quarantine before Git moves them out of quarantine. The server measures
the organization's other object trees before launching receive-pack. For
merges and suggestions, the server measures the objects after building the
candidate and before the ref update. A full fork's initial object copy is
charged in subsequent quota checks.

Before publishing any ref transaction, including a tag-only push or ref
deletion, the server adds the encoded preparation frame and a 512-byte
reservation to the measured usage. The reservation covers the outcome or a
recovery marker. The checkpoint transaction records the preparation and its
reservation together. The outcome or recovery replaces the reservation with
the actual marker bytes without another quota decision. A refused preparation
leaves refs unchanged. Any objects already written by a refused publication
become eligible for housekeeping once they are unreachable and old enough.
A failed measurement refuses the write.

**Cost.** Each publication measures the relevant object trees once. The
PostgreSQL checkpoint increments the journal byte count by the encoded frame
size. Quota checks read those counters without walking journal files or
archives, and organization preparations serialize their journal charge with
the checkpoint commit.

Repacking changes the measured size of `objects/` and can bring the
organization back under its quota.

**How to raise it:** increase `repository_quota_bytes` or
`organization_quota_bytes` in configuration, or set either
`GITHEARTH_REPOSITORY_QUOTA_BYTES=0` / `GITHEARTH_ORGANIZATION_QUOTA_BYTES=0`
to disable it. Restart the server.

**How space is freed:** deleting refs does not free space by itself, because
`gc.auto` is 0. Scheduled [housekeeping](housekeeping.md) repacks the repository
and removes unreachable objects once they are older than
`housekeeping_grace_seconds` (default eight days). After it runs, the next push
sees the smaller `objects/` size, so a push refused with "repository storage
quota exceeded" can succeed once housekeeping has reclaimed the deleted history.
Check when it last ran:

```sql
SELECT bytes_before, bytes_after, last_run_at, last_outcome
FROM repository_housekeeping WHERE repository_id = '<uuid>';
```

To reclaim space immediately rather than waiting for the schedule, stop the
server and run `githearth-server housekeeping --repository <uuid>`: the lock is
in-process only, so the command must not run beside a live server (see
[housekeeping](housekeeping.md#running-it-by-hand)). It uses the same grace
period, so objects younger than the grace period stay. Lowering
`housekeeping_grace_seconds` shortens the wait but also shortens the grace that
protects an unreconciled push or a just-created object before it is reachable
(see [housekeeping](housekeeping.md#configuration)); a recorded merge-candidate
keep point and a pull-request head pin are not governed by the grace period,
because they are explicit and are held for as long as their row says.

A pull request's head and base, and their reachable history, are kept by pins
for `housekeeping_pin_retention_days` (90 by default) after the request closes
(open requests are re-pinned on every run; closing or merging starts the
window). Those objects remain inside `objects/`, so they count toward the
quota exactly like reachable objects; a pin protects them from pruning, it does
not exempt them from the limit.

A fork pull request's head is also copied into the **target** repository (the
pull request diffs, code-owner checks and mergeability resolve it there) and
pinned there, so those bytes are charged to the **target organization**:
they are part of the target's measured `objects/`, and
`repository_fork_fetches` records how many bytes and fetches each fork has
cost it. One copy may add at most `housekeeping_fork_fetch_limit_bytes`
(64 MiB by default) to the target; a larger head is refused before it is
copied, and the pull request renders from the fork's own pinned copy instead.
