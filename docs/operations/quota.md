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

**When it is checked.** Pre-receive measures the target's permanent and
quarantined objects. The server checks that usage together with the other
repositories' permanent objects, the checkpointed journal totals, and space
for the proposed preparations and outcomes. It reserves the combined budget
before Git migrates quarantine. A quota refusal at pre-receive leaves the
incoming objects in quarantine for Git to discard. Merges and suggestions
measure objects after building the candidate and before the ref update. Any
candidate objects written there can be reclaimed once they are unreachable
and old enough. A full fork's initial object copy is charged in subsequent
quota checks.

A repository at either limit has a 4 MiB journal allowance for ref deletions
and non-fast-forward updates to already reachable objects with no quarantined
bytes. The checkpoint charges each preparation and its outcome reservation
to this allowance. It starts unused at cutover and resets on a preparation
that fits within the normal quotas. These frames still count toward total
journal usage.

**Cost.** Organization admission serializes quota measurement and reservation
in a short transaction. It reads PostgreSQL journal counters and measures
the relevant object trees, using a reserved projection for each receive-pack
that has yet to checkpoint its first preparation. Each preparation consumes
its allocation and reserves 512 bytes for an outcome or recovery marker.
The marker replaces this reservation with its actual size. The operation
releases unused capacity when it finishes, with expiry covering interrupted
cleanup.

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

## Scion-only preview

Scion publication enforces `repository_quota_bytes` and
`organization_quota_bytes` before writing file payloads. It charges each
regular payload or publication temporary file in a repository by its size.
Identical file bytes reused within the same repository consume one object.
The same bytes in two repositories occupy and count in both namespaces.
Historical and detached revisions keep their file objects, so those bytes
continue to count while the repository is active. Deleted repositories
stop counting toward the organization total when their tombstone commits,
and housekeeping reclaims unpinned history after the configured grace period.

An organization filesystem lock serializes concurrent publications through
object durability and metadata commit. The lock stays held through the disk
write if PostgreSQL times out the publication transaction. Publishers use a
permanent, writable lock file at `locks/scion-quota/<organization-uuid-without-hyphens>.lock`
under the storage root. Leave these files in place and stop all Scion writers
before upgrading from a build that locks directories.

Run Scion writers on a single host. Multiple writer hosts sharing a storage
mount are unsupported until qualified in [Phase 14](../plan/08-delivery-backlog.md#phase-14--single-region-distributed-operation).
Shared mounts must propagate locks across clients. NFS options such as
`local_lock=flock` keep those locks local to each client. On Linux, `doctor`
warns when it detects NFS at the Scion storage root. See [Linux flock(2)](https://man7.org/linux/man-pages/man2/flock.2.html).

A fresh edit that would exceed either limit receives HTTP 507. An accepted
operation can replay its original receipt after the limit is lowered.
