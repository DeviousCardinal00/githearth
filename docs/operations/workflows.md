# Workflow compatibility and local qualification

Phase 13.1 implements a versioned GitHub Actions YAML subset and PostgreSQL
scheduling for Hybrid repositories. [ADR 0018](../decisions/0018-workflow-scheduling.md)
describes the runner and fork admission contracts.

## Compatibility matrix

The [YAML fixtures](../../crates/githearth-server/tests/fixtures/workflows) and
[workflow tests](../../crates/githearth-server/tests/workflows.rs) exercise the
following behavior.

| Feature or fixture | Result |
| --- | --- |
| `events-and-dag.yaml`, `manual.yaml` | Accept integer `version: 1`, 1–64 jobs and 1–64 steps per job in a definition up to 64 KiB. String or list `needs` dependencies must succeed before a job is eligible. |
| `push` and `pull_request` | Accept plain event names or literal `branches` allowlists. A pull request filter matches the target branch. A nonmatching event or branch schedules nothing. |
| `workflow_dispatch` and `schedule` | Accept explicit dispatch. A schedule dispatch can store a due time up to 30 days ahead. An external timer supplies each occurrence. Cron YAML returns `unsupported_syntax`. |
| `pull-request-target.yaml`, `workflow-run.yaml` | Return `unsupported_event` with `pull_request_target` or `workflow_run` as the detail. This also applies when dispatch parses an event name. |
| Fork pull request | Before admission, the target organization owner approves the exact source SHA. The source ref journal binds the approval generation. A subsequent committed source update revokes approval and cancels active runs, even after a force-push back to the approved SHA. A missing approval returns `fork_approval_required`. A SHA inconsistent with the journal returns `stale_pull_request_head`. |
| `uses: tools/verify/check@<sha>` | Accept an installation repository, optional subdirectory and full lowercase 40- or 64-hex commit pin. The compiled plan carries that identity. |
| `external-action.yaml` | Accept an explicit `https://host/owner/repository[/path]@<sha>` when the exact `https://host/owner/repository` is on the installation operator's allowlist. Otherwise return `external_action_denied`. |
| `floating-action.yaml`, `invalid-action-path.yaml` | Missing, abbreviated or floating action pins return `action_pin_required`. Invalid source paths return `unsupported_action_source`. |
| `matrix.yaml`, `expression.yaml`, `reusable-workflow.yaml` | Return `unsupported_syntax`. Job-level `uses`, variables, secrets, permissions, concurrency groups, event types and path filters are also outside v1. |
| `version.yaml`, `missing-version.yaml`, `invalid-yaml.yaml` | Return `unsupported_version` for a missing or unsupported version and `invalid_yaml` for malformed YAML, anchors or aliases. |
| `branch-glob.yaml`, `cycle.yaml`, `unknown-runner.yaml` | Return `unsupported_event_filter` for branch globs, `invalid_workflow` for cyclic or unknown dependencies and `unsupported_runner` for a runner other than `dedicated`. |
| Cancellation, deadline and retry | Cancellation fences active attempts, signals the worker backend and prevents queued jobs from starting. The first claim starts a deadline of 1–60 minutes (default 10). An expired deadline records `deadline_exceeded`. An explicit retry resets only the selected failed job; previous successes remain valid. |
| Enrollment and leases | Only the enrolled organization can claim. Expired or revoked credentials cannot claim, renew or finish. Lease recovery retains the deadline and advances the attempt number on reclaim. Duplicate and stale results cannot overwrite the winning result. |

## Dispatch and runner protocol

Use `githearth-server workflow dispatch` to submit a specific revision and a
definition on stdin. This command is a trusted installation-operator entry
point. Resolve the definition and event against the repository before submitting
them. Use a stable dispatch UUID per event and definition to deduplicate a retry.
The operator can provide exact external repository allowlist entries with
`--allow-external-action`. `workflow approve-fork`, `enroll`, `revoke`,
`cancel` and `retry` provide the corresponding control operations.
Git pushes update fork approval state. A caller supplies push, pull request and
timer events to dispatch; repository workflow discovery and event fan-out
are outside this entry point.

The trusted runner adapter calls `claim`, `renew` and `finish` or uses
`work_once` with an `Executor`. Enroll on behalf of an organization owner.
Capture the one-time bearer credential securely. The database keeps its hash.
The holder, attempt, lease, enrollment and deadline fence each write.
Lease loss allows up to three claims before an explicit retry is required.
The worker observes cancellation or revocation through renewal, normally
within one control poll. An executor must kill its guest when stopped or
dropped. The server reaps deadlines and lost leases even without a runner.

## Isolation and qualification

The `workflow work-once` command reads a runner credential from stdin and
processes one eligible job with the local executor, which refuses execution
with `isolation_unavailable`. Tests use a
deterministic backend that recognizes compiled plans and records fixture
outcomes without executing their scripts or fetching actions. PostgreSQL tests
cover organization routing and result fencing (U42 and the single-node portion
of U44c), fork approval (U40), action source policy (U43), compatibility (U44a)
and cancellation signals, deadlines and retries (the control-plane portion of
U44b). CI execution requests carry no forge credentials, secrets or shared
storage handles. The existing user token endpoint cannot mint credentials for
workflow-managed runs.

Production source fetching, action fetching and caching, physical job
termination, workspace and artifact isolation, read-only job-token delivery,
egress, CPU, memory and disk limits, and secret redaction require a qualified
Firecracker Linux/KVM backend or a separate organization-dedicated runner
environment. These controls have no local execution qualification (U41, U44
and the physical portions of U43 and U44b). The Rust runner interface defines
the control-plane seam. A remote transport and Scion-only checkout are pending.
Candidate check publication and durable logs, artifacts, cache, retention and
quota (U39 and U44d) belong to 13.2. Cluster leader-change fencing belongs to
Phase 14.
