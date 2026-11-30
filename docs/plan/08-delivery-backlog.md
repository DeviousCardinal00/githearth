# Delivery backlog

Revised November 28, 2026. This is the task and acceptance index for the [forge roadmap](04-forge-roadmap.md#sequence-and-dependencies). Phases 0–7 record the [released experimental Git baseline](https://github.com/DeviousCardinal00/githearth/pull/1#issuecomment-7236738336). Phases 8–22 track the next increments and their verified work, with M11a identity running alongside phases 8–12. A planned gate describes the evidence required for completion.

## How to close work

A subtask closes when its named check produces the stated result on an identified revision. A task closes when its subtasks pass together and the task outcome is demonstrated. A phase closes when all its required tasks and acceptance cases pass on an integrated candidate, the required live checks run, and the evidence records the review decision. Record the command or fixture, commit, artifact digest, expected and observed result, limitations and evidence location. A failing or unrun check stays open. Any team size can execute the backlog.

Add ✓ to the existing backlog item in its PR as soon as its named checks pass. Keep the item ID and acceptance text and link the evidence. Label reviewed or verified candidates with their scope and record merge and deployment as they occur.

## Live qualification before every merge

Run the standard local gates on the integrated candidate. The reviewer also runs that candidate on the private application VM with PostgreSQL on the separate database VM. Record the exact prospective merge commit, current target tip, configuration and migration versions, ARM artifact checksum, test outcomes and disposition. A newer base, a new head or a different merge result requires new candidate evidence. For private staging, the reviewer verifies the artifact and candidate identity before promoting the tested commit. The Phase 10 merge gate consumes candidate-scoped reviews and statuses. Phase 13 qualifies their production by isolated CI. [Merge candidate correction](../verification/m3-signoff.md#the-candidate-binding-gap)

1. Build the candidate in an isolated build environment. Use a separately configured staging service on the app VM, with its own OS user, port, key material, repository root and resource limits. It connects with dedicated credentials restricted to its staging database on the DB VM. Use synthetic data and disposable clones. Review candidate code before admitting it to the private staging hosts. Execute untrusted contributor workloads on isolated runners outside the live data network.
2. For every candidate, exercise readiness, authenticated and denied access to a private repository and one real read/write or clone on the supported path. Run the scenarios affected by the change. For documentation-only changes with identical runtime inputs, compare the artifact identity, exercise the relevant live smoke and test the changed runbook steps in staging.
3. A new storage format, schema, write path or backup change adds upgrade, interrupted-operation, retry and restore checks. Mode-specific tests cover agreement between Git and source API writes in Hybrid, Scion only operations, or whole-installation conversion as applicable. Use bounded scratch filesystems or disposable hosts for resource-exhaustion and host-failure scenarios. Schedule load tests one at a time on this topology and monitor the live service's health.
4. The reviewer records a pass, failure or blocked run against the candidate. Keep the merge pending if a required test fails or the VPN is unavailable. Retain sanitized evidence without credentials. After merge, promote the tested binary during the normal deployment, check production readiness, authenticate, and read a known private revision. A release migration includes its verified backup and recovery procedure.

The M4.1 one-day retention drill applies to changes affecting retention and release qualification. Ordinary merge requests run their focused live checks without adding a one-day wait. [Installation modes and phase gates](09-milestone-decisions.md#installation-modes-and-delivery-order)

On November 28, 2026, the experimental Git release `c47fae32` passed 1,718 tests, reached 95.20% workspace line coverage and passed private ARM staging before deployment. The one-time `chrono` advisory exception applied to that release. The same day, Phase 8 candidate `2473eb6c` passed 1,725 tests with 95.13% line coverage and passed private ARM staging. The strict advisory check failed on that run. [Release sign-off](https://github.com/DeviousCardinal00/githearth/pull/1#issuecomment-7236738336) · [Qualification results](https://github.com/DeviousCardinal00/githearth/pull/1#issuecomment-7236688145) · [Phase 8 candidate review](https://github.com/DeviousCardinal00/githearth/pull/8#pullrequestreview-6097870432)

The November 28 merge decision allows `RUSTSEC-2026-0543` as the sole advisory exception while issue #6 is open. Candidates still require exact review and live qualification, a recorded strict audit result and passing remaining checks, including the audit with that advisory omitted. Production deployment requires its own decision. [Scoped merge exception](https://github.com/DeviousCardinal00/githearth/issues/6#issuecomment-7239994780)

## Delivery phases

| Phase | Deliverable | Milestone | Tasks |
| --- | --- | --- | ---: |
| 0 | [Foundation and integration baseline](#delivery-0) ✓ | M0, M1 | 2 |
| 1 | [Repository lifecycle](#delivery-1) ✓ | M2 | 2 |
| 2 | [Hosted Git](#delivery-2) ✓ | M2 | 2 |
| 3 | [Git and issues workflow](#delivery-3) ✓ | M2 | 2 |
| 4 | [Reviews and protected merges](#delivery-4) ✓ | M3 | 2 |
| 5 | [Merge queue and recoverable alpha](#delivery-5) ✓ | M3, M4 | 2 |
| 6 | [Team alpha and operations](#delivery-6) ✓ | M4.1 | 3 |
| 7 | [Platform services](#delivery-7) ✓ | M4.2 | 3 |
| 8 | [Installation contract and pre-merge verification](#delivery-8) | M4.3A | 3 |
| 9 | [Hybrid reads](#delivery-9) | M4.3B | 2 |
| 10 | [Hybrid writes and review](#delivery-10) | M4.3C | 2 |
| 11 | [Scion only preview](#delivery-11) | M4.4A | 2 |
| 12 | [Scion only recovery and installation conversion](#delivery-12) | M4.4B | 3 |
| Alongside 8–12 | [Identity alongside phases 8–12](#delivery-i) | M11a | 2 |
| 13 | [Isolated CI and workflows](#delivery-13) | M6 | 2 |
| 14 | [Single-region distributed operation](#delivery-14) | M5 | 2 |
| 15 | [Packages, releases, sites and delivery](#delivery-15) | M7a–M7c | 2 |
| 16 | [Search and navigation](#delivery-16) | M9 | 2 |
| 17 | [Planning, documentation and community](#delivery-17) | M8 | 2 |
| 18 | [Portability and integrations](#delivery-18) | M12 | 2 |
| 19 | [Application and supply-chain security](#delivery-19) | M10 | 2 |
| 20 | [Enterprise administration and operations](#delivery-20) | M11 | 2 |
| 21 | [Stable release qualification](#delivery-21) | M13 | 2 |
| 22 | [Optional extensions](#delivery-22) | M14 | 2 |

Phases 0–7 are checked for the experimental Git scope released at `c47fae3`. The M3 correction still leaves automated checks on the exact merge candidate to U39. The M4.1 and M4.2 follow-up records the U09 setup correction, both U19 retention observations and the qualified online recovery point and latency workload. [Release sign-off](https://github.com/DeviousCardinal00/githearth/pull/1#issuecomment-7236738336) · [M3 candidate-binding correction](../verification/m3-signoff.md#the-candidate-binding-gap) · [M4.1 and M4.2 follow-up](../verification/m4-2-followup.md)

<a id="delivery-0"></a>
## Phase 0 — Foundation and integration baseline

**Entry.** Start with the product and metadata contracts.

**Phase is finished when** the local metadata comparison has a recorded decision and all 12 foundation criteria have evidence. [M1 acceptance C01–C12](05-first-milestone.md#deliverables-and-acceptance) · [Foundation verification](../verification/m1-foundation.md)

<a id="task-0-1"></a>
### 0.1 Compare metadata engines

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 0.1.a | Define the transaction fixture ✓ | The same tenant, idempotency and retry assertions run against both candidates. |
| 0.1.b | Run the local comparison ✓ | The results include dataset, concurrency, resource use and restart behavior. |

✓ **Task is finished when** the decision record identifies the provisional engine, its workload and the remaining HA gate.

<a id="task-0-2"></a>
### 0.2 Deliver the server foundation

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 0.2.a | Implement migrations and bootstrap ✓ | A second bootstrap fails and the administrator can sign in. |
| 0.2.b | Connect storage and probes ✓ | Bounded reads and readiness pass on a fresh setup and an upgraded fixture. |
| 0.2.c | Exercise degraded dependencies ✓ | Readiness reports a database outage, the process remains bounded and a healthy restart restores service. |

✓ **Task is finished when** a fresh installation serves an authenticated request after database and server restart.


<a id="delivery-1"></a>
## Phase 1 — Repository lifecycle

**Entry.** Phase 0.

**Phase is finished when** repository creation, rename, archive and deletion preserve the recorded identity and access boundaries through interruption and reconciliation. Operator restore of a deleted repository from trash is U23c in Phase 6.

<a id="task-1-1"></a>
### 1.1 Create repositories and grants

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 1.1.a | Persist IDs and namespace constraints ✓ | Duplicate creates return a documented outcome. |
| 1.1.b | Enforce admission ✓ | An unrelated account cannot list or read the new private repository. |
| 1.1.c | Check concurrent names and grants ✓ | Two conflicting creates produce one owner and a stable, recoverable result. |

✓ **Task is finished when** a private repository appears only to an authorized user and tenant.

<a id="task-1-2"></a>
### 1.2 Recover lifecycle operations

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 1.2.a | Connect metadata to storage ✓ | The sharded repository can be opened after restart. |
| 1.2.b | Exercise rename and deletion ✓ | A stale URL cannot disclose the replacement owner's repository. |

✓ **Task is finished when** retrying an interrupted lifecycle operation converges to one recorded outcome.


<a id="delivery-2"></a>
## Phase 2 — Hosted Git

**Entry.** Phase 1.

**Phase is finished when** two independent clients push and fetch the same private history across a server restart.

<a id="task-2-1"></a>
### 2.1 Serve Git HTTP

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 2.1.a | Bound transport workers and bytes ✓ | Over-limit requests return the documented response. |
| 2.1.b | Connect repository policy ✓ | The same push credential succeeds on its allowed target and is denied outside it. |

✓ **Task is finished when** a real client receives a valid pack and can push an authorized ref.

<a id="task-2-2"></a>
### 2.2 Make acknowledgements durable

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 2.2.a | Journal expected-ref changes ✓ | An incorrect old tip leaves the target unchanged. |
| 2.2.b | Replay interrupted work ✓ | The metadata, audit and outbox each record the operation once. |
| 2.2.c | Cover object formats ✓ | The advertised SHA-1 and SHA-256 repository fixtures clone and retain their respective IDs. |

✓ **Task is finished when** an acknowledged tip survives recovery and an uncertain operation can be resolved.


<a id="delivery-3"></a>
## Phase 3 — Git and issues workflow

**Entry.** Phase 2.

**Phase is finished when** the eight M2 workflow scenarios pass, including fresh restore and isolation, and the resource and scope evidence in the acceptance checklist is recorded. [M2 acceptance checklist](#m2-acceptance-checklist) · [Workflow evidence](../verification/m2-workflow.md)

<a id="task-3-1"></a>
### 3.1 Browse and discuss a change

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 3.1.a | Read paths and history ✓ | Text, binary and missing-path fixtures return the documented results. |
| 3.1.b | Create an issue and retry its comment ✓ | The stored discussion contains one copy of the comment. |
| 3.1.c | Bound browsing output ✓ | Binary, truncated and oversized resources return documented outputs without consuming unbounded memory. |

✓ **Task is finished when** the UI and API show the same commit, file bytes, issue and comment.

<a id="task-3-2"></a>
### 3.2 Exercise restart and recovery

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 3.2.a | Restart mid-workflow ✓ | The authorized account can resume and the outsider is denied. |
| 3.2.b | Restore an independent fixture ✓ | Repository history and sampled issue metadata match. |

✓ **Task is finished when** a clone from a fresh restored instance matches the original private repository.


<a id="delivery-4"></a>
## Phase 4 — Reviews and protected merges

**Entry.** Phase 3.

**Phase is finished when** a reviewed change follows policy and competing merge attempts cannot overwrite accepted history.

<a id="task-4-1"></a>
### 4.1 Track reviews and policy

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 4.1.a | Create and review a draft ✓ | A draft cannot merge and reviewed lines stay attached to their revision. |
| 4.1.b | Apply branch rules ✓ | The accepted and denied fixtures produce the expected audit outcomes. |
| 4.1.c | Exercise threaded reviews and suggestions ✓ | Resolved threads retain the reviewed commit and stale suggestions cannot update a changed target. |

✓ **Task is finished when** a changed source revision invalidates the approval according to policy.

<a id="task-4-2"></a>
### 4.2 Execute one merge

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 4.2.a | Exercise supported methods ✓ | Merge, squash and fast-forward create their documented histories. |
| 4.2.b | Race and retry workers ✓ | A stale candidate is rejected and the winner's result is recoverable. |

✓ **Task is finished when** the expected target moves at most once for the operation ID.


<a id="delivery-5"></a>
## Phase 5 — Merge queue and recoverable alpha

**Entry.** Phase 4.

**Phase is finished when** the M3 exit and queue suites and all 13 M4 scenarios pass. Phase 10 exercises the exact-candidate gap, and Phase 13 runs U39 from a real workflow. [M3 sign-off](../verification/m3-signoff.md) · [M4 sign-off](../verification/m4-signoff.md)

<a id="task-5-1"></a>
### 5.1 Finish queue and transport workflows

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 5.1.a | Exercise queue cancellation and retry ✓ | Duplicate jobs publish one merge result. |
| 5.1.b | Clone and push through both transports ✓ | Returned refs and permission decisions agree. |

✓ **Task is finished when** HTTP and SSH agree on repository contents and permissions, and the queue recovers.

<a id="task-5-2"></a>
### 5.2 Qualify a clean installation

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 5.2.a | Exercise upgrade and disk pressure ✓ | The fixture recovers consistently and the documented errors are observed. |
| 5.2.b | Restore independently ✓ | Storage integrity passes and a real clone matches the original commit. |
| 5.2.c | Check uninstall and mirrors ✓ | The verified mirror retains its refs and the uninstall leaves exactly the data the operator selected to preserve. |

✓ **Task is finished when** install, upgrade, disaster recovery and uninstall evidence identify the tested release.


<a id="delivery-6"></a>
## Phase 6 — Team alpha and operations

**Entry.** Phase 5.

**Phase is finished when** every U01–U23c case has evidence, including pruning the expired head after natural retention and preserving a reachable control.

<a id="task-6-1"></a>
### 6.1 Administer accounts and teams

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 6.1.a | Exercise provisioning, invitations and teams ✓ | Accepted, expired, duplicate and unauthorized actions match the case matrix. |
| 6.1.b | Disable an account and rotate credentials ✓ | New HTTP, SSH and API admissions are denied as specified. |

✓ **Task is finished when** three accounts collaborate through normal UI/API paths, with removal and last-owner protections verified.

<a id="task-6-2"></a>
### 6.2 Protect and reclaim storage

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 6.2.a | Exercise quota, trash and pins ✓ | Reachable content and pinned review history survive maintenance. |
| 6.2.b | Observe U19 on both sides of its deadline ✓ | Before the recorded deadline, housekeeping retains the closed PR head and prunes the unrelated unreachable control. After natural expiry it prunes the head and retains a reachable baseline commit. The evidence records both observations against the original timestamps. |
| 6.2.c | Rehearse restore from trash and transfer ✓ | The original repository ID and issues return and revoked access remains denied. |

✓ **Task is finished when** housekeeping retains every required object and reclaims the expired unreachable head on a real clock.

<a id="task-6-3"></a>
### 6.3 Operate and recover the forge

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 6.3.a | Exercise outbox and administration ✓ | Retries do not duplicate accepted events and diagnostics identify the injected condition. |
| 6.3.b | Restore the encrypted off-host copy ✓ | Verify data/metadata consistency and clone the expected revision. |
| 6.3.c | Resolve the U09 setup failure boundary ✓ | A fresh setup with a supplied URL for an unreachable PostgreSQL service fails before creating installation files and succeeds once PostgreSQL is reachable. |

✓ **Task is finished when** the operator runbooks reproduce the backup, restore, diagnostics and recovery outcomes on separate targets.


<a id="delivery-7"></a>
## Phase 7 — Platform services

**Entry.** Phase 6 supplies the team-alpha foundation. The [M4.1 sign-off](../verification/m4-1-signoff.md) and [M4.2 follow-up](../verification/m4-2-followup.md) record the conditions and evidence for each qualification.

**Phase is finished when** all U24–U30c outcomes have evidence for the specified recovery point and workloads.

<a id="task-7-1"></a>
### 7.1 Store objects and manage scoped credentials

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 7.1.a | Resume and expire multipart uploads ✓ | The periodic reconciler returns the abandoned quota. |
| 7.1.b | Exercise user, service and run tokens ✓ | Out-of-scope, expired and revoked credentials are denied. |

✓ **Task is finished when** objects survive restart and restore, and each principal is confined to its granted scope.

<a id="task-7-2"></a>
### 7.2 Recover secrets and durable data

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 7.2.a | Rotate installation keys ✓ | Every retained secret remains readable and the wrong key produces a clear refusal. |
| 7.2.b | Race writes with the online snapshot ✓ | Pre-snapshot acknowledged content is restored and the gate reopens during encryption. |
| 7.2.c | Verify key custody ✓ | A fresh target with a missing or incorrect installation key fails before publishing a partially restored installation. |

✓ **Task is finished when** a restored installation decrypts the expected secrets with the right keys and refuses an unusable archive.

<a id="task-7-3"></a>
### 7.3 Qualify fairness and portability

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 7.3.a | Measure API, Git and jobs ✓ | Record per-round p95s, actual quota refusals and the uncapped control. |
| 7.3.b | Exercise export, abuse and outbound policy ✓ | Counts, checksums, documented refusals and audit outcomes match U30a–U30c. |

✓ **Task is finished when** the agreed tenant-latency loads pass the twofold bound and the complete export/import fixture matches.


<a id="delivery-8"></a>
## Phase 8 — Installation contract and pre-merge verification

**Entry.** M4.2 evidence is available. The follow-up records the U09 setup correction, the U19 retention observations and the advisory exception for this release. [Qualification follow-up](../verification/m4-2-followup.md)

**Phase is finished when** the reviewed M4.2 upgrade passes the local gates and the exact candidate preserves existing repository IDs, commit IDs, URLs and permissions on the isolated two-VM staging service. The exercise pushes and clones a new repository over both transports, reviews and merges a change, then restores onto a clean target.

<a id="task-8-1"></a>
### 8.1 Restore merge readiness

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 8.1.a | Cover real failure and recovery paths ✓ | The unchanged workspace line gate measures at least 95% on the integrated candidate. |
| 8.1.b | Adopt published Cedar and SSH dependency replacements | The locked build graph for all features and targets has no active `chrono` dependency, existing authorization and SSH workflows pass, and the strict advisory, bans, licenses and sources checks pass. Record the registry versions and any unused optional adapter still listed in `Cargo.lock`. |

**Task is finished when** the standard local gate reports its actual exit code on the candidate and every blocking dependency finding has a recorded resolution.

On November 28, candidate `2473eb6c` passed the unchanged workspace line-coverage gate at 95.13%. The strict advisory check exited 1 on `chrono`. Task 8.1.b, its parent 8.1, and Phase 8 remained open in that review. [Candidate review](https://github.com/DeviousCardinal00/githearth/pull/8#pullrequestreview-6097870432) · [Dependency issue](https://github.com/DeviousCardinal00/githearth/issues/6)

<a id="task-8-2"></a>
### 8.2 Define installation settings and revision identity

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 8.2.a | Persist Hybrid by default ✓ | An old config and an old backup open with their existing Git IDs, URLs and permissions. |
| 8.2.b | Define Scion only and format-tagged revisions ✓ | Inventory existing Git-ID, bare-repository and subprocess dependencies. A setup rerun reads the stored mode and rejects an incompatible data directory before writing. |
| 8.2.c | Publish compatibility capabilities ✓ | Clients can discover the chosen mode, revision algorithms and available transports before their first repository operation. |

✓ **Task is finished when** the schema, setup, capability discovery and compatibility tests agree on two installation-wide values.

On November 28, 8.2 and its subtasks passed the named checks on candidate `2473eb6c`. Hybrid is the supported setup mode. Scion only is reserved for its later installation gates. [Installation and recovery review](https://github.com/DeviousCardinal00/githearth/pull/7#pullrequestreview-6097800877) · [Git dependency inventory](10-git-dependency-inventory.md) · [Capability staging review](https://github.com/DeviousCardinal00/githearth/pull/8#pullrequestreview-6097870432)

<a id="task-8-3"></a>
### 8.3 Establish candidate staging

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 8.3.a | Isolate data and credentials ✓ | The staging role can operate on its database and cannot read or modify the live database or repositories. |
| 8.3.b | Record candidate identity ✓ | Changing the proposed merge commit invalidates its evidence and rerunning on the replacement records its digest. |

✓ **Task is finished when** a reviewer can reproduce which commit and artifact passed on the private ARM app and PostgreSQL VM.

On candidate `2473eb6c`, staging could use its own database and repository directory. Production rejected the staging database credentials and denied the staging account access to the live repository paths. [Staging isolation evidence](https://github.com/DeviousCardinal00/githearth/pull/8#issuecomment-7239597050)

The candidate identity checks reject earlier evidence when the merge commit changes and record the replacement candidate’s artifact digest on rerun. The reviewer rechecked the running artifact for `2473eb6c` on private ARM staging with the separate PostgreSQL VM. [Identity verifier regression](../../scripts/test_verify_staging_candidate.py) · [Staging procedure](../verification/staging-candidate.md) · [Candidate review](https://github.com/DeviousCardinal00/githearth/pull/8#pullrequestreview-6097870432)

<a id="delivery-9"></a>
## Phase 9 — Hybrid reads

**Entry.** Phase 8 contracts.

**Phase is finished when** a scoped remote client can read selected files and a diff at a private immutable revision with measured cost and fresh authorization.

<a id="task-9-1"></a>
### 9.1 Expose the shared read API

On the private two-VM staging installation, a signed-in account read a file by full Git commit ID and the bytes matched fresh HTTP and SSH clones. A token restricted to that repository and the API audience read its metadata (HTTP 200). The same token received HTTP 401 from the file endpoint. This is the starting point for scoped file reads.

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 9.1.a | Authorize scoped reads and extend the existing tree and blob operations ✓ | A token limited to one repository, the API audience and `repo:read` reads paths at a full commit ID. Bounded batches return the correct text, binary and missing-path results. |
| 9.1.b | Implement the remote CLI ✓ | It reads two files plus their diff without downloading a complete repository. |
| 9.1.c | Handle large files and path limits ✓ | The [batch API](../api/batch-read.md) documents truncation and rejects over-budget requests without returning bytes from another repository. |

✓ **Task is finished when** the same revision and paths return the expected Git bytes and typed IDs.

Scoped batch reads, the remote CLI and tree listing limit handling merged on `main`. [Scoped batch reads](https://github.com/DeviousCardinal00/githearth/pull/9) · [Remote CLI](https://github.com/DeviousCardinal00/githearth/pull/10) · [Tree listing limits](https://github.com/DeviousCardinal00/githearth/pull/17)

<a id="task-9-2"></a>
### 9.2 Check access and cost

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 9.2.a | Exercise scoped principals and revocation ✓ | An expired, wrong-repository or revoked credential receives no file data, including from a cache. |
| 9.2.b | Benchmark on the private topology | Report bytes transferred, time to the first file, p95 latency, CPU and memory versus the existing Git workflow on the same fixture. |

**Task is finished when** access tests pass and reproducible cold/warm measurements establish a baseline.

Scoped access and revocation tests merged on `main`. The benchmark harness is ready for a run on the private topology. [Access and revocation tests](https://github.com/DeviousCardinal00/githearth/pull/14) · [Benchmark harness](https://github.com/DeviousCardinal00/githearth/pull/11)


<a id="delivery-10"></a>
## Phase 10 — Hybrid writes and review

**Entry.** Phase 9.

**Phase is finished when** a human and an agent complete one protected review against the exact tested result in both directions.

<a id="task-10-1"></a>
### 10.1 Publish edits through Git

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 10.1.a | [Apply base-relative edits](../api/edits.md) ✓ | Add, modify, delete and rename yield the expected tree and preserve file modes. |
| 10.1.b | Inject a lost acknowledgement and competing writer ✓ | A retry returns the same result and a stale target cannot overwrite history. |

✓ **Task is finished when** one API edit becomes one Git commit and the operation ID resolves a retry.

The edits API and its same-content follow-up merged on `main`. [Base-relative edits and retry coverage](https://github.com/DeviousCardinal00/githearth/pull/16) · [Same-content edits](https://github.com/DeviousCardinal00/githearth/pull/18)

<a id="task-10-2"></a>
### 10.2 Bind approval and checks to the candidate

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 10.2.a | Bring forward U39 ✓ | A changed target or a failure visible only on the merged tree blocks the earlier candidate. |
| 10.2.b | Cross the client boundary ✓ | A Git client fetches the API change, an API user reviews a Git push, and restore reproduces both. |
| 10.2.c | Recover after a server interruption | A restored or reconciled review still points to the commit that passed the protected checks. If the implementation uses a derived source API index, rebuilding it returns the same results at that revision. |

The Phase 10.2.a gate accepts reviews and check results on a prepared commit.
It invalidates old evidence when either tip changes. Phase 13 runs the same
gate with real workflow jobs. [Candidate review contract](../decisions/0004-merge-execution.md#preparing-and-evaluating-a-protected-candidate)

**Task is finished when** the exact tested commit is the one published on the protected target.

The U39 candidate gate, required-check producer binding and cross-client verification merged on `main`. [U39 candidate gate](https://github.com/DeviousCardinal00/githearth/pull/20) · [Required-check producer binding](https://github.com/DeviousCardinal00/githearth/pull/23) · [Producer binding follow-up](https://github.com/DeviousCardinal00/githearth/pull/25) · [Cross-client verification](https://github.com/DeviousCardinal00/githearth/pull/22)


<a id="delivery-11"></a>
## Phase 11 — Scion only preview

**Entry.** Phase 10 establishes the shared write semantics.

**Phase is finished when** a fresh Scion only preview creates divergent history, compares and merges changes, and survives interruption without Git on its normal serving path.

<a id="task-11-1"></a>
### 11.1 Store immutable changesets

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 11.1.a | Publish file objects before metadata | A crash between the two cannot expose a reference to missing data. |
| 11.1.b | Commit changeset, operation and ref outcome | A stale expected tip is rejected and a retry can recover an earlier success. |
| 11.1.c | Collect unpublished contents | A grace-period sweep removes abandoned data and retains contents still needed by in-flight publication. |

**Task is finished when** an accepted revision always resolves to its durable file contents and ordered parents.

<a id="task-11-2"></a>
### 11.2 Serve sparse work and rebuild indexes

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 11.2.a | Read and edit selected paths | The observed network bytes and content match the requested immutable snapshot. |
| 11.2.b | Drop and rebuild a derived index in staging | Comparison, history and authorization match the original at the same position. |

**Task is finished when** the CLI completes a sparse edit/review cycle and index reconstruction returns identical results.


<a id="delivery-12"></a>
## Phase 12 — Scion only recovery and installation conversion

**Entry.** Phase 11. Hybrid remains available independently.

**Phase is finished when** a fresh Scion only restore, a full-installation conversion rehearsal and a comparison with Hybrid pass before Scion only becomes a setup choice.

<a id="task-12-1"></a>
### 12.1 Qualify operations and portability

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 12.1.a | Take an encrypted online snapshot and restore | Compare changesets, file bytes, permissions, protections, forks and review links. |
| 12.1.b | Exercise GC, export and Git interchange | Live content survives, expired content can be reclaimed and unsupported fidelity is reported before conversion. |
| 12.1.c | Publish the fidelity matrix | Tests identify preserved bytes, signatures, IDs, merge parents, symlinks and submodule entries for supported Git interchange. |

**Task is finished when** pins, quotas, deletion and point-in-time recovery hold for Scion only.

<a id="task-12-2"></a>
### 12.2 Rehearse a whole-site cutover

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 12.2.a | Dry-run import and catch-up | Compare tenant IDs, revision mappings, signed object fidelity and cross-repository links. |
| 12.2.b | Fence, switch and rehearse reversal | Record final position, late-write handling and the result of replaying later writes. |

**Task is finished when** one writer is authoritative throughout migration and every acknowledged post-cutover write has a recovery path.

<a id="task-12-3"></a>
### 12.3 Publish setup and measurements

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 12.3.a | Verify clean setup, upgrade and doctor | Each profile requires only its own services and reports supported protocols. |
| 12.3.b | Compare equivalent workloads | Publish idle footprint, CPU, bytes, p95 read/write latency and restore time for Git baseline, Hybrid and Scion only. |

**Task is finished when** both qualified install choices have tested client instructions and reproducible workload results.

[Setup and client instructions](../operations/install.md) · [Profile verification and measurements](../verification/installation-profiles.md)


<a id="delivery-i"></a>
## Parallel identity work — Identity alongside phases 8–12

**Entry.** M4.1 and M4.2. Audit existing implementations before adding work.

**Phase is finished when** all U31–U38c cases have evidence. Email-dependent scenarios use an isolated mail sink.

<a id="task-i-1"></a>
### I.1 Qualify identity and recovery

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| I.1.a | Exercise verified addresses and reset tokens | Expired, reused and wrong-account attempts fail. |
| I.1.b | Exercise OIDC, TOTP and passkeys | Verified linking and loss/recovery fixtures match the case matrix. |

**Task is finished when** each supported account-recovery and sign-in path preserves ownership and rejects a replay.

<a id="task-i-2"></a>
### I.2 Qualify service identities and deletion

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| I.2.a | Audit grants and credentials | A revoked service identity cannot access protected resources. |
| I.2.b | Erase the account or organization fixture | Admission, quota, audit, key custody and retained-history results satisfy U35, U36, U38a and U38b. |
| I.2.c | Qualify the outage path | An unavailable external identity provider does not strand the local break-glass administrator, and the recovery is audited. |

**Task is finished when** service access and tombstone outcomes survive restart and restore.


<a id="delivery-13"></a>
## Phase 13 — Isolated CI and workflows

**Entry.** M11a and the Hybrid candidate contract. Scion only support also requires Phase 12. Parallel implementation can begin earlier.

**Phase is finished when** the single-node portions of U39–U44d pass for the advertised source modes, including rejection of stale attempts and duplicate workers. Phase 14 exercises U44c’s cluster leader-change clause with U52.

<a id="task-13-1"></a>
### 13.1 Schedule and isolate execution

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 13.1.a | Parse versioned workflows | Positive and unsupported compatibility fixtures return the documented results. |
| 13.1.b | Exercise leases and enrollment | A revoked or expired runner cannot claim or publish a winning result. |
| 13.1.c | Define event and workflow compatibility | The fixture matrix covers reusable actions, supported events, fork approvals and cancellation. `pull_request_target` and `workflow_run` return a named unsupported-event refusal. |

**Task is finished when** supported workflows run in their documented isolation boundary and stale workers cannot win. See the [workflow compatibility matrix and qualification boundary](../operations/workflows.md).

<a id="task-13-2"></a>
### 13.2 Bind checks, logs and artifacts

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 13.2.a | Re-run U39 from a real workflow | Changing the tested result invalidates the check in each supported mode. |
| 13.2.b | Exercise retention, quotas and recovery | Logs, artifacts, caches and secrets observe their permissions and retention contracts. |

**Task is finished when** a protected merge consumes its own candidate's results and authorized users can recover retained artifacts.


<a id="delivery-14"></a>
## Phase 14 — Single-region distributed operation

**Entry.** M6 and the relevant single-node source mode. Availability claims require independent machines.

**Phase is finished when** U45–U54 and each backend's failover and restore checks pass on its named topology.

<a id="task-14-1"></a>
### 14.1 Replicate and fence source writes

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 14.1.a | Exercise Hybrid log and object durability | Replayed operations and leadership changes retain all committed objects. |
| 14.1.b | Exercise Scion only log, blobs and refs | Published changesets survive the supported failure and incomplete replicas cannot serve stale writes. |

**Task is finished when** no acknowledged write is lost inside the declared one-node failure model.

<a id="task-14-2"></a>
### 14.2 Qualify metadata and recovery

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 14.2.a | Exercise primary loss and partition | Record write pauses, fencing and the contents of the promoted database. |
| 14.2.b | Move, upgrade and restore a cluster | Placement, mode, tombstones and cross-store positions agree after each operation. |
| 14.2.c | Rehearse mixed-version expansion | Learners complete catch-up before promotion, an N/N+1 upgrade preserves reads, and interrupted placement leaves one authority. |

**Task is finished when** the recorded topology survives each supported fault and can be rebuilt from an external backup.


<a id="delivery-15"></a>
## Phase 15 — Packages, releases, sites and delivery

**Entry.** M6 and the appropriate object-store backend.

**Phase is finished when** publication, retention, deployment and fresh restore pass for every advertised format and source mode.

<a id="task-15-1"></a>
### 15.1 Deliver M7a and M7b storage consumers

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 15.1.a | Qualify LFS, releases and OCI | Digest and revision bindings survive restore, and LFS transport scope is published. |
| 15.1.b | Exercise npm, Cargo, PyPI, Maven, NuGet and generic packages | Real clients verify round trips, immutability and permission denial. |
| 15.1.c | Verify release provenance and retention | Deleting a release applies its retention policy and a restored release references the original signed artifact and revision. |

**Task is finished when** real clients can publish and retrieve the stated registry formats with enforced ownership.

<a id="task-15-2"></a>
### 15.2 Deliver M7c sites and environments

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 15.2.a | Exercise site configuration | Private content and verified-domain routing observe the stated access boundaries. |
| 15.2.b | Exercise environment approval and rollback | The recorded actor, artifact digest and observed deployment outcome agree. |

**Task is finished when** a reviewed artifact deploys to its approved environment and a rollback references a verified artifact.


<a id="delivery-16"></a>
## Phase 16 — Search and navigation

**Entry.** M2 browsing, shared source reads and M5 for cluster claims.

**Phase is finished when** authorized results, recorded index lag and rebuild equivalence pass in each supported source mode.

<a id="task-16-1"></a>
### 16.1 Index code and collaboration

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 16.1.a | Index Git commits and Scion changesets | The fixture's expected files and revisions are found in each mode. |
| 16.1.b | Revoke a user and query again | Result counts, snippets and materialization respect the new access policy. |

**Task is finished when** each result is tied to an immutable revision and current access.

<a id="task-16-2"></a>
### 16.2 Qualify navigation and rebuild

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 16.2.a | Run syntax and symbol fixtures | Supported languages and missing semantic indexes produce documented responses. |
| 16.2.b | Rebuild on a larger corpus | Record lag, p95, index size and matching sampled results. |
| 16.2.c | Bound stale results | An index behind its recorded watermark reports its state and never serves revoked content. |

**Task is finished when** a rebuilt index serves consistent results within the published resource limits.


<a id="delivery-17"></a>
## Phase 17 — Planning, documentation and community

**Entry.** M3, M4 and the M4.2 object store.

**Phase is finished when** a cross-repository planning and documentation workflow survives revocation, restart and export.

<a id="task-17-1"></a>
### 17.1 Build planning and collaboration

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 17.1.a | Exercise forms, labels, milestones and boards | Saved views match data and current permissions. |
| 17.1.b | Exercise discussions, attachments and moderation | Private objects are denied after revocation and moderation is audited. |
| 17.1.c | Cover wiki and issue history after transfer | Moves and exports preserve stable project, issue and wiki links within the new access boundary. |

**Task is finished when** authorized users can create, organize and recover project work across repositories.

<a id="task-17-2"></a>
### 17.2 Version wikis and notifications

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 17.2.a | Edit a wiki through the supported interface | Review, history and restoration identify the same revision. |
| 17.2.b | Exercise notification retries and subscriptions | Recipients, privacy and deduplication match the fixture. |

**Task is finished when** each mode retains wiki revision history and applies delivery preferences.


<a id="delivery-18"></a>
## Phase 18 — Portability and integrations

**Entry.** M4.2 export plus qualified features from M5–M9.

**Phase is finished when** an export restores a complete installation of each mode and integration replays preserve identity and authorization.

<a id="task-18-1"></a>
### 18.1 Round-trip full product data

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 18.1.a | Export each mode | The manifest identifies versions and contains all required data with verified checksums. |
| 18.1.b | Import supported external fixtures | The report lists mappings, unsupported features and loss before activation. |
| 18.1.c | Check secret handling | The portable export documents excluded credentials and restoring it cannot reactivate a revoked credential. |

**Task is finished when** a clean installation reproduces supported history, identities, policies, reviews and retained content.

<a id="task-18-2"></a>
### 18.2 Ship stable integrations

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 18.2.a | Validate API and SDK fixtures | Pagination, retries, scopes and deprecations match the published contract. |
| 18.2.b | Interrupt an import, mirror or webhook | Resume produces one domain outcome, preserves secrets and enforces egress policy. |

**Task is finished when** API clients, webhooks and mode-supported mirrors survive interruption and resumed delivery.


<a id="delivery-19"></a>
## Phase 19 — Application and supply-chain security

**Entry.** M6, M7 and M9.

**Phase is finished when** findings, remediation and provenance trace to the same tested immutable revision or artifact after restore.

<a id="task-19-1"></a>
### 19.1 Ingest and triage findings

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 19.1.a | Submit authorized positive and negative scanner fixtures | Expected findings, deduplication and false-positive handling are recorded. |
| 19.1.b | Exercise private reports and suppression | Access and audit outcomes survive export and restore. |
| 19.1.c | Test remediation and rescan | A genuine fixed fixture closes the prior finding while an unrelated revision cannot falsely close it. |

**Task is finished when** scan results identify their revision and remain within the declared audience.

<a id="task-19-2"></a>
### 19.2 Verify dependencies and provenance

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 19.2.a | Exercise advisory feed delay and recovery | Status exposes the delay and resumes processing correctly. |
| 19.2.b | Check SBOM and signature evidence | Mismatched revisions or artifacts cannot satisfy required checks. |

**Task is finished when** a release exposes its dependency and artifact evidence with visible freshness.


<a id="delivery-20"></a>
## Phase 20 — Enterprise administration and operations

**Entry.** M11a, M5 for cluster claims and integration exports from M12.

**Phase is finished when** deprovisioning, policy, legal holds and recovery work across supported modes at the qualified scale.

<a id="task-20-1"></a>
### 20.1 Enforce identity and governance

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 20.1.a | Exercise SAML/SCIM and policy inheritance | Recorded grants and revocations match the tenant rules. |
| 20.1.b | Apply legal hold and retention | Export, deletion and restore preserve the documented hold boundary. |
| 20.1.c | Test the delegated boundary | An enterprise delegate can administer its own scope and is denied outside it after role changes. |

**Task is finished when** a deprovisioned identity loses admission across the supported surfaces.

<a id="task-20-2"></a>
### 20.2 Operate and recover the installation

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 20.2.a | Exercise quota, audit and monitoring | Operator evidence identifies an unhealthy tenant or subsystem without leaking secrets. |
| 20.2.b | Run disaster recovery and upgrade | Measured recovery point/time and retained permissions match the supported profile. |

**Task is finished when** capacity, alerts and incident recovery are demonstrated on the named topology.


<a id="delivery-21"></a>
## Phase 21 — Stable release qualification

**Entry.** M4.3, M4.4 and M5–M12 required outcomes.

**Phase is finished when** the release manifest ties every required inventory row and advertised mode/topology combination to reviewed evidence.

<a id="task-21-1"></a>
### 21.1 Certify relevant mode and topology combinations

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 21.1.a | Repeat independent clean setup and restore | The supported combinations reproduce their original data and permissions. |
| 21.1.b | Exercise capacity and accessibility | Publish measured loads, failures, thresholds and client compatibility. |

**Task is finished when** published matrix entries have named versions, workload, limits, passing recovery and upgrade drills.

<a id="task-21-2"></a>
### 21.2 Release a reproducible artifact

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 21.2.a | Run all repository gates | Coverage, dependencies, notices, tests, packaging and live evidence pass on the candidate. |
| 21.2.b | Verify release custody | Signatures, SBOM, backup instructions, rollback/roll-forward and known limits ship with the tested digest. |
| 21.2.c | Exercise the published upgrade path | An operator can follow the release instructions from the previous supported build and restore from the verified backup. |

**Task is finished when** the promoted release is traceable to the reviewed source and exact passing candidate.


<a id="delivery-22"></a>
## Phase 22 — Optional extensions

**Entry.** Separate product decision and prerequisites for each selected extension.

**Phase is finished when** a selected extension has its own release evidence and a tested disable or recovery procedure. Unselected modules remain deferred.

<a id="task-22-1"></a>
### 22.1 Qualify regional or federated operation if selected

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 22.1.a | Define the failure and trust model | Record supported partitions, ownership, recovery objective and access boundary. |
| 22.1.b | Exercise interoperation and recovery | Observed outcomes after interruption match that model on independent infrastructure. |

**Task is finished when** each published region or federation guarantee is supported by a failure drill.

<a id="task-22-2"></a>
### 22.2 Qualify workspaces, AI or other optional services if selected

| Subtask | Work | Subtask is finished when |
| --- | --- | --- |
| 22.2.a | Define an opt-in integration contract | Credential scope, egress, retention, isolation and operator controls are documented. |
| 22.2.b | Run the module's acceptance fixture | Disabled installs keep core workflows, and enabled installs pass access, recovery and budget checks. |
| 22.2.c | Publish supported limitations | The selected module ships compatibility tests, resource limits, incident instructions and a documented retirement path. |

**Task is finished when** the chosen module can run, be disabled and recover within the installation's access and cost boundaries.

## Existing milestone acceptance cases

These case IDs remain valid for earlier sign-offs, implementation tests and the new phase gates. The tables carry forward all 67 numbered cases, including the owner's November 27 clarification of the U29 recovery point. The notes below each table identify differences between earlier sign-offs and current behavior.

### M2 acceptance checklist

- Clean installation, login and private repository creation.
- Real Git push/clone and supported browsing operations.
- Issue/comment creation with pagination and idempotent retry behavior.
- Denial to unrelated users and enforcement of archive/protection rules.
- Lifecycle, push and metadata recovery after interruption, including multi-ref behavior.
- Restart and fresh restore preserve Git/metadata relationships.
- Retries do not duplicate comments or events.
- Record whole-workflow resource measurements and required comparison evidence, including unavailable comparison systems and limitations.
- Record remaining scope against the [M2 task breakdown](05-first-milestone.md#m2-first-task-breakdown) and [milestone scope](04-forge-roadmap.md#m2--first-usable-workflow) before declaring the milestone complete.

### M4.1 acceptance cases

| Case | Task | Required outcome |
| --- | --- | --- |
| U01 | [6.1](#task-6-1) | Administrator creates, disables and re-enables accounts; a non-administrator cannot; the last site administrator cannot be disabled |
| U02 | [6.1](#task-6-1) | Password change and administrator reset revoke sessions, access tokens and SSH keys; no default, administrator-chosen or emailed plaintext password |
| U03 | [6.1](#task-6-1) | Failed-login throttling bounds guessing on the browser, the API and Git HTTP and cannot permanently lock out the administrator; the configured values are the ones U18 asserts |
| U04 | [6.1](#task-6-1) | Member add/remove/role change; the last owner cannot be removed, demoted or disabled; changes are audited |
| U05 | [6.1](#task-6-1) | Teams grant repository access; removing a team member or grant denies new admission |
| U06 | [6.1](#task-6-1) | Invitations expire, are single-use and reveal nothing about private organizations to the wrong account |
| U07 | [6.2](#task-6-2) | Repository transfer preserves ID and its non-fork open pull requests; fork pull requests are closed under the audited policy or the move is refused, and the resolved fork state is recorded. All grants are revoked with audit on a cross-organization move. Refused without administration at the source and create permission at the target, and on a name collision. Queued merge intents are cancelled and an executing intent blocks the move. The old path of a private repository reveals nothing and never resolves to another tenant's repository |
| U08 | [6.3](#task-6-3) | Email notifications go only to a verified address, deduplicate, honor preferences, retry from durable intents and never block the originating request |
| U09 | [6.3](#task-6-3) | `setup` on a clean host yields a running, `doctor`-clean installation with generated secrets and correct ownership. A second run changes no recorded setting, refuses a loose configuration file, and starts cleanly; a run with PostgreSQL absent fails before writing configuration |
| U10 | [6.1](#task-6-1) | HTTP and SSH agree for disabled accounts, removed members and team grants, including denial of an existing session, token and SSH key after removal |
| U11 | [6.2](#task-6-2) | Housekeeping interrupted before repack, between repack and prune, during prune and before verification loses no object referenced by a ref, pull request, review comment, status or merge intent. A merged or closed pull request whose branch was deleted still renders its diff after a prune, for the configured pin retention; a status older than the retention no longer pins its ancestry. Concurrent push/merge succeeds or is cleanly refused; quota reflects freed space; a run exceeds the shared job timeout without being killed |
| U12 | [6.3](#task-6-3) | Outbox fan-out delivers every event committed after the cutover to every consumer at least once across crash and restart; one failing consumer does not block the others; duplicates are harmless; a consumer whose jobs fail for 30 minutes still receives every event afterwards, asserted through the next attempt time and not only the final state; a consumer registered after the cutover receives nothing older than its registration position; upgrading with an old backlog delivers nothing from before the cutover; one event produces one notification job, not one from the relay and one direct enqueue |
| U13 | [6.3](#task-6-3) | `backup` refuses to run while writes are possible, naming the fence it used; the manifest holds checksums, positions, configuration, host key and key id (never the key); the archive is encrypted; `restore` on a fresh host verifies database-to-storage consistency; a push that starts before the storage snapshot and commits during it is in the restore or was refused; a corrupted, incomplete, wrong-key or missing-key backup is detected and refused |
| U14 | [6.3](#task-6-3) | Metrics endpoint is off or loopback-only by default and exposes only the published metric and label list, which contains no organization, repository or account names |
| U15 | [6.1](#task-6-1) | A disabled account's and a removed member's existing sessions, access tokens and SSH keys are denied on the API and UI as well as on both Git transports |
| U16 | [6.1](#task-6-1) | Removing a member revokes their team memberships and direct grants in that organization in the same transaction; one authority decides organization role, and a demotion takes effect |
| U17 | [6.1](#task-6-1) | An administrator password reset never transmits a reusable password: the account receives a single-use token, must set a new one before any other use, and the reset is audited |
| U18 | [6.1](#task-6-1) | Login throttling asserts the plan's defaults — 5 failures per account per 15 minutes and 20 per address per 15 minutes, with an exponential delay after the fifth failure — on the browser, the API and Git HTTP basic authentication; token and SSH-key authentication are exempt from the per-account ceiling, so an attacker cannot lock an ordinary user out indefinitely |
| U19 | [6.2](#task-6-2) | Pull-request head pins exist for every existing and new pull request before the first prune runs (backfill verified on an upgraded installation); a pin is not advertised by `upload-pack`; a pin is charged to the owning organization and expires on the stated retention |
| U20 | [6.3](#task-6-3) | Runbooks under `docs/operations/` match the new commands and the backup fence; `verify-m4.py` and `verify-offhost-backup.py` use `backup`/`restore` and pass |
| U21 | [6.1](#task-6-1) | Two new accounts complete invite → join → clone → branch → push → open pull request → review → merge, on both transports, with no direct database access |
| U22 | [6.1](#task-6-1) | A stale session (older than the fresh-auth window) is refused a sensitive action and succeeds after re-authenticating; the browser re-authentication prompt exists only on the site-administration paths that render it, while API-only actions return the machine-readable `reauthentication required` reason. Over Git, a token or SSH key counts as fresh (decided 2026-11-15): `ref.force_push` and `ref.delete` are allowed or refused by the grant and branch protection identically on HTTP and SSH, and ADRs 0002 and 0003 say so |
| U23 | [6.3](#task-6-3) | The merge-candidate correction is recorded: the lab round-4 merge error has a recorded outcome, and the M3 sign-off correction names the candidate-binding gap and points at M6 |
| U23a | [6.1](#task-6-1) | A verification link works once; an expired or reused token is refused; a duplicate address is refused; an unverified address receives no notification, no reset link and no sign-up mail |
| U23b | [6.1](#task-6-1) | With the only site administrator unable to sign in (lost password, or a lost second factor once M11a ships) and no other administrator able to act, `reset-admin` run from the host restores administration, issues a single-use credential, revokes the old administrator sessions and is audited |
| U23c | [6.2](#task-6-2) | A deleted repository is restored from trash within the retention window with the same ID, history, issues and pull requests; revoked grants stay revoked; a restore after the purge, onto a taken name, or by a non-owner is refused; the old path returns `410` until the restore completes |

**Current acceptance notes.**

- **U09.** Fresh setup connects using the supplied PostgreSQL URL before creating the configuration, keys or storage directory. The CLI tests cover a credential-free error for a malformed URL or unavailable PostgreSQL, a successful retry once the database becomes available, and a retry using a corrected URL. A later migration failure retains the private files for recovery. [Setup tests](../../crates/githearth-server/tests/setup.rs) · [Installation runbook](../operations/install.md)
- **U13.** The stated refusal applies to the maintenance-fenced M4.1 backup. U29 covers the M4.2 online mode, where the command closes and drains the gate for the recorded snapshot and reopens it during archiving. [Backup and restore](../operations/backup-restore.md)
- **U22.** Browser re-authentication also covers repository restore. API-only actions still return the machine-readable refusal. The Git freshness policy applies to both transports. [Repository restore integration test](../../crates/githearth-server/tests/repository_restore.rs) · [Fresh authentication integration tests](../../crates/githearth-server/tests/fresh_auth.rs)

### M4.2 acceptance cases

| Case | Task | Required outcome |
| --- | --- | --- |
| U24 | [7.1](#task-7-1) | An object written through the interface survives restart and `backup` → `restore`; a ranged read and an appended log are correct; a corrupted object is detected and refused |
| U25 | [7.1](#task-7-1) | An abandoned multipart upload is cleaned up after its deadline; a resumed upload completes without duplication |
| U26 | [7.1](#task-7-1) | A token of each subject type (user, service account, run token) cannot act outside its resource set, scope or lifetime on the API or Git HTTP; a run token is denied after the run ends, tested against a stub run record because runs arrive in M6; a service account uses its SSH key and cannot exceed its grants |
| U27 | [7.1](#task-7-1) | Existing `repo:read`/`repo:write` tokens keep working during the deprecation window and are refused after their stated end |
| U28 | [7.2](#task-7-2) | A database dump contains no plaintext secret, including the audit IP key; the encrypted archive contains no plaintext secret, and after decryption the only private material present is the database and SMTP values in the configuration file and the SSH host key, all operator-owned, while every stored secret column is encrypted under the installation key, which is not in the archive; the manifest has a key id and no key |
| U29 | [7.2](#task-7-2) | Rotation keeps every secret readable. Restore fails clearly with a wrong or missing key. The online backup drains admitted writers and refuses new writes while recording its PostgreSQL snapshot and cloning storage. Successfully acknowledged writes through that recovery point appear in the restore. Writes admitted after the gate reopens belong to a later backup. |
| U30 | [7.3](#task-7-3) | One organization at its configured share does not push another organization's p95 past twice the single-organization measurement; anonymous clone and login are limited per address and globally; organization creation is capped per account and per installation |
| U30a | [7.3](#task-7-3) | The export contract round-trips: an installation exports, imports into a fresh installation, and counts, checksums and sampled content agree |
| U30b | [7.3](#task-7-3) | The abuse contact and takedown runbook are published; `doctor` reports a missing SPF/DKIM/DMARC record or bounce configuration; the configured email rate limit is enforced; the sign-up velocity limiter refuses a request above the configured per-address velocity (tested at its interface; the endpoint is M11a's) |
| U30c | [7.3](#task-7-3) | Every server-initiated request uses the one outbound client: a request to a link-local, loopback, private-range or metadata address, a redirect to a different host, and a DNS answer that changes after the check are all refused and recorded; an allowlisted destination succeeds |

**Current acceptance notes.**

- **U28.** The SMTP credential stays in the operator-owned file named by `smtp_password_file`. The archive can contain configuration values and paths, with the credential file outside the payload. [M4.2 sign-off](../verification/m4-2-signoff.md#the-five-recorded-limitations)
- **U29.** The original sign-off left the racing-write clause qualified. The owner chose the recorded snapshot as the recovery point and kept writes available during encryption. Writes admitted after the gate reopens go into a later backup. [Recovery-point decision and tests](../verification/m4-2-followup.md#online-backup-recovery-point)
- **U30c.** The shared outbound client covers HTTP. The ADR records the SMTP and on-host maintenance transport exceptions. [Outbound request client](../decisions/0014-platform-slice.md#7-outbound-request-client)

### Identity-slice acceptance cases

| Case | Task | Required outcome |
| --- | --- | --- |
| U31 | [I.1](#task-i-1) | Sign-up is off by default; enabling it with a missing prerequisite fails and `doctor` names it; a new user verifies an address before any access |
| U32 | [I.1](#task-i-1) | A change of address is not active until the new address is verified; an expired, reused or wrong-account token is refused on change-of-address and on self-service recovery, and a reset request above the configured per-address velocity is refused |
| U33 | [I.1](#task-i-1) | OIDC sign-in links only on a verified matching email; an unverified or absent email never takes over an existing account |
| U34 | [I.1](#task-i-1) | TOTP and passkey enrolment work, a lost factor is recovered through the one-time-token path, and recovery codes are single-use |
| U35 | [I.2](#task-i-2) | Disabling a user or deleting an organization denies the API, Git HTTP, Git SSH, the browser and CI tokens at the next admission |
| U36 | [I.2](#task-i-2) | A deleted account's secrets and encrypted columns are unreadable in an older backup once its data key is destroyed; the pseudonymous account row it leaves remains in a backup taken before deletion until that backup's retention expires, and a backup predating the per-account keys cannot be shredded at all; the live audit trail still resolves the actor |
| U37 | [I.1](#task-i-1), [I.2](#task-i-2) | An IdP outage leaves local administrators able to sign in through break-glass; a federation-required organization is unavailable, and says so |
| U38 | [I.1](#task-i-1) | The sign-up endpoint refuses above the M4.2 per-address velocity and does not rebuild the limiter |
| U38a | [I.2](#task-i-2) | Deleting an account tombstones the row in place, keeping its UUID and clearing username, email, display name, password hash, second factors, sessions, tokens and SSH keys; the audit chain still verifies afterwards and resolves the actor to the tombstone; deleting the last owner of an organization or the last site administrator is refused until ownership is transferred |
| U38b | [I.2](#task-i-2) | Deleting an organization removes its repositories, forks, trash and stored objects and releases its quota; no object or path remains readable in the live installation |
| U38c | [I.2](#task-i-2) | A service account is created, rotated and deleted with its own audit identity; a revoked service account is denied at the next admission |

### M6 acceptance cases

| Case | Task | Required outcome |
| --- | --- | --- |
| U39 | [10.2](#task-10-2), [13.2](#task-13-2) | The merge queue runs required checks on the candidate it merges; a target moving after approval, and a check that fails only on the merged tree, both block the merge |
| U40 | [13.1](#task-13-1) | Approval binds to the reviewed commit SHA; a push after approval revokes it; `pull_request_target` and `workflow_run` are refused or carry no secrets |
| U41 | [13.1](#task-13-1) | A job cannot read another organization's workspace, cache, artifacts or secrets; an untrusted job cannot poison a trusted cache; the default token is read-only |
| U42 | [13.1](#task-13-1) | A runner belongs to one organization and cannot claim another's job; an enrollment is revocable and revocation takes effect on the next claim |
| U43 | [13.1](#task-13-1) | Actions load from installation repositories by default; an external source requires an administrator allowlist entry and a full commit-SHA pin |
| U44 | [13.1](#task-13-1) | Egress rules block link-local and metadata endpoints; CPU, memory, disk and time limits stop a job that exceeds them; secrets are redacted from logs |
| U44a | [13.1](#task-13-1) | The compatibility fixtures pass for the supported subset; an unsupported syntax or event is refused with a named reason, not run silently |
| U44b | [13.1](#task-13-1) | Cancelling a run kills its jobs; a deadline expires and marks the job failed; a retry re-runs only the failed job and a successful job is not repeated |
| U44c | [13.1](#task-13-1) | A completion from a stale lease or attempt changes nothing after a leader change; duplicate workers publish one result |
| U44d | [13.2](#task-13-2) | A log, an artifact and a cache survive restart and are readable by the next job; retention deletes them on schedule and quota refuses a job over its limit |

### M5 acceptance cases

| Case | Task | Required outcome |
| --- | --- | --- |
| U45 | [14.1](#task-14-1) | A push reports `ok` only for a committed entry. A leader killed between proposal and commit gives the client no verdict, and a retry with the operation ID returns the committed result; no local ref is ever ahead of the log |
| U46 | [14.1](#task-14-1) | Repository create, fork adoption and delete survive the loss of the node that served them; a member that missed a delete cannot serve the repository |
| U47 | [14.2](#task-14-2) | A move aborted before the switch leaves the source serving; a target that dies after import leaves exactly one readable copy; a gateway holding a stale route cannot read the released source |
| U48 | [14.2](#task-14-2) | A write racing the online backup is in the restore or was refused; a restore whose metadata, Git groups and object store disagree is refused, as is a repository recorded mid-move |
| U49 | [14.1](#task-14-1) | A member that lacks a committed manifest cannot lead, vote or be counted in that entry's quorum; a membership change that would leave fewer than two holders of a committed manifest is refused |
| U50 | [14.2](#task-14-2) | A single node converts with both learners caught up before either is promoted; an N/N+1 cluster upgrades followers before the leader and old voters apply and ignore unknown entries without stalling quorum; the N binary starts against the N+1 schema because the migration is expand-only, and a destructive migration is refused |
| U51 | [14.2](#task-14-2) | Killing the metadata primary leaves every acknowledged commit on the promoted node; killing the synchronous standby loses none and pauses writes only until the other standby is caught up and named synchronous; killing the asynchronous standby pauses nothing; with two nodes down writes stop and never fall back to asynchronous commit; the watchdog stops a primary partitioned from etcd and its window is measured |
| U52 | [14.2](#task-14-2) | A runner that lost its lease across a leader change cannot publish a winning result; the retried job's result is the only one recorded |
| U53 | [14.1](#task-14-1) | A metadata outage that outlasts the log's retention size stops Git ref writes and trims no entry whose metadata commit is unconfirmed. A member that missed commits rebuilds and rejoins; an interrupted placement or membership change recovers to one write authority; a deleted account and a deleted organization stay deleted across a leader change and a replica rebuild, and the tombstone replicates |
| U54 | [14.2](#task-14-2) | Gate C runs on independent machines: primary loss, synchronous-standby loss, etcd partition, two etcd members lost, and a commit cancelled mid-flight all produce the stated outcomes with the measured window |

## Detailed milestone scope

These entries preserve the existing increment contracts. Their completion evidence belongs to the corresponding tasks and acceptance cases above.

| Increment | Required scope |
| --- | --- |
| M4.1 — Contracts | Account lifecycle schema: `accounts.email` with a uniqueness constraint, `email_verifications` and `password_resets` (hashed, single-use, expiring tokens) and `must_change_password`; membership, team and invitation facts; Cedar `account.*` and `invitation.*` actions (re-authentication is not a Cedar action); outbox `(chain, seq)`, consumer and delivery tables; `pinned_commits` table · Housekeeping safety design (locking against push, merge, quarantine, forks; pin keep-set); outbox fan-out relay design; `setup`/`backup`/`restore` command surface including the write fence; revise ADR 0006. |
| M4.1 — People | Administrator account create/disable, password change and reset by one-time token, email verification link and duplicate-address refusal, forced password change, session/token/SSH-key revocation, failed-login throttling (browser, API and Git HTTP basic authentication), re-authentication endpoint and UI; member add/remove/role change with last-owner rule; last site-administrator guard and `reset-admin`; API and UI · `setup` command (config, generated secrets, directory ownership, host key, migrate, first admin) safe to rerun; SSH and Git HTTP admission honor disabled accounts, forced password change and removed members. |
| M4.1 — Teams and maintenance | Teams with repository grants, invitations with expiry, repository transfer (grants, forks, open pull requests) with the cross-organization revoke rule; repository restore from trash (API, UI, lifecycle state); pin lifecycle and retention · Repository housekeeping job (repack, prune, quota accounting) with its own timeout and lease, `kill_on_drop`, fault injection and `pinned_commits` keep-set; transfer review for storage and fork-network assumptions; storage side of repository restore (move back from trash, reconcile). |
| M4.1 — Delivery and operations | Email notification handler, preferences and deduplication; domain handlers on the outbox interface; consumer registration and start position · Outbox fan-out relay execution (per-consumer jobs, `delivered_at`, a per-consumer attempt budget spanning hours, dead-letter, requeue command); SMTP configuration, SPF/DKIM check and `doctor` diagnostic; metrics endpoint; encrypted `backup`/`restore` with the fence. |
| M4.1 — Acceptance | Application cases U01–U08, U15–U18 and U22, plus the verification and break-glass cases in 6.1; runbook review; U20, U21, U23, U23a, U23b and U23c · Operations acceptance cases U09–U14 and U19; re-point `verify-m4.py` and `verify-offhost-backup.py` at `backup`/`restore`; merge-error investigation; optional Gitea/Forgejo comparison. |
| M4.2 — Object store and export | Export contract and its round-trip harness; object metadata, quota accounting and tenant prefixes · Filesystem object backend behind the S3-shaped interface (ranged get, multipart/resumable upload, append, checksum, prefix listing); abandoned-upload cleanup; backup/restore integration. |
| M4.2 — Tokens and principals | Token and principal schema, scopes, resource sets, audience, issuance, revocation, audit actor for non-human principals; legacy token migration · Admission for tokens on Git HTTP; service-account SSH keys; run-token lifetime enforced on every admission. |
| M4.2 — Secrets and backup | Envelope schema, wrapped key set including the audit IP key, rotation and re-wrap, decryption at use; secrets never returned by an API · Operator key custody, key id in the manifest, encrypted archives, wrong-key and missing-key failure; single-node online backup with snapshot and positions. |
| M4.2 — Fairness and abuse baseline | Limit schema and defaults, per-organization and per-account policies, organization-creation cap, published bound; abuse contact and takedown runbook; email rate limits; the sign-up velocity limiter; SPF/DKIM/DMARC and bounce requirements · Per-address and global limits for anonymous traffic, Git share scheduler replacing the global semaphore, per-organization job and email shares, trusted-proxy handling; the outbound request client (U30c). |
| M11a — Identity schema and recovery | Change of address and self-service recovery, external identity table, authenticator seeds, passkey credentials, recovery codes; account-link rules · Crypto-shredding data keys per account and organization; backup interaction. |
| M11a — Sign-in methods | OIDC client configuration and callback, account linking, per-organization policy; TOTP enrolment and verification; passkey registration and assertion with RP ID configuration; self-service sign-up and the prerequisite check · WebAuthn challenge storage, rate limits on reset, break-glass and IdP-outage path. |
| M11a — Service accounts and deletion | Service account administration and audit identity; account and organization in-place tombstone, quota release, deletion UI and API · Repository, fork, trash and object removal; cluster re-qualification hook for M5. |
| M6 — Workflow format and compatibility | Versioned YAML, events, DAGs, matrices, expressions, reusable workflows and actions, variables and secrets; compatibility fixtures (U44a) and the documented supported subset · Pinned and cached actions, schedule storage, the check/status record. |
| M6 — Execution, data and scheduling | Checks and statuses, schedules and manual runs, log/artifact/cache lifecycle and retention, quota accounting (U44d) · Fenced leases, cancellation, deadlines, concurrency groups, retries (U44b, U44c), runner enrollment and revocation, the worker that runs a job. |
| M6 — Isolation and policy | Tested merge candidates, fork approval binding, the actions allowlist and source policy, default token scope · Isolation boundary, egress rules, cache and artifact poisoning boundary, secret redaction. |
| M5 — Commit point and lifecycle | Metadata apply, operation-ID retry, audit for replicated refs · Raft log, object manifests, hook behaviour, create/adopt/delete entries; replica rebuild and interrupted membership (U53). |
| M5 — Placement, reads and moves | Placement schema, routing generation, move record and switch decision · Seal, import, release, stale-route refusal, follower read-index. |
| M5 — Metadata HA | Patroni and etcd configuration, primary discovery, connection recovery; metadata primary loss (U51) and Gate C (U54) · Authorization reads at a known position; refusal when the primary is not authoritative. |
| M5 — Shared object store | CI data on the object-store interface, tenant prefixes · S3-compatible store integration and the reference backend chosen by failure tests. |
| M5 — Conversion, upgrade, backup, capacity | Conversion procedure and rolling upgrade; online backup cut protocol; capacity model and machine counts · Journal format migration, mixed-version test with the schema-compatibility window, backup across groups, M6 cluster cases (U52). |
