# M4.2 qualification follow-up

The November 27 follow-up exercises code after the [M4.1 sign-off](m4-1-signoff.md)
and [M4.2 sign-off](m4-2-signoff.md). Those signatures apply to the commits they
identify. The initial x86-64 runtime came from `4252975`, with the M4
harness from `49704a5`.

## Release decision

On November 28, 2026, the owner accepted RustSec advisory
`RUSTSEC-2026-0543` for merging and deploying PRs #1–5 once the other
checks pass. The strict audit reported the advisory on all five prospective
merges checked that day. The exception covers this advisory for this release only.
The other CI checks, independent review and private staging on the exact
merge candidate still apply. Task 8.1.b tracks the published dependency
replacements and qualification with the strict audit passing.
[Dependency follow-up and exception](https://github.com/DeviousCardinal00/githearth/issues/6) · [Exact candidate qualification](../plan/08-delivery-backlog.md#live-qualification-before-every-merge)

## Candidate e34105d

The candidate was `e34105da9c9fb3b4ca93334e4ff94b6cf72964bf` against
target `efe014a98daf87d42b1024016a5138ce365f5c16`. Rust 1.89 ran all
**1,711 tests across 85 executables** with default test threading, PostgreSQL
17 and Btrfs. Both the workspace coverage command and the separate CI
threshold report exited 0. The raw LCOV and summary agree on **56,857 of
59,723 lines (95.20%)**, up from 89.64% at the start of qualification.
[Local CI](../../scripts/ci.sh)

The candidate passed the 12 M1 foundation tests and the process restart
check, eight M2 scenarios, nine M3 merge exit tests, five M3 queue tests and
all 13 M4 scenarios. The M4 run included 18 HTTP and SSH authorization
cases and an upgrade from `9b4a372`. The earlier candidate `56c39ae` and
this revision produced byte-identical x86-64 server and CLI executables.
The corrected M4 fixture verified the starting commit in its disposable
repository before running the authorization cases. [M4 verification script](../../scripts/verify-m4.py)

The optimized ARM server's SHA-256 was
`73721086cf4204fe17b0db2ea8a8d1a1a717c792ea9f640275a69a0c28beeabc`.
The staged process used that executable and negotiated TLS 1.3 with the
separate database VM. HTTP and SSH pushes and clones passed, including an
HTTP fetch of a commit written over SSH. The test also checked scoped access,
revocation, storage recovery, and a repeated tag-protection edit. A
maintenance-fenced backup on ext4 restored 13 repositories into fresh
storage and a fresh database. The archived bytes matched the off-host copy,
and both sampled branch tips and the SSH host key matched the originals.
All 11 online-backup tests ran against Btrfs in the workspace gate.

The local CI script stopped at the dependency advisory for `chrono`
0.4.45. Bans, licenses and sources passed. Formatting, Clippy, locked
dependency fetching, third-party notices and the container build passed
individually. Production remained on `4252975` with email disabled and
returned HTTP 200 after staging. The initial decision held the merge
pending published replacements and a passing strict audit. The November 28
[release decision](#release-decision) superseded that hold for PRs #1–5.
[Dependency advisory](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)

**Dependency replacement checks.** The upstream SSH project merged its
`web-time` replacement. Its published utility crate still pulls `chrono`
on WebAssembly. A scratch build using the utility from the upstream
`v0.65.4` tag passed seven SSH key tests and the two-account Git/SSH test.
The utility compiled for browser WebAssembly and WASI. The published
Cedar dependency still enabled its core datetime feature. A scoped role
using a date and duration expression evaluated correctly on the locked
version. Turning off datetime in the upstream manifests caused that
version of Cedar core to fail to compile. A proposed upstream change
preserves datetime using `jiff`. The dependency checks used the repository's
strict audit policy. [SSH replacement](https://github.com/Eugeny/russh/pull/825) · [SSH release tracking](https://github.com/Eugeny/russh/issues/832) · [Cedar feature issue](https://github.com/cedar-policy/cedar/issues/2707) · [Cedar replacement proposal](https://github.com/cedar-policy/cedar/pull/2728)

In a separate scratch checkout, the proposed Cedar change and the merged
SSH change removed both active `chrono` paths across all features and
targets. Using Git dependencies failed the source policy. Using local
copies of the two affected upstream crates passed advisories, bans,
licenses and sources. Cargo still lists the optional `serde_with`
adapter in the lockfile. Its `chrono_0_4` feature was inactive.
Backporting the date change to Cedar 4.14.0 passed 22 authorization tests
under Rust 1.89 with warnings denied, workspace Clippy, and an ARM64
authorization compilation check. The test used local replacements.
Candidate `e34105d` still failed its strict audit using published dependencies.
[Cedar tracking for the optional adapter](https://github.com/cedar-policy/cedar/issues/2720)

### Original baseline

The M4 workflow harness passed all 13 original scenarios against that runtime with
Rust 1.89, Git 2.47.3 and PostgreSQL 17.12 on Linux x86-64. It upgraded
from `9b4a372`, exercised 18 authorization cases and submitted 24 simultaneous
Git clones. Thirteen completed, eleven received the busy response, and the
peak was four Git children against an eight-process limit. [M4 workflow harness](../../scripts/verify-m4.py)

## M4.1 setup and browser acceptance corrections

**Candidate `e34105d` did not meet U09's database-outage clause.** The original case requires
a clean installation to fail before writing configuration when PostgreSQL is
absent. On candidate `e34105d`, we supplied a database URL to a clean
container with loopback networking and no PostgreSQL service. Setup exited
with status 1 at the schema step. It had already created the configuration
and SSH host key, both with mode `0600`. The integration test at that revision
asserted that a missing database left those files available for a retry. The historical
sign-off marked U09 as met. The outage check above contradicts that part
of the sign-off and remains separate from the U19 retention drill.
[Original cases](../plan/08-delivery-backlog.md#m41-acceptance-cases) · [Setup tests at `e34105d`](https://github.com/DeviousCardinal00/githearth/blob/e34105da9c9fb3b4ca93334e4ff94b6cf72964bf/crates/githearth-server/tests/setup.rs) · [Current runbook](../operations/install.md)

**The U09 correction passed private staging on November 28.** With
PostgreSQL unavailable, fresh setup exited with status 1 and left the
installation directory empty. It succeeded once the database was reachable
over verified TLS. Setup created one administrator and one bootstrap audit
event, and all 14 `doctor` checks passed. Repeating setup preserved the
installation and its keys.
[U09 qualification](https://github.com/DeviousCardinal00/githearth/pull/2)

**U22 has additional browser coverage.** The original description mentions
site administration. The repository restore form also prompts a user whose
session has aged out to reauthenticate. Its integration test verifies the
browser flow. [Repository restore tests](../../crates/githearth-server/tests/repository_restore.rs)

## Milestone checks

| Milestone | November 27 verification |
| --- | --- |
| M1 | All 12 PostgreSQL foundation tests passed. The [foundation harness](../../scripts/verify-foundation.py) also verified session and organization persistence across database and server process restarts. |
| M2 | The [Git and issues harness](../../scripts/verify-m2.py) passed all eight scenarios, including crash recovery and restore into a fresh installation. |
| M3 | All nine [merge exit tests](../../crates/githearth-server/tests/m3_exit.rs) and five [merge queue tests](../../crates/githearth-server/tests/merge_queue.rs) passed. |
| M4 | All 13 [single-node qualification scenarios](../../scripts/verify-m4.py) passed. A separate private ARM installation and PostgreSQL VM exercised live HTTPS and SSH, an encrypted online backup and recovery from the off-host copy. A clone from a third, freshly restored installation returned the original commit. |

A full run with the final dependency lockfile and test fixture from `a21ebb4`
passed 1,564 tests across 85 Rust test executables. It included the normally
ignored PostgreSQL tests and all 11 online-backup tests on Linux Btrfs. The
four library documentation test targets completed with zero examples.
Rust 1.89 formatting and Clippy with warnings denied passed. The test
executables in this run were built with Rust 1.99.1.

In a separate Rust 1.89 coverage run, all 1,564 tests passed against
PostgreSQL 17.12. LLVM 20.1.7 and cargo-llvm-cov 0.9.1 measured 51,490
covered lines out of 57,441 (89.64%). The repository’s 95% CI line-coverage
gate exited with status 1. At that line count, reaching 95% requires 3,079
additional covered lines. [Local CI script](../../scripts/ci.sh)

The dependency audit passed bans, licenses and sources. Its advisory gate
reported `chrono` 0.4.45 as unmaintained through `cedar-policy-core` and
`russh-util`. The advisory lists no fixed release. [RustSec advisory RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543)

### Subsequent coverage and private ARM checks

The parallel diagnostic ran the 85 test executables against isolated disposable
PostgreSQL databases and exercised online backup on Btrfs. The release gate
ran the standard workspace command with its own coverage profiles.

| Revision | Parallel diagnostic | Covered lines | Private ARM staging |
| --- | --- | --- | --- |
| `1b14db6` | 1,638 tests passed. The outbound-client source check failed on a loopback DNS fixture. | 55,008 / 58,962 (93.29%) | HTTP push and clone, SSH clone, private file retrieval and the IPv6 clone URL passed on retry. |
| `bceb2db` | All 1,653 tests passed after the DNS listener fixture moved to test support. | 55,461 / 59,068 (93.89%) | The same checks passed, including issuance of a package-scoped token for a 36-character organization slug. All 14 doctor checks passed. |
| `d161102` | All 1,677 tests passed. | 56,122 / 59,283 (94.67%) | A real SSH push and a subsequent HTTP fetch returned the same new commit. All 14 doctor checks passed. |
| `16a7e54` | 1,703 tests passed. One setup assertion counted a legitimate low-disk warning as unexpected. The diagnostic exited with status 1. | 56,755 / 59,717 (95.04%) | Both transports refused writes during a synthetic storage fault and recovered. An encrypted backup restored from the DB VM reproduced all nine repositories. |

The staging runs used the application VM and a separate PostgreSQL 17
cluster on the database VM over verified TLS 1.3. On the first attempt at
`1b14db6`, repository creation returned HTTP 408 while another ARM build
was running. The fixture reached `active` and creation succeeded with the
same binary on a fresh fixture while the build was paused. Subsequent stage
builds and live checks run in sequence on the one-vCPU application host.

For `bceb2db`, the staged server had SHA-256
`880eedfdf379a15ab97ce6a11211c1165e72abb779bd4850d2c87e6c6e7f1936`.
Both transports returned commit `d772586879f9dadb326bcd127419b496f52c86e5`.
The primary application returned HTTP 200 on its readiness endpoint during
the check. The scoped token read private repository metadata, the browser
session read the immutable file and a revoked token received HTTP 401.
The source API work for scoped file reads has its own acceptance check.
[Delivery backlog](../plan/08-delivery-backlog.md#delivery-9)

For `d161102`, the staged server had SHA-256
`7ba3b706677b21c5003e6303b86c56763def2b5c2f500702332715a2bf232fde`.
An SSH client pushed a second commit,
`c2adc84629737ec41a4e4e9f801b2fbf7befd805`. An independent HTTP client
fetched that commit and verified its new file. The application reported ready,
and its staging database session negotiated TLS 1.3 on the separate DB VM.

The `16a7e54` restore used a maintenance fence on the staging ext4 filesystem.
The archive SHA-256 matched on the original file, its off-host copy and the
returned copy. Restore created a fresh database on the DB VM. A clone from
the restored storage returned the original main commit and the branch written
over SSH. The restored SSH host key matched the source. Production readiness
remained HTTP 200.

The first workspace run of `56c39ae` with CI's default test threading stopped
when a loopback DNS fixture chose a UDP port that was already in use for TCP.
It produced no passing coverage gate. The follow-up reserves both transports
together. Another run found that the login test compared elapsed times that
included two independent password hashes. Its replacement checks the
configured minimum delays on real requests, while the unit test checks the
exact doubling schedule. The setup check distinguishes the backfill warning
it requires from a disk warning. All three changes preserve the 95% threshold.

Running the M4 harness from a detached checkout also found that the
authorization fixture pushed from the project checkout. Its seed step now
pushes the isolated client repository and verifies the exact remote main
commit before comparing HTTP and SSH permissions.

## Live pin retention

An isolated installation used a one-day pin retention and zero grace for
unreachable Git objects. A real HTTP push created a feature branch. Its pull
request was closed through the API, and the feature and an unrelated control
branch were deleted through Git HTTP. Housekeeping retained the closed
request's head and pruned the unpinned control. PostgreSQL reported a deadline
of 2026-11-28 03:17:23.616152 UTC. The live check ran on November 27 at
03:17:46.724875 UTC. Neither pin timestamps nor system clocks were adjusted.

The ARM deployment repeated the fixture against a separate database on the
database VM. At 2026-11-27 03:56:57.075159 UTC the private instance's
housekeeping retained the head and pruned its control. PostgreSQL recorded
the head's deadline as 2026-11-28 03:56:52.600353 UTC.

Both witnesses passed on November 28, 2026. Housekeeping retained each
closed pull request's head before expiry and pruned it after natural expiry.
It pruned the unrelated unpinned control before expiry and preserved the
reachable baseline throughout. Both observation services on each machine
exited 0.

| Fixture | Head retained (UTC) | PostgreSQL deadline (UTC) | Head pruned (UTC) |
| --- | --- | --- | --- |
| Private ARM | 03:55:51 | 03:56:52.600353 | 03:56:59 |
| Development host | 03:16:21 | 03:17:23.616152 | 03:17:31 |

The development host recorded the expiry observation in
`/var/tmp/githearth-qualification/pin/witness.json`. The private app VM
recorded it in `/var/lib/githearth-u19/witness/witness.json`. Each fixture
recorded the near-deadline observation in `near-deadline.json`.
[Combined observations](https://github.com/DeviousCardinal00/githearth/pull/1#issuecomment-7234326242)

## Multipart cleanup and legacy writes

The PostgreSQL integration test `periodic_reconciliation_reclaims_an_abandoned_upload`
creates an unfinished ten-byte multipart upload, starts the periodic reconciler
with a five-second interval and waits through the configured 60-second deadline.
It checks that the tenant regains the quota and the abandoned upload can no
longer be listed. The `legacy_token_works_until_its_stated_end_then_is_refused`
test now issues a legacy token with both repository scopes. Its owner reads a
private repository and creates an issue with HTTP 201. Moving that token's
cutoff into the past gives HTTP 401 for both operations. [Reconciler test](../../crates/githearth-server/tests/reconcile.rs) · [Token test](../../crates/githearth-server/tests/token_principals.rs)

Both regression cases are present in `4252975` and passed individually on
Linux x86-64 with PostgreSQL 17.12. The periodic cleanup case took 71.27
seconds and the legacy read/write case took 13.45 seconds. This closes the
U25 and U27 coverage conditions in the original sign-off.

## Online backup recovery point

The online mode records a point in time. A write admitted before the gate drains
appears in the restored archive if it succeeds. A new write arriving during the
gate is refused. Once the gate reopens, writes can succeed while encryption and
archiving continue. Recovering those later writes requires a later backup.
On November 27 the project owner chose this recorded recovery point and
continued write availability during encryption. **U29 is closed against that
clarified contract.** [Forge roadmap](../plan/04-forge-roadmap.md) · [Online backup tests](../../crates/githearth-server/tests/online_backup.rs) · [Operator guide](../operations/backup-restore.md)

All 11 tests in the `online_backup` target passed in 470.15 seconds, again
in 216.68 seconds with the final dependency lockfile, and in 218.83 seconds
during the uninterrupted workspace run. All three runs used
PostgreSQL 17.12, matching PostgreSQL clients and a Btrfs loop filesystem on
Linux x86-64. A direct `cp --reflink=always` probe succeeded. All six cases
that skip on ext4 executed their copy-on-write paths on this filesystem.

## Tenant latency measurement

The final ARM candidate ran three paired rounds using the published API
budgets, six accounts per tenant, four Git slots per organization and a
two-worker organization cap. The table gives the protected tenant's p95
under contention divided by its solo p95. The first three columns must
stay at or below 2×. The last column removes the per-organization worker
cap, and must exceed 2× to demonstrate that the workload detects the change.

| Database CPU available | Round | API | Git | Jobs | Jobs with cap removed |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0.60 vCPU | 1 | 1.21× | 0.98× | 0.59× | 1.50× |
| 0.60 vCPU | 2 | 1.05× | 1.16× | 1.03× | 3.38× |
| 0.60 vCPU | 3 | 1.06× | 1.80× | 0.96× | 3.29× |
| Two vCPUs | 1 | 1.02× | 1.40× | 1.05× | 3.73× |
| Two vCPUs | 2 | 1.29× | 1.15× | 1.17× | 3.44× |
| Two vCPUs | 3 | 1.21× | 1.61× | 1.08× | 3.19× |

The restricted database run failed its first job control. With both database
vCPUs available, the same candidate and workload passed all three rounds.
Both runs used an isolated PostgreSQL cluster on the deployment's database
VM with a 768 MiB memory ceiling. The temporary CPU limit was restored
after the second run. The primary service then passed all 14 doctor checks.
[Latency harness](../../scripts/verify-tenant-latency.py)

### Earlier measurements

`python3 scripts/verify-tenant-latency.py --binary /path/to/githearth-server`
starts a disposable PostgreSQL 17 container and real server processes. Each
HTTP measurement starts a new process to reset the fixed windows. Two tenant
organizations own separate private repositories. At the shipped
300/organization and 60/account requests per minute, each tenant uses six
accounts with access to its own issue list. The measured tenant issues 300
requests and the peer offers 1,200. The harness requires 300 protected
successes, 300 peer successes and 900 peer quota refusals.
The single-account comparison uses `--api-org-rate 60 --api-account-rate 600`
and requires 60 protected successes, 60 peer successes and 180 peer quota
refusals. The optional `--burst` spends the same budget in six seconds.
[Measurement script](../../scripts/verify-tenant-latency.py)

The Git leg uses real Smart HTTP `git-upload-pack` requests against two
private repositories with identical commits containing a 64 KiB random blob.
Each account authenticates with a repository-scoped Git token. The measured
organization issues 48 fetches at four in flight, alone and then alongside
96 peer fetches at four in flight. This matches the default four Git slots
per organization. The harness verifies the returned pack and its size on every
request. This measures request admission, database work, Git and pack
transfer together. [Git transport](../../crates/githearth-server/src/git_http.rs)

The job measurement enqueues 32 distinct review notifications for the measured
organization. In the shared run another 192 notifications become due one
millisecond earlier. Each job completes a real SMTP delivery to a loopback
listener with a 50 ms acknowledgement delay. The test checks every delivery
intent and first-attempt completion. PostgreSQL measures from the job becoming
due to its durable completion. Four workers have a two-worker organization cap.
A second shared run sets the cap to four and must breach the twofold bound.
Each leg starts a fresh server process. [Job runner](../../crates/githearth-server/src/jobs.rs)

On a shared x86-64 development host with an unoptimized binary and concurrent
builds and test suites, a preliminary run of the six-second burst yielded
these p95 ratios. This run used a 128-job peer backlog. A ratio above 2
exceeds the acceptance threshold. The final fixture uses 192 peer jobs
because a subsequent run with 128 failed to distinguish the four-worker
control from the two-worker limit (control ratio 1.88).

| Run | API shared / single | Job shared / single | Job with cap removed / single |
| --- | ---: | ---: | ---: |
| 1 | 6.00 | 1.27 | 3.03 |
| 2 | 2.49 | 1.41 | 2.90 |
| 3 | 1.98 | 1.28 | 2.25 |

With the paced HTTP load, the 192-job backlog and four Git slots per tenant,
the same unoptimized development host produced the following ratios. The
Git baseline changed from 236 ms to 67 ms to 36 ms while concurrent builds
finished. Two of the three shared Git runs exceeded the bound.

| Run | API shared / single | Git shared / single | Job shared / single | Job with cap removed / single |
| --- | ---: | ---: | ---: | ---: |
| 1 | 1.07 | 1.41 | 0.83 | 3.59 |
| 2 | 1.59 | 2.29 | 0.94 | 2.67 |
| 3 | 0.88 | 2.27 | 1.05 | 3.54 |

The Rust 1.89 optimized Linux x86-64 build passed all three legs in three
consecutive rounds with the single-account API workload and default Git
concurrency. Entries show p95 in milliseconds, single tenant → shared,
followed by the shared/single ratio.

| Run | API | Git | Jobs | Jobs with cap removed / single |
| --- | ---: | ---: | ---: | ---: |
| 1 | 7.04 → 6.03 (0.86×) | 28.05 → 48.27 (1.72×) | 2031.54 → 1996.24 (0.98×) | 3.28× |
| 2 | 9.04 → 6.09 (0.67×) | 32.54 → 36.83 (1.13×) | 1807.28 → 1983.98 (1.10×) | 3.68× |
| 3 | 9.60 → 6.22 (0.65×) | 28.24 → 37.49 (1.33×) | 1873.41 → 2119.12 (1.13×) | 3.62× |

The ARM run used the installed optimized server on the one-vCPU app VM, a
dedicated scratch database on the two-vCPU, 952 MiB PostgreSQL 17.12 VM, and
the deployment's TLS connection through its SSH tunnel. The load generator
and SMTP sink ran on the app VM. Each tenant had four Git slots with a floor
of one and eight global slots. The primary service stayed online. In the
single-account API workload, all three rounds passed.

| Run | API | Git | Jobs | Jobs with cap removed / single |
| --- | ---: | ---: | ---: | ---: |
| 1 | 141.14 → 202.42 (1.43×) | 186.78 → 312.05 (1.67×) | 4449.41 → 4172.61 (0.94×) | 2.93× |
| 2 | 146.35 → 118.80 (0.81×) | 203.84 → 327.32 (1.61×) | 4469.72 → 3993.19 (0.89×) | 2.93× |
| 3 | 154.92 → 184.52 (1.19×) | 168.85 → 248.30 (1.47×) | 3753.28 → 4039.84 (1.08×) | 3.47× |

At the shipped 300/organization and 60/account API budgets, the six-account
x86-64 test also met the twofold bound in all three rounds. The measured
p95s in milliseconds were 6.63 → 4.98 (0.75×), 6.23 → 5.70 (0.92×) and
7.17 → 7.66 (1.07×).

The ARM app VM ran the same six-account API workload from 04:08:45 to
04:14:57 UTC on November 27. In each round the protected tenant received
HTTP 200 for all 300 requests both alone and under contention. The peer's
1,200 requests yielded 300 HTTP 200 responses and 900 HTTP 429 responses.
The system journal records a successful exit (status 0) for
`githearth-latency-api.service`.

| Run | API p95, single tenant → shared |
| --- | ---: |
| 1 | 130.27 → 152.85 ms (1.17×) |
| 2 | 118.93 → 152.41 ms (1.28×) |
| 3 | 119.36 → 152.16 ms (1.27×) |

The paced API run at the shipped budgets and the live Git and job measurements
above satisfy U30's twofold p95 criterion for the tested workloads on both
platforms. Together with the anonymous and creation-limit checks recorded in
the original sign-off, this closes U30 for the follow-up build. The latency
results cover separate workloads on disposable server processes with two
tenants. The preliminary six-second burst remains a workload that exceeded
the bound on the shared development host. [M4.2 sign-off](m4-2-signoff.md)
