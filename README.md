# GitHearth

A home for your code.

GitHearth is a source-available, self-hosted Git forge for repositories, code review, issue tracking, and collaboration. The roadmap extends it to project planning, CI/CD, packages, and security.

**Current status: released experimental single-node Git application.** The repository contains a Rust server with PostgreSQL migrations, administrator bootstrap, administrator-created accounts with disable/re-enable and password reset, failed sign-in throttling, bearer sessions and membership-scoped organizations with API and browser membership administration, Git hosting over Smart HTTP and SSH, repository browsing, issues and pull requests (threaded inline reviews, suggestions, drafts, reviewers and code owners, commit checks, branch and tag protection, signed-commit policy, merge methods, conflict handling, merge queue and auto-merge), forks, notifications, a server-rendered UI, and installation, backup/restore, upgrade and uninstall runbooks with executable drills. Replication, CI integration, packages, security scanning and production hardening remain planned. The code is source-available under BSL 1.1 (see [Licensing](#licensing)).

**Experimental Git baseline released November 28, 2026.** The M4.2 release at `c47fae32` passed 1,718 tests, reached 95.20% workspace line coverage and ran in private ARM staging before deployment. Release qualification verified the setup correction (U09) and the retention drill (U19). [Release sign-off](https://github.com/DeviousCardinal00/githearth/pull/1#issuecomment-7236738336) · [Qualification results](https://github.com/DeviousCardinal00/githearth/pull/1#issuecomment-7236688145) · [M4.1 and M4.2 follow-up](docs/verification/m4-2-followup.md)

**Phase 8 verification, November 28, 2026.** Candidate `2473eb6c` passed 1,725 tests with 95.13% workspace line coverage and passed private ARM staging. Coverage (8.1.a), installation settings and discovery (8.2), and candidate staging (8.3) were verified. The strict dependency audit failed on `chrono` in that run, leaving 8.1.b and Phase 8 open in the recorded review. [Candidate review](https://github.com/DeviousCardinal00/githearth/pull/8#pullrequestreview-6097870432) · [Checked delivery backlog](docs/plan/08-delivery-backlog.md#delivery-8) · [Dependency issue](https://github.com/DeviousCardinal00/githearth/issues/6)

The November 28 owner decision permits reviewed, live-qualified merges with `RUSTSEC-2026-0543` as the sole advisory exception while issue #6 remains open. Production deployment requires its own decision. [Merge decision](https://github.com/DeviousCardinal00/githearth/issues/6#issuecomment-7239994780)

**Installation profiles.** **Hybrid** is the default and serves Git clients and the Git source API. For a fresh native changeset installation, select **Scion only** and use the sparse source API or the `githearth remote` client. [Installation and client instructions](docs/operations/install.md) · [Phase-by-phase backlog](docs/plan/08-delivery-backlog.md#delivery-phases)

## Product commitments

- The deployment contract covers single-machine installations and plans for distributed operation.
- The planned installation modes preserve stable product IDs and permissions across Hybrid and Scion only. Git object IDs and Scion changeset IDs retain their format and algorithm. A given source mode will share its APIs and durable formats across single-node and distributed deployments.
- Rust is the primary implementation language; performance claims require measurements.
- Users can self-host and export their data. Standard Git clients are supported on the existing Git build and planned Hybrid path.
- GitHearth is licensed under the Business Source License 1.1; see [Licensing](#licensing).
- Completed features are intended to be available without feature tiers: one commercial license covers the whole product.

## Licensing

GitHearth is source-available under the [Business Source License 1.1](LICENSE). It is not open source.

- **Free:** reading, copying and modifying the code, and any non-production use such as development, testing and evaluation.
- **Needs a commercial license:** production use. [Contact the maintainers](https://github.com/DeviousCardi) to arrange one.
- **Later:** each version becomes available under the Apache License 2.0 four years after it is published.

Contributions are covered by [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Quick start (Docker Compose)

Requirements: Docker Engine with Compose, Python 3, and a terminal. Ports 8080,
2222 and 54329 must be free. Run these from the repository root. The database and
repository storage use persistent Docker volumes. A third volume keeps the
installation key and owner data keys. The generated `.env` is a git-ignored secret.

```bash
# 1. Generate a unique local database password
umask 077
python3 - <<'PY'
import pathlib, secrets
with pathlib.Path('.env').open('x') as f:
    f.write('POSTGRES_PASSWORD=' + secrets.token_hex(32) + '\n')
PY

# 2. Start PostgreSQL, generate the installation key, migrate, and start SSH and HTTP
docker compose up --build --wait

# 3. Confirm the server is ready
curl --fail http://127.0.0.1:8080/health/ready

# 4. Create the first administrator (password on stdin, 12+ bytes; runs once)
read -r -s -p 'New administrator password (12+ bytes): ' ADMIN_PASSWORD; echo
printf '%s' "$ADMIN_PASSWORD" | docker compose exec -T app githearth-server bootstrap-admin --username admin
unset ADMIN_PASSWORD
```

Open <http://127.0.0.1:8080/> and sign in as `admin`. Create the rest of the team
under **Accounts** (`/admin/accounts`): an administrator supplies each account's
initial password, can disable and re-enable accounts, and can reset passwords.
Git clients use
`http://127.0.0.1:8080/<org>/<repo>.git` or `ssh://127.0.0.1:2222/<org>/<repo>.git`.

Stop while keeping data with `docker compose down`. **`docker compose down --volumes`
permanently deletes this installation's database, repositories and keys.** Plain HTTP is for loopback
development only; terminate TLS at a trusted proxy before any nonlocal use
(see [tls.md](docs/operations/tls.md)).

For the direct-binary path, the full configuration reference, the API exercise
and the real-PostgreSQL test procedure, see [foundation.md](docs/foundation.md).
A direct installation uses one command, `githearth-server setup`, which writes
the configuration and generates the host key before migrating and creating the
first administrator ([install.md](docs/operations/install.md)).
For a production installation, the preflight `doctor` check and upgrades, see
[install.md](docs/operations/install.md), [upgrade.md](docs/operations/upgrade.md)
and [uninstall.md](docs/operations/uninstall.md).

## Start here

Start with the [master plan](docs/plan/00-master-plan.md).

| Document | Purpose |
| --- | --- |
| [Master plan](docs/plan/00-master-plan.md) | Vision, constraints, deployment promise, scope, and design priorities |
| [Full forge roadmap](docs/plan/04-forge-roadmap.md) | Milestones M0–M14, dependencies and completion gates through the complete baseline |
| [First milestone](docs/plan/05-first-milestone.md) | M1 scope, acceptance criteria and M2 task breakdown |
| [Capability inventory](docs/plan/06-capability-inventory.md) | Required feature families and their acceptance obligations |
| [Qualification and decisions](docs/plan/07-qualification-and-decisions.md) | Capacity, faults, deployment profiles, pending choices and release evidence |
| [Delivery backlog](docs/plan/08-delivery-backlog.md) | Phases 0–22, tasks, subtasks, acceptance cases and the live pre-merge procedure |
| [Milestone direction decisions](docs/plan/09-milestone-decisions.md) | Build order and the direction chosen for each milestone's main decisions |
| [M1 verification](docs/verification/m1-foundation.md) | Reviewer evidence, criterion outcomes and limits |
| [Foundation runbook](docs/foundation.md) | Start the server, migrate, bootstrap, exercise API and run real PostgreSQL tests |
| [Metadata contract](docs/plan/01-metadata-contract.md) | Data ownership, transactions, workload definitions, and account-scale profiles |
| [Decision gates](docs/plan/02-decision-gates.md) | Agreed requirements, unresolved decisions, and the implementation sequence |
| [Deployment contract](docs/plan/03-deployment-contract.md) | Single-node/cluster behavior, failure semantics, expansion, and merge requirements |
| [Accounts](docs/operations/accounts.md) | Creating, disabling and re-enabling accounts; password change and reset; failed sign-in bounds |
| [Limits and fairness](docs/operations/limits.md) | Published per-organization and anonymous budgets, the Git share scheduler and storage quotas |
| [Abuse and takedown](docs/operations/abuse.md) | Abuse contact, takedown runbook and the sign-up prerequisite |
| [Backup and restore](docs/operations/backup-restore.md) | Concrete backup/restore procedure and storage verification |
| [Repository housekeeping](docs/operations/housekeeping.md) | Scheduled repack and pruning: schedule, grace period, manual run, results |
| [Outbox delivery](docs/operations/outbox.md) | Delivery states, retry budget, dead letters and `jobs requeue`, `doctor` output |
| [Housekeeping decision](docs/decisions/0013-repository-housekeeping.md) | Which objects are live and how concurrent writers are protected |
| [Database experiment](experiments/metadata/README.md) | Reproducible lab setup, workload runner, and result interpretation |
| [Database decision](docs/decisions/0001-metadata-database.md) | Provisional PostgreSQL selection, measured evidence, and remaining qualification gates |
| [Authorization decision](docs/decisions/0002-authorization.md) | Cedar policy-based authorization: roles, built-in forbids, failing closed |
| [Push and lifecycle decision](docs/decisions/0003-git-push-and-repository-lifecycle.md) | Push acknowledgement boundary, journal, lifecycle and 410 after rename, transfer or delete |
| [Merge execution decision](docs/decisions/0004-merge-execution.md) | Merge intents, methods, expected-ref updates, and journal recovery |
| [SSH transport decision](docs/decisions/0005-ssh-transport.md) | SSH admission, key handling and the shared push pipeline |
| [Durable jobs decision](docs/decisions/0006-durable-jobs.md) | Jobs, leases, retry budgets and the M4.1 outbox relay |
| [Signed commits decision](docs/decisions/0007-signed-commits-and-stale-approvals.md) | Signed-commit policy and stale-approval dismissal |
| [Forks decision](docs/decisions/0008-forks.md) | Fork contributions, storage and pull-request policy |
| [Drafts decision](docs/decisions/0009-pull-request-drafts.md) | Draft pull requests and their effect on merge eligibility |
| [Git replication decision](docs/decisions/0010-git-replication.md) | M5 commit point, object manifests, replicated lifecycle and member rules |
| [PostgreSQL HA decision](docs/decisions/0011-postgresql-ha.md) | Patroni topology, exact synchronous settings, fencing and the application contract |
| [Placement and reads decision](docs/decisions/0012-placement-routing-and-expansion.md) | Placement, per-endpoint reads, the move protocol and expansion |
| [Platform slice decision](docs/decisions/0014-platform-slice.md) | M4.2 object storage, tokens, secrets, encrypted backups and fairness |
| [Identity slice decision](docs/decisions/0015-identity-slice.md) | M11a OIDC, second factors, sign-up, recovery and deletion |
| [Local results](experiments/metadata/results/local-screening-2026-10-27/REPORT.md) | 84 measured runs, errors, resource observations, and process recovery |
| [Local Git storage CLI](docs/git-prototype.md) | Operator commands, tests, and limits for direct storage access |

The full product scope now has a milestone roadmap and capability inventory; detailed subsystem ADRs are resolved before their implementation gates. These documents do not claim feature parity, production capacity, or distributed correctness.

## Verify the Rust workspace

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

For the full pre-merge checks, including the real PostgreSQL tests, see [Contributing](CONTRIBUTING.md).
