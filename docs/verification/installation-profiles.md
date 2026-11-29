# Installation profile verification

[Phase 12.3](../plan/08-delivery-backlog.md#task-12-3) covers fresh setup, in-place upgrades and equivalent client workloads. The Git baseline is the released M4.2 server at `c47fae32`. Hybrid and Scion only use the Phase 12.3 server built from `94124aa` with the PR #37 review fixes.

## Setup and upgrades

- **Git baseline.** The historical binary ran its own setup and doctor on a fresh PostgreSQL database. Git Smart HTTP push and clone worked with a repository-scoped token. After encrypted restore, the Phase 12.3 binary migrated the database as Hybrid and cloned the same revision and files. The historical doctor prints its Git and database checks in the original format.
- **Hybrid.** Setup tests checked the stored mode, generation and permissions of both keys, HTTP readiness and the embedded SSH listener. Doctor reported PostgreSQL, Git, Smart HTTP, SSH when configured and the Git source API. The preceding-schema test verified that the server refused to start before migration and that doctor passed after migration with the same administrator ID. The Git client guide passed push and clone over Smart HTTP and a separate SSH clone.
- **Scion only.** Setup, serve and the preceding-schema upgrade passed with Git absent from `PATH`. Setup generated no SSH host key and resumed without a password. Doctor and the live capability response reported the Scion source API. The client guide and workload used `githearth remote edit` and `githearth remote read` on freshly provisioned repositories. Restore verified the final branch tip and every fixture file.

Setup paired each database with its storage UUID. The cross-profile tests
checked refusals in both directions and verified that setup, migration and
startup left the database and storage unchanged. The Scion upgrade fixture
kept its preview relay configuration with an absent credential and bounce
address.

[Setup and client instructions](../operations/install.md) · [Upgrade runbook](../operations/upgrade.md)

## Reproduce

From the repository root, with Rust, Git ≥ 2.40, Python 3.9+, Docker using cgroup v2, and PostgreSQL 17 client tools on `PATH`. Use a short scratch path because Hybrid uses Unix sockets. Docker publishes each disposable PostgreSQL instance on a free loopback port. The script removes each instance and its scratch files when it exits normally or reports an error.

```bash
source "$HOME/.cargo/env"
scratch=$(mktemp -d /tmp/gh123.XXXXXX)
mkdir "$scratch/baseline"
git archive c47fae32 | tar -x -C "$scratch/baseline"
CARGO_TARGET_DIR="$scratch/baseline-target" CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo build --locked --manifest-path "$scratch/baseline/Cargo.toml" \
  -p githearth-server --bin githearth-server
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo build --locked -p githearth-server -p githearth-cli
target=${CARGO_TARGET_DIR:-target}

python3 scripts/benchmark-installation-profiles.py \
  --baseline-bin "$scratch/baseline-target/debug/githearth-server" \
  --server-bin "$target/debug/githearth-server" --cli-bin "$target/debug/githearth" \
  --work-dir "$scratch" --samples 30 --warmups 2 \
  --postgres-image postgres@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9 \
  > profile-workload.json
rm -rf "$scratch"
```

The JSON contains individual latency, CPU and transfer samples, doctor reports,
live capabilities for both current profiles, server binary hashes, and
environment versions. The existing [remote-read benchmark](remote-read-benchmark.md)
compares alternate read paths within a Git-backed installation.

## Workload and accounting

Each profile gets one private repository, a fresh PostgreSQL container and a
repository-scoped write credential. Seed 64 background files and one target
file, each with 4,096 deterministic pseudorandom bytes. Each iteration writes
the target and then performs two reads. Run two warm-ups and 30 timed
iterations, serially. Git commit construction and Scion edit-file preparation
occur before each timed write.

- **Matched snapshot read.** Each client requests the same eight files
  (32,768 bytes) from the immutable revision published by that iteration and
  verifies every returned byte. Hybrid and Scion use the same Python HTTP
  client and one batch-read request with a repository-scoped API credential.
  M4.2 has no batch-read API. It uses N serial typed blob requests with a
  session credential to read N files (eight requests per sample here). The
  Hybrid and Scion revision identifiers differ because each profile stores the
  same snapshot in its own format.
- **Clone versus sparse read.** Git clones the full tree and accumulated
  history into an empty directory, then verifies the tip and the target file.
  Scion's CLI requests just the target file at the typed revision. The p95 and
  transfer totals here describe those distinct client operations.

Idle measurements are a snapshot two seconds after seeding and before
warm-ups. App RSS comes from `ps`. PostgreSQL memory is the container's
`memory.current`, which includes file cache. Disk measurements use
`pg_database_size` and the sum of regular file sizes under app storage.
Client CPU includes the benchmark, its loopback relay and client subprocesses.
App CPU covers the main server process. Server child CPU uses the delta of
reaped child user and system time on macOS and Linux, including Git and the
hooks it waits for. Children still running at the sampling boundary are
outside that count. PostgreSQL CPU uses the container's `cpu.stat` delta.
The TCP relay counts HTTP bytes in both directions, including headers and
framing. The p95 is the nearest-rank sample.

For restore, stop the writer, take an encrypted fenced backup, and restore to
a fresh database and storage root on the same host. The restore timer covers
the command through publication. The verified timer also covers startup,
readiness, and client verification of the final tip and all 65 files. Backup
time is outside both timers. The installation and owner keys are already in
local custody, as they would be after staging them for recovery.

## Local results

The run started at 05:07 IST on November 30, 2026. It used an Apple M5
(Mac17,3), 10 cores, 16 GiB RAM, arm64 macOS 26.6 build 25G72 and APFS.
Docker Desktop engine 29.9.2 reported 10 CPUs and 7.75 GiB for its VM.
PostgreSQL 17.12 ran in arm64 Linux containers from the pinned image above.
The host used Apple Git 2.50.1, PostgreSQL client 17.11, Python 3.9.6 and
rustc 1.99.1. Server builds were unoptimized, with debug symbols and
incremental compilation disabled, and ran with four Tokio workers. Doctor
completed with zero failures and one low-space warning in each profile.

### Idle footprint

| Profile | App RSS (MiB) | PostgreSQL cgroup (MiB) | Database (bytes) | App storage (bytes) |
| --- | ---: | ---: | ---: | ---: |
| Git baseline | 58.53 | 114.23 | 11,646,643 | 296,562 |
| Hybrid | 61.89 | 119.29 | 12,220,083 | 296,607 |
| Scion only | 59.30 | 99.78 | 12,293,811 | 266,352 |

### Matched snapshot read

The tables report total HTTP bytes across 30 measured operations per
profile. Each matched snapshot contained 32,768 bytes of file data.
The baseline p95 covers eight serial requests for the eight files. The
Hybrid and Scion p95s cover one batch request per sample. These timings
measure the client-visible cost of each request pattern, including round
trips. They cannot isolate a storage-engine speedup.

| Profile | p95 (ms) | Sent (bytes) | Received (bytes) |
| --- | ---: | ---: | ---: |
| Git baseline | 1,786.10 | 78,840 | 1,388,640 |
| Hybrid | 213.99 | 16,320 | 1,361,760 |
| Scion only | 38.62 | 17,430 | 1,369,470 |

### Clone versus sparse read

The baseline and Hybrid cloned the repository. Scion read one file with its
remote CLI.

| Profile | p95 (ms) | Sent (bytes) | Received (bytes) |
| --- | ---: | ---: | ---: |
| Git baseline | 506.06 | 51,330 | 10,415,460 |
| Hybrid | 306.79 | 51,330 | 10,421,306 |
| Scion only | 43.78 | 13,920 | 182,280 |

### Writes

| Profile | p95 (ms) | Sent (bytes) | Received (bytes) |
| --- | ---: | ---: | ---: |
| Git baseline | 622.37 | 156,561 | 22,890 |
| Hybrid | 356.21 | 156,561 | 22,890 |
| Scion only | 134.80 | 184,910 | 11,730 |

### CPU and restore

CPU figures are totals for the 30 measured iterations. App, server child and
PostgreSQL CPU include the writes and both read workloads. Restore figures
cover one encrypted backup per profile.

| Profile | Snapshot client (ms) | Clone or sparse client (ms) | Write client (ms) | App (ms) | Server children (ms) | PostgreSQL (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Git baseline | 258.0 | 2,555.3 | 1,364.8 | 3,760.0 | 27,081.7 | 1,115.9 |
| Hybrid | 44.6 | 2,274.4 | 1,187.3 | 1,780.0 | 9,537.5 | 565.9 |
| Scion only | 44.3 | 177.3 | 177.9 | 1,010.0 | 0.0 | 445.5 |

| Profile | Archive (bytes) | Restore (s) | Verified restore (s) |
| --- | ---: | ---: | ---: |
| Git baseline | 773,523 | 2.45 | 3.33 |
| Hybrid | 1,076,648 | 2.35 | 3.79 |
| Scion only | 824,723 | 3.77 | 4.74 |

This single development run used loopback HTTP, serial requests and ordinary
OS caches. The host and Docker VM were shared with builds and tests. Cold-cache
runs would require independent cache control on both the macOS host and the
Docker VM. These figures describe the measured client paths and fixture size.
Concurrency, HTTPS and SSH throughput, Linux production sizing, remote
backup retrieval and whole-site conversion require separate verification.
