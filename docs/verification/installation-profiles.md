# Installation profile verification

[Phase 12.3](../plan/08-delivery-backlog.md#task-12-3) covers fresh setup, in-place upgrades and equivalent client workloads. The Git baseline is the released M4.2 server at `c47fae32`. Hybrid and Scion only use the Phase 12.3 server built from `634597b` with the changes for this task.

## Setup and upgrades

- **Git baseline.** The historical binary ran its own setup and doctor on a fresh PostgreSQL database. Git Smart HTTP push and clone worked with a repository-scoped token. After encrypted restore, the Phase 12.3 binary migrated the database as Hybrid and cloned the same revision and files. The historical doctor prints its Git and database checks in the original format.
- **Hybrid.** Setup tests checked the stored mode, generation and permissions of both keys, HTTP readiness and the embedded SSH listener. Doctor reported PostgreSQL, Git, Smart HTTP, SSH when configured and the Git source API. The preceding-schema test verified that the server refused to start before migration and that doctor passed after migration with the same administrator ID. The Git client guide passed push and clone over Smart HTTP and a separate SSH clone.
- **Scion only.** Setup, serve and the preceding-schema upgrade passed with Git absent from `PATH`. Setup generated no SSH host key and resumed without a password. Doctor and the live capability response reported the Scion source API. The client guide and workload used `githearth remote edit` and `githearth remote read` on freshly provisioned repositories. Restore verified the final branch tip and every fixture file.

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

Each profile gets one private repository in a new database, its own PostgreSQL
container and one repository-scoped client credential. Seed the same 64
background files and one target file, each with 4,096 deterministic
pseudorandom bytes. Run two warm-up write/read pairs and 30 timed pairs, serially.
Each write replaces the target with the same new bytes across profiles. Each
read verifies the same target bytes at the just-published revision. Local Git
commit construction and Scion edit-file preparation occur before each timed
write. Git reads clone the current branch into an empty directory and verify
the tip and file. Scion reads just the target file at the typed revision.
The comparison captures this difference in client work.

Idle measurements are a snapshot two seconds after seeding and before
warm-ups. App RSS comes from `ps`. PostgreSQL memory is the container's
`memory.current`, which includes file cache. The disk columns use PostgreSQL's
`pg_database_size` and the sum of regular file sizes under app storage.
Client CPU includes the benchmark and its loopback relay as well as client
subprocesses. App CPU is user plus system time for the main server process
across the sampled pairs and excludes the Git children it launches.
PostgreSQL CPU is the container's `cpu.stat` delta and includes the small
measurement command in the container. A TCP relay counts HTTP bytes in both
directions for each timed operation, including headers and framing. Kernel
packet headers are outside that measurement. The p95 is the nearest-rank
sample.

For restore, stop the writer, take an encrypted fenced backup, and restore to
a fresh database and storage root on the same host. The restore timer covers
the command through publication. The verified timer also covers startup,
readiness, and client verification of the final tip and all 65 files. Backup
time is outside both timers. The installation and owner keys are already in
local custody, as they would be after staging them for recovery.

## Local results

November 30, 2026 at 04:45 IST (November 29 at 23:15 UTC). Apple M5
(Mac17,3), 10 cores, 16 GiB RAM, arm64 macOS 26.6 build 25G72, APFS.
Docker Desktop engine 29.9.2 reported 10 CPUs and 7.75 GiB for its VM.
PostgreSQL 17.12 ran in arm64 Linux containers from the pinned image above.
Host tools were Apple Git 2.50.1, Homebrew PostgreSQL client 17.11,
Python 3.9.6, and rustc 1.99.1. The servers used four Tokio worker threads.
Both servers used unoptimized dev builds with debug info and incremental
compilation disabled. Doctor completed with zero failures in all three
profiles and issued a low-free-space warning on this host.

### Idle footprint

| Profile | App RSS (MiB) | PostgreSQL cgroup (MiB) | Database (bytes) | App storage (bytes) |
| --- | ---: | ---: | ---: | ---: |
| Git baseline | 58.56 | 111.01 | 11,646,643 | 296,562 |
| Hybrid | 61.38 | 118.18 | 12,072,627 | 296,576 |
| Scion only | 36.91 | 105.24 | 12,146,355 | 266,315 |

### Latency and transfer

Bytes are totals across the 30 measured operations in each column.

| Profile | Read p95 (ms) | Write p95 (ms) | Read sent (bytes) | Read received (bytes) | Write sent (bytes) | Write received (bytes) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Git baseline | 251.15 | 338.13 | 51,330 | 10,421,509 | 156,561 | 22,890 |
| Hybrid | 244.04 | 321.60 | 51,330 | 10,421,534 | 156,561 | 22,890 |
| Scion only | 73.46 | 141.75 | 13,920 | 182,280 | 184,910 | 11,730 |

### CPU and restore

CPU is total milliseconds over the measured workload. Restore values
are elapsed seconds for one backup per profile.

| Profile | Read client CPU (ms) | Write client CPU (ms) | App CPU (ms) | PostgreSQL CPU (ms) | Archive (bytes) | Restore (s) | Verified restore (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Git baseline | 2,539.3 | 1,357.6 | 1,290 | 505.8 | 1,009,556 | 4.07 | 5.58 |
| Hybrid | 2,455.9 | 1,298.1 | 1,200 | 519.8 | 1,074,088 | 2.66 | 3.71 |
| Scion only | 202.2 | 199.5 | 780 | 484.3 | 824,723 | 10.99 | 14.23 |

This single-host development run used unoptimized Rust binaries, loopback HTTP,
serial requests, ordinary OS caches, and a filesystem and Docker VM shared
with other development work. It exercised a tiny history, with the database
in Docker and the server and clients on macOS. The figures describe these
client paths at this fixture size. Concurrency, HTTPS and SSH performance,
Linux production sizing, remote backup retrieval, and the Phase 12.2 whole-site
conversion require separate verification.
