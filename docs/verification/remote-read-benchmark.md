# Phase 9 remote-read benchmark

[Delivery backlog 9.2.b](../plan/08-delivery-backlog.md#task-9-2) compares remote
reads with the existing Git workflow on the private two-VM topology. Each sample
reads two files at one immutable commit and produces the diff for those paths
from the fixture base to that commit. The harness checks file bytes and patches
against the generated Git repository. It also checks API revision and blob IDs,
binary decoding, missing paths, and 1 MiB truncation when the fixture has a
large blob. These API checks run before timed samples.

## Generate and publish fixtures

Use Python 3.9+, Git 2.40+, and curl for the API measurements. Generate in a
scratch directory on the client. Each fixture holds a source repository and a
manifest with the base and head commits, file count, history depth, tree bytes
and local pack bytes.

| Shape | Files at head | Commits | Filler bytes per file | Large blob |
| --- | ---: | ---: | ---: | ---: |
| small | 32 | 8 | 1 KiB | |
| wide | 1,024 | 12 | 4 KiB | |
| deep | 128 | 128 | 4 KiB | |
| large | 64 | 16 | 4 KiB | 8 MiB |

The generated content and commit IDs are deterministic. History includes a
distinct 32 KiB binary per commit so depth adds real Git transfer cost. Each
sample reads `README.md` and `src/lib.rs`. The large blob adds to clone cost and
exercises the API cap during preflight. The harness keeps one base seed and up
to two workload checkouts at a time and deletes them on exit.

```sh
scratch=$(mktemp -d)
for shape in small wide deep large; do
  python3 scripts/generate-remote-read-fixture.py "$shape" "$scratch/$shape"
done
```

Create a disposable private repository for each shape in your dev installation or
in the dedicated staging service on the private ARM app VM with its separate
PostgreSQL VM. Follow the staging identity procedure for recording the server
artifact and configuration. Use an authorized fixture publisher with your usual
Git credentials. Push both branches to the empty repository and keep the refs
fixed during the run. [Private staging candidate verification](staging-candidate.md)

```sh
shape=small
server=http://127.0.0.1:8080
repository=bench/read-small
git_url="$server/$repository.git"
git -C "$scratch/$shape/repo" push "$git_url" \
  refs/heads/main:refs/heads/main refs/heads/benchmark-base:refs/heads/benchmark-base
```

Use the staging HTTPS origin for the private run. In both environments, obtain a
repository-scoped `repo:read` token for the `api` audience and load it into
`GITHEARTH_TOKEN` from your secret store. Set `BENCHMARK_GIT_USER` to the Git
username and load a Git-audience repository read credential into
`BENCHMARK_GIT_TOKEN` for Smart HTTP Basic auth. Export those values in the
benchmark shell. The harness passes credentials out of band and omits them from
its JSON. The harness validates every selected URL before network preflight.
Use HTTPS for staging. For local HTTP development, export
`GITHEARTH_ALLOW_LOOPBACK_HTTP=1` and use a literal loopback address such as
`127.0.0.1` or `[::1]` for both URLs. [Scoped access tokens](../operations/tokens.md)

## Run

After this PR merges, run the self-test from main with OpenSSL installed. It
checks URL admission, certificate rejection on loopback, request pacing,
cache reset ordering, stalled recovery, readiness status, worker resource
accounting, and fixture determinism.
It takes three measured samples per Git phase over Git's `file://` transport.

```sh
python3 scripts/benchmark-remote-reads.py --self-test
```

After PRs #9 and #10 merge, run from a fixed client on the same network path to
staging for all three methods. Use Smart HTTP(S) for the Git baseline and the
built release CLI from the merged revision. Use a quiet Linux client and the
interface that routes traffic to the server. For a private run with a dedicated
client, aggregate its RX and TX during each sample to capture request and response
traffic at the same boundary for all methods. Select `lo` for Linux loopback dev
runs or omit the option for latency and resource measurements alone.
The harness sets both `NO_PROXY` and `no_proxy` for its Git, curl, and CLI
subprocesses so they connect directly to staging even when the client shell
sets `HTTPS_PROXY`. For manual checks on the dedicated client, include the
staging hostname without a scheme or port in both bypass variables.

```sh
cli=/path/to/release/githearth
iface=eth0
python3 scripts/benchmark-remote-reads.py \
  --fixture "$scratch/$shape/fixture.json" --git-url "$git_url" \
  --server "$server" --repository "$repository" --cli "$cli" \
  --network-interface "$iface" --samples 30 --warmups 2 \
  --api-requests-per-minute 60 --git-requests-per-minute 120 \
  > "$scratch/$shape-uncontrolled-cache.json"
```

Repeat with the corresponding origin, repository and manifest for each shape.
Use `--method git` for a Git-only smoke on main or `--method api` for a direct
HTTP smoke after #9. Use `--phase clone` or `--phase fetch` to isolate one client
state. The harness aborts on command failure or a correctness mismatch. Record
any failed run separately with a sanitized error and rerun the full affected
cell after resolving the cause.

- **Clone phase.** Begin with no clone. Clone full reachable
  history without checking out a worktree, read two blobs at head, then diff.
- **Fetch phase.** Before timing, copy the seed containing only
  the branch at base and its history. Fetch the published head, read the same
  two blobs, then diff. Each sample starts from the same seed so fetch transfers
  the same update.
- **API and CLI.** Each sample starts with no checkout and uses the same workload
  in both phases. The API driver makes one batch POST and one compare GET over
  HTTP/1.1 with curl. The CLI driver calls `remote read` once and `remote diff`
  once. Path selection for the remote diff occurs on the client.

The run is serial and rotates method order. Warmup rounds are discarded.

### Request budgets

API and CLI share an API budget of 60 requests/minute per account and 300 per
organization by default. Each API or CLI workload uses two requests: one
batch-read and one compare. The example uses 257 API requests per fixture,
including the single API preflight and both methods across both phases and
all 32 rounds.

Authenticated Smart HTTP uses a separate Git budget of 120 requests/minute
per account and 600 per organization. The harness reserves up to two requests
for ref discovery and three for each clone or fetch, including the base seed.
That reserves up to 197 Git requests in the example. Anonymous Git reads
default to 120/minute per address and 2,000 installation-wide. Git over
`file://` spends no HTTP budget. [Server limits](../operations/limits.md)

Set the two flags to the available share of the smallest limit that applies
to each transport. The harness reserves the full workload before starting it
and holds that reservation for a minute after completion. It paces preflight,
seed setup, warmups, primes, and measured workloads. All pacing waits occur
outside sample timing and network counters. Leave headroom for shared traffic and
allow a minute between runs that share a budget, including after fixture
publishing if it uses the same Git budget.

### Server cache state

Run both checkout phases with the cache procedure you intend to compare.
The default result records `server_cache_state: uncontrolled`. Preflight and
initial warmups can populate caches in that run. For a warm baseline, repeat the
command with `--warmups 0 --prime-before-sample` and a distinct output file.
For each measured sample the harness reserves both workloads' requests before
starting the prime. It runs a full, untimed prime using the same method, phase,
commit and paths, then starts the measured workload without another wait for
the request budget. Both fetch checkouts start from their own copy of the seed.
The paired workload needs at least four API or six Smart HTTP requests per
minute in the applicable budget. With 30 samples and no initial warmups, the
all-method, both-phase run uses 481 API requests and reserves up to 365 Smart
HTTP requests per fixture, including setup. JSON records
`server_cache_state: prime-before-sample`. Keep other fixture traffic idle
and record any cache layers or competing activity that can affect these runs.

For a cold-cache run, use `--warmups 0` and a distinct output file, and pass
`--cache-reset-command "exec \"$scratch/reset-staging.sh\""` so the harness
can wait for the script's cleanup on termination. The hook runs immediately
before each measured workload, after preflight, seed setup, pacing and seed copying.
A failing or timed-out hook aborts the run. On timeout the harness sends TERM
and allows the greater of 50 seconds or `--timeout` for cleanup before sending
KILL. JSON records `server_cache_state: reset-before-sample`.

On the dedicated staging VMs, create an executable reset script on the client.
Use the actual SSH aliases, service units, and staging HTTPS origin in place
of the example values. The remote commands use noninteractive sudo. Stopping
PostgreSQL clears its shared buffers, stopping GitHearth clears its process
state, and dropping Linux caches on both VMs evicts filesystem caches before
restarting the services.

```sh
#!/bin/sh
set -eu

remote() {
  python3 -c '
import subprocess
import sys

timeout = 15
try:
    result = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
         "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", *sys.argv[1:]],
        stdin=subprocess.DEVNULL, timeout=timeout,
    )
except subprocess.TimeoutExpired:
    sys.exit(f"SSH command on {sys.argv[1]} timed out after {timeout:g} seconds")
sys.exit(result.returncode)
' "$@"
}

restore() {
  failed=0
  if [ "$db_stop_attempted" -eq 1 ]; then
    if remote bench-db 'sudo -n systemctl start postgresql'; then
      db_stop_attempted=0
    else
      echo 'Failed to restore PostgreSQL on bench-db' >&2
      failed=1
    fi
  fi
  if [ "$app_stop_attempted" -eq 1 ]; then
    if remote bench-app 'sudo -n systemctl start githearth-server'; then
      app_stop_attempted=0
    else
      echo 'Failed to restore GitHearth on bench-app' >&2
      failed=1
    fi
  fi
  return "$failed"
}

on_exit() {
  status=$?
  trap - 0
  trap '' HUP INT TERM
  if ! restore && [ "$status" -eq 0 ]; then
    status=1
  fi
  exit "$status"
}

app_stop_attempted=0
db_stop_attempted=0
trap on_exit 0
trap 'exit 1' HUP INT TERM
app_stop_attempted=1
remote bench-app 'sudo -n systemctl stop githearth-server'
db_stop_attempted=1
remote bench-db 'sudo -n systemctl stop postgresql'
for host in bench-app bench-db; do
  remote "$host" "sudo -n sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches'"
done
restore
attempt=0
while [ "$attempt" -lt 30 ]; do
  if status=$(curl --disable --noproxy '*' --fail --silent --max-time 2 --output /dev/null \
      --write-out '%{http_code}' https://staging.example/health/ready) &&
      [ "$status" = 200 ]; then
    exit 0
  fi
  attempt=$((attempt + 1))
  sleep 1
done
echo 'GitHearth readiness check failed after service restore' >&2
exit 1
```

SSH keepalives detect a stalled connection, and each SSH invocation has a
15-second wall-clock limit, including when a connected server keeps responding
while the remote command stalls. Cleanup attempts PostgreSQL startup before
GitHearth startup and reports each failed recovery command. An SSH failure
during a stop can leave the remote command's outcome unknown, so cleanup also
attempts to start that service.
The hook waits for an HTTP 200 from `/health/ready`. Verify the hook by running
it once before the first benchmark. Keep fixture traffic idle after the reset
and use only the readiness check while the services start. Service startup
and readiness queries can repopulate some database pages. This procedure
measures the first fixture read after restart.
Record the reset script, readiness check, client cache conditions, any cache
layers outside those VMs, and unusual load or route changes with the results.

## Interpret results

- **First file** runs from workload start until the complete first file is
  available to the harness. For the API this includes receiving and parsing the
  batch and decoding its first file. For the CLI this is the first complete
  output frame. Git includes clone or fetch and the first blob read.
- **Elapsed latency** includes both files and the scoped patch. It includes
  process startup and excludes request pacing, cache resets, seed copying,
  clone removal, and the common patch check. p95 is the nearest-rank value
  across measured samples in each cell.
- **Client CPU and peak RSS** are the sum of user and system CPU and the maximum
  OS-reported RSS for one workload worker and its reaped descendants,
  respectively, using `wait4` for all methods. This includes worker-side
  JSON parsing, decoding, and patch assembly for the API, along with curl.
  RSS is a per-process high-water mark. Priming runs outside the measured
  latency, resource and network counters.
- **Transferred bytes** are the client interface RX and TX deltas, including
  protocol overhead and any other traffic on that interface during the sample.
  Keep the selected interface quiet and record the idle counters over a
  comparable interval to check for background traffic. On loopback the same
  packets appear in RX and TX, so use RX alone for combined traffic. A missing
  counter is reported as `null` in JSON.

For whole-run server cost, isolate one method and phase per run and keep the
service cgroup alive throughout. On the app VM, bracket that run with the
staging service's cgroup v2 `cpu.stat`
(`usage_usec`) and sample `memory.current` at a fixed interval. Record the
baseline, interval, and observed peak. That collection includes warmups,
primes, setup requests, service children and unrelated work in the same cgroup. Keep it
separate from per-sample client metrics.

## Result template

Copy the metadata and table into the staging evidence for the run. Use
milliseconds and bytes as recorded in JSON. Report optional counters as
unavailable where appropriate.

- Run date, operator, and evidence location
- Merged source revision, running server and client artifact identities, and
  staging configuration revision
- Client, app VM, and DB VM CPU, memory, OS, Git and PostgreSQL versions as
  applicable
- TLS ingress, client network path, interface, and idle traffic observation
- Fixture shape, base/head IDs, manifest, tree and pack bytes
- Samples, warmups, request budgets, server cache state, and anomalies
- Correctness verdict and path to raw JSON
- Server CPU delta and memory observations, if collected

| Fixture | Server cache state | Phase | Method | Samples | RX bytes median | TX bytes median | First file median ms | Elapsed p95 ms | Client CPU median ms | Client RSS max bytes |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| | | clone | Git | | | | | | | |
| | | clone | API | | | | | | | |
| | | clone | CLI | | | | | | | |
| | | fetch | Git | | | | | | | |
| | | fetch | API | | | | | | | |
| | | fetch | CLI | | | | | | | |

For each fixture, record the absolute and relative changes from Git to the CLI
in both phases and note any trade-offs in transferred bytes, first-file latency,
p95, CPU, and RSS. Use the median of per-sample RX plus TX for the total on the
dedicated staging client. Retain the raw results through review. Remove the
disposable staging repositories, revoke the benchmark credentials, and delete
the local scratch fixtures after retaining the evidence.
