# Phase 9 scoped read access

[Delivery backlog 9.2.a](../plan/08-delivery-backlog.md#task-9-2) requires an
expired, out-of-scope, or revoked credential to receive no file data, including
from a cache. The PostgreSQL-backed tests in
[browse.rs](../../crates/githearth-server/tests/browse.rs) run the same matrix on
private repositories with loose objects only and with one pack and zero loose
objects. They check refs, tree, blob (including a typed revision), commit,
compare, log, and batch read. The batch includes a duplicate path, a binary
file, and a truncated file.

Each retry starts after the credential change commits. The expiry test sets
the token's deadline to the database clock so the transition needs no sleep.
The account behind the out-of-scope tokens owns both organizations, so those
cases test confinement even when the underlying account can read the fixture.

| Scenario | Result required on every route |
| --- | --- |
| Valid session, legacy token, or repository-scoped account, service account, or run token | 200 with fixture content or metadata |
| Account token after a successful read and expiry on the PostgreSQL clock | 401 with the credential error only |
| Account, service account, or run token after a successful read and revocation through the token API | 401 with the credential error only |
| Session after a successful read and logout through the session API | 401 with the credential error only |
| Legacy token after a successful read and revocation through the token API | 401 with the credential error only |
| Account token scoped to a sibling repository or a different organization | 404 with the not-found error only |
| Account token with only the `git` audience | 401 with the credential error only |
| Fresh authorized token after the denials | 200 on the same requests |

The matrix repeats each successful and denied request with `If-None-Match: *`
and a future `If-Modified-Since` date in separate requests. Each retry must
return the same status and content checks. Successes, denials, query and JSON
extractor errors, and the HTTP timeout from a stalled batch body must carry
`Cache-Control: no-store` and omit `ETag`, `Last-Modified`, and `Expires`.
These headers prevent storage in compliant shared and private HTTP caches.

## Cache inventory

| Layer | Lifetime and verification |
| --- | --- |
| Credential and repository authorization | Each scoped request checks PostgreSQL for revocation, expiry, and audience and loads current authorization facts before invoking Git. Account-only handlers can reuse middleware admission for a legacy token with a matching hash through `ADMITTED_TOKEN`, which is scoped to the current request. Browse GETs and batch read perform their own handler authentication. The matrix keeps the same server state through the credential change and retry. |
| Git object views and pack indexes | Scoped revision reads and all batch reads lease a scratch object view. Linked objects and pack/index pairs, pack-directory listing, object format, and shallow-boundary memoization belong to that view. The matrix checks that the storage scratch directory is empty after each route in both storage formats. Refs reads Git's ref data directly after authorization. |
| Git subprocesses and filesystem | Git's pack windows, delta-base cache, and ref/object buffers belong to the child process. The OS page cache can retain repository pages across requests. Retries use the same repository and server with no cache flush or restart. |
| Batch read and diff preparation | Batch path lookup and blob size/content maps, and diff preparation data, live in one invocation. The same OIDs and paths succeed before credential invalidation and yield only errors afterward. |
| HTTP responses | The server's response middleware sets `no-store`. The tests check independent conditional requests and the absence of validators on successes, denials, extractor errors, and the HTTP timeout. |
| Remote CLI | `remote read` and `remote diff` use a fresh HTTP/1.1 connection per request and hold responses in process memory. With the CLI leg enabled, both commands run against the same loopback server in the same home, cache directory, and working directory. Each denial must exit 1, print the HTTP status on stderr, emit zero stdout bytes, and leave the directory empty. |

## Reproduce

Run from the repository root with a disposable PostgreSQL database in
`GITHEARTH_TEST_DATABASE_URL`. The CLI leg uses the binary named by
`GITHEARTH_TEST_CLI`. Local CI builds the branch CLI and requires both commands.
Outside CI, the router checks can run with only PostgreSQL configured.

```sh
source "$HOME/.cargo/env"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
mkdir -p /tmp/gh9a
export TMPDIR=/tmp/gh9a
cargo build --locked -p githearth-cli
export GITHEARTH_TEST_CLI="$CARGO_TARGET_DIR/debug/githearth"
export GITHEARTH_REQUIRE_TEST_CLI=1
cargo test --locked -p githearth-server --test browse \
  -- --include-ignored scoped_reads_enforce_credential_changes_after_warming \
  browse_extractor_errors_and_request_timeouts_are_uncacheable
```

## Recorded result

On 2026-11-29, the original packed matrix passed with both remote CLI commands enabled.
The run used macOS 26.6, Apple Git 2.50.1, Rust 1.99.1, and PostgreSQL 17.12
in Docker Desktop on the `8cd3c92` main baseline plus this change. The retries
returned only the expected denial envelopes and the CLI denials emitted zero
stdout bytes. The matrix found no data leak.

`cargo fmt --all -- --check` and
`cargo clippy --workspace --all-targets --locked -- -D warnings` passed.
The CLI suite passed all 38 tests. The server unit and integration runs
passed 1,513 tests and recorded one failure. The existing oversized-tree
test timed out with HTTP 408 where it expected 413 on the loose-object
fixture, including on a single-test retry. The credential matrix passed
in both browse-suite runs.

All 46 browse tests passed in the review follow-up, including both storage
matrices with the CLI required and the extractor and timeout cache-header
checks. Both matrices failed at setup with the expected diagnostic when CI
mode required the CLI and its path was unset.
