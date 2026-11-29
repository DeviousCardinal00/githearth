# Phase 10 cross-client edits and review

[Delivery backlog 10.2.b](../plan/08-delivery-backlog.md#task-10-2) requires
Git to fetch an API edit, an API user to review a Git push, and installation
restore to reproduce both. The
[cross-client test](../../crates/githearth-server/tests/backup_restore/cross_client.rs)
runs the server binary against PostgreSQL and drives Git over smart HTTP.

| Scenario | Verification |
| --- | --- |
| API edit fetched by Git | A fresh Git client fetches the commit returned by `POST /edits`. Its parent is the original Git tip, and its tree ID matches a tree built independently with Git. The four edits add a regular file, modify an executable, rename a symlink, and delete a file. The fetched modes are `100644`, `100755`, and `120000`. |
| Git push reviewed through the API | A Git feature branch diverges from the API-edited target. A separate account reads the prepared merge commit and its tree through the API. Pairing the candidate ID with the pushed head's commit ID is refused. The protected merge requires an approval and a passing check on the candidate. The test reports the check through the status API. A Git fetch confirms that the target moved to that exact commit. |
| Backup and restore | The test takes an encrypted installation backup under maintenance and restores it into fresh storage and a fresh database. A fresh Git client fetches the original source and target histories with matching commit and tree IDs, including both parents of the merge. Replaying the keyed edit and merge requests returns the original receipts. The API returns the same review, status, and completed merge intent. The recorded ref updates retain their original operation IDs. |

## Reproduce

Run from the repository root with Git, compatible PostgreSQL client tools
(`pg_dump` and `pg_restore`), and a disposable PostgreSQL database named by
`GITHEARTH_TEST_DATABASE_URL`. Use a short temporary path for local sockets.

```sh
source "$HOME/.cargo/env"
mkdir -p /tmp/xb
export TMPDIR=/tmp/xb
cargo test --locked -p githearth-server --test backup_restore \
  cross_client_histories_and_candidate_evidence_survive_restore
```

## Recorded result

The focused test passed on 2026-11-29 on macOS 26.6 with Apple Git 2.50.1,
Rust 1.99.1, PostgreSQL 17.12 in Docker, and PostgreSQL 17.11 client tools.
The test used main baseline `25be11f` plus this change. The existing edit,
merge, and restore paths handled the round trip without product changes.
All 20 backup and restore tests passed. Formatting and workspace Clippy
with all targets and warnings denied passed.

The server suite recorded 1,552 passes and one failure. The SMTP credential
test exceeded macOS's Unix socket path limit under `/tmp/gh102b`. It passed
on retry with `TMPDIR=/tmp/xb`.
