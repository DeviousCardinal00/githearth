# Local Git storage CLI

The experimental, Linux-oriented `githearth` CLI works directly on a local storage root. For the network forge over Git HTTP and SSH, see the [server runbook](foundation.md).

## Implemented

- Shared repository and object ID types.
- A `RepositoryReader` contract for refs and blob reads, implemented by the durable sharded `layout::Storage`.
- Idempotent bare-repository creation under the ADR 0003 sharded storage layout (`repositories/<id[0..2]>/<id>.git`).
- Heads and tags listed through native Git.
- Blob reads by full SHA-1/SHA-256 hexadecimal ID, with an 8 MiB CLI limit.
- Read-only storage verification with `githearth check <storage-root>`.
- Ambient Git configuration/environment isolation for child processes.
- Tests using an actual local Git commit/push, binary blob content, size rejection, missing/non-blob objects, repository symlink rejection, root-escape rejection, and trashed-repository isolation.
- A `layout` module implementing the ADR 0003 storage layout (`repositories/<id[0..2]>/<id>.git`, `tmp/`, `trash/`, `orphans/`): bare repository creation with SHA-1/SHA-256 object formats, the repository config table, idempotent creation, and lifecycle helpers (trash/restore/orphan/purge/scan/clean_tmp), plus root/symlink containment checks.
- A `journal` module implementing the ADR 0003 append-only push journal: CRC-32C-framed JSON records, torn-tail recovery, corruption detection, rotation, and ref/marker recovery classification.

## Try it

Use a fresh directory and repository ID:

```sh
cargo run -p githearth-cli -- init .bench/git-storage 0123456789abcdef0123456789abcdef
cargo run -p githearth-cli -- refs .bench/git-storage 0123456789abcdef0123456789abcdef
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The `init` command creates a bare repository at `repositories/01/0123456789abcdef0123456789abcdef.git` under the storage root and prints the absolute path. Creation is idempotent: repeating the same command succeeds and returns the same path.

The `blob` command takes the storage root, repository ID and full object ID. It writes raw bytes to standard output. Object lookup accepts full SHA-1 or SHA-256 IDs. The local `init` command creates a SHA-1 repository.

## Remote reads and diffs

`githearth remote read` and `githearth remote diff` use the server API
with full commit IDs. Set `GITHEARTH_TOKEN` to the bearer credential.
For a server using a private CA, set `GITHEARTH_CA_FILE` to a file containing one
or more PEM-encoded CA certificates. Each certificate must have
`basicConstraints` with `CA:TRUE` and, if Key Usage is present, `keyCertSign`.
A configured missing, empty, or invalid bundle aborts HTTPS requests. A bundle
containing any leaf certificate is invalid. The CLI adds the validated CA
certificates to its built-in public roots and verifies the server certificate
and hostname over HTTPS. Plain HTTP requires a literal loopback IP address and
explicit opt-in with `GITHEARTH_ALLOW_LOOPBACK_HTTP=1`.

## Direct storage access limits

Local commands operate on files without the server's authentication and PostgreSQL metadata. `init` is for standalone repositories. Use the server's repository creation workflow for repositories you intend to host.

The operator must control the storage directory and its contents. The path checks assume no untrusted local process can replace entries while a command is running. Use the server's bounded Git operations for remote requests.

Native Git integration is intentional at this stage: it provides a conformance baseline for later gitoxide or custom implementations. Any replacement should pass the same compatibility fixtures and demonstrate the intended performance improvement.
