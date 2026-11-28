# Private staging candidate verification

Use this procedure for a reviewed two-parent merge candidate. It covers the Git
and artifact identity for [live qualification before every merge](../plan/08-delivery-backlog.md#live-qualification-before-every-merge).

## Capture what ran

1. Fetch the current target and source into fully qualified refs in the review
   checkout, including the source from its fork when applicable. Keep a ref for
   the prospective commit. Its first parent must be the current target tip and
   its second parent must be the current source tip. Build that exact commit in
   an isolated, clean checkout and retain the ARM server executable.
2. On the private ARM app VM, run the binary in the dedicated staging service.
   Use `file` to check its architecture and `sha256sum` on the running process's
   `/proc/<pid>/exe` to check the executable bytes against the build artifact.
   Capture the digest from the process used for the smoke and affected scenarios.
3. Save a sanitized snapshot of the effective staging configuration, including
   settings overridden by the service environment, and assign a configuration
   revision label. Omit credentials, key material and private connection details
   from the snapshot and label. Keep the snapshot with the evidence so the
   reviewer can recheck its hash. Run the candidate's `doctor` with the staging
   service configuration and record the `ok schema` version. Read
   `SHOW server_version_num` through the staging connection to the separate
   PostgreSQL VM. For example, with a private PostgreSQL service definition:

   ```sh
   psql -XAt -v ON_ERROR_STOP=1 'service=githearth-staging' -c 'SHOW server_version_num'
   ```

## Record and recheck the identity

Run from the review checkout with Git and Python 3.9 or newer. The sample uses
Bash and example ref names, paths and observed versions. Use the candidate you
will promote and the versions measured for its staging run.

```bash
identity_args=(
  --candidate refs/heads/staging/pr-123
  --target-ref refs/remotes/origin/main
  --source-ref refs/remotes/contributor/change
  --artifact /path/to/arm/githearth-server
  --config-snapshot /path/to/staging-config.sanitized
  --config-version staging-r3
  --postgres-version 170012
  --migration-version 59
  --evidence /path/to/private-evidence/pr-123-attempt-1.json
)
python3 scripts/verify-staging-candidate.py record "${identity_args[@]}"
```

The JSON records the resolved commit and its ordered parents, the target and
source refs and their tips, the SHA-256 hashes of the supplied files, the
candidate's bundled migration tree and latest migration version, and the
reported PostgreSQL and schema versions. The script compares the reported
schema version against the candidate's committed migrations. Use the recorded
artifact hash to confirm the digest from the staging process.

Before promotion, refresh the target and source refs from their upstreams,
check the selected prospective commit, and supply the current artifact,
configuration snapshot and observed versions again:

```bash
python3 scripts/verify-staging-candidate.py verify "${identity_args[@]}"
```

Verification resolves the refs in the checkout at the time of the command.
Keep the same fully qualified refs from the record. The candidate selector
also accepts a full commit ID. If using a full ID, confirm it is the commit
currently proposed for promotion. A moved ref, different merge commit,
changed file contents or different reported version fails the check. If the
candidate or its staging inputs change, requalify and use a fresh evidence
path. Promote the tested commit object with a target update conditional on the
verified target tip. A changed target requires another candidate and another run.

## Record the qualification decision

Keep the JSON with the reviewer's sanitized report. Include the candidate ID
and artifact digest in the report. For each local gate and live scenario record
the command or fixture, expected and observed outcome, and evidence path.
Record pass, failure or blocked status and any limitations. Include the result
of matching the running executable digest with the artifact digest. The
identity command reads Git and local files. The reviewer's report documents
what ran on each VM and the merge decision.

The offline regressions use disposable Git repositories and artifacts:

```sh
python3 scripts/test_verify_staging_candidate.py
```
