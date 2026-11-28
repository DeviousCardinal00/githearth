# Private staging candidate verification

Use this procedure for a reviewed two-parent merge candidate. It covers the Git
and artifact identity for [live qualification before every merge](../plan/08-delivery-backlog.md#live-qualification-before-every-merge).

## Capture what ran

1. Fetch the current target and source into fully qualified refs in the review
   checkout. For a fork PR, prefer the merge provider's source ref in the
   target repository when it offers one. Otherwise use the source from the
   fork. Keep a ref for the prospective commit. Its first parent must be the
   current target tip and its second parent must be the current source tip.
   Build that exact commit in an isolated, clean checkout and retain the ARM
   server executable.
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

Run from a trusted review checkout on Linux with Git 2.40 or newer and
Python 3.9 or newer. Git needs permission to lock the checked refs. The
script works offline using the objects already in that checkout. Fetch any
missing objects separately before recording or verifying. The recording user
needs read, write and search permission on the evidence directory. Mode `0700`
supplies these permissions for a directory you own. The filesystem must
support hard links and directory sync for the script to publish a durable
record without replacing existing evidence. If directory sync fails after
publication, the file may be visible even though recording failed. Use a
fresh evidence path on a supported filesystem. The sample uses Bash and
example ref names, paths and observed versions. Use the candidate you will
promote and the versions measured for its staging run.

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
check the selected prospective commit, and supply the retained executable,
sanitized configuration snapshot and observed versions again:

```bash
python3 scripts/verify-staging-candidate.py verify "${identity_args[@]}"
```

Use the target and source ref names and the candidate selector from the
record. You can choose a full candidate commit ID when recording. Recording
with a ref binds the record to that moving ref, so verification requires
the same selector even if a full ID still names the recorded commit. When
using a full ID, confirm that it remains the commit proposed for promotion.

The final Git check prepares and aborts a verify-only transaction to compare
the local refs together. The script also checks the local file identities,
including the evidence file during verification. These checks establish
point-in-time observations of the local refs and files. Retain the verified
executable and snapshot in a private location protected from rebuilds or
edits, and promote the retained executable bytes.

At delivery, use a provider or broker that can publish the exact tested commit
only if its authoritative source and target tips still match the recorded
values. When both refs are in the same authoritative Git repository,
`git update-ref --stdin` can verify the source and conditionally update the
target in one transaction. For a fork PR, the merge provider can use its own
authoritative PR source ref and target ref for the conditional update.
Hold promotion when the delivery path cannot enforce those conditions.
A moved source, target, candidate or staging input requires fresh qualification.

## Record the qualification decision

Keep the JSON with the reviewer's sanitized report. Include the candidate ID
and artifact digest in the report. For each local gate and live scenario record
the command or fixture, expected and observed outcome, and evidence path.
Record pass, failure or blocked status and any limitations. Include the result
of matching the running executable digest with the artifact digest. The
identity command verifies local Git and file observations. The reviewer's
report documents what ran on each VM and the merge decision.

The offline regressions use disposable Git repositories and artifacts:

```sh
python3 scripts/test_verify_staging_candidate.py
```
