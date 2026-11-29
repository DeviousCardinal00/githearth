# Publish base-relative edits

Use `POST /api/v1/organizations/{org}/repositories/{repo}/edits` to publish
one commit to a branch. Send `Content-Type: application/json`,
`Authorization: Bearer <credential>`, and `Idempotency-Key: <key>`. Use
the repository's current name.

The endpoint requires `repository.read` and `ref.push`. It accepts a session,
a legacy token with `repo:write`, or a scoped account, service account,
or run token with `repo:write`, the `api` audience, and a resource set that
covers the repository or its organization. The authenticated subject supplies
the commit identity.

## Request

```json
{
  "base": "0123456789abcdef0123456789abcdef01234567",
  "target_ref": "refs/heads/review/readme",
  "expected_target": "0000000000000000000000000000000000000000",
  "message": "Update the setup instructions",
  "edits": [
    {"op": "add", "path": "notes.txt", "content": "Tm90ZXMK"},
    {"op": "modify", "path": "README.md", "content": "IyBTZXR1cAo="},
    {"op": "delete", "path": "old.txt"},
    {"op": "rename", "from": "tools/setup", "to": "bin/setup"}
  ]
}
```

Use full 40-hex SHA-1 or 64-hex SHA-256 IDs in the repository's object
format. Use a full `refs/heads/…` ref up to 1024 bytes. For an existing
branch, `base` must equal `expected_target`. To create a branch, use an all-zero `expected_target` and a base commit
reachable from a branch or tag. The base becomes the commit's single parent.

Supply 1 to 100 edits. Paths are literal UTF-8 repository-relative names
up to 4096 bytes. NUL bytes and empty, `.`, `..`, and `.git` segments
are invalid. Each path may appear once. An edit path may also never be an
ancestor of another edit path. The server evaluates every edit against the
base tree. New entries, including directories created by an edit, must have
distinct case-folded names from their siblings in the resulting tree.
Existing collisions may remain, and a case-only rename is allowed when it
leaves no collision.

| Operation | Fields | Effect |
| --- | --- | --- |
| `add` | `path`, `content`, optional `executable` | Create a regular file at an absent path. The default mode is `100644`. Use `executable: true` for `100755`. |
| `modify` | `path`, `content` | Replace the bytes of an existing regular file or symlink, preserving its mode. |
| `delete` | `path` | Remove an existing file, symlink, or submodule entry. |
| `rename` | `from`, `to` | Move an existing file, symlink, or submodule entry to an absent path, preserving its object ID and mode. |

A valid edit set that leaves the tree unchanged still creates a commit
with the base as its single parent and the same tree ID. For example, a
`modify` can supply the file's existing bytes. Publishing edits explicitly
requests a commit, so the endpoint permits an unchanged tree as
`git commit --allow-empty` does.

Send file bytes as standard padded Base64. Use an empty string for an empty
file. The commit message can be up to 64 KiB. The server's API body and Git
push limits apply, with an 8 MiB maximum for the generated Git RPC. The
server returns 413 if the edit exceeds its Git output or tree entry limits.
Building an edit can read up to 65,536 entries across the directories it
touches.

## Response and retries

HTTP 201 returns the full commit ID, the typed revision, the branch ref,
and the operation ID.

```json
{
  "commit": "fedcba9876543210fedcba9876543210fedcba98",
  "revision": "git:sha1:fedcba9876543210fedcba9876543210fedcba98",
  "ref": "refs/heads/review/readme",
  "operation_id": "03b88ecb-3e8e-43de-8a64-92e46249237e"
}
```

If the reply is lost, resend the same URL, byte-for-byte body, and key as
the same subject. The key is 1 to 128 visible ASCII characters and expires
after 24 hours. Receipt replay checks current read and push authority against
the original repository, even if the repository moved or its name was reused.
The receipt returns the original operation and commit even if another writer
moved the branch. This also applies to commits with an unchanged tree.
An in-flight attempt returns 409. After an interrupted
attempt's 60-second lease expires, the retry can resolve the operation from
the original repository's journal. Reusing a completed key with a different
request returns 422.

A moved target or a rejected ref update returns 409. Invalid edits,
including new case-fold collisions or objects rejected by Git's unpack or
fsck checks, return 422. Branch policy refusals return 403. Definitive
rejections release the key immediately. If the server returns 503 with
`edit outcome unknown`, retry with the same key so the server can recover
the operation after its lease expires. The edit goes through
native Git receive-pack, including quarantine, storage quotas, pre-receive
policy, the ref transaction journal, and push audit and outbox events. Generated
commits are unsigned, so a signed-commit rule can refuse them. To propose a
change to a branch that requires review, publish to a source branch and open a
pull request through the existing review API. [Push transaction and recovery](../decisions/0003-git-push-and-repository-lifecycle.md)

## Scion-only preview

The same endpoint and scoped-token rules apply to a provisioned
Scion-only preview. Use full `scion:sha256:<64 lowercase hex digits>`
IDs for the base and expected target. An existing branch requires the
same ID in both fields. To create a branch, set `expected_target` to
null and supply its base. For a root changeset, set both fields to null.

Use a non-nil UUID as `Idempotency-Key`. It becomes the operation ID.
HTTP 201 returns `operation_id`, `ref`, and the typed Scion `revision`.
Replay the same edit and key in the same repository as the original
subject. A replay checks current read and push access and recovers the
original receipt after the branch advances. A changed publication under
the same operation ID returns 422. A new operation with a stale expected
tip returns 409. Protected refs refuse new preview writes.

Paths are literal case-sensitive UTF-8. The Scion path limit is 2,048
bytes and 128 components. Renames count as two paths toward the 100-path
limit and preserve bytes and executable mode. The API body limit applies.
Decoded and renamed contents together are limited to the smaller of the
configured push limit and 8 MiB.

Use `githearth remote edit <server-url> <org>/<repo> <operation-uuid>
<edit-json-file>` with the JSON request above adapted to the Scion ID
format. It prints the published revision. Review it with
`githearth remote diff <server-url> <org>/<repo> <base> <revision> [path...]`
or read selected files with `githearth remote read`.
[Immutable reads](batch-read.md#scion-only-preview)
