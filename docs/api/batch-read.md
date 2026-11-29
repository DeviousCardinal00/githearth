# Read files at a Git revision

Use `POST /api/v1/organizations/{org}/repositories/{repo}/batch-read` to read
selected files at one immutable commit. Send `Content-Type: application/json`
and `Authorization: Bearer <credential>`. The organization and repository
segments are the organization slug and repository name.

The endpoint requires `repository.read`. It accepts a session, a legacy
access token with `repo:read` or `repo:write`, or a scoped account, service
account, or run token with one of those scopes, the `api` audience, and a
resource set covering the repository or its organization. Scoped credentials
can also use the repository's `refs`, `tree/{rev}`, `blob/{rev}?path=…`,
`commits/{rev}`, `commit/{id}`, and `compare/{base}...{head}` GET routes.

Scoped comparisons require both commits to be reachable from the named
repository's branches or tags. Sessions and legacy tokens can also compare
live pull request pins by full commit ID. The source repository's readers
can compare its retained heads. Comparing a pin in the target repository
requires read access to that pull request.

Tree listings return 413 when the Git listing exceeds 1 MiB. Revision suffixes
such as `main~2` and `main^2` follow the requested parents during resolution.
A compare request can return a small patch from a wide directory. Unchanged
entries do not consume its change-entry budget. Git memory and deadline limits
still apply.

## Request

```json
{
  "commit": "0123456789abcdef0123456789abcdef01234567",
  "paths": ["README.md", "assets/logo.png"],
  "max_bytes_per_file": 65536
}
```

Use a full 40-hex SHA-1 or 64-hex SHA-256 commit ID. The server accepts either
hex case and returns lowercase. Supply 1 to 100 repository-relative paths
of at most 4096 bytes each. Leading slashes, empty, `.` and `..` segments,
and NUL bytes are invalid. The optional `max_bytes_per_file` is an integer
from 1 to 1,048,576 (1 MiB), which is also the default. The server-wide API
body limit applies.

## Response

HTTP 200 includes `commit`, the typed `revision` (`git:sha1:<id>` or
`git:sha256:<id>`), ordered `files`, and `total_bytes`. Duplicate paths
produce one result per occurrence. A missing path, directory, or submodule
has only `path` and `"status": "missing"`.

An `"ok"` result includes `path`, blob `id`, full blob `size` in bytes,
`binary`, `truncated`, `encoding`, and `content`. When the blob exceeds
`max_bytes_per_file`, `truncated` is true and the result contains the
first `max_bytes_per_file` raw bytes. `binary` indicates a NUL byte in
the returned prefix. Valid UTF-8 without NUL uses `"encoding": "utf-8"`
and a JSON text string. Bytes containing NUL or invalid UTF-8 use
`"encoding": "base64"` with standard padded Base64. This includes a
truncation that splits a multibyte UTF-8 character.

`total_bytes` counts the raw bytes returned before UTF-8 or Base64 encoding.
The total cap is 8 MiB (8,388,608 bytes), including repeated paths. If the
truncated files together would exceed that cap, the server returns HTTP 413
with `{"error":"batch over budget"}` and no file results. Split paths across
requests or lower `max_bytes_per_file`.

## Errors

| HTTP status | Condition |
| --- | --- |
| 400 | Malformed JSON, unknown fields, or invalid commit, paths, or cap |
| 401 | Missing, invalid, expired, or revoked credential, or audience lacks `api` |
| 403 | Visible repository with insufficient read access |
| 404 | Unknown or inaccessible repository, revision or an object needed to read a requested path unavailable in its local object store, commit unreachable from its branches or tags, or a different object format |
| 410 | Repository path moved or was deleted |
| 413 | More than 100 paths, total raw content over 8 MiB, or request body above the API limit |
| 429 | API rate limit |
| 503 | Git slot busy, deadline exceeded, or Git memory budget exceeded |

Errors use a JSON object with an `error` field. The response is
`{"error":"revision not found"}` if the commit is unavailable in the repository's
published history or a tree or blob needed for a requested path is unavailable
locally. This includes objects available only through Git alternates and
unmerged fork commits copied into the target for pull request processing.
Batch reads use local object files and ignore Git alternates and replacement
refs. If Git cannot read the object within its memory budget, the request
returns 503 `{"error":"git memory limit exceeded"}`.
