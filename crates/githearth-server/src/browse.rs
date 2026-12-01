//! Read-only repository browsing API (trees, files, commits, diffs).
//!
//! Authorization matches every other repository read: an authenticated bearer
//! credential (a session, a legacy token, or a scoped token whose audience
//! includes `api` and whose resource set and scopes are enforced by the policy
//! engine), the repository loaded by name, and a `repository.read` decision.
//! Non-active repositories are unreadable (404 with no detail). Each Git
//! invocation set takes the organization's slot from the Git share scheduler
//! (never the raw `git_slots` semaphore) and runs on the blocking pool.

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, Method, StatusCode},
    routing::{get, post},
};
use githearth_authz::Action;
use githearth_core::{ObjectId, RepositoryStatus, RevisionId};
use githearth_git::{StorageError, browse};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::path::Path as FsPath;
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::{
    ApiError, AppState, Transport, authenticate, authenticate_actor, invalid, repository_api,
    repository_api::Loaded,
};

mod scion;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/refs",
            get(refs),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/tree/{rev}",
            get(tree),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/blob/{rev}",
            get(blob),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/commits/{rev}",
            get(log),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/commit/{id}",
            get(commit),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/compare/{spec}",
            get(compare),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/batch-read",
            post(batch_read),
        )
}

/// Whether a request path is the batch read: a POST that only reads, so the
/// read-only token boundary must not refuse it as a write.
pub(crate) fn is_batch_read(method: &Method, path: &str) -> bool {
    if method != Method::POST {
        return false;
    }
    let segments: Vec<&str> = path.split('/').collect();
    matches!(
        segments.as_slice(),
        ["", "api", "v1", "organizations", org, "repositories", repo, "batch-read"]
            if !org.is_empty() && !repo.is_empty()
    )
}

#[derive(Clone, Copy)]
pub(crate) struct ReadDeadline(pub(crate) Instant);

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not found")
}
fn revision_not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "revision not found")
}

/// Authenticate, load the repository by name and require read access. Archived
/// repositories stay readable: `archived` is a flag, not a status — an
/// archived repository still has status `active`. Only non-`active` statuses
/// are treated like a missing repository (404).
async fn load_readable(
    state: &AppState,
    headers: &HeaderMap,
    org: &str,
    repo: &str,
    batch: bool,
) -> Result<(Loaded, bool), ApiError> {
    let legacy = if batch {
        None
    } else {
        match authenticate(&state.pool, headers).await {
            Ok(account) => Some(account),
            Err(error) if error.status_code() == StatusCode::UNAUTHORIZED => None,
            Err(error) => return Err(error),
        }
    };
    let (loaded, scoped) = if let Some((account, auth_age)) = legacy {
        (
            repository_api::load_repo(state, account.id, auth_age, org, repo).await?,
            false,
        )
    } else {
        let (actor, auth_age) = authenticate_actor(&state.pool, headers, Transport::Api).await?;
        (
            repository_api::load_repo_actor(state, &actor, auth_age, org, repo).await?,
            true,
        )
    };
    repository_api::require(state, &loaded, Action::RepositoryRead)?;
    if loaded.repo.status != RepositoryStatus::Active {
        return Err(not_found());
    }
    Ok((loaded, scoped))
}

/// Take the organization's Git slot through the share scheduler. Every web
/// path that runs Git uses this, so a browser loop is charged to the same
/// organization as a clone and cannot hold every global slot (U30, M1).
pub(crate) async fn acquire_permit(
    state: &AppState,
    organization: Uuid,
) -> Result<crate::fairness::GitPermit, ApiError> {
    state
        .git_scheduler
        .try_acquire(organization)
        .ok_or(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "git requests busy",
        ))
}

/// Run one Git invocation set on the blocking pool, holding the permit for the
/// whole call so a cancelled request cannot release it while Git still runs.
pub(crate) async fn git_read<T>(
    state: &AppState,
    organization: Uuid,
    repo_id: Uuid,
    work: impl FnOnce(&FsPath, Duration) -> Result<T, StorageError> + Send + 'static,
) -> Result<T, ApiError>
where
    T: Send + 'static,
{
    let permit = acquire_permit(state, organization).await?;
    let storage = state.storage.clone();
    let timeout = Duration::from_secs(state.config.git_timeout_seconds);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let path = storage.read_path(repo_id)?;
        work(&path, timeout)
    })
    .await
    .map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage operation failed",
        )
    })?
    .map_err(|error| map_storage_error(repo_id, error))
}

/// Like [`git_read`], but a missing repository directory reads as `Ok(None)`
/// instead of a storage error, so callers that only need a tip (e.g. a pull
/// request whose source fork was deleted) can treat a gone repository as "no
/// branch".
pub(crate) async fn git_read_opt<T>(
    state: &AppState,
    organization: Uuid,
    repo_id: Uuid,
    work: impl FnOnce(&FsPath, Duration) -> Result<T, StorageError> + Send + 'static,
) -> Result<Option<T>, ApiError>
where
    T: Send + 'static,
{
    if !state.storage.has_repository(repo_id) {
        return Ok(None);
    }
    git_read(state, organization, repo_id, work).await.map(Some)
}

/// Like [`git_read`], but also creates a scratch directory (removed when the
/// worker returns) for Git commands that must write objects off-repository.
pub(crate) async fn git_compare<T>(
    state: &AppState,
    organization: Uuid,
    repo_id: Uuid,
    work: impl FnOnce(&FsPath, &FsPath, Duration) -> Result<T, StorageError> + Send + 'static,
) -> Result<T, ApiError>
where
    T: Send + 'static,
{
    let permit = acquire_permit(state, organization).await?;
    let storage = state.storage.clone();
    let timeout = Duration::from_secs(state.config.git_timeout_seconds);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let path = storage.read_path(repo_id)?;
        let scratch = storage.scratch_dir()?;
        work(&path, scratch.path(), timeout)
    })
    .await
    .map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage operation failed",
        )
    })?
    .map_err(|error| map_storage_error(repo_id, error))
}

/// Split a `<base>...<head>` spec on the first `...`. Both sides must pass
/// `valid_rev`, which rejects `..`, so the split is unambiguous and a missing
/// or extra separator is `None`.
pub(crate) fn split_spec(spec: &str) -> Option<(&str, &str)> {
    let (base, head) = spec.split_once("...")?;
    (browse::valid_rev(base) && browse::valid_rev(head)).then_some((base, head))
}

fn map_storage_error(repo_id: Uuid, error: StorageError) -> ApiError {
    match error {
        StorageError::TooLarge { .. } => {
            ApiError(StatusCode::PAYLOAD_TOO_LARGE, "response too large")
        }
        StorageError::MemoryLimit => {
            ApiError(StatusCode::SERVICE_UNAVAILABLE, "git memory limit exceeded")
        }
        StorageError::Timeout => {
            ApiError(StatusCode::SERVICE_UNAVAILABLE, "git operation timed out")
        }
        _ => {
            // The error may embed Git's stderr (paths included); log only a category.
            tracing::error!(category = "git", repository_id = %repo_id, "repository read failed");
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage operation failed",
            )
        }
    }
}

async fn git_local_read<T>(
    state: &AppState,
    organization: Uuid,
    repo_id: Uuid,
    deadline: Instant,
    work: impl FnOnce(&browse::LocalRepository<'_>, &FsPath) -> Result<T, StorageError> + Send + 'static,
) -> Result<T, ApiError>
where
    T: Send + 'static,
{
    let permit = acquire_permit(state, organization).await?;
    let storage = state.storage.clone();
    let deadline =
        deadline.min(Instant::now() + Duration::from_secs(state.config.git_timeout_seconds));
    tokio::task::spawn_blocking(move || {
        let scratch = storage.scratch_dir()?;
        let result = (|| {
            let local = storage.local_repository(repo_id, &scratch, deadline)?;
            let result = work(&local, scratch.path());
            local.check_deadline()?;
            result
        })();
        drop(permit);
        result
    })
    .await
    .map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage operation failed",
        )
    })?
    .map_err(|error| map_storage_error(repo_id, error))
}

// Resolve scoped revisions in the leased local view and read only published IDs.
async fn git_revision_read<T, const N: usize>(
    state: &AppState,
    loaded: &Loaded,
    deadline: Instant,
    revs: [String; N],
    work: impl FnOnce(&browse::LocalRepository<'_>, &FsPath, [ObjectId; N]) -> Result<T, StorageError>
    + Send
    + 'static,
) -> Result<Option<T>, ApiError>
where
    T: Send + 'static,
{
    git_local_read(
        state,
        loaded.org_id,
        loaded.repo.id,
        deadline,
        move |local, scratch| {
            let mut ids = Vec::with_capacity(N);
            for rev in revs {
                let Some(id) = local.resolve(&rev)? else {
                    return Ok(None);
                };
                ids.push(id);
            }
            let ids = ids.try_into().expect("one ID per revision");
            work(local, scratch, ids).map(Some)
        },
    )
    .await
}

// Regular Git resolution remains sufficient for legacy reads. For revisions
// tracked by PR pins, require a readable live pin or ordinary publication.
fn authorize_legacy_revisions(
    state: &AppState,
    loaded: &Loaded,
    path: &FsPath,
    ids: &[String],
    immutable: bool,
    timeout: Duration,
) -> Result<Result<bool, ApiError>, StorageError> {
    let restricted = tokio::runtime::Handle::current()
        .block_on(async {
            tokio::time::timeout(
                timeout,
                crate::pulls::restricted_revision_pins(state, loaded, ids),
            )
            .await
        })
        .map_err(|_| StorageError::Timeout)?;
    let restricted = match restricted {
        Ok(restricted) => restricted,
        Err(error) => return Ok(Err(error)),
    };
    for id in restricted {
        if !browse::is_published(path, &id, immutable, timeout)? {
            return Ok(Ok(false));
        }
    }
    Ok(Ok(true))
}

async fn resolve_legacy(state: &AppState, loaded: Loaded, rev: String) -> Result<String, ApiError> {
    let read_state = state.clone();
    let result = git_read(
        state,
        loaded.org_id,
        loaded.repo.id,
        move |path, timeout| {
            let Some(id) = browse::resolve(path, &rev, timeout)? else {
                return Ok(Ok(None));
            };
            Ok(authorize_legacy_revisions(
                &read_state,
                &loaded,
                path,
                std::slice::from_ref(&id),
                false,
                timeout,
            )?
            .map(|allowed| allowed.then_some(id)))
        },
    )
    .await??;
    result.ok_or_else(revision_not_found)
}

pub(crate) fn is_commit_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Serialize)]
struct RefJson {
    name: String,
    target: String,
}

#[derive(Serialize)]
struct RefsJson {
    default_branch: Option<String>,
    branches: Vec<RefJson>,
    tags: Vec<RefJson>,
}

async fn refs(
    State(state): State<AppState>,
    Extension(ReadDeadline(deadline)): Extension<ReadDeadline>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Result<Json<RefsJson>, ApiError> {
    if state.scion.is_some() {
        return scion::refs(scion::source(&state, &headers, &org, &repo, deadline).await?).await;
    }
    let (loaded, scoped) = load_readable(&state, &headers, &org, &repo, false).await?;
    let result = if scoped {
        git_read(
            &state,
            loaded.org_id,
            loaded.repo.id,
            move |path, timeout| browse::refs_until(path, deadline.min(Instant::now() + timeout)),
        )
        .await?
    } else {
        git_read(&state, loaded.org_id, loaded.repo.id, browse::refs).await?
    };
    Ok(Json(RefsJson {
        default_branch: result.default_branch,
        branches: result
            .branches
            .into_iter()
            .map(|r| RefJson {
                name: r.name,
                target: r.target,
            })
            .collect(),
        tags: result
            .tags
            .into_iter()
            .map(|r| RefJson {
                name: r.name,
                target: r.target,
            })
            .collect(),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TreeQuery {
    path: Option<String>,
}

#[derive(Serialize)]
struct TreeEntryJson {
    name: String,
    kind: String,
    mode: String,
    id: String,
    size: Option<u64>,
}

#[derive(Serialize)]
struct TreeJson {
    id: String,
    entries: Vec<TreeEntryJson>,
}

async fn tree(
    State(state): State<AppState>,
    Extension(ReadDeadline(deadline)): Extension<ReadDeadline>,
    headers: HeaderMap,
    Path((org, repo, rev)): Path<(String, String, String)>,
    Query(query): Query<TreeQuery>,
) -> Result<Json<TreeJson>, ApiError> {
    if state.scion.is_some() {
        return scion::tree(
            scion::source(&state, &headers, &org, &repo, deadline).await?,
            &rev,
            query,
        )
        .await;
    }
    let (loaded, scoped) = load_readable(&state, &headers, &org, &repo, false).await?;
    if !browse::valid_rev(&rev) {
        return Err(invalid());
    }
    if let Some(ref path) = query.path
        && !browse::valid_path(path)
    {
        return Err(invalid());
    }
    let (id, entries) = if scoped {
        git_revision_read(&state, &loaded, deadline, [rev], move |local, _, [id]| {
            let entries = local.tree(&id, query.path.as_deref())?;
            Ok((id.to_string(), entries))
        })
        .await?
        .ok_or_else(revision_not_found)?
    } else {
        let (org_id, repo_id) = (loaded.org_id, loaded.repo.id);
        let id = resolve_legacy(&state, loaded, rev).await?;
        let id_for_git = id.clone();
        let entries = git_read(&state, org_id, repo_id, move |path, timeout| {
            browse::tree(path, &id_for_git, query.path.as_deref(), timeout)
        })
        .await?;
        (id, entries)
    };
    let entries = entries.ok_or_else(not_found)?;
    Ok(Json(tree_json(id, entries)))
}

fn tree_json(id: String, entries: Vec<browse::TreeEntry>) -> TreeJson {
    TreeJson {
        id,
        entries: entries
            .into_iter()
            .map(|e| TreeEntryJson {
                kind: match e.kind {
                    browse::EntryKind::Blob => "blob".to_owned(),
                    browse::EntryKind::Tree => "tree".to_owned(),
                    browse::EntryKind::Commit => "commit".to_owned(),
                    browse::EntryKind::Symlink => "symlink".to_owned(),
                },
                name: e.name,
                mode: e.mode,
                id: e.id,
                size: e.size,
            })
            .collect(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BlobQuery {
    path: Option<String>,
}

#[derive(Serialize)]
struct BlobJson {
    id: String,
    size: u64,
    binary: bool,
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    base64: Option<String>,
}

async fn blob(
    State(state): State<AppState>,
    Extension(ReadDeadline(deadline)): Extension<ReadDeadline>,
    headers: HeaderMap,
    Path((org, repo, rev)): Path<(String, String, String)>,
    Query(query): Query<BlobQuery>,
) -> Result<Json<BlobJson>, ApiError> {
    if state.scion.is_some() {
        let mut source = scion::source(&state, &headers, &org, &repo, deadline).await?;
        let revision = source.resolve(&rev).await?;
        let path = query.path.ok_or_else(invalid)?;
        let blob = source
            .batch(&revision, &[path], browse::MAX_BLOB_BYTES)
            .await?
            .pop()
            .flatten()
            .ok_or_else(not_found)?;
        return Ok(Json(blob_json(blob)));
    }
    let (loaded, scoped) = load_readable(&state, &headers, &org, &repo, false).await?;
    let tagged: Option<RevisionId> = if rev.starts_with("git:") {
        Some(rev.parse().map_err(|_| invalid())?)
    } else if browse::valid_rev(&rev) {
        None
    } else {
        return Err(invalid());
    };
    let path = query.path.ok_or_else(invalid)?;
    if !browse::valid_path(&path) {
        return Err(invalid());
    }
    let blob = if scoped {
        let typed = tagged.is_some();
        let rev = match &tagged {
            Some(RevisionId::Git(id)) => id.to_string(),
            Some(RevisionId::Scion(_)) => return Err(invalid()),
            None => rev,
        };
        let result = git_revision_read(&state, &loaded, deadline, [rev], move |local, _, [id]| {
            if let Some(RevisionId::Git(expected)) = tagged
                && id != expected
            {
                return Ok(None);
            }
            local.blob(&id, &path, browse::MAX_BLOB_BYTES)
        })
        .await?;
        if typed {
            result.ok_or_else(not_found)?
        } else {
            result.ok_or_else(revision_not_found)?
        }
    } else if let Some(revision) = tagged {
        let read_state = state.clone();
        git_read(
            &state,
            loaded.org_id,
            loaded.repo.id,
            move |fs_path, timeout| {
                let RevisionId::Git(oid) = &revision else {
                    return Ok(Err(invalid()));
                };
                match authorize_legacy_revisions(
                    &read_state,
                    &loaded,
                    fs_path,
                    &[oid.to_string()],
                    true,
                    timeout,
                )? {
                    Ok(true) => browse::blob_at_revision(
                        fs_path,
                        &revision,
                        &path,
                        browse::MAX_BLOB_BYTES,
                        timeout,
                    )
                    .map(Ok),
                    Ok(false) => Ok(Ok(None)),
                    Err(error) => Ok(Err(error)),
                }
            },
        )
        .await??
    } else {
        let (org_id, repo_id) = (loaded.org_id, loaded.repo.id);
        let id = resolve_legacy(&state, loaded, rev).await?;
        git_read(&state, org_id, repo_id, move |fs_path, timeout| {
            browse::blob(fs_path, &id, &path, browse::MAX_BLOB_BYTES, timeout)
        })
        .await?
    }
    .ok_or_else(not_found)?;

    Ok(Json(blob_json(blob)))
}

fn blob_json(blob: browse::Blob) -> BlobJson {
    let (text, base64) = if blob.binary {
        (None, Some(encode_base64(&blob.content)))
    } else {
        match String::from_utf8(blob.content.clone()) {
            Ok(text) => (Some(text), None),
            Err(_) => (None, Some(encode_base64(&blob.content))),
        }
    };
    BlobJson {
        id: blob.id,
        size: blob.size,
        binary: blob.binary,
        truncated: blob.truncated,
        text,
        base64,
    }
}

fn encode_base64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A bounded read of several paths at one full commit ID.
///
/// Limits: at most [`browse::MAX_BATCH_PATHS`] paths (more is `413`); each
/// file returns at most `max_bytes_per_file` bytes (default and ceiling
/// [`browse::MAX_BLOB_BYTES`]) and is marked `truncated` when its blob is
/// larger, with `size` always the full blob size; the truncated contents
/// together may not exceed [`browse::MAX_BATCH_BYTES`], otherwise the whole
/// request is refused with `413` and no file content. Bytes come only from the
/// repository in the URL, at a commit reachable from its branches or tags.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchReadRequest {
    commit: String,
    paths: Vec<String>,
    #[serde(default = "batch_default_max_bytes")]
    max_bytes_per_file: usize,
}

fn batch_default_max_bytes() -> usize {
    browse::MAX_BLOB_BYTES
}

fn deserialize_batch_request<'de, D>(deserializer: D) -> Result<BatchReadRequest, D::Error>
where
    D: Deserializer<'de>,
{
    struct BatchRequestVisitor;

    impl<'de> de::Visitor<'de> for BatchRequestVisitor {
        type Value = BatchReadRequest;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a batch read request object")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
            BatchReadRequest::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(BatchRequestVisitor)
}

#[derive(Deserialize)]
#[serde(transparent)]
struct BatchReadBody(#[serde(deserialize_with = "deserialize_batch_request")] BatchReadRequest);

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum BatchFileJson {
    Ok {
        path: String,
        id: String,
        size: u64,
        binary: bool,
        truncated: bool,
        encoding: &'static str,
        content: String,
    },
    Missing {
        path: String,
    },
}

#[derive(Serialize)]
struct BatchReadJson {
    commit: String,
    revision: String,
    files: Vec<BatchFileJson>,
    total_bytes: u64,
}

fn batch_over_budget() -> ApiError {
    ApiError(StatusCode::PAYLOAD_TOO_LARGE, "batch over budget")
}

async fn batch_read(
    State(state): State<AppState>,
    Extension(ReadDeadline(deadline)): Extension<ReadDeadline>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    input: Result<Json<BatchReadBody>, JsonRejection>,
) -> Result<Json<BatchReadJson>, ApiError> {
    let Json(BatchReadBody(input)) = input.map_err(|error| match error {
        JsonRejection::JsonDataError(_) | JsonRejection::JsonSyntaxError(_) => invalid(),
        _ => ApiError(error.status(), "invalid input"),
    })?;
    let scion = state.scion.is_some();
    let loaded = if scion {
        None
    } else {
        Some(load_readable(&state, &headers, &org, &repo, true).await?.0)
    };
    let source = if scion {
        Some(scion::source(&state, &headers, &org, &repo, deadline).await?)
    } else {
        None
    };
    if (!scion && !is_commit_id(&input.commit)) || input.paths.is_empty() {
        return Err(invalid());
    }
    if input.paths.len() > browse::MAX_BATCH_PATHS {
        return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "too many paths"));
    }
    if !input.paths.iter().all(|path| browse::valid_path(path)) {
        return Err(invalid());
    }
    let max_bytes = input.max_bytes_per_file;
    if !(1..=browse::MAX_BLOB_BYTES).contains(&max_bytes) {
        return Err(invalid());
    }
    let paths = input.paths;
    let (commit, revision, blobs) = if let Some(loaded) = loaded {
        let commit = input.commit.to_ascii_lowercase();
        let revision = RevisionId::Git(commit.parse().map_err(|_| invalid())?);
        let revision_for_git = revision.clone();
        let paths_for_git = paths.clone();
        let read = git_local_read(
            &state,
            loaded.org_id,
            loaded.repo.id,
            deadline,
            move |local, _| {
                browse::blobs_at_revision(
                    local,
                    &revision_for_git,
                    &paths_for_git,
                    max_bytes,
                    browse::MAX_BATCH_BYTES,
                )
            },
        )
        .await?;
        let blobs = match read {
            browse::BatchRead::RevisionNotFound => return Err(revision_not_found()),
            browse::BatchRead::OverBudget { .. } => return Err(batch_over_budget()),
            browse::BatchRead::Files(blobs) => blobs,
        };

        (commit, revision, blobs)
    } else {
        let revision = input.commit.parse().map_err(|_| invalid())?;
        let blobs = source
            .expect("preview source")
            .batch(&revision, &paths, max_bytes)
            .await?;
        (input.commit, revision, blobs)
    };
    let mut total_bytes = 0u64;
    let files = paths
        .into_iter()
        .zip(blobs)
        .map(|(path, blob)| match blob {
            None => BatchFileJson::Missing { path },
            Some(blob) => {
                total_bytes += blob.content.len() as u64;
                let (encoding, content) = match blob.binary {
                    false => match String::from_utf8(blob.content) {
                        Ok(text) => ("utf-8", text),
                        Err(error) => ("base64", encode_base64(error.as_bytes())),
                    },
                    true => ("base64", encode_base64(&blob.content)),
                };
                BatchFileJson::Ok {
                    path,
                    id: blob.id,
                    size: blob.size,
                    binary: blob.binary,
                    truncated: blob.truncated,
                    encoding,
                    content,
                }
            }
        })
        .collect();
    Ok(Json(BatchReadJson {
        commit,
        revision: revision.to_string(),
        files,
        total_bytes,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogQuery {
    path: Option<String>,
    cursor: Option<String>,
    limit: Option<i64>,
}

#[derive(Serialize)]
struct AuthorJson {
    name: String,
    email: String,
    time: i64,
}

#[derive(Serialize)]
struct CommitSummaryJson {
    id: String,
    parents: Vec<String>,
    author: AuthorJson,
    committer: AuthorJson,
    summary: String,
}

#[derive(Serialize)]
struct LogJson {
    id: String,
    items: Vec<CommitSummaryJson>,
    next: Option<String>,
}

async fn log(
    State(state): State<AppState>,
    Extension(ReadDeadline(deadline)): Extension<ReadDeadline>,
    headers: HeaderMap,
    Path((org, repo, rev)): Path<(String, String, String)>,
    Query(query): Query<LogQuery>,
) -> Result<Json<LogJson>, ApiError> {
    if state.scion.is_some() {
        return scion::log(
            scion::source(&state, &headers, &org, &repo, deadline).await?,
            &rev,
            query,
        )
        .await;
    }
    let (loaded, scoped) = load_readable(&state, &headers, &org, &repo, false).await?;
    if !browse::valid_rev(&rev) {
        return Err(invalid());
    }
    if let Some(ref path) = query.path
        && !browse::valid_path(path)
    {
        return Err(invalid());
    }
    let (after, limit) = log_page(&query)?;
    let (id, summaries) = if scoped {
        git_revision_read(&state, &loaded, deadline, [rev], move |local, _, [id]| {
            let summaries = local.log(&id, query.path.as_deref(), Some(after), limit + 1)?;
            Ok((id.to_string(), summaries))
        })
        .await?
        .ok_or_else(revision_not_found)?
    } else {
        let (org_id, repo_id) = (loaded.org_id, loaded.repo.id);
        let id = resolve_legacy(&state, loaded, rev).await?;
        let id_for_git = id.clone();
        let summaries = git_read(&state, org_id, repo_id, move |path, timeout| {
            browse::log(
                path,
                &id_for_git,
                query.path.as_deref(),
                Some(after),
                limit + 1,
                timeout,
            )
        })
        .await?;
        (id, summaries)
    };

    Ok(Json(log_json(id, summaries, after, limit)))
}

fn log_json(
    id: String,
    summaries: Vec<browse::CommitSummary>,
    after: u64,
    limit: usize,
) -> LogJson {
    let has_more = summaries.len() > limit;
    let mut items = summaries;
    if has_more {
        items.truncate(limit);
    }
    let next = has_more.then(|| (after.saturating_add(limit as u64)).to_string());
    LogJson {
        id,
        items: items.into_iter().map(summary_json).collect(),
        next,
    }
}

fn log_page(query: &LogQuery) -> Result<(u64, usize), ApiError> {
    let limit = query.limit.unwrap_or(30);
    if !(1..=browse::MAX_LOG_LIMIT as i64).contains(&limit) {
        return Err(invalid());
    }
    let after = match query.cursor.as_deref() {
        Some(cursor) => cursor.parse::<u64>().map_err(|_| invalid())?,
        None => 0,
    };
    // `git log --skip` takes an `int`; a larger cursor makes Git fail and
    // would otherwise surface as a 500. Treat it as an invalid cursor instead.
    if after > i32::MAX as u64 {
        return Err(invalid());
    }

    let limit = limit as usize;
    Ok((after, limit))
}

#[derive(Serialize)]
struct FileDiffJson {
    old_path: String,
    new_path: String,
    status: String,
    additions: u64,
    deletions: u64,
    binary: bool,
    patch: String,
}

#[derive(Serialize)]
struct CommitJson {
    id: String,
    parents: Vec<String>,
    author: AuthorJson,
    committer: AuthorJson,
    message: String,
    truncated: bool,
    files: Vec<FileDiffJson>,
}

async fn commit(
    State(state): State<AppState>,
    Extension(ReadDeadline(deadline)): Extension<ReadDeadline>,
    headers: HeaderMap,
    Path((org, repo, id)): Path<(String, String, String)>,
) -> Result<Json<CommitJson>, ApiError> {
    if state.scion.is_some() {
        return scion::commit(
            scion::source(&state, &headers, &org, &repo, deadline).await?,
            &id,
        )
        .await;
    }
    let (loaded, scoped) = load_readable(&state, &headers, &org, &repo, false).await?;
    if !is_commit_id(&id) {
        return Err(invalid());
    }
    let detail = if scoped {
        let expected: ObjectId = id.to_ascii_lowercase().parse().map_err(|_| invalid())?;
        git_revision_read(
            &state,
            &loaded,
            deadline,
            [expected.to_string()],
            move |local, _, [id]| {
                if id != expected {
                    return Ok(None);
                }
                local.commit(&id)
            },
        )
        .await?
        .flatten()
    } else {
        let read_state = state.clone();
        git_read(
            &state,
            loaded.org_id,
            loaded.repo.id,
            move |path, timeout| {
                let Some(resolved) = browse::resolve(path, &id, timeout)? else {
                    return Ok(Ok(None));
                };
                match authorize_legacy_revisions(
                    &read_state,
                    &loaded,
                    path,
                    std::slice::from_ref(&resolved),
                    false,
                    timeout,
                )? {
                    Ok(true) => browse::commit(path, &resolved, timeout).map(Ok),
                    Ok(false) => Ok(Ok(None)),
                    Err(error) => Ok(Err(error)),
                }
            },
        )
        .await??
    }
    .ok_or_else(revision_not_found)?;
    Ok(Json(commit_json(detail)))
}

fn commit_json(detail: browse::CommitDetail) -> CommitJson {
    CommitJson {
        author: AuthorJson {
            name: detail.author_name,
            email: detail.author_email,
            time: detail.author_time,
        },
        committer: AuthorJson {
            name: detail.committer_name,
            email: detail.committer_email,
            time: detail.committer_time,
        },
        id: detail.id,
        parents: detail.parents,
        message: detail.message,
        truncated: detail.truncated,
        files: detail.files.into_iter().map(file_diff_json).collect(),
    }
}

fn summary_json(c: browse::CommitSummary) -> CommitSummaryJson {
    CommitSummaryJson {
        author: AuthorJson {
            name: c.author_name,
            email: c.author_email,
            time: c.author_time,
        },
        committer: AuthorJson {
            name: c.committer_name,
            email: c.committer_email,
            time: c.committer_time,
        },
        id: c.id,
        parents: c.parents,
        summary: c.summary,
    }
}

fn file_diff_json(f: browse::FileDiff) -> FileDiffJson {
    FileDiffJson {
        old_path: f.old_path,
        new_path: f.new_path,
        status: f.status,
        additions: f.additions,
        deletions: f.deletions,
        binary: f.binary,
        patch: f.patch,
    }
}

#[derive(Serialize)]
struct MergeableJson {
    status: &'static str,
    conflicts: Vec<String>,
}

#[derive(Serialize)]
struct CompareJson {
    base_id: String,
    head_id: String,
    merge_base: Option<String>,
    ahead_by: u64,
    behind_by: u64,
    commits_truncated: bool,
    mergeable: MergeableJson,
    commits: Vec<CommitSummaryJson>,
    truncated: bool,
    files: Vec<FileDiffJson>,
}

async fn compare(
    State(state): State<AppState>,
    Extension(ReadDeadline(deadline)): Extension<ReadDeadline>,
    headers: HeaderMap,
    Path((org, repo, spec)): Path<(String, String, String)>,
) -> Result<Json<CompareJson>, ApiError> {
    if state.scion.is_some() {
        return scion::compare(
            scion::source(&state, &headers, &org, &repo, deadline).await?,
            &spec,
        )
        .await;
    }
    let (loaded, scoped) = load_readable(&state, &headers, &org, &repo, false).await?;
    let Some((base, head)) = split_spec(&spec) else {
        return Err(invalid());
    };
    let [base, head] = [base.to_owned(), head.to_owned()];
    let comparison = if scoped {
        git_revision_read(
            &state,
            &loaded,
            deadline,
            [base, head],
            |local, scratch, [base, head]| local.compare(scratch, &base, &head),
        )
        .await?
    } else {
        let read_state = state.clone();
        git_compare(
            &state,
            loaded.org_id,
            loaded.repo.id,
            move |path, scratch, timeout| {
                let Some(base) = browse::resolve(path, &base, timeout)? else {
                    return Ok(Ok(None));
                };
                let Some(head) = browse::resolve(path, &head, timeout)? else {
                    return Ok(Ok(None));
                };
                let ids = [base, head];
                match authorize_legacy_revisions(&read_state, &loaded, path, &ids, false, timeout)?
                {
                    Ok(true) => {
                        let [base, head] = ids;
                        browse::compare_resolved(path, scratch, base, head, timeout)
                            .map(|result| Ok(Some(result)))
                    }
                    Ok(false) => Ok(Ok(None)),
                    Err(error) => Ok(Err(error)),
                }
            },
        )
        .await??
    }
    .ok_or_else(revision_not_found)?;

    let (status, conflicts) = match comparison.mergeable {
        browse::Mergeability::Clean => ("clean", vec![]),
        browse::Mergeability::Conflicts(paths) => ("conflicts", paths),
        browse::Mergeability::Unrelated => ("unrelated", vec![]),
        browse::Mergeability::UpToDate => ("up_to_date", vec![]),
    };
    Ok(Json(CompareJson {
        base_id: comparison.base_id,
        head_id: comparison.head_id,
        merge_base: comparison.merge_base,
        ahead_by: comparison.ahead_by,
        behind_by: comparison.behind_by,
        commits_truncated: comparison.commits_truncated,
        mergeable: MergeableJson { status, conflicts },
        commits: comparison.commits.into_iter().map(summary_json).collect(),
        truncated: comparison.truncated,
        files: comparison.files.into_iter().map(file_diff_json).collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use githearth_authz::Engine;
    use githearth_git::layout::{ObjectFormat, Storage};
    use sqlx::postgres::PgPoolOptions;
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    #[test]
    fn storage_errors_map_to_distinct_statuses() {
        let repo_id = Uuid::new_v4();
        assert_eq!(
            map_storage_error(repo_id, StorageError::TooLarge { size: 2, limit: 1 }).status_code(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            map_storage_error(repo_id, StorageError::Timeout).status_code(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            map_storage_error(repo_id, StorageError::Git("warning: test warning".into()))
                .status_code(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            map_storage_error(repo_id, StorageError::MemoryLimit).status_code(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            map_storage_error(repo_id, StorageError::Invalid("boom".into())).status_code(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn split_spec_requires_exactly_one_valid_separator() {
        for (spec, expected) in [
            ("main...feature", Some(("main", "feature"))),
            ("v1.0...v2.0", Some(("v1.0", "v2.0"))),
            ("a...b...c", None),
            ("main..feature", None),
            ("main", None),
            ("...feature", None),
            ("main...", None),
            ("...", None),
            ("....", None),
            ("-foo...main", None),
            ("main...-bar", None),
            ("main...a..b", None),
        ] {
            assert_eq!(split_spec(spec), expected, "spec {spec:?}");
        }
    }

    /// A state with a lazy pool (these tests never touch the database) and a
    /// scheduler whose capacity matches `git_slots`.
    fn test_state(prefix: &str, git_concurrency: usize) -> (AppState, Uuid) {
        let root = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        let storage = Storage::open(&root).unwrap();
        let repo_id = Uuid::new_v4();
        storage
            .create(repo_id, Uuid::new_v4(), ObjectFormat::Sha1)
            .unwrap();
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://localhost/unused")
            .unwrap();
        let git_slots = Arc::new(Semaphore::new(git_concurrency));
        let state = AppState {
            serve_lease: None,
            checkpoint_pool: crate::journal_auth::checkpoint_pool(&pool),
            scion: None,
            pool,
            ssh_listeners: Arc::default(),
            config: crate::config::Config {
                storage_root: root.clone(),
                database_url: "postgres://localhost/unused".into(),
                ..crate::config::Config::default()
            },
            auth_slots: Arc::new(Semaphore::new(2)),
            git_slots: git_slots.clone(),
            git_scheduler: crate::fairness::GitScheduler::new(git_slots, git_concurrency, 1, 4),
            limits: Arc::new(crate::limits::Limits::from_config(
                &crate::config::Config::default(),
            )),
            housekeeping_slots: Arc::new(Semaphore::new(2)),
            dummy_hash: Arc::new(String::new()),
            authz: Arc::new(Engine::new().unwrap()),
            storage: Arc::new(storage),
            objects: Arc::new(
                githearth_git::object_store::FsObjectStore::open(root.join("objects")).unwrap(),
            ),
            hook_tokens: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            hook_socket_path: std::path::PathBuf::from("/nonexistent/hook.sock"),
            trusted_proxies: Vec::new(),
            mailer: Arc::new(crate::mail::DisabledTransport),
            outbound: Arc::new(
                crate::outbound::OutboundClient::from_config(&crate::config::Config::default())
                    .unwrap(),
            ),
            recorder: None,
            job_kinds: None,
            maintenance: crate::maintenance::Maintenance::new(root.join("maintenance.json")),
            maintenance_token: Arc::from("test-token"),
            installation_keys: None,
        };
        (state, repo_id)
    }

    fn git_for_repo(state: &AppState, repo: Uuid) -> tokio::process::Command {
        let mut command = tokio::process::Command::new("git");
        command
            .kill_on_drop(true)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .arg("--git-dir")
            .arg(state.storage.repository_path(repo));
        command
    }

    async fn seed_loose(state: &AppState, repo: Uuid, extra_objects: usize) -> RevisionId {
        use std::fmt::Write;
        use std::process::Stdio;
        use tokio::io::AsyncWriteExt;

        let mut input = String::new();
        for index in 0..extra_objects {
            let content = format!("unrelated object {index}");
            writeln!(input, "blob\ndata {}\n{content}", content.len()).unwrap();
        }
        input.push_str(concat!(
            "commit refs/heads/main\n",
            "committer T <t@t> 1700000000 +0000\n",
            "data 4\nseed\n",
            "M 100644 inline README\ndata 5\nhello\n\n",
            "done\n"
        ));
        let mut child = git_for_repo(state, repo)
            .args([
                "-c",
                "fastimport.unpackLimit=20000",
                "-c",
                "core.fsync=none",
                "fast-import",
                "--quiet",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .await
            .unwrap();
        assert!(child.wait().await.unwrap().success());
        let output = git_for_repo(state, repo)
            .arg("count-objects")
            .output()
            .await
            .unwrap();
        assert!(output.status.success());
        let count = String::from_utf8(output.stdout).unwrap();
        assert!(
            count.starts_with(&format!("{} objects", extra_objects + 3)),
            "{count}"
        );
        let head = git_for_repo(state, repo)
            .args(["rev-parse", "refs/heads/main"])
            .output()
            .await
            .unwrap();
        assert!(head.status.success());
        RevisionId::Git(
            String::from_utf8(head.stdout)
                .unwrap()
                .trim()
                .parse()
                .unwrap(),
        )
    }

    async fn push_branch(state: &AppState, org: Uuid, source: Uuid, dest: Uuid) {
        let _permit = acquire_permit(state, org).await.unwrap();
        let _writer = state.storage.lock_repository(dest).await.unwrap();
        let output = git_for_repo(state, source)
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "receive.autogc=false",
                "push",
            ])
            .arg(state.storage.repository_path(dest))
            .arg("refs/heads/main:refs/heads/pushed")
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let head = git_for_repo(state, dest)
            .args(["show", "refs/heads/pushed:README"])
            .output()
            .await
            .unwrap();
        assert!(head.status.success());
        assert_eq!(head.stdout, b"hello");
    }

    fn read_seeded(
        local: &browse::LocalRepository<'_>,
        revision: &RevisionId,
    ) -> Result<(), StorageError> {
        let result = browse::blobs_at_revision(local, revision, &["README".into()], 5, 5)?;
        let browse::BatchRead::Files(files) = result else {
            panic!("unexpected batch result: {result:?}");
        };
        assert_eq!(files[0].as_ref().unwrap().content, b"hello");
        Ok(())
    }

    #[tokio::test]
    async fn push_completes_while_large_cold_browse_reads_are_in_flight() {
        let (state, repo) = test_state("browse-cold-push", 4);
        let org = Uuid::new_v4();
        let revision = seed_loose(&state, repo, 16_384).await;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut reads = Vec::new();
        let mut releases = Vec::new();
        for _ in 0..2 {
            let (started, running) = tokio::sync::oneshot::channel();
            let (release, resume) = tokio::sync::oneshot::channel();
            let state = state.clone();
            let revision = revision.clone();
            reads.push(tokio::spawn(async move {
                git_local_read(&state, org, repo, deadline, move |local, scratch| {
                    let RevisionId::Git(head) = &revision else {
                        panic!("expected a Git revision");
                    };
                    assert_eq!(local.resolve(head.as_str())?.as_ref(), Some(head));
                    started.send(()).unwrap();
                    // Keep both reads in flight through the ref update.
                    resume.blocking_recv().unwrap();
                    read_seeded(local, &revision)?;
                    let objects = scratch.join("repository/objects");
                    let loose = std::fs::read_dir(objects)?
                        .map(|entry| std::fs::read_dir(entry?.path()).map(Iterator::count))
                        .sum::<std::io::Result<usize>>()?;
                    assert_eq!(loose, 3, "only the commit, tree and blob were needed");
                    Ok(())
                })
                .await
            }));
            releases.push(release);
            tokio::time::timeout(Duration::from_secs(3), running)
                .await
                .expect("cold read should start promptly")
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(3), push_branch(&state, org, repo, repo))
            .await
            .expect("push must finish with both cold reads still in flight");
        for release in releases {
            release.send(()).unwrap();
        }
        for read in reads {
            assert!(read.await.unwrap().is_ok());
        }
        std::fs::remove_dir_all(&state.config.storage_root).unwrap();
    }

    #[tokio::test]
    async fn concurrent_browse_during_receive_pack_leaves_an_organization_slot_for_a_peer_push() {
        use githearth_git::layout::PackMode;
        use std::process::Stdio;
        use tokio::io::AsyncWriteExt;

        let (state, repo) = test_state("browse-live-push", 4);
        let org = Uuid::new_v4();
        let peer = Uuid::new_v4();
        state
            .storage
            .create(peer, Uuid::new_v4(), ObjectFormat::Sha1)
            .unwrap();
        let revision = seed_loose(&state, repo, 0).await;

        // The transport owns both guards while receive-pack waits for input.
        let push_permit = acquire_permit(&state, org).await.unwrap();
        let writer = state.storage.lock_repository(repo).await.unwrap();
        let mut push = tokio::process::Command::from(
            state
                .storage
                .receive_pack(repo, PackMode::Rpc, None, FsPath::new(""))
                .unwrap(),
        )
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let (read_done, done) = tokio::sync::oneshot::channel();
        let (release, resume) = tokio::sync::oneshot::channel();
        let other_state = state.clone();
        let other_revision = revision.clone();
        let active_read = tokio::spawn(async move {
            git_local_read(&other_state, org, repo, deadline, move |local, _| {
                read_seeded(local, &other_revision)?;
                read_done.send(()).unwrap();
                // Keep the second browse permit charged while the peer pushes.
                resume.blocking_recv().unwrap();
                Ok(())
            })
            .await
        });
        let probe = git_local_read(&state, org, repo, deadline, move |local, _| {
            read_seeded(local, &revision)
        });
        let (completed, ready) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(probe, done)
        })
        .await
        .expect("both reads must do Git work and finish while receive-pack holds the writer lock");
        assert!(completed.is_ok());
        ready.unwrap();
        assert!(push.try_wait().unwrap().is_none());
        tokio::time::timeout(Duration::from_secs(3), push_branch(&state, org, repo, peer))
            .await
            .expect("a peer push should have an organization permit");
        release.send(()).unwrap();
        assert!(active_read.await.unwrap().is_ok());
        push.stdin.take().unwrap().write_all(b"0000").await.unwrap();
        assert!(push.wait().await.unwrap().success());
        drop((writer, push_permit));
        std::fs::remove_dir_all(&state.config.storage_root).unwrap();
    }

    /// M1: the browser read paths take the organization's slot through the
    /// scheduler, not the raw `git_slots` semaphore. With capacity four and
    /// the ceiling clamped to three, one organization gets three and the
    /// fourth slot stays free for a peer.
    #[tokio::test]
    async fn the_browse_path_charges_the_organizations_git_share() {
        let (state, _repo_id) = test_state("browse-share", 4);
        let first = Uuid::new_v4();
        let mut held = Vec::new();
        for slot in 1..=3 {
            held.push(
                acquire_permit(&state, first)
                    .await
                    .unwrap_or_else(|_| panic!("slot {slot} is within the ceiling")),
            );
        }
        let refused = acquire_permit(&state, first).await;
        assert!(
            refused.is_err(),
            "a browser loop cannot take the fourth global slot for one organization"
        );
        // The fourth slot is still there for another organization.
        let peer = acquire_permit(&state, Uuid::new_v4())
            .await
            .expect("a peer gets the slot the capped organization may not hold");
        drop(peer);
        drop(held);
        assert_eq!(
            state.git_slots.available_permits(),
            4,
            "every permit returned"
        );
        let _ = std::fs::remove_dir_all(&state.config.storage_root);
    }

    #[tokio::test]
    async fn batch_post_passes_the_maintenance_fence_without_a_write_permit() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        let (state, _) = test_state("browse-fence", 2);
        let maintenance = state.maintenance.clone();
        let observed = maintenance.clone();
        let app = Router::new()
            .fallback(move || async move {
                assert_eq!(observed.status().in_flight, 0);
                StatusCode::OK
            })
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                crate::maintenance::fence,
            ));
        let path = "/api/v1/organizations/org/repositories/repo/batch-read";
        for fenced in [false, true] {
            if fenced {
                maintenance.start();
            }
            let request = Request::post(path).body(Body::empty()).unwrap();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::OK
            );
        }
        for (method, path) in [
            (Method::PATCH, path.to_owned()),
            (Method::POST, format!("{path}/extra")),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        assert_eq!(
            maintenance.status().phase,
            crate::maintenance::Phase::Drained
        );
        let _ = std::fs::remove_dir_all(&state.config.storage_root);
    }

    #[tokio::test]
    async fn worker_panic_maps_to_500() {
        let (state, repo_id) = test_state("browse-panic", 2);
        let error = git_read(
            &state,
            Uuid::new_v4(),
            repo_id,
            |_, _| -> Result<Vec<u8>, StorageError> { panic!("worker panic") },
        )
        .await
        .unwrap_err();
        assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        let _ = std::fs::remove_dir_all(&state.config.storage_root);
    }
}
