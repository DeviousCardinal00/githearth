//! Pull requests, review comments and reviews between two branches of one
//! repository.
//!
//! A pull request stores branch names, not commits: its head and base are
//! resolved from Git on every read. Each review records the head commit it
//! was given on, and only reviews at the current head count, so new commits
//! make earlier approvals and change requests stale.

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use githearth_authz::{Action, PullRequest, Ref, Resource};
use githearth_core::RepositoryStatus;
use githearth_git::browse as git_browse;
use githearth_git::journal::{Origin, Record};
use githearth_git::merge::Identity;
use githearth_git::suggestion;
use serde::{Deserialize, Serialize};
use sqlx::{Connection, FromRow, PgConnection, Row};
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use crate::{
    ApiError, AppState, authenticate, browse, event, event_with, facts, has_nul, idempotency,
    invalid,
    issues::{allocate_number, not_active, require_readable_repo},
    protection, repositories,
    repository_api::{self, Loaded},
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/pulls",
            axum::routing::post(create).get(list),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}",
            axum::routing::get(read).patch(update),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}/draft",
            axum::routing::post(set_draft_handler),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}/comments",
            axum::routing::post(create_comment).get(list_comments),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}/comments/{comment_id}",
            axum::routing::patch(resolve_comment),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}/comments/{comment_id}/apply",
            axum::routing::post(apply_suggestion),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}/reviews",
            axum::routing::post(create_review).get(list_reviews),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}/requested_reviewers",
            axum::routing::post(add_review_request).get(list_review_requests),
        )
        .route(
            "/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}/requested_reviewers/{username}",
            axum::routing::delete(remove_review_request),
        )
}

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not found")
}
fn branch_missing() -> ApiError {
    ApiError(StatusCode::UNPROCESSABLE_ENTITY, "branch not found")
}
fn head_moved() -> ApiError {
    ApiError(StatusCode::CONFLICT, "commit is not the pull request head")
}
fn path_not_found() -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, "path not found at commit")
}
fn not_text() -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, "path is not a text file")
}
fn line_out_of_range() -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, "line out of range")
}
pub(crate) fn not_open() -> ApiError {
    ApiError(StatusCode::CONFLICT, "pull request is not open")
}
pub(crate) fn not_ready() -> ApiError {
    ApiError(StatusCode::CONFLICT, "pull request is a draft")
}
fn already_merged() -> ApiError {
    ApiError(StatusCode::CONFLICT, "pull request is merged")
}
fn cannot_reopen() -> ApiError {
    ApiError(
        StatusCode::CONFLICT,
        "source repository or branch no longer exists",
    )
}

/// Re-checks inside the transaction, on the same row lock the PATCH
/// close/reopen path takes, that the pull request is still open. A close that
/// commits between the earlier head check and the review insert must not leave
/// a review on a closed pull request.
pub(crate) async fn require_open(conn: &mut PgConnection, id: Uuid) -> Result<(), ApiError> {
    let state = crate::locks::pull_request_state(conn, id).await?;
    match state.as_deref() {
        Some("open") => Ok(()),
        _ => Err(not_open()),
    }
}

/// Like [`require_open`], but also re-checks, on the same row lock, that the
/// pull request is not a draft. A ready-to-draft toggle that commits between
/// an earlier check and a review-request insert must not notify a reviewer.
pub(crate) async fn require_ready(conn: &mut PgConnection, id: Uuid) -> Result<(), ApiError> {
    let row: Option<(String, bool)> =
        sqlx::query_as("SELECT state, draft FROM pull_requests WHERE id = $1 FOR NO KEY UPDATE")
            .bind(id)
            .fetch_optional(conn)
            .await?;
    match row {
        Some((state, draft)) if state == "open" => {
            if draft {
                Err(not_ready())
            } else {
                Ok(())
            }
        }
        _ => Err(not_open()),
    }
}
fn already_open() -> ApiError {
    ApiError(
        StatusCode::CONFLICT,
        "an open pull request already exists for these branches",
    )
}
fn is_unique_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(e) if e.code().as_deref() == Some("23505"))
}

/// A short branch name, checked more strictly than `git check-ref-format`
/// needs, so it can never name a revision expression or another ref.
pub(crate) fn valid_branch(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && git_browse::valid_rev(name)
        && !name.starts_with("refs/")
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.ends_with('.')
        && !name.ends_with(".lock")
        && !name.contains("//")
        && !name.contains("/.")
        && !name.starts_with('.')
        && !name.contains(['~', '^', '@', '{', '}', '\\', '*', '?', '['])
}

/// Full lowercase commit ids only, as stored and compared.
fn valid_commit_id(id: &str) -> bool {
    browse::is_commit_id(id) && !id.bytes().any(|b| b.is_ascii_uppercase())
}

/// Number of text lines in a blob's content: newline-terminated segments plus
/// a trailing segment with no newline. An empty blob has no lines.
fn line_count(content: &[u8]) -> usize {
    if content.is_empty() {
        return 0;
    }
    let newlines = content.iter().filter(|&&b| b == b'\n').count();
    if content.last() == Some(&b'\n') {
        newlines
    } else {
        newlines + 1
    }
}

const PULL_COLUMNS: &str = "id, number, title, body, state, draft, author_id, source_branch, target_branch, \
 source_repository_id, closed_reason, \
 to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at, \
 to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS updated_at, \
 to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS closed_at, \
 to_char(merged_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS merged_at, merged_by";

/// Comment columns with the `c.` alias the thread-resolution join needs.
const COMMENT_ROW_COLUMNS: &str = "c.id, c.author_id, c.body, c.seq, c.commit_id, c.path, c.line, \
 c.side, c.in_reply_to, \
 to_char(c.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at, \
 to_char(c.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS updated_at, \
 to_char(COALESCE(parent.resolved_at, c.resolved_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS resolved_at, \
 COALESCE(parent.resolved_by, c.resolved_by) AS resolved_by, \
 COALESCE(parent.resolved_at, c.resolved_at) IS NOT NULL AS resolved";

const REVIEW_COLUMNS: &str = "id, seq, reviewer_id, verdict, commit_id, body, candidate_id, \
 to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at";

#[derive(Serialize, Deserialize, sqlx::FromRow)]
pub(crate) struct PullJson {
    pub(crate) id: Uuid,
    pub(crate) number: i32,
    pub(crate) title: String,
    pub(crate) body: String,
    pub(crate) state: String,
    pub(crate) draft: bool,
    pub(crate) author_id: Uuid,
    pub(crate) source_branch: String,
    pub(crate) target_branch: String,
    pub(crate) source_repository_id: Uuid,
    pub(crate) closed_reason: Option<String>,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
    pub(crate) closed_at: Option<String>,
    #[serde(default)]
    pub(crate) merged_at: Option<String>,
    #[serde(default)]
    pub(crate) merged_by: Option<Uuid>,
}

/// A pull request with its live head and base, the reviews that count at that
/// head, and the latest status per check context at that head. A deleted branch
/// reads as a null id.
#[derive(Serialize, Deserialize)]
pub(crate) struct PullDetail {
    #[serde(flatten)]
    pub(crate) pull: PullJson,
    pub(crate) head_id: Option<String>,
    pub(crate) base_id: Option<String>,
    pub(crate) approvals: i64,
    pub(crate) changes_requested: i64,
    pub(crate) statuses: Vec<crate::statuses::StatusJson>,
    #[serde(default)]
    pub(crate) merge_candidate_required: bool,
    #[serde(default)]
    pub(crate) merge_candidates: Vec<crate::merge_candidates::Prepared>,
    pub(crate) mergeability: Vec<crate::mergeability::Check>,
    #[serde(default)]
    pub(crate) required_code_owners: Vec<crate::codeowners::RequiredOwner>,
    #[serde(default)]
    pub(crate) code_owner_review_satisfied: bool,
    #[serde(default)]
    pub(crate) code_owner_errors: Vec<String>,
}

/// A comment's stored columns, including the thread resolution computed by the
/// query that loaded it (the root's `resolved_at`, via a self join).
#[derive(sqlx::FromRow)]
struct CommentRow {
    id: Uuid,
    author_id: Uuid,
    body: String,
    seq: i32,
    commit_id: Option<String>,
    path: Option<String>,
    line: Option<i32>,
    side: Option<String>,
    in_reply_to: Option<Uuid>,
    created_at: String,
    updated_at: String,
    resolved_at: Option<String>,
    resolved_by: Option<Uuid>,
    resolved: bool,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct CommentJson {
    pub(crate) id: Uuid,
    pub(crate) author_id: Uuid,
    pub(crate) body: String,
    pub(crate) seq: i32,
    pub(crate) commit_id: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) line: Option<i32>,
    pub(crate) side: Option<String>,
    pub(crate) in_reply_to: Option<Uuid>,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
    pub(crate) resolved_at: Option<String>,
    pub(crate) resolved_by: Option<Uuid>,
    pub(crate) resolved: bool,
    pub(crate) outdated: bool,
    pub(crate) suggestion: Option<String>,
}

/// Enriches a stored row with the live head and its suggestion text. `head` is
/// the current head commit id (None when the source branch is gone).
fn comment_json(row: CommentRow, head: Option<&str>) -> CommentJson {
    let outdated = match (&row.commit_id, head) {
        (Some(commit), Some(head)) => commit != head,
        (Some(_), None) => true,
        (None, _) => false,
    };
    // A suggestion applies to the head (new) side only; an "old"-side comment
    // may carry a ```suggestion block, but the server always refuses to apply
    // it, so no Apply button must be offered for it.
    let suggestion = (row.commit_id.is_some() && row.side.as_deref() != Some("old"))
        .then(|| suggestion::suggestion_replacement(&row.body))
        .flatten();
    CommentJson {
        id: row.id,
        author_id: row.author_id,
        body: row.body,
        seq: row.seq,
        commit_id: row.commit_id,
        path: row.path,
        line: row.line,
        side: row.side,
        in_reply_to: row.in_reply_to,
        created_at: row.created_at,
        updated_at: row.updated_at,
        resolved_at: row.resolved_at,
        resolved_by: row.resolved_by,
        resolved: row.resolved,
        outdated,
        suggestion,
    }
}

/// Loads one comment on `pull_request_id` with its thread's resolution (a
/// reply's parent carries the resolution; a root resolves itself). Scoping to
/// the pull request means a comment id from another pull request (or
/// repository) reads as missing, the same 404 as a nonexistent one.
async fn fetch_comment_row(
    conn: &mut PgConnection,
    pull_request_id: Uuid,
    comment_id: Uuid,
) -> Result<Option<CommentRow>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {COMMENT_ROW_COLUMNS} FROM pull_request_comments c \
         LEFT JOIN pull_request_comments parent ON parent.id = c.in_reply_to \
         WHERE c.id = $1 AND c.pull_request_id = $2"
    ))
    .bind(comment_id)
    .bind(pull_request_id)
    .fetch_optional(&mut *conn)
    .await
}

#[derive(Serialize, Deserialize, sqlx::FromRow)]
pub(crate) struct ReviewJson {
    pub(crate) id: Uuid,
    pub(crate) seq: i64,
    pub(crate) reviewer_id: Uuid,
    pub(crate) verdict: String,
    pub(crate) commit_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) candidate_id: Option<Uuid>,
    pub(crate) body: String,
    pub(crate) created_at: String,
}

pub(crate) async fn fetch_pull(
    conn: &mut PgConnection,
    id: Uuid,
) -> Result<Option<PullJson>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {PULL_COLUMNS} FROM pull_requests WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
}

pub(crate) async fn find_pull(
    conn: &mut PgConnection,
    repository_id: Uuid,
    number: i32,
) -> Result<Option<PullJson>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {PULL_COLUMNS} FROM pull_requests WHERE repository_id = $1 AND number = $2"
    ))
    .bind(repository_id)
    .bind(number)
    .fetch_optional(&mut *conn)
    .await
}

/// Loads pull request `number` and requires `action` on it.
async fn load_pull(
    state: &AppState,
    loaded: &Loaded,
    number: i32,
    action: Action,
) -> Result<PullJson, ApiError> {
    let mut conn = state.pool.acquire().await?;
    let pull = find_pull(&mut conn, loaded.repo.id, number)
        .await?
        .ok_or_else(not_found)?;
    drop(conn);
    require_pull(state, loaded, &pull, action)?;
    Ok(pull)
}

/// Whether the viewer may merge at all (independent of the current policy
/// facts), used by the page to decide whether a blocked merge should explain
/// itself or simply be absent.
pub(crate) async fn may_merge_permission(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
) -> bool {
    let Ok(loaded) =
        repository_api::load_repo(state, actor_id, auth_age, org_slug, repo_name).await
    else {
        return false;
    };
    let Ok(mut conn) = state.pool.acquire().await else {
        return false;
    };
    let Ok(Some(pull)) = find_pull(&mut conn, loaded.repo.id, number).await else {
        return false;
    };
    drop(conn);
    let authz_repo = repositories::authz_repository(&loaded.repo);
    let entity = PullRequest {
        id: pull.id,
        repository: loaded.repo.id,
        author: pull.author_id,
        target: Ref {
            repository: loaded.repo.id,
            name: format!("refs/heads/{}", pull.target_branch),
            protection: None,
            exists: true,
        },
    };
    state
        .authz
        .authorize(&githearth_authz::Request {
            principal: githearth_authz::Principal::Account(&loaded.facts.account),
            teams: &loaded.facts.teams,
            grants: &loaded.facts.grants,
            action: Action::PullRequestMerge,
            organization: &loaded.facts.organization,
            resource: Resource::PullRequest(&authz_repo, &entity),
            merge: Some(githearth_authz::Merge {
                approvals: u32::MAX,
                checks_passed: true,
                code_owner_review_ok: true,
            }),
            auth_age: Some(Duration::from_secs(auth_age)),
            read_only: loaded.facts.read_only,
        })
        .is_allowed()
}

fn pull_allowed(
    state: &AppState,
    loaded: &Loaded,
    id: Uuid,
    author: Uuid,
    target_branch: &str,
    action: Action,
) -> bool {
    let authz_repo = repositories::authz_repository(&loaded.repo);
    let entity = PullRequest {
        id,
        repository: loaded.repo.id,
        author,
        // shortcut: no protection rules yet; they arrive with branch protection.
        target: Ref {
            repository: loaded.repo.id,
            name: format!("refs/heads/{target_branch}"),
            protection: None,
            exists: true,
        },
    };
    state
        .authz
        .authorize(&loaded.facts.request(
            action,
            Resource::PullRequest(&authz_repo, &entity),
            Some(Duration::from_secs(loaded.auth_age)),
        ))
        .is_allowed()
}

pub(crate) fn require_pull(
    state: &AppState,
    loaded: &Loaded,
    pull: &PullJson,
    action: Action,
) -> Result<(), ApiError> {
    if pull_allowed(
        state,
        loaded,
        pull.id,
        pull.author_id,
        &pull.target_branch,
        action,
    ) {
        return Ok(());
    }
    let authz_repo = repositories::authz_repository(&loaded.repo);
    let read_ok = state
        .authz
        .authorize(&loaded.facts.request(
            Action::RepositoryRead,
            Resource::Repository(&authz_repo),
            Some(Duration::from_secs(loaded.auth_age)),
        ))
        .is_allowed();
    if read_ok {
        Err(ApiError(StatusCode::FORBIDDEN, "not permitted"))
    } else {
        Err(not_found())
    }
}

/// Find PR-tracked revisions for which the reader has no live pin. A revision
/// can have several pins, and access through any one live pin is sufficient.
pub(crate) async fn restricted_revision_pins(
    state: &AppState,
    loaded: &Loaded,
    candidates: &[String],
) -> Result<Vec<String>, ApiError> {
    let pins: Vec<(String, Uuid, Uuid, String, bool, bool)> = sqlx::query_as(
        "SELECT p.commit_oid, pr.id, pr.author_id, pr.target_branch, \
           pr.repository_id <> $1 AS own_fork_head, \
           (p.retain_until IS NULL OR p.retain_until > now()) AS live \
         FROM pinned_commits p \
         JOIN pull_requests pr ON pr.id = COALESCE(p.pull_request_id, p.base_of_pull_request_id) \
         WHERE p.repository_id = $1 \
           AND (pr.repository_id = $1 \
                OR (p.pull_request_id IS NOT NULL AND pr.source_repository_id = $1)) \
           AND p.commit_oid = ANY($2)",
    )
    .bind(loaded.repo.id)
    .bind(candidates)
    .fetch_all(&state.pool)
    .await?;
    let mut access = std::collections::HashMap::new();
    for (oid, id, author, target, own_fork_head, live) in pins {
        let allowed = access.entry(oid).or_insert(false);
        *allowed |= live
            && (own_fork_head
                || pull_allowed(state, loaded, id, author, &target, Action::PullRequestRead));
    }
    Ok(access
        .into_iter()
        .filter_map(|(oid, allowed)| (!allowed).then_some(oid))
        .collect())
}

/// Whether `actor_id` may close this pull request right now. The browser page
/// uses it to hide the "Disable auto-merge" form (whose submit requires
/// `PullRequestClose`) from read-only viewers.
pub(crate) async fn may_close(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
) -> Result<bool, ApiError> {
    let loaded = repository_api::load_repo(state, actor_id, auth_age, org_slug, repo_name).await?;
    require_readable_repo(&loaded)?;
    let mut conn = state.pool.acquire().await?;
    let pull = find_pull(&mut conn, loaded.repo.id, number)
        .await?
        .ok_or_else(not_found)?;
    drop(conn);
    Ok(require_pull(state, &loaded, &pull, Action::PullRequestClose).is_ok())
}

/// The commit `branch` points at, or None when the branch does not exist.
pub(crate) async fn branch_tip(
    state: &AppState,
    organization: Uuid,
    repo_id: Uuid,
    branch: &str,
) -> Result<Option<String>, ApiError> {
    let rev = format!("refs/heads/{branch}");
    // A missing repository directory (a deleted fork whose storage was trashed)
    // reads as "no branch" rather than a storage error, so a closed
    // cross-repository pull request stays readable after its source fork is
    // deleted.
    Ok(
        browse::git_read_opt(state, organization, repo_id, move |path, timeout| {
            git_browse::resolve(path, &rev, timeout)
        })
        .await?
        .flatten(),
    )
}

/// For a cross-repository pull request, brings the fork's head-branch objects
/// into the target repository so mergeability and code-owner computations can
/// resolve the head there (only objects are fetched; no target ref is written).
/// Same-repository pulls already have the head and need no fetch.
///
/// The copy is **bounded and charged**: at most
/// `housekeeping_fork_fetch_limit_bytes` may be added to the target's
/// `objects/` per call (`Storage::mirror_objects`), and the bytes actually
/// added are charged to the target organization in `repository_fork_fetches`
/// (the target already counts them in its own `objects/`, which the push quota
/// hook measures, so the ledger never lets a fork's copies be forgotten and is
/// the audit trail for the cap). The cap comes from the plan:
/// "a fork pull request is pinned in the repository that stores its head
/// objects (the target, which already copies them), charged to the target
/// organization, with a cap on bytes fetched per fork pull request".
///
/// A copy that would exceed the cap is refused before it runs with a `413`
/// naming the cap; the pull request still renders from the fork's own pin. The
/// copy takes the target's repository lock (a push on the target serializes
/// with it) for the duration of the Git work only.
pub(crate) async fn fetch_cross_repo_head(
    state: &AppState,
    organization: Uuid,
    repository_id: Uuid,
    source_repository_id: Uuid,
    source_branch: &str,
) -> Result<(), ApiError> {
    if source_repository_id == repository_id {
        return Ok(());
    }
    // Skip only when the target already holds the commit the request resolves
    // to, and which *this call* is for. A fork is a full copy
    // ([ADR 0008](../../decisions/0008-forks.md)), so the target also has a
    // `refs/heads/<branch>` of its own at fork time; that ref says nothing
    // about whether the fork's newer head was copied since.
    let head = branch_tip(state, organization, source_repository_id, source_branch).await?;
    let Some(head) = head else {
        return Ok(());
    };
    let storage = state.storage.clone();
    let probe = head.clone();
    let present =
        tokio::task::spawn_blocking(move || storage.repository_has_object(repository_id, &probe))
            .await
            .map_err(|_| storage_error())?
            .map_err(|_| storage_error())?;
    if present {
        return Ok(());
    }
    let cap = state.config.housekeeping_fork_fetch_limit_bytes;
    let guard = state
        .storage
        .lock_repository(repository_id)
        .await
        .map_err(|_| storage_error())?;
    let storage = state.storage.clone();
    let source = source_repository_id;
    let oid = head.clone();
    let fetched = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        storage.mirror_objects(repository_id, source, &oid, Some(cap))
    })
    .await
    .map_err(|_| storage_error())?;
    match fetched {
        Ok(added) => {
            state
                .metrics_fork_fetched(repository_id, source_repository_id, added)
                .await;
            Ok(())
        }
        Err(githearth_git::StorageError::FetchLimit { incoming, max }) => {
            tracing::warn!(
                %repository_id, %source_repository_id, incoming, max,
                "fork pull request head refused by the fetch cap"
            );
            Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, FETCH_CAP_MESSAGE))
        }
        Err(_) => Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "repository storage unavailable",
        )),
    }
}

/// Names the cap and where it is configured; `ApiError` carries a static
/// message, so the numbers are logged next to it instead.
const FETCH_CAP_MESSAGE: &str = "the fork's head would add more bytes than this repository's \
     fork pull request fetch cap (housekeeping_fork_fetch_limit_bytes); the pull request \
     still renders from the fork's own pin";

pub(crate) fn storage_error() -> ApiError {
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage operation failed",
    )
}

/// Why a cross-repository head is not in `target`. [`resolve_cross_repo_head`]
/// marks the result [`HeadInTarget::Missing`] only when that is provable; a
/// lookup that cannot tell (no leftover object, no database answer) is left to
/// the caller as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeadInTarget {
    /// The object is in the target: `compare` and mergeability can run.
    Present,
    /// The object is provably not in the target; `oid` is the commit the
    /// caller wanted to resolve there.
    Missing,
}

/// Resolves `oid` in the target repository, mirroring it from the source when
/// it is provably absent, and reports which.
///
/// This is what makes a closed fork pull request's diff survive a prune of the
/// **target**: its head objects are copied into the target when the request is
/// read or merged (`fetch_cross_repo_head`) and the copy is pinned there, but a
/// pin can be released (retention, a deleted request) and a maintenance run can
/// then delete the copy. The authoritative objects stay in the fork, so the
/// next read copies them again, under the same cap and charge, instead of
/// answering `revision not found`.
pub(crate) async fn resolve_cross_repo_head(
    state: &AppState,
    target: Uuid,
    pull: &PullJson,
    oid: &str,
) -> Result<HeadInTarget, ApiError> {
    if pull.source_repository_id == target {
        // Same-repository: the object is in this repository already; a missing
        // one is not this function's question.
        return Ok(HeadInTarget::Present);
    }
    let storage = state.storage.clone();
    let oid_owned = oid.to_owned();
    let in_target =
        tokio::task::spawn_blocking(move || storage.repository_has_object(target, &oid_owned))
            .await
            .map_err(|_| storage_error())?
            .map_err(|_| storage_error())?;
    if in_target {
        return Ok(HeadInTarget::Present);
    }
    // Only mirror a commit the source still has: a head that no longer exists
    // anywhere must stay a missing revision, not become a storage error.
    let storage = state.storage.clone();
    let source = pull.source_repository_id;
    let oid_owned = oid.to_owned();
    let in_source =
        tokio::task::spawn_blocking(move || storage.repository_has_object(source, &oid_owned))
            .await
            .map_err(|_| storage_error())?
            .map_err(|_| storage_error())?;
    if !in_source {
        return Ok(HeadInTarget::Missing);
    }
    let mut conn = state.pool.acquire().await?;
    let pinned: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pinned_commits \
         WHERE repository_id = $1 AND commit_oid = $2 AND reason = 'pull_request_head' \
           AND (retain_until IS NULL OR retain_until > now()))",
    )
    .bind(source)
    .bind(oid)
    .fetch_one(&mut *conn)
    .await?;
    drop(conn);
    if !pinned {
        return Ok(HeadInTarget::Missing);
    }
    // Restore only, never the first copy: the first copy is charged and capped
    // by `fetch_cross_repo_head` at create/merge time. A restore re-adds
    // objects this target's maintenance deleted; it is bounded by the same
    // object-set size the original copy had.
    let storage = state.storage.clone();
    let oid_owned = oid.to_owned();
    let added = tokio::task::spawn_blocking(move || {
        storage.mirror_objects(target, source, &oid_owned, None)
    })
    .await
    .map_err(|_| storage_error())?;
    match added {
        Ok(added) => {
            state.metrics_fork_fetched(target, source, added).await;
            Ok(HeadInTarget::Present)
        }
        Err(_) => Err(storage_error()),
    }
}

async fn tips(
    state: &AppState,
    organization: Uuid,
    repo_id: Uuid,
    pull: &PullJson,
) -> Result<Tips, ApiError> {
    Ok((
        branch_tip(
            state,
            organization,
            pull.source_repository_id,
            &pull.source_branch,
        )
        .await?,
        branch_tip(state, organization, repo_id, &pull.target_branch).await?,
    ))
}

/// Fills a missing **base** with the pull request's base pin (ADR 0013 "What
/// is live", 7), the way [`tips_with_pin`] fills a missing head. Only a
/// closed or merged request, and only a live pin: an open request whose target
/// branch is gone keeps reading as it did before pins.
async fn base_with_pin(
    state: &AppState,
    target: Uuid,
    pull: &PullJson,
    mut tips: Tips,
) -> Result<Tips, ApiError> {
    if tips.1.is_none() && matches!(pull.state.as_str(), "closed" | "merged") {
        let mut conn = state.pool.acquire().await?;
        let pinned: Option<String> = sqlx::query_scalar(
            "SELECT p.commit_oid FROM pinned_commits p \
             JOIN repositories r ON r.id = p.repository_id AND r.status = 'active' \
             WHERE p.base_of_pull_request_id = $1 AND p.repository_id = $2 \
               AND (p.retain_until IS NULL OR p.retain_until > now()) \
             ORDER BY p.created_at DESC, p.id DESC LIMIT 1",
        )
        .bind(pull.id)
        .bind(target)
        .fetch_optional(&mut *conn)
        .await?;
        tips.1 = pinned;
    }
    Ok(tips)
}
type Tips = (Option<String>, Option<String>);

/// The head a closed or merged pull request shows when its source branch no
/// longer exists: the newest live pin in the repository that owns the head
/// (ADR 0013 "What is live", 7). The pin is why the diff survives the branch
/// delete; without this fallback the product would refuse to show it while the
/// objects were still there.
///
/// An open pull request, or a source repository that is gone (a deleted fork's
/// pins cascade with it), reads as `None` exactly as before.
async fn pinned_head(state: &AppState, pull: &PullJson) -> Result<Option<String>, ApiError> {
    let mut conn = state.pool.acquire().await?;
    pinned_head_on(&mut conn, pull).await
}

/// The pin lookup on an existing connection or transaction, so a close can
/// see the retention it just extended in the same transaction.
async fn pinned_head_on(
    conn: &mut PgConnection,
    pull: &PullJson,
) -> Result<Option<String>, ApiError> {
    if !matches!(pull.state.as_str(), "closed" | "merged") {
        return Ok(None);
    }
    let oid: Option<String> = sqlx::query_scalar(
        "SELECT p.commit_oid FROM pinned_commits p \
         JOIN repositories r ON r.id = p.repository_id AND r.status = 'active' \
         WHERE p.pull_request_id = $1 AND p.repository_id = $2 AND p.retain_until > now() \
         ORDER BY p.created_at DESC, p.id DESC LIMIT 1",
    )
    .bind(pull.id)
    .bind(pull.source_repository_id)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(oid)
}

/// Replaces a missing head with the pull request's live pin when it is closed
/// or merged. Returns whether the pin supplied the head, so the caller can
/// skip paths that need objects in the target repository (a fork's pinned
/// head lives in the fork).
async fn tips_with_pin(
    state: &AppState,
    pull: &PullJson,
    mut tips: Tips,
) -> Result<(Tips, bool), ApiError> {
    if tips.0.is_none()
        && let Some(oid) = pinned_head(state, pull).await?
    {
        tips.0 = Some(oid);
        return Ok((tips, true));
    }
    Ok((tips, false))
}

/// Attaches the live code-owner facts to a detail response so create/PATCH
/// report the same fields as GET .../pulls/{n} (#157).
fn apply_codeowner_review(detail: &mut PullDetail, review: crate::codeowners::CodeOwnerReview) {
    detail.required_code_owners = review.required;
    detail.code_owner_review_satisfied = review.satisfied;
    detail.code_owner_errors = review.errors;
}

/// Builds the detail on `conn`, so a caller inside a transaction needs no
/// second connection; `tips` are resolved beforehand, outside it.
async fn detail(
    conn: &mut PgConnection,
    repository_id: Uuid,
    pull: PullJson,
    tips: Tips,
) -> Result<PullDetail, ApiError> {
    let (head_id, base_id) = tips;
    // Head review summaries remain available alongside candidate evidence.
    let rules = crate::protection::load_rules(conn, repository_id).await?;
    let protection =
        crate::protection::matching(&rules, &format!("refs/heads/{}", pull.target_branch));
    let dismiss = protection
        .as_ref()
        .is_none_or(|p| p.dismiss_stale_approvals);
    let merge_candidate_required = crate::merge_candidates::required(protection.as_ref());
    let merge_candidates = match (&head_id, &base_id) {
        (Some(head), Some(target)) if pull.state == "open" && !pull.draft => {
            crate::merge_candidates::for_tips(conn, pull.id, head, target).await?
        }
        _ => Vec::new(),
    };
    let approvals = if dismiss {
        match &head_id {
            Some(head) => crate::merge_intents::approvals_at(conn, pull.id, head).await?,
            None => 0,
        }
    } else {
        crate::merge_intents::approvals_latest(conn, pull.id).await?
    };
    // This summary describes head reviews. Candidate reviews appear in history.
    let changes_requested = match &head_id {
        Some(head) => {
            crate::merge_intents::outstanding_change_requests(conn, pull.id, head, dismiss).await?
        }
        None => 0,
    };
    // The latest status per context at the current head, for the pull page.
    let statuses = match &head_id {
        Some(head) => crate::statuses::latest_by_context(conn, repository_id, head).await?,
        None => Vec::new(),
    };
    Ok(PullDetail {
        pull,
        head_id,
        base_id,
        approvals,
        changes_requested,
        statuses,
        merge_candidate_required,
        merge_candidates,
        mergeability: Vec::new(),
        required_code_owners: Vec::new(),
        code_owner_review_satisfied: false,
        code_owner_errors: Vec::new(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPull {
    title: String,
    #[serde(default)]
    body: String,
    source_branch: String,
    target_branch: String,
    /// `"{org}/{repo}"` of a fork to take the head from. Absent means a
    /// same-repository pull request.
    #[serde(default)]
    source_repository: Option<String>,
    /// Open the pull request as a draft (not ready for review).
    #[serde(default)]
    draft: Option<bool>,
}

fn new_pull(body: &[u8]) -> Result<NewPull, ApiError> {
    let input: NewPull = serde_json::from_slice(body).map_err(|_| invalid())?;
    let same_repo = input.source_repository.is_none();
    if input.title.trim().is_empty()
        || input.title.chars().count() > 256
        || input.body.chars().count() > 65536
        || has_nul(&input.title)
        || has_nul(&input.body)
        || !valid_branch(&input.source_branch)
        || !valid_branch(&input.target_branch)
        // A same-repository pull must name two distinct branches; a
        // cross-repository pull may use the same branch name on both sides.
        || (same_repo && input.source_branch == input.target_branch)
        || input
            .source_repository
            .as_deref()
            .is_some_and(|s| s.is_empty() || s.matches('/').count() != 1 || has_nul(s))
    {
        return Err(invalid());
    }
    Ok(input)
}

/// Resolves a `"{org}/{repo}"` source specification to the fork repository id,
/// verifying it is an active fork of `target` that the actor can read.
async fn resolve_source_repository(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    target: &Loaded,
    spec: &str,
) -> Result<Uuid, ApiError> {
    let (source_org, source_name) = spec
        .split_once('/')
        .filter(|(o, n)| !o.is_empty() && !n.is_empty())
        .ok_or_else(invalid)?;
    let mut conn = state.pool.acquire().await?;
    let source_org_id = sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
        .bind(source_org)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not found"))?;
    let source_repo = repositories::find_by_name(&mut conn, source_org_id, source_name)
        .await?
        .ok_or_else(not_found)?;
    // Authorize read on the source before examining its fork relationship or
    // status: a caller who cannot read it must see the same "not found" as a
    // non-existent repository, so private existence and fork status cannot be
    // enumerated through this route.
    let Some(facts) = facts::load(&mut conn, actor_id, source_org_id).await? else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found"));
    };
    let authz_repo = repositories::authz_repository(&source_repo);
    let read = state.authz.authorize(&facts.request(
        Action::RepositoryRead,
        Resource::Repository(&authz_repo),
        Some(Duration::from_secs(auth_age)),
    ));
    if !read.is_allowed() {
        return Err(not_found());
    }
    if source_repo.parent_repository_id != Some(target.repo.id) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "source repository is not a fork of the target",
        ));
    }
    if source_repo.object_format != target.repo.object_format {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "source repository uses a different object format",
        ));
    }
    if source_repo.status != RepositoryStatus::Active {
        return Err(not_active());
    }
    Ok(source_repo.id)
}

async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name)): Path<(String, String)>,
    body: Bytes,
) -> Result<(StatusCode, Json<PullDetail>), ApiError> {
    new_pull(&body)?;
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let key = idempotency::extract_key(&headers).transpose()?;
    let (status, value) = create_pull(
        &state, actor.id, auth_age, &org_slug, &repo_name, &body, key,
    )
    .await?;
    Ok((status, Json(serde_json::from_value(value).unwrap())))
}

/// Opens a pull request as `actor_id`.
pub(crate) async fn create_pull(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    body: &[u8],
    key: Option<&str>,
) -> Result<(StatusCode, serde_json::Value), ApiError> {
    let input = new_pull(body)?;
    let path_str = format!("/api/v1/organizations/{org_slug}/repositories/{repo_name}/pulls");

    repository_api::run_idempotent(
        state,
        actor_id,
        "POST",
        &path_str,
        body,
        key,
        repository_api::LegacyRepositoryReceipt::Pull,
        |idem| async move {
            let loaded =
                repository_api::load_current(state, actor_id, auth_age, org_slug, repo_name)
                    .await?;
            repository_api::require(state, &loaded, Action::PullRequestCreate)?;
            if loaded.repo.status != RepositoryStatus::Active {
                return Err(not_active());
            }
            // Resolve the source repository: the target itself for a
            // same-repository pull, or a fork of the target (M3).
            let source_repository_id = match input.source_repository.as_deref() {
                None => loaded.repo.id,
                Some(spec) => resolve_source_repository(state, actor_id, auth_age, &loaded, spec)
                    .await?,
            };
            let head = branch_tip(state, loaded.org_id, source_repository_id, &input.source_branch).await?;
            let base = branch_tip(state, loaded.org_id, loaded.repo.id, &input.target_branch).await?;
            let (Some(head), Some(base)) = (head, base) else {
                return Err(branch_missing());
            };
            // Read the code-owner facts from the same head and base the detail
            // endpoint uses, before opening the transaction that stores the
            // response.
            let target_row = repositories::get(&mut *state.pool.acquire().await?, loaded.repo.id)
                .await?
                .ok_or_else(not_active)?;
            let cross_repository = source_repository_id != target_row.id;
            fetch_cross_repo_head(
                state,
                loaded.org_id,
                loaded.repo.id,
                source_repository_id,
                &input.source_branch,
            )
            .await?;
            let codeowners =
                crate::codeowners::load(state, loaded.org_id, loaded.repo.id, &base, &head).await?;

            let mut tx = state.pool.begin().await?;
            if !repositories::lock_active(&mut tx, loaded.repo.id, false).await? {
                return Err(not_active());
            }
            let number = allocate_number(&mut tx, loaded.repo.id).await?;
            let id = Uuid::new_v4();
            let draft = input.draft.unwrap_or(false);
            let inserted = sqlx::query(
                "INSERT INTO pull_requests \
                 (id, repository_id, number, title, body, author_id, source_branch, target_branch, source_repository_id, draft) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
                 ON CONFLICT (repository_id, source_repository_id, source_branch, target_branch) WHERE state = 'open' \
                 DO NOTHING",
            )
            .bind(id)
            .bind(loaded.repo.id)
            .bind(number)
            .bind(&input.title)
            .bind(&input.body)
            .bind(actor_id)
            .bind(&input.source_branch)
            .bind(&input.target_branch)
            .bind(source_repository_id)
            .bind(draft)
            .execute(&mut *tx)
            .await?;
            if inserted.rows_affected() == 0 {
                return Err(already_open());
            }
            // Pin the head in the repository that owns it, in this same
            // transaction: a closed pull request's diff must survive a prune
            // after its branch is deleted (ADR 0013 "What is live", 7). The
            // pin is a row, never a Git ref, and is never advertised.
            crate::pins::pin_head(
                &mut tx,
                source_repository_id,
                id,
                &head,
                state.config.housekeeping_pin_retention_days,
            )
            .await?;
            // Pin the base in the target repository, where the base commit
            // lives. A closed request whose target branch is later deleted
            // then still shows `compare/base...head`.
            crate::pins::pin_base(
                &mut tx,
                loaded.repo.id,
                id,
                &base,
                "open",
                state.config.housekeeping_pin_retention_days,
            )
            .await?;
            // A fork pull request's head objects live in the fork; the target
            // keeps a copy (`read_pull`, merge and code-owner checks resolve the
            // head there), and that copy is pinned in the target, charged to
            // the target organization. Without the pin a target prune deletes
            // the copy and `compare` answers 404 once the fork's branch is
            // gone. A target that has not yet kept the copy records it on its
            // next refresh (`housekeeping::refresh_open_pins`).
            if cross_repository {
                crate::pins::pin_target_copy(
                    &mut tx,
                    loaded.repo.id,
                    id,
                    &head,
                    state.config.housekeeping_pin_retention_days,
                )
                .await?;
            }
            // Request reviews from the changed files' code owners (a durable
            // job; it reads CODEOWNERS from the target branch and the diff). A
            // draft is not ready for review, so owners are requested only once
            // the pull request is marked ready (ADR 0009).
            if !draft {
                crate::jobs::enqueue(
                    &mut tx,
                    Some(loaded.org_id),
                    "codeowners.request_reviews",
                    serde_json::json!({ "pull_request_id": id }),
                    &id.to_string(),
                    None,
                )
                .await?;
            }

            event(
                &mut tx,
                Some(loaded.org_id),
                actor_id,
                "pull_request.created",
            )
            .await?;

            let pull = fetch_pull(&mut tx, id).await?.unwrap();
            let status = StatusCode::CREATED;
            let mut detail = detail(
                &mut tx,
                loaded.repo.id,
                pull,
                (Some(head.clone()), Some(base.clone())),
            )
            .await?;
            let review = crate::codeowners::review_loaded(
                &mut tx,
                loaded.org_id,
                org_slug,
                detail.pull.id,
                &head,
                codeowners,
            )
            .await?;
            apply_codeowner_review(&mut detail, review);
            let body = serde_json::to_value(detail).unwrap();
            if !idem.store(&mut tx, loaded.repo.id, status, &body).await? {
                return Err(idempotency::claim_lost());
            }
            tx.commit().await?;
            Ok((status, body))
        },
    )
    .await
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListQuery {
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) limit: Option<i64>,
    #[serde(default)]
    pub(crate) after: Option<i32>,
}

#[derive(Serialize)]
pub(crate) struct PullPage {
    pub(crate) items: Vec<PullJson>,
    pub(crate) next: Option<i32>,
}

async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name)): Path<(String, String)>,
    Query(query): Query<ListQuery>,
) -> Result<Json<PullPage>, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    list_pulls(&state, actor.id, auth_age, &org_slug, &repo_name, query)
        .await
        .map(Json)
}

/// Newest first; list items carry no live head, which needs Git per item.
pub(crate) async fn list_pulls(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    query: ListQuery,
) -> Result<PullPage, ApiError> {
    let state_filter = query.state.as_deref().unwrap_or("open");
    if !matches!(state_filter, "open" | "closed" | "merged" | "all") {
        return Err(invalid());
    }
    let limit = query.limit.unwrap_or(30);
    if !(1..=100).contains(&limit) {
        return Err(invalid());
    }

    let loaded = repository_api::load_repo(state, actor_id, auth_age, org_slug, repo_name).await?;
    repository_api::require(state, &loaded, Action::RepositoryRead)?;
    require_readable_repo(&loaded)?;

    let mut conn = state.pool.acquire().await?;
    // The list is the pull requests that target this repository; a fork's
    // outgoing pull requests are shown separately by the UI (see
    // `outgoing_pulls`) so pagination stays on one number sequence.
    let rows = sqlx::query(&format!(
        "SELECT {PULL_COLUMNS} FROM pull_requests \
         WHERE repository_id = $1 \
         AND ($2::integer IS NULL OR number < $2) \
         AND ($3::text IS NULL OR state = $3) \
         ORDER BY number DESC, id DESC LIMIT $4"
    ))
    .bind(loaded.repo.id)
    .bind(query.after)
    .bind((state_filter != "all").then_some(state_filter))
    .bind(limit + 1)
    .fetch_all(&mut *conn)
    .await?;

    let has_more = rows.len() as i64 > limit;
    let mut items = Vec::new();
    for row in rows {
        items.push(PullJson::from_row(&row)?);
    }
    items.truncate(limit as usize);
    let next = if has_more {
        items.last().map(|p| p.number)
    } else {
        None
    };
    Ok(PullPage { items, next })
}

/// A pull request opened *from* this repository against another one. The
/// number belongs to the target repository's sequence, so these rows are not
/// mixed into [`list_pulls`] (their links and pagination would be wrong); the
/// UI shows them as a separate section.
pub(crate) struct OutgoingPull {
    pub number: i32,
    pub title: String,
    pub state: String,
    /// `"{org}/{repo}"` of the target repository.
    pub target: String,
}

pub(crate) async fn outgoing_pulls(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    limit: i64,
) -> Result<Vec<OutgoingPull>, ApiError> {
    let loaded = repository_api::load_repo(state, actor_id, auth_age, org_slug, repo_name).await?;
    repository_api::require(state, &loaded, Action::RepositoryRead)?;
    require_readable_repo(&loaded)?;

    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query(
        "SELECT pr.number, pr.title, pr.state, o.slug AS org_slug, r.name AS repo_name, \
                r.id AS target_id, r.organization_id AS target_org_id, r.status AS target_status \
         FROM pull_requests pr \
         JOIN repositories r ON r.id = pr.repository_id \
         JOIN organizations o ON o.id = r.organization_id \
         WHERE pr.source_repository_id = $1 \
         ORDER BY pr.created_at DESC, pr.id DESC LIMIT 200",
    )
    .bind(loaded.repo.id)
    .fetch_all(&mut *conn)
    .await?;

    let mut items = Vec::new();
    let mut org_facts: HashMap<Uuid, Option<facts::Facts>> = HashMap::new();
    for row in rows {
        let target_id: Uuid = row.get("target_id");
        if target_id == loaded.repo.id {
            continue;
        }
        if row.get::<String, _>("target_status") == "deleted" {
            continue;
        }
        let target_org_id: Uuid = row.get("target_org_id");
        let target_facts = match org_facts.get(&target_org_id) {
            Some(facts) => facts.clone(),
            None => {
                let facts = facts::load(&mut conn, actor_id, target_org_id).await?;
                org_facts.insert(target_org_id, facts.clone());
                facts
            }
        };
        let Some(target_facts) = target_facts else {
            continue;
        };
        let Some(target) = repositories::get(&mut conn, target_id).await? else {
            continue;
        };
        let readable = state
            .authz
            .authorize(&target_facts.request(
                Action::RepositoryRead,
                Resource::Repository(&repositories::authz_repository(&target)),
                Some(Duration::from_secs(auth_age)),
            ))
            .is_allowed();
        if !readable {
            continue;
        }
        items.push(OutgoingPull {
            number: row.get("number"),
            title: row.get("title"),
            state: row.get("state"),
            target: format!(
                "{}/{}",
                row.get::<String, _>("org_slug"),
                row.get::<String, _>("repo_name")
            ),
        });
        if items.len() as i64 >= limit {
            break;
        }
    }
    Ok(items)
}

async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number)): Path<(String, String, i32)>,
) -> Result<Json<PullDetail>, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    read_pull(&state, actor.id, auth_age, &org_slug, &repo_name, number)
        .await
        .map(Json)
}

pub(crate) async fn read_pull(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
) -> Result<PullDetail, ApiError> {
    let loaded = repository_api::load_repo(state, actor_id, auth_age, org_slug, repo_name).await?;
    require_readable_repo(&loaded)?;
    let pull = load_pull(state, &loaded, number, Action::PullRequestRead).await?;
    let (tips, pinned) = tips_with_pin(
        state,
        &pull,
        tips(state, loaded.org_id, loaded.repo.id, &pull).await?,
    )
    .await?;
    let tips = base_with_pin(state, loaded.repo.id, &pull, tips).await?;
    let mergeability = match &tips {
        // A pinned head is unreachable by design and may live only in a fork;
        // mergeability is not meaningful for a closed request anyway.
        (Some(head), Some(base)) if !pinned => {
            // The head must resolve in *this* repository for mergeability. When
            // a target prune has removed the copy, restore it from the fork's
            // pinned object; if that is impossible, say so instead of a 404.
            match resolve_cross_repo_head(state, loaded.repo.id, &pull, head).await? {
                HeadInTarget::Present => {
                    crate::mergeability::for_pull(state, loaded.org_id, loaded.repo.id, head, base)
                        .await?
                }
                HeadInTarget::Missing => Vec::new(),
            }
        }
        _ => Vec::new(),
    };
    let mut conn = state.pool.acquire().await?;
    let mut detail = detail(&mut conn, loaded.repo.id, pull, tips).await?;
    detail.mergeability = mergeability;
    // Attach the live code-owner requirements for the pull request page. A
    // pinned head may live only in a fork, so that path is skipped.
    if !pinned
        && let (Some(head), Some(base)) = (detail.head_id.as_deref(), detail.base_id.as_deref())
    {
        let review = crate::codeowners::review(
            state,
            loaded.repo.id,
            loaded.org_id,
            org_slug,
            detail.pull.id,
            head,
            base,
        )
        .await?;
        detail.required_code_owners = review.required;
        detail.code_owner_review_satisfied = review.satisfied;
        detail.code_owner_errors = review.errors;
    }
    Ok(detail)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchPull {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number)): Path<(String, String, i32)>,
    body: Bytes,
) -> Result<Json<PullDetail>, ApiError> {
    let input: PatchPull = serde_json::from_slice(&body).map_err(|_| invalid())?;
    if (input.title.is_none() && input.body.is_none() && input.state.is_none())
        || input
            .title
            .as_ref()
            .is_some_and(|t| t.trim().is_empty() || t.chars().count() > 256 || has_nul(t))
        || input
            .body
            .as_ref()
            .is_some_and(|b| b.chars().count() > 65536 || has_nul(b))
        || input
            .state
            .as_ref()
            .is_some_and(|s| !matches!(s.as_str(), "open" | "closed"))
    {
        return Err(invalid());
    }

    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let state = &state;
    let key = idempotency::extract_key(&headers).transpose()?;
    let path_str =
        format!("/api/v1/organizations/{org_slug}/repositories/{repo_name}/pulls/{number}");

    let org_slug = org_slug.as_str();
    let repo_name = repo_name.as_str();
    let (_, value) = repository_api::run_idempotent(
        state,
        actor.id,
        "PATCH",
        &path_str,
        &body,
        key,
        repository_api::LegacyRepositoryReceipt::Pull,
        |idem| async move {
            let loaded =
                repository_api::load_current(state, actor.id, auth_age, org_slug, repo_name)
                    .await?;
            // Closing, reopening and editing all gate on the same triage action.
            let pull = load_pull(state, &loaded, number, Action::PullRequestClose).await?;
            if loaded.repo.status != RepositoryStatus::Active {
                return Err(not_active());
            }
            let (tips, pinned) = tips_with_pin(
                state,
                &pull,
                tips(state, loaded.org_id, loaded.repo.id, &pull).await?,
            )
            .await?;
            let tips = base_with_pin(state, loaded.repo.id, &pull, tips).await?;
            let codeowners = match (&tips.0, &tips.1) {
                (Some(head), Some(base))
                    if !pinned
                        && matches!(
                            resolve_cross_repo_head(state, loaded.repo.id, &pull, head).await?,
                            HeadInTarget::Present
                        ) =>
                {
                    Some((
                        head.clone(),
                        crate::codeowners::load(state, loaded.org_id, loaded.repo.id, base, head)
                            .await?,
                    ))
                }
                _ => None,
            };

            let mut tx = state.pool.begin().await?;
            if !repositories::lock_active(&mut tx, loaded.repo.id, false).await? {
                return Err(not_active());
            }
            let locked: PullJson = sqlx::query_as(&format!(
                "SELECT {PULL_COLUMNS} FROM pull_requests WHERE id = $1 FOR NO KEY UPDATE"
            ))
            .bind(pull.id)
            .fetch_one(&mut *tx)
            .await?;
            // Merged is terminal: its title and body stay editable, but it can
            // be neither reopened nor closed.
            if locked.state == "merged" && input.state.is_some() {
                return Err(already_merged());
            }
            let new_state = input.state.as_deref().unwrap_or(locked.state.as_str());
            // A system-closed pull whose source repository or branch was
            // deleted must not be resurrected as an open pull with a null head
            // (issue #156).
            if locked.state == "closed" && new_state == "open" {
                let source = repositories::get(&mut tx, locked.source_repository_id).await?;
                let source_active =
                    source.is_some_and(|row| row.status == RepositoryStatus::Active);
                if !source_active
                    || branch_tip(
                        state,
                        loaded.org_id,
                        locked.source_repository_id,
                        &locked.source_branch,
                    )
                    .await?
                    .is_none()
                {
                    return Err(cannot_reopen());
                }
            }
            // Reopening clears any system-close reason (e.g. "source repository
            // deleted") so a reopened pull no longer reports why it was closed.
            let updated = sqlx::query(
                "UPDATE pull_requests SET title = $1, body = $2, state = $3, \
                 closed_reason = CASE WHEN $3 = 'open' THEN NULL ELSE closed_reason END, \
                 updated_at = now() \
                 WHERE id = $4",
            )
            .bind(input.title.as_deref().unwrap_or(&locked.title))
            .bind(input.body.as_deref().unwrap_or(&locked.body))
            .bind(new_state)
            .bind(locked.id)
            .execute(&mut *tx)
            .await;
            match updated {
                Err(error) if is_unique_violation(&error) => return Err(already_open()),
                other => other?,
            };

            let kind = match (locked.state.as_str(), new_state) {
                ("open", "closed") => "pull_request.closed",
                ("closed", "open") => "pull_request.reopened",
                _ => "pull_request.updated",
            };
            let mut cancelled = false;

            // Closing a pull request cancels any queued or validating merge
            // intent; an executing intent is not cancelled here (the ref commit
            // wins, and record_merge_result / the reconciler settle it).
            if locked.state == "open" && new_state == "closed" {
                sqlx::query(
                    "UPDATE merge_intents SET state = 'cancelled', updated_at = now() \
                     WHERE pull_request_id = $1 AND state IN ('queued', 'validating')",
                )
                .bind(locked.id)
                .execute(&mut *tx)
                .await?;
                cancelled = crate::auto_merge::remove_pending(&mut tx, locked.id, None).await?;
                // The retention window starts at the close. A request that
                // stayed open longer than the window keeps its diff for the
                // configured period from now, not from its last refresh.
                crate::pins::extend_for_closed(
                    &mut tx,
                    locked.id,
                    state.config.housekeeping_pin_retention_days,
                )
                .await?;
            }

            event(&mut tx, Some(loaded.org_id), actor.id, kind).await?;
            if cancelled {
                crate::auto_merge::audit_cancellation(
                    &mut tx,
                    loaded.org_id,
                    crate::AuditActor::account(actor.id),
                    locked.id,
                    Some("pull request closed"),
                )
                .await?;
            }

            let pull = fetch_pull(&mut tx, locked.id).await?.unwrap();
            let status = StatusCode::OK;
            // Closing a request whose branch is already gone must return the
            // same head a later GET will: the pin that was just extended.
            let mut detail_tips = tips;
            if detail_tips.0.is_none()
                && let Some(oid) = pinned_head_on(&mut tx, &pull).await?
            {
                detail_tips.0 = Some(oid);
            }
            let mut detail = detail(&mut tx, loaded.repo.id, pull, detail_tips).await?;
            if let Some((head, codeowners)) = codeowners {
                let review = crate::codeowners::review_loaded(
                    &mut tx,
                    loaded.org_id,
                    org_slug,
                    detail.pull.id,
                    &head,
                    codeowners,
                )
                .await?;
                apply_codeowner_review(&mut detail, review);
            }
            let body = serde_json::to_value(detail).unwrap();
            if !idem.store(&mut tx, loaded.repo.id, status, &body).await? {
                return Err(idempotency::claim_lost());
            }
            tx.commit().await?;
            Ok((status, body))
        },
    )
    .await?;
    Ok(Json(serde_json::from_value(value).unwrap()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftPatch {
    draft: bool,
}

async fn set_draft_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number)): Path<(String, String, i32)>,
    body: Bytes,
) -> Result<Json<PullDetail>, ApiError> {
    let input: DraftPatch = serde_json::from_slice(&body).map_err(|_| invalid())?;
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let key = idempotency::extract_key(&headers).transpose()?;
    let detail = set_draft(
        &state,
        actor.id,
        auth_age,
        &org_slug,
        &repo_name,
        number,
        input.draft,
        key,
    )
    .await?;
    Ok(Json(detail))
}

/// Whether `actor` may mark the pull request ready for review or convert it
/// back to a draft: the pull request author, or anyone allowed
/// `pull_request.close` (triage/write). Denials map to 403 for a reader and 404
/// otherwise, exactly like the other pull request mutations.
fn require_draft_permission(
    state: &AppState,
    loaded: &Loaded,
    pull: &PullJson,
) -> Result<(), ApiError> {
    if loaded.actor_id == pull.author_id {
        return Ok(());
    }
    require_pull(state, loaded, pull, Action::PullRequestClose)
}

/// Marks the pull request ready for review (`draft == false`) or converts it
/// back to a draft (`draft == true`), idempotently. Converting to a draft
/// cancels any queued or validating merge intent and any pending auto-merge,
/// exactly as closing does, so a draft cannot merge. Marking ready enqueues the
/// code-owner review-request job that a draft create skipped.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn set_draft(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
    draft: bool,
    key: Option<&str>,
) -> Result<PullDetail, ApiError> {
    let path_str =
        format!("/api/v1/organizations/{org_slug}/repositories/{repo_name}/pulls/{number}/draft");
    let body = serde_json::json!({ "draft": draft }).to_string();
    let (_, value) = repository_api::run_idempotent(
        state,
        actor_id,
        "POST",
        &path_str,
        body.as_bytes(),
        key,
        repository_api::LegacyRepositoryReceipt::Pull,
        |idem| async move {
            let loaded =
                repository_api::load_current(state, actor_id, auth_age, org_slug, repo_name)
                    .await?;
            require_readable_repo(&loaded)?;
            let mut conn = state.pool.acquire().await?;
            let pull = find_pull(&mut conn, loaded.repo.id, number)
                .await?
                .ok_or_else(not_found)?;
            drop(conn);
            require_draft_permission(state, &loaded, &pull)?;
            if loaded.repo.status != RepositoryStatus::Active {
                return Err(not_active());
            }
            if pull.state != "open" {
                return Err(not_open());
            }
            let tips = tips(state, loaded.org_id, loaded.repo.id, &pull).await?;

            // Serialize against `execute_intent`, which holds this repository's
            // storage lock across its draft re-read and target ref compare-and-
            // swap. The lock is taken before the transaction so both paths take
            // the storage lock before any database lock, and a convert-to-draft
            // can neither land between the executor's re-read and its ref swap
            // nor race a merge that is already swapping the ref (ADR 0009).
            let _guard = state
                .storage
                .lock_repository(loaded.repo.id)
                .await
                .map_err(|_| storage_error())?;

            let mut tx = state.pool.begin().await?;
            if !repositories::lock_active(&mut tx, loaded.repo.id, false).await? {
                return Err(not_active());
            }
            // Re-check the open state under the row lock, then read the current
            // draft value so a no-op transition emits no event or side effect.
            require_open(&mut tx, pull.id).await?;
            let locked: PullJson = sqlx::query_as(&format!(
                "SELECT {PULL_COLUMNS} FROM pull_requests WHERE id = $1 FOR NO KEY UPDATE"
            ))
            .bind(pull.id)
            .fetch_one(&mut *tx)
            .await?;
            if locked.draft != draft {
                sqlx::query(
                    "UPDATE pull_requests SET draft = $1, updated_at = now() WHERE id = $2",
                )
                .bind(draft)
                .bind(pull.id)
                .execute(&mut *tx)
                .await?;
                let kind = if draft {
                    "pull_request.converted_to_draft"
                } else {
                    "pull_request.ready_for_review"
                };
                if draft {
                    // Converting to a draft cancels any queued or validating
                    // merge intent; an executing intent is settled by
                    // `execute_intent`, which now refuses a draft (ADR 0009).
                    sqlx::query(
                        "UPDATE merge_intents SET state = 'cancelled', updated_at = now() \
                         WHERE pull_request_id = $1 AND state IN ('queued', 'validating')",
                    )
                    .bind(pull.id)
                    .execute(&mut *tx)
                    .await?;
                    let cancelled =
                        crate::auto_merge::remove_pending(&mut tx, pull.id, None).await?;
                    event(&mut tx, Some(loaded.org_id), actor_id, kind).await?;
                    if cancelled {
                        crate::auto_merge::audit_cancellation(
                            &mut tx,
                            loaded.org_id,
                            crate::AuditActor::account(actor_id),
                            pull.id,
                            Some("converted to draft"),
                        )
                        .await?;
                    }
                } else {
                    // Now ready for review: request reviews from code owners,
                    // which a draft create skipped (ADR 0009).
                    crate::jobs::enqueue(
                        &mut tx,
                        Some(loaded.org_id),
                        "codeowners.request_reviews",
                        serde_json::json!({ "pull_request_id": pull.id }),
                        &pull.id.to_string(),
                        None,
                    )
                    .await?;
                    event(&mut tx, Some(loaded.org_id), actor_id, kind).await?;
                }
            }

            let pull = fetch_pull(&mut tx, pull.id).await?.unwrap();
            let status = StatusCode::OK;
            let mut detail = detail(&mut tx, loaded.repo.id, pull, tips).await?;
            if let (Some(head), Some(base)) = (detail.head_id.clone(), detail.base_id.clone()) {
                let review = crate::codeowners::review(
                    state,
                    loaded.repo.id,
                    loaded.org_id,
                    org_slug,
                    detail.pull.id,
                    &head,
                    &base,
                )
                .await?;
                detail.required_code_owners = review.required;
                detail.code_owner_review_satisfied = review.satisfied;
                detail.code_owner_errors = review.errors;
            }
            let body = serde_json::to_value(detail).unwrap();
            if !idem.store(&mut tx, loaded.repo.id, status, &body).await? {
                return Err(idempotency::claim_lost());
            }
            tx.commit().await?;
            Ok((status, body))
        },
    )
    .await?;
    Ok(serde_json::from_value(value).unwrap())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewComment {
    body: String,
    #[serde(default)]
    commit_id: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    line: Option<i32>,
    #[serde(default)]
    side: Option<String>,
    #[serde(default)]
    in_reply_to: Option<Uuid>,
}

fn new_comment(body: &[u8]) -> Result<NewComment, ApiError> {
    let input: NewComment = serde_json::from_slice(body).map_err(|_| invalid())?;
    let anchored = input.commit_id.is_some();
    if input.body.trim().is_empty()
        || input.body.chars().count() > 65536
        || has_nul(&input.body)
        // An anchor names all three of commit, path and line, or none of them.
        || anchored != input.path.is_some()
        || anchored != input.line.is_some()
        || (anchored && input.in_reply_to.is_some())
        || input.commit_id.as_deref().is_some_and(|c| !valid_commit_id(c))
        || input.path.as_deref().is_some_and(|p| !git_browse::valid_path(p))
        || input.line.is_some_and(|l| l < 1)
        // A side names which half of the diff the line is on, only for anchors.
        || input
            .side
            .as_deref()
            .is_some_and(|s| !matches!(s, "old" | "new"))
        || (input.side.is_some() && !anchored)
    {
        return Err(invalid());
    }
    Ok(input)
}

async fn create_comment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number)): Path<(String, String, i32)>,
    body: Bytes,
) -> Result<(StatusCode, Json<CommentJson>), ApiError> {
    new_comment(&body)?;
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let key = idempotency::extract_key(&headers).transpose()?;
    let (status, value) = create_pull_comment(
        &state, actor.id, auth_age, &org_slug, &repo_name, number, &body, key,
    )
    .await?;
    Ok((status, Json(serde_json::from_value(value).unwrap())))
}

/// Comments on a pull request as `actor_id`. An anchored comment must name
/// the current head; a reply must name a root comment on the same pull request.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_pull_comment(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
    body: &[u8],
    key: Option<&str>,
) -> Result<(StatusCode, serde_json::Value), ApiError> {
    let input = new_comment(body)?;
    let path_str = format!(
        "/api/v1/organizations/{org_slug}/repositories/{repo_name}/pulls/{number}/comments"
    );

    repository_api::run_idempotent(
        state,
        actor_id,
        "POST",
        &path_str,
        body,
        key,
        repository_api::LegacyRepositoryReceipt::PullComment,
        |idem| async move {
            let loaded =
                repository_api::load_current(state, actor_id, auth_age, org_slug, repo_name)
                    .await?;
            let pull = load_pull(state, &loaded, number, Action::PullRequestComment).await?;
            if loaded.repo.status != RepositoryStatus::Active {
                return Err(not_active());
            }
            if let Some(commit) = input.commit_id.clone() {
                if branch_tip(state, loaded.org_id, pull.source_repository_id, &pull.source_branch)
                    .await?
                    .as_ref()
                    != Some(&commit)
                {
                    return Err(head_moved());
                }
                // An anchored comment must point at a real line of a real
                // blob at that commit. `browse::blob` reads through the
                // blocking Git pool with the configured timeout and reports a
                // missing path, a directory or a submodule as `None`.
                let path = input.path.clone().unwrap();
                let line = input.line.unwrap();
                let commit_for_git = commit.clone();
                let blob = browse::git_read(state, loaded.org_id, loaded.repo.id, move |fs_path, timeout| {
                    git_browse::blob(
                        fs_path,
                        &commit_for_git,
                        &path,
                        git_browse::MAX_BLOB_BYTES,
                        timeout,
                    )
                })
                .await?
                .ok_or_else(path_not_found)?;
                if blob.binary {
                    return Err(not_text());
                }
                // A truncated blob undercounts its lines; only a complete one
                // can prove the line is past the end.
                if !blob.truncated && line as usize > line_count(&blob.content) {
                    return Err(line_out_of_range());
                }
            }

            let mut tx = state.pool.begin().await?;
            if !repositories::lock_active(&mut tx, loaded.repo.id, false).await? {
                return Err(not_active());
            }
            if let Some(parent) = input.in_reply_to {
                let parent_in_reply_to: Option<Option<Uuid>> = sqlx::query_scalar(
                    "SELECT in_reply_to FROM pull_request_comments \
                     WHERE id = $1 AND pull_request_id = $2",
                )
                .bind(parent)
                .bind(pull.id)
                .fetch_optional(&mut *tx)
                .await?;
                match parent_in_reply_to {
                    // The parent must be a comment on this pull request.
                    None => return Err(invalid()),
                    // Replies attach to the thread root, never another reply,
                    // so the display groups one root with its direct replies
                    // and a reply's resolution is its root's.
                    Some(Some(_)) => {
                        return Err(ApiError(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "replies attach to the thread root",
                        ))
                    }
                    Some(None) => {}
                }
            }
            let seq: i32 = sqlx::query_scalar(
                "INSERT INTO pull_request_comment_counters (pull_request_id, last) VALUES ($1, 1) \
                 ON CONFLICT (pull_request_id) DO UPDATE \
                 SET last = pull_request_comment_counters.last + 1 RETURNING last",
            )
            .bind(pull.id)
            .fetch_one(&mut *tx)
            .await?;
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO pull_request_comments \
                 (id, pull_request_id, author_id, body, seq, commit_id, path, line, side, in_reply_to) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(id)
            .bind(pull.id)
            .bind(actor_id)
            .bind(&input.body)
            .bind(seq)
            .bind(&input.commit_id)
            .bind(&input.path)
            .bind(input.line)
            .bind(&input.side)
            .bind(input.in_reply_to)
            .execute(&mut *tx)
            .await?;
            // An anchored comment names the current head (checked above, before
            // the transaction). Pin that commit while the comment exists, in this
            // same transaction: a force push that makes it unreachable must not
            // cost the comment its line (U11).
            if let Some(commit) = input.commit_id.as_deref() {
                crate::pins::pin_review_comment(&mut tx, pull.source_repository_id, id, commit)
                    .await?;
            }
            sqlx::query("UPDATE pull_requests SET updated_at = now() WHERE id = $1")
                .bind(pull.id)
                .execute(&mut *tx)
                .await?;
            event(
                &mut tx,
                Some(loaded.org_id),
                actor_id,
                "pull_request.commented",
            )
            .await?;

            let comment = fetch_comment_row(&mut tx, pull.id, id)
                .await?
                .expect("just inserted");
            let comment = comment_json(comment, input.commit_id.as_deref());
            let status = StatusCode::CREATED;
            let body = serde_json::to_value(&comment).unwrap();
            if !idem.store(&mut tx, loaded.repo.id, status, &body).await? {
                return Err(idempotency::claim_lost());
            }
            tx.commit().await?;
            Ok((status, body))
        },
    )
    .await
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct SeqQuery {
    #[serde(default)]
    pub(crate) limit: Option<i64>,
    #[serde(default)]
    pub(crate) after: Option<i64>,
}

#[derive(Serialize)]
pub(crate) struct Page<T> {
    pub(crate) items: Vec<T>,
    pub(crate) next: Option<i64>,
}

/// Checks a sequence-cursor query and loads the pull request it pages.
async fn seq_page_start(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
    query: &SeqQuery,
) -> Result<(PullJson, Uuid, Uuid, i64), ApiError> {
    let limit = query.limit.unwrap_or(30);
    if !(1..=100).contains(&limit) || query.after.is_some_and(|a| a < 1) {
        return Err(invalid());
    }
    let loaded = repository_api::load_repo(state, actor_id, auth_age, org_slug, repo_name).await?;
    require_readable_repo(&loaded)?;
    let pull = load_pull(state, &loaded, number, Action::PullRequestRead).await?;
    Ok((pull, loaded.repo.id, loaded.org_id, limit))
}

fn page<T>(mut rows: Vec<T>, limit: i64, seq: impl Fn(&T) -> i64) -> Page<T> {
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next = if has_more { rows.last().map(seq) } else { None };
    Page { items: rows, next }
}

async fn list_comments(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number)): Path<(String, String, i32)>,
    Query(query): Query<SeqQuery>,
) -> Result<Json<Page<CommentJson>>, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    list_pull_comments(
        &state, actor.id, auth_age, &org_slug, &repo_name, number, query,
    )
    .await
    .map(Json)
}

/// Oldest first, threads flattened; a reply names its parent. Each comment is
/// enriched with its side, its thread's resolution, whether it is outdated
/// (anchored to a commit older than the current head), and its suggestion text.
pub(crate) async fn list_pull_comments(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
    query: SeqQuery,
) -> Result<Page<CommentJson>, ApiError> {
    let (pull, _repo_id, organization, limit) = seq_page_start(
        state, actor_id, auth_age, org_slug, repo_name, number, &query,
    )
    .await?;
    // The head branch lives in the pull's source repository (the fork for a
    // cross-repository pull), so comment staleness is judged against its tip.
    let head = branch_tip(
        state,
        organization,
        pull.source_repository_id,
        &pull.source_branch,
    )
    .await?;
    let head = head.as_deref();
    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query_as::<_, CommentRow>(&format!(
        "SELECT {COMMENT_ROW_COLUMNS} FROM pull_request_comments c \
         LEFT JOIN pull_request_comments parent ON parent.id = c.in_reply_to \
         WHERE c.pull_request_id = $1 AND ($2::bigint IS NULL OR c.seq > $2) \
         ORDER BY c.seq LIMIT $3"
    ))
    .bind(pull.id)
    .bind(query.after)
    .bind(limit + 1)
    .fetch_all(&mut *conn)
    .await?;
    let rows = rows
        .into_iter()
        .map(|row| comment_json(row, head))
        .collect::<Vec<_>>();
    Ok(page(rows, limit, |c| c.seq.into()))
}

/// The `seq` of each named comment that belongs to this pull request, so a reply
/// can link to the page its root falls on. Ids from another pull request are
/// absent rather than an error.
pub(crate) async fn comment_seqs(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
    ids: &[Uuid],
) -> Result<HashMap<Uuid, i64>, ApiError> {
    let mut seqs = HashMap::new();
    if ids.is_empty() {
        return Ok(seqs);
    }
    let (pull, _repo_id, _organization, _limit) = seq_page_start(
        state,
        actor_id,
        auth_age,
        org_slug,
        repo_name,
        number,
        &SeqQuery::default(),
    )
    .await?;
    let mut conn = state.pool.acquire().await?;
    let rows: Vec<(Uuid, i32)> = sqlx::query_as(
        "SELECT id, seq FROM pull_request_comments WHERE pull_request_id = $1 AND id = ANY($2)",
    )
    .bind(pull.id)
    .bind(ids)
    .fetch_all(&mut *conn)
    .await?;
    for (id, seq) in rows {
        seqs.insert(id, seq.into());
    }
    Ok(seqs)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewReview {
    verdict: String,
    commit_id: String,
    candidate_id: Option<Uuid>,
    #[serde(default)]
    body: String,
}

fn new_review(body: &[u8]) -> Result<NewReview, ApiError> {
    let input: NewReview = serde_json::from_slice(body).map_err(|_| invalid())?;
    let valid_verdict = match input.verdict.as_str() {
        "approved" | "changes_requested" => true,
        "commented" => !input.body.trim().is_empty(),
        _ => false,
    };
    if !valid_verdict
        || !valid_commit_id(&input.commit_id)
        || input.body.chars().count() > 65536
        || has_nul(&input.body)
    {
        return Err(invalid());
    }
    Ok(input)
}

async fn create_review(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number)): Path<(String, String, i32)>,
    body: Bytes,
) -> Result<(StatusCode, Json<ReviewJson>), ApiError> {
    new_review(&body)?;
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let key = idempotency::extract_key(&headers).transpose()?;
    let (status, value) = create_pull_review(
        &state, actor.id, auth_age, &org_slug, &repo_name, number, &body, key,
    )
    .await?;
    Ok((status, Json(serde_json::from_value(value).unwrap())))
}

/// Reviews a pull request as `actor_id` at the commit the reviewer saw,
/// which must still be the head. Approving and requesting changes need
/// `pull_request.approve` (never on one's own pull request); a comment-only
/// review needs `pull_request.comment`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_pull_review(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
    body: &[u8],
    key: Option<&str>,
) -> Result<(StatusCode, serde_json::Value), ApiError> {
    let input = new_review(body)?;
    let path_str =
        format!("/api/v1/organizations/{org_slug}/repositories/{repo_name}/pulls/{number}/reviews");

    repository_api::run_idempotent(
        state,
        actor_id,
        "POST",
        &path_str,
        body,
        key,
        repository_api::LegacyRepositoryReceipt::PullReview,
        |idem| async move {
            let loaded =
                repository_api::load_current(state, actor_id, auth_age, org_slug, repo_name)
                    .await?;
            let action = if input.verdict == "commented" {
                Action::PullRequestComment
            } else {
                Action::PullRequestApprove
            };
            let pull = load_pull(state, &loaded, number, action).await?;
            if loaded.repo.status != RepositoryStatus::Active {
                return Err(not_active());
            }
            if pull.state != "open" {
                return Err(not_open());
            }
            let reviewed_repository = if let Some(candidate_id) = input.candidate_id {
                let (head, target) =
                    crate::merge_candidates::tips(state, loaded.org_id, loaded.repo.id, &pull)
                        .await?;
                let (Some(head), Some(target)) = (head, target) else {
                    return Err(crate::merge_candidates::moved());
                };
                let mut conn = state.pool.acquire().await?;
                let candidates =
                    crate::merge_candidates::for_tips(&mut conn, pull.id, &head, &target).await?;
                if !candidates.iter().any(|candidate| {
                    candidate.id == candidate_id && candidate.candidate_oid == input.commit_id
                }) {
                    return Err(crate::merge_candidates::moved());
                }
                loaded.repo.id
            } else {
                // A racing push leaves the review bound to the commit that was seen.
                if branch_tip(
                    state,
                    loaded.org_id,
                    pull.source_repository_id,
                    &pull.source_branch,
                )
                .await?
                .as_ref()
                    != Some(&input.commit_id)
                {
                    return Err(head_moved());
                }
                pull.source_repository_id
            };

            let mut tx = state.pool.begin().await?;
            crate::locks::audit_actor(&mut tx, crate::AuditActor::account(actor_id)).await?;
            if !repositories::lock_active(&mut tx, loaded.repo.id, false).await? {
                return Err(not_active());
            }
            if input.verdict != "commented" {
                crate::merge::lock_publication(&mut tx, loaded.repo.id).await?;
            }
            // The early `pull.state != "open"` check above races a concurrent
            // close; re-check under the row lock the close/reopen path takes.
            require_open(&mut tx, pull.id).await?;
            let id = Uuid::new_v4();
            let review: ReviewJson = sqlx::query_as(&format!(
                "INSERT INTO pull_request_reviews \
                 (id, pull_request_id, reviewer_id, verdict, commit_id, body, candidate_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {REVIEW_COLUMNS}"
            ))
            .bind(id)
            .bind(pull.id)
            .bind(actor_id)
            .bind(&input.verdict)
            .bind(&input.commit_id)
            .bind(&input.body)
            .bind(input.candidate_id)
            .fetch_one(&mut *tx)
            .await?;
            // Keep the exact revision visible even after its candidate or head is replaced.
            crate::pins::pin_review_commit(&mut tx, reviewed_repository, &input.commit_id).await?;
            // Any verdict satisfies a pending review request for this reviewer.
            sqlx::query(
                "DELETE FROM pull_request_review_requests \
                 WHERE pull_request_id = $1 AND reviewer_id = $2",
            )
            .bind(pull.id)
            .bind(actor_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query("UPDATE pull_requests SET updated_at = now() WHERE id = $1")
                .bind(pull.id)
                .execute(&mut *tx)
                .await?;
            let kind = match input.verdict.as_str() {
                "approved" => "pull_request.approved",
                "changes_requested" => "pull_request.changes_requested",
                _ => "pull_request.reviewed",
            };
            // The review notification is the outbox notification consumer's
            // job (ADR 0006, revised for M4.1); this path enqueues nothing, so
            // the one event produces one notification job. The event names the
            // review it created.
            crate::auto_merge::enqueue_recheck(&mut tx, pull.id, actor_id, 0).await?;
            event_with(
                &mut tx,
                Some(loaded.org_id),
                actor_id,
                kind,
                serde_json::json!({ "review_id": id, "pull_request_id": pull.id }),
            )
            .await?;

            let status = StatusCode::CREATED;
            let body = serde_json::to_value(&review).unwrap();
            if !idem.store(&mut tx, loaded.repo.id, status, &body).await? {
                return Err(idempotency::claim_lost());
            }
            tx.commit().await?;
            // A new review may have just satisfied a pending auto-merge.
            crate::merge_worker::recheck_pull(state, pull.id).await;
            Ok((status, body))
        },
    )
    .await
}

async fn list_reviews(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number)): Path<(String, String, i32)>,
    Query(query): Query<SeqQuery>,
) -> Result<Json<Page<ReviewJson>>, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    list_pull_reviews(
        &state, actor.id, auth_age, &org_slug, &repo_name, number, query,
    )
    .await
    .map(Json)
}

/// Every review in order, stale ones included; `commit_id` says which head
/// each was given on.
pub(crate) async fn list_pull_reviews(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
    query: SeqQuery,
) -> Result<Page<ReviewJson>, ApiError> {
    let (pull, _repo_id, _organization, limit) = seq_page_start(
        state, actor_id, auth_age, org_slug, repo_name, number, &query,
    )
    .await?;
    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query_as::<_, ReviewJson>(&format!(
        "SELECT {REVIEW_COLUMNS} FROM pull_request_reviews WHERE pull_request_id = $1 \
         AND ($2::bigint IS NULL OR seq > $2) ORDER BY seq LIMIT $3"
    ))
    .bind(pull.id)
    .bind(query.after)
    .bind(limit + 1)
    .fetch_all(&mut *conn)
    .await?;
    Ok(page(rows, limit, |r| r.seq))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewReviewRequest {
    reviewer: String,
}

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct ReviewRequestJson {
    reviewer_id: Uuid,
    username: String,
    requested_by: Option<Uuid>,
    created_at: String,
}

const REVIEW_REQUEST_COLUMNS: &str = "rr.reviewer_id, a.username, rr.requested_by, \
 to_char(rr.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at";

/// The current requested reviewers, oldest first.
async fn list_review_requests_query(
    conn: &mut PgConnection,
    pull_id: Uuid,
) -> Result<Vec<ReviewRequestJson>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {REVIEW_REQUEST_COLUMNS} FROM pull_request_review_requests rr \
         JOIN accounts a ON a.id = rr.reviewer_id \
         WHERE rr.pull_request_id = $1 AND a.deleted_at IS NULL ORDER BY rr.created_at"
    ))
    .bind(pull_id)
    .fetch_all(&mut *conn)
    .await
}

/// Whether `facts` allow `action` on the pull request built exactly as
/// `require_pull` builds it. `None` facts mean the account is not resolvable in
/// the organization, so it is not allowed.
fn reviewer_allowed(
    action: Action,
    state: &AppState,
    loaded: &Loaded,
    pull: &PullJson,
    facts: Option<&facts::Facts>,
) -> bool {
    let Some(facts) = facts else {
        return false;
    };
    reviewer_can_approve(action, state, &loaded.repo, pull, facts)
}

/// Whether `facts` allow `action` on the pull request, for the automatic
/// code-owner review path which has a repository row instead of a `Loaded`.
pub(crate) fn reviewer_can_approve(
    action: Action,
    state: &AppState,
    repo: &repositories::RepositoryRow,
    pull: &PullJson,
    facts: &facts::Facts,
) -> bool {
    let authz_repo = repositories::authz_repository(repo);
    let entity = PullRequest {
        id: pull.id,
        repository: repo.id,
        author: pull.author_id,
        target: Ref {
            repository: repo.id,
            name: format!("refs/heads/{}", pull.target_branch),
            protection: None,
            exists: true,
        },
    };
    state
        .authz
        .authorize(&facts.request(action, Resource::PullRequest(&authz_repo, &entity), None))
        .is_allowed()
}

pub(crate) async fn lock_review_accounts(
    conn: &mut PgConnection,
    reviewer: Uuid,
    requester: Uuid,
) -> sqlx::Result<()> {
    sqlx::query("SELECT id FROM accounts WHERE id = ANY($1) ORDER BY id FOR SHARE")
        .bind(&[reviewer, requester][..])
        .execute(conn)
        .await?;
    Ok(())
}

/// Inserts a review request for `reviewer_id` requested by `requested_by`,
/// idempotently (`ON CONFLICT DO NOTHING`). A newly inserted request emits the
/// audit/outbox event, exactly like the JSON endpoint; the review-requested
/// notification is the outbox notification consumer's job (ADR 0006, revised
/// for M4.1), not a second enqueue here. Returns whether a new request was
/// created.
pub(crate) async fn insert_review_request(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: Uuid,
    pull_id: Uuid,
    reviewer_id: Uuid,
    requested_by: Uuid,
) -> Result<bool, sqlx::Error> {
    let request_id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO pull_request_review_requests (pull_request_id, reviewer_id, requested_by, id) \
         SELECT $1, id, $3, $4 FROM accounts WHERE id = $2 AND deleted_at IS NULL \
         ON CONFLICT (pull_request_id, reviewer_id) DO NOTHING",
    )
    .bind(pull_id)
    .bind(reviewer_id)
    .bind(requested_by)
    .bind(request_id)
    .execute(&mut **tx)
    .await?;

    if inserted.rows_affected() > 0 {
        event_with(
            tx,
            Some(org_id),
            requested_by,
            "pull_request.review_requested",
            serde_json::json!({
                "pull_request_id": pull_id,
                "reviewer_id": reviewer_id,
                "request_id": request_id,
            }),
        )
        .await?;
    }
    Ok(inserted.rows_affected() > 0)
}

async fn list_review_requests(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number)): Path<(String, String, i32)>,
) -> Result<Json<Vec<ReviewRequestJson>>, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let loaded =
        repository_api::load_repo(&state, actor.id, auth_age, &org_slug, &repo_name).await?;
    // Read access alone suffices, matching list_reviews.
    require_readable_repo(&loaded)?;
    let pull = load_pull(&state, &loaded, number, Action::PullRequestRead).await?;
    let mut conn = state.pool.acquire().await?;
    Ok(Json(list_review_requests_query(&mut conn, pull.id).await?))
}

/// Permission shared by review requests and thread resolution: the caller
/// must be allowed `PullRequestComment` on the pull, and be either the author
/// or allowed `PullRequestApprove`. A reader who can merely comment is not
/// enough to resolve a thread or to request a reviewer.
pub(crate) fn require_review_permission(
    state: &AppState,
    loaded: &Loaded,
    pull: &PullJson,
) -> Result<(), ApiError> {
    require_pull(state, loaded, pull, Action::PullRequestComment)?;
    let is_author = loaded.actor_id == pull.author_id;
    // Approve is a routine action, so the auth age does not change the decision.
    let can_approve = reviewer_allowed(
        Action::PullRequestApprove,
        state,
        loaded,
        pull,
        Some(&loaded.facts),
    );
    if !is_author && !can_approve {
        return Err(ApiError(StatusCode::FORBIDDEN, "not permitted"));
    }
    Ok(())
}

/// Whether the viewer may request or remove reviewers (the author or someone
/// who may approve), used by the page to decide whether to offer the controls.
pub(crate) async fn may_request_review(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
) -> bool {
    let Ok(loaded) =
        repository_api::load_repo(state, actor_id, auth_age, org_slug, repo_name).await
    else {
        return false;
    };
    let Ok(mut conn) = state.pool.acquire().await else {
        return false;
    };
    let Ok(Some(pull)) = find_pull(&mut conn, loaded.repo.id, number).await else {
        return false;
    };
    drop(conn);
    require_review_permission(state, &loaded, &pull).is_ok()
}

pub(crate) async fn add_review_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number)): Path<(String, String, i32)>,
    body: Bytes,
) -> Result<Json<Vec<ReviewRequestJson>>, ApiError> {
    let input: NewReviewRequest = serde_json::from_slice(&body).map_err(|_| invalid())?;
    if has_nul(&input.reviewer) {
        return Err(invalid());
    }
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;

    let loaded =
        repository_api::load_current(&state, actor.id, auth_age, &org_slug, &repo_name).await?;
    let pull = load_pull(&state, &loaded, number, Action::PullRequestComment).await?;
    require_review_permission(&state, &loaded, &pull)?;
    if loaded.repo.status != RepositoryStatus::Active {
        return Err(not_active());
    }
    if pull.state != "open" {
        return Err(not_open());
    }
    if pull.draft {
        return Err(not_ready());
    }

    // Resolve the reviewer by username.
    let mut conn = state.pool.acquire().await?;
    let reviewer_id: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM accounts WHERE username = $1")
            .bind(&input.reviewer)
            .fetch_optional(&mut *conn)
            .await?;
    let Some(reviewer_id) = reviewer_id else {
        return Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "reviewer not found",
        ));
    };
    if reviewer_id == pull.author_id {
        return Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "the author cannot review their own pull request",
        ));
    }
    drop(conn);

    let mut conn = state.pool.acquire().await?;
    let reviewer_facts = facts::load(&mut conn, reviewer_id, loaded.org_id).await?;
    drop(conn);
    if !reviewer_allowed(
        Action::PullRequestApprove,
        &state,
        &loaded,
        &pull,
        reviewer_facts.as_ref(),
    ) {
        return Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "reviewer cannot approve this pull request",
        ));
    }

    let mut tx = state.pool.begin().await?;
    lock_review_accounts(&mut tx, reviewer_id, actor.id).await?;
    if !repositories::lock_active(&mut tx, loaded.repo.id, false).await? {
        return Err(not_active());
    }
    require_ready(&mut tx, pull.id).await?;

    insert_review_request(&mut tx, loaded.org_id, pull.id, reviewer_id, actor.id).await?;

    let list = list_review_requests_query(&mut tx, pull.id).await?;
    tx.commit().await?;
    Ok(Json(list))
}

pub(crate) async fn remove_review_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number, username)): Path<(String, String, i32, String)>,
) -> Result<StatusCode, ApiError> {
    if !crate::valid_path_param(&username) {
        return Err(invalid());
    }
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;

    let loaded =
        repository_api::load_current(&state, actor.id, auth_age, &org_slug, &repo_name).await?;
    let pull = load_pull(&state, &loaded, number, Action::PullRequestComment).await?;
    require_review_permission(&state, &loaded, &pull)?;

    let mut tx = state.pool.begin().await?;
    crate::locks::audit_actor(&mut tx, crate::AuditActor::account(actor.id)).await?;
    let reviewer_id: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM accounts WHERE username = $1")
            .bind(&username)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(reviewer_id) = reviewer_id else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found"));
    };

    let deleted = sqlx::query(
        "DELETE FROM pull_request_review_requests WHERE pull_request_id = $1 AND reviewer_id = $2",
    )
    .bind(pull.id)
    .bind(reviewer_id)
    .execute(&mut *tx)
    .await?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found"));
    }

    event_with(
        &mut tx,
        Some(loaded.org_id),
        actor.id,
        "pull_request.review_request_removed",
        serde_json::json!({ "pull_request_id": pull.id, "reviewer_id": reviewer_id }),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolvePatch {
    resolved: bool,
}

async fn resolve_comment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number, comment_id)): Path<(String, String, i32, Uuid)>,
    body: Bytes,
) -> Result<Json<CommentJson>, ApiError> {
    let input: ResolvePatch = serde_json::from_slice(&body).map_err(|_| invalid())?;
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    set_thread_resolved(
        &state,
        actor.id,
        auth_age,
        &org_slug,
        &repo_name,
        number,
        comment_id,
        input.resolved,
    )
    .await
    .map(Json)
}

/// Resolves or unresolves the thread `comment_id` belongs to, returning the
/// target comment enriched like a list entry. Resolution lives on the thread
/// root; a reply's parent carries it. The caller must be the pull request
/// author or able to approve.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn set_thread_resolved(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
    comment_id: Uuid,
    resolved: bool,
) -> Result<CommentJson, ApiError> {
    let loaded =
        repository_api::load_current(state, actor_id, auth_age, org_slug, repo_name).await?;
    require_readable_repo(&loaded)?;
    let pull = load_pull(state, &loaded, number, Action::PullRequestComment).await?;
    // Resolving a thread is a review action: the author or an approver, not a
    // member who can merely read and comment.
    require_review_permission(state, &loaded, &pull)?;
    if loaded.repo.status != RepositoryStatus::Active {
        return Err(not_active());
    }
    if pull.state != "open" {
        return Err(not_open());
    }
    let head = branch_tip(
        state,
        loaded.org_id,
        pull.source_repository_id,
        &pull.source_branch,
    )
    .await?;
    let head = head.as_deref();

    let mut tx = state.pool.begin().await?;
    if !repositories::lock_active(&mut tx, loaded.repo.id, false).await? {
        return Err(not_active());
    }
    // The early `pull.state != "open"` check above races a concurrent close;
    // re-check under the row lock the close/reopen path takes.
    require_open(&mut tx, pull.id).await?;
    // The comment must be on this pull request; the thread root is its
    // topmost ancestor (walking `in_reply_to` up).
    let root_id: Option<Uuid> = sqlx::query_scalar(
        "WITH RECURSIVE thread AS ( \
           SELECT id, in_reply_to FROM pull_request_comments \
           WHERE id = $1 AND pull_request_id = $2 \
           UNION ALL \
           SELECT c.id, c.in_reply_to FROM pull_request_comments c \
           JOIN thread t ON c.id = t.in_reply_to \
         ) \
         SELECT id FROM thread WHERE in_reply_to IS NULL",
    )
    .bind(comment_id)
    .bind(pull.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(root_id) = root_id else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found"));
    };
    if resolved {
        // The first resolution wins; resolving again keeps the original actor.
        sqlx::query(
            "UPDATE pull_request_comments \
             SET resolved_at = COALESCE(resolved_at, now()), resolved_by = COALESCE(resolved_by, $1) \
             WHERE id = $2 AND in_reply_to IS NULL",
        )
        .bind(actor_id)
        .bind(root_id)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query(
            "UPDATE pull_request_comments SET resolved_at = NULL, resolved_by = NULL \
             WHERE id = $1 AND in_reply_to IS NULL",
        )
        .bind(root_id)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("UPDATE pull_requests SET updated_at = now() WHERE id = $1")
        .bind(pull.id)
        .execute(&mut *tx)
        .await?;
    event(
        &mut tx,
        Some(loaded.org_id),
        actor_id,
        if resolved {
            "pull_request.comment_resolved"
        } else {
            "pull_request.comment_unresolved"
        },
    )
    .await?;

    let row = fetch_comment_row(&mut tx, pull.id, comment_id)
        .await?
        .expect("the target comment exists");
    tx.commit().await?;
    Ok(comment_json(row, head))
}

/// Whether `actor_id` may apply a suggestion: anyone allowed `ref.push` on the
/// source branch (including branch protection, exactly as a push would be
/// judged). The pull request author has no special path — an author who cannot
/// push to the head branch (read-only access, or a protected branch) may not
/// apply.
/// The shared authorization check for applying a suggestion: `ref.push` on the
/// source branch with its matching protection. A denial maps to 403 when the
/// viewer can still read the repository and to 404 otherwise.
fn apply_permission_decision(
    state: &AppState,
    facts: &facts::Facts,
    repo: &repositories::RepositoryRow,
    pull: &PullJson,
    rules: &[protection::ProtectionRule],
    auth_age: u64,
) -> Result<(), ApiError> {
    let ref_name = format!("refs/heads/{}", pull.source_branch);
    let reference = Ref {
        repository: repo.id,
        name: ref_name.clone(),
        protection: protection::matching(rules, &ref_name),
        exists: true,
    };
    let authz_repo = repositories::authz_repository(repo);
    let decision = state.authz.authorize(&facts.request(
        Action::RefPush,
        Resource::Ref(&authz_repo, &reference),
        Some(Duration::from_secs(auth_age)),
    ));
    if decision.is_allowed() {
        return Ok(());
    }
    let read_ok = state
        .authz
        .authorize(&facts.request(
            Action::RepositoryRead,
            Resource::Repository(&authz_repo),
            Some(Duration::from_secs(auth_age)),
        ))
        .is_allowed();
    if read_ok {
        Err(ApiError(StatusCode::FORBIDDEN, "not permitted"))
    } else {
        Err(not_found())
    }
}

pub(crate) async fn require_apply_permission(
    state: &AppState,
    loaded: &Loaded,
    pull: &PullJson,
) -> Result<(), ApiError> {
    let mut conn = state.pool.acquire().await?;
    let rules = protection::load_rules(&mut conn, loaded.repo.id).await?;
    drop(conn);
    apply_permission_decision(
        state,
        &loaded.facts,
        &loaded.repo,
        pull,
        &rules,
        loaded.auth_age,
    )
}

/// Re-checks apply permission under the repository lock, reloading facts and
/// rules so a protection rule added or a grant revoked between the early check
/// and the ref update is not missed.
pub(crate) async fn require_apply_permission_locked(
    state: &AppState,
    loaded: &Loaded,
    pull: &PullJson,
) -> Result<(), ApiError> {
    let mut conn = state.pool.acquire().await?;
    let rules = protection::load_rules(&mut conn, loaded.repo.id).await?;
    let facts = facts::load(&mut conn, loaded.actor_id, loaded.org_id)
        .await?
        .ok_or_else(not_found)?;
    drop(conn);
    apply_permission_decision(state, &facts, &loaded.repo, pull, &rules, loaded.auth_age)
}

/// What the pull request page may render for the current viewer, mirroring the
/// permission each matching handler checks, so a control is never shown for an
/// action the server would refuse with 403.
pub(crate) struct ViewerAbilities {
    pub(crate) may_comment: bool,
    pub(crate) may_resolve: bool,
    pub(crate) may_apply: bool,
}

/// Loads the viewer's abilities for the browser pull page. Commenting maps to
/// [`Action::PullRequestComment`], resolving to [`require_review_permission`]
/// and applying to [`require_apply_permission`].
pub(crate) async fn viewer_abilities(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
) -> Result<ViewerAbilities, ApiError> {
    let loaded = repository_api::load_repo(state, actor_id, auth_age, org_slug, repo_name).await?;
    require_readable_repo(&loaded)?;
    let mut conn = state.pool.acquire().await?;
    let pull = find_pull(&mut conn, loaded.repo.id, number)
        .await?
        .ok_or_else(not_found)?;
    drop(conn);
    let may_comment = require_pull(state, &loaded, &pull, Action::PullRequestComment).is_ok();
    let open = pull.state == "open";
    let may_resolve = open && require_review_permission(state, &loaded, &pull).is_ok();
    // A suggestion commits to the head branch, which lives in the fork for a
    // cross-repository pull; applying it is refused (see `apply_pull_suggestion`),
    // so the control must not be offered.
    let may_apply = open
        && pull.source_repository_id == loaded.repo.id
        && require_apply_permission(state, &loaded, &pull)
            .await
            .is_ok();
    Ok(ViewerAbilities {
        may_comment,
        may_resolve,
        may_apply,
    })
}

fn suggestion_not_applyable(message: &'static str) -> ApiError {
    ApiError(StatusCode::UNPROCESSABLE_ENTITY, message)
}

/// Maps the git errors of building a suggestion commit to API errors; the ref
/// compare-and-swap's `RefMoved` is handled separately as [`head_moved`].
fn suggestion_storage_error(error: githearth_git::StorageError) -> ApiError {
    match error {
        githearth_git::StorageError::Invalid(_) => {
            suggestion_not_applyable("the suggestion no longer applies to the file")
        }
        githearth_git::StorageError::TooLarge { .. } => {
            ApiError(StatusCode::PAYLOAD_TOO_LARGE, "suggestion is too large")
        }
        githearth_git::StorageError::Timeout => {
            ApiError(StatusCode::SERVICE_UNAVAILABLE, "git operation timed out")
        }
        _ => ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage operation failed",
        ),
    }
}

async fn apply_suggestion(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number, comment_id)): Path<(String, String, i32, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let value = apply_pull_suggestion(
        &state, actor.id, auth_age, &org_slug, &repo_name, number, comment_id,
    )
    .await?;
    Ok(Json(value))
}

/// Applies the ```suggestion block of `comment_id` as a commit on the pull
/// request's head branch, through the journaled compare-and-swap ref update.
/// Fails cleanly (409) if the head moved. Returns the new commit id.
pub(crate) async fn apply_pull_suggestion(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
    comment_id: Uuid,
) -> Result<serde_json::Value, ApiError> {
    let loaded =
        repository_api::load_current(state, actor_id, auth_age, org_slug, repo_name).await?;
    require_readable_repo(&loaded)?;
    if loaded.repo.status != RepositoryStatus::Active {
        return Err(not_active());
    }
    let mut conn = state.pool.acquire().await?;
    let pull = find_pull(&mut conn, loaded.repo.id, number)
        .await?
        .ok_or_else(not_found)?;
    drop(conn);
    if pull.state != "open" {
        return Err(not_open());
    }
    // A viewer who cannot read the pull request must not learn anything about
    // the comment: authorize read access before touching it, so a member with
    // no access to a private repository gets the same 404 whether or not the
    // comment exists.
    require_pull(state, &loaded, &pull, Action::PullRequestRead)?;

    // A suggestion commits to the pull's head branch. For a cross-repository
    // pull that branch lives in the fork, but this path's authorization and ref
    // write are scoped to the target repository, so applying it here could
    // rewrite a same-named target branch. Refuse rather than write to the wrong
    // repository (M3 fork contributions).
    if pull.source_repository_id != loaded.repo.id {
        return Err(suggestion_not_applyable(
            "suggestions on a cross-repository pull request are not supported",
        ));
    }

    let mut conn = state.pool.acquire().await?;
    let comment = fetch_comment_row(&mut conn, pull.id, comment_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not found"))?;
    drop(conn);
    let (Some(commit_id), Some(path), Some(line)) =
        (&comment.commit_id, &comment.path, comment.line)
    else {
        return Err(suggestion_not_applyable(
            "comment is not anchored to a line",
        ));
    };
    // Only a new-side comment can carry an applied suggestion.
    if comment.side.as_deref().is_some_and(|side| side == "old") {
        return Err(suggestion_not_applyable(
            "a suggestion cannot apply to the base side",
        ));
    }
    let Some(replacement) = suggestion::suggestion_replacement(&comment.body) else {
        return Err(suggestion_not_applyable("comment has no suggestion"));
    };

    require_apply_permission(state, &loaded, &pull).await?;

    // Serialize with every other ref writer on this repository, held for the
    // whole mutation.
    let guard = state
        .storage
        .lock_repository(loaded.repo.id)
        .await
        .map_err(|_| storage_error())?;
    // Re-check under the lock: a protection rule added or a grant revoked
    // between the early check and now must not let a stale permission through.
    require_apply_permission_locked(state, &loaded, &pull).await?;
    crate::pushes::replay_with_deferred_auto_merge(state, loaded.repo.id)
        .await
        .map_err(|error| {
            tracing::warn!(repository_id = %loaded.repo.id, %error, "pre-suggestion journal replay failed");
            storage_error()
        })?;
    let repo_path = state.storage.repository_path(loaded.repo.id);
    let timeout = Duration::from_secs(state.config.git_timeout_seconds);

    // The expected old oid is the current head; the compare-and-swap refuses
    // the update if it moves between this read and the ref update.
    let head = branch_tip(state, loaded.org_id, loaded.repo.id, &pull.source_branch)
        .await?
        .ok_or_else(branch_missing)?;
    // A suggestion applies to the exact commit it commented; once the head has
    // moved the comment is outdated and must not rewrite the current line.
    if commit_id.as_str() != head.as_str() {
        return Err(head_moved());
    }

    let (actor_username, comment_author_username) = {
        let mut conn = state.pool.acquire().await?;
        let actor_username: String =
            sqlx::query_scalar("SELECT COALESCE(username, id::text) FROM accounts WHERE id = $1")
                .bind(actor_id)
                .fetch_one(&mut *conn)
                .await?;
        let comment_author_username: String =
            sqlx::query_scalar("SELECT COALESCE(username, id::text) FROM accounts WHERE id = $1")
                .bind(comment.author_id)
                .fetch_one(&mut *conn)
                .await?;
        (actor_username, comment_author_username)
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let identity = Identity {
        name: actor_username.clone(),
        email: format!("{actor_username}@users.noreply.githearth.invalid"),
        time: now,
        offset: "+0000".into(),
    };
    let message = format!("Apply suggestion from @{comment_author_username}\n");

    let operation = Uuid::new_v4();
    let build = {
        let repo = repo_path.clone();
        let head = head.clone();
        let path = path.clone();
        let replacement = replacement.into_bytes();
        let message = message.into_bytes();
        let identity = identity.clone();
        tokio::task::spawn_blocking(move || {
            suggestion::apply_suggestion(
                &repo,
                &head,
                &path,
                line as usize,
                &replacement,
                &message,
                &identity,
                &identity,
                timeout,
            )
        })
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage operation failed",
            )
        })?
    };
    let new_oid = build.map_err(suggestion_storage_error)?;

    let guard = std::sync::Arc::new(guard);
    let update = {
        let reference = format!("refs/heads/{}", pull.source_branch);
        let new_oid = new_oid.clone();
        let head = head.clone();
        let state = state.clone();
        let repository = loaded.repo.id;
        let write_guards = std::sync::Arc::new((guard.clone(), state.maintenance.track_write()));
        tokio::task::spawn_blocking(move || {
            crate::journal_auth::update_ref_expected(
                &state,
                repository,
                &reference,
                &new_oid,
                &head,
                operation,
                actor_id,
                Origin::Suggestion,
                timeout,
                write_guards,
            )
        })
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage operation failed",
            )
        })?
    };
    let replay = match update {
        Ok(replay) => replay,
        Err(crate::pushes::ReplayError::Storage(githearth_git::StorageError::RefMoved(_))) => {
            return Err(head_moved());
        }
        Err(crate::pushes::ReplayError::Storage(error)) => {
            return Err(suggestion_storage_error(error));
        }
        Err(crate::pushes::ReplayError::Quota(_)) => {
            return Err(ApiError(
                StatusCode::PAYLOAD_TOO_LARGE,
                "suggestion exceeds storage quota",
            ));
        }
        Err(error) => {
            tracing::warn!(error = %error, "cannot checkpoint suggestion");
            return Err(ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "cannot checkpoint suggestion",
            ));
        }
    };

    // Record the push + audit event from the journal; the reconciler retries.
    if replay == crate::journal_auth::ReplayDisposition::Inline
        && let Err(error) = crate::pushes::replay(state, loaded.repo.id).await
    {
        tracing::warn!(
            repository_id = %loaded.repo.id,
            error = %error,
            "post-suggestion journal replay failed; reconciler will retry"
        );
    }

    Ok(serde_json::json!({ "commit_id": new_oid }))
}

/// Records an applied suggestion whose ref move was journaled with
/// `Origin::Suggestion`. Idempotent by `(repository_id, journal_sequence)`.
pub(crate) async fn apply_suggestion_record(
    conn: &mut PgConnection,
    repository: Uuid,
    prepared: &Record,
) -> Result<(), crate::pushes::ReplayError> {
    use crate::pushes::ReplayError;
    let [update] = prepared.updates.as_slice() else {
        return Err(ReplayError::Invalid(
            "suggestion record must contain exactly one ref update",
        ));
    };
    let actor = prepared
        .actor
        .ok_or(ReplayError::Invalid("suggestion record actor is required"))?;
    if !crate::pushes::valid_oid(&update.old) || !crate::pushes::valid_oid(&update.new) {
        return Err(ReplayError::Invalid("invalid OID in suggestion record"));
    }
    if update.old.len() != update.new.len() {
        return Err(ReplayError::Invalid("old and new OIDs differ in length"));
    }
    if !crate::pushes::valid_ref_name(&update.reference) {
        return Err(ReplayError::Invalid(
            "ref must start with refs/heads/ or refs/tags/",
        ));
    }

    let sequence = prepared.sequence as i64;
    let mut tx = conn.begin().await?;
    let audit_actor = crate::AuditActor::account(actor);
    crate::locks::audit_actor(&mut tx, audit_actor).await?;
    let inserted = sqlx::query(
        "INSERT INTO repository_pushes (repository_id, journal_sequence, operation_id, actor_id) \
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(repository)
    .bind(sequence)
    .bind(prepared.operation)
    .bind(actor)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    if inserted {
        sqlx::query(
            "INSERT INTO ref_updates (repository_id, journal_sequence, ref_name, old_oid, new_oid) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(repository)
        .bind(sequence)
        .bind(&update.reference)
        .bind(&update.old)
        .bind(&update.new)
        .execute(&mut *tx)
        .await?;
        let branch = update.reference.strip_prefix("refs/heads/");
        let locked =
            crate::workflows::source_pushed(&mut tx, repository, branch.as_slice(), None).await?;
        let mut source = crate::auto_merge::apply_source_update(
            &mut tx,
            &locked,
            repository,
            &update.reference,
            &update.old,
            &update.new,
            audit_actor,
        )
        .await?;
        crate::auto_merge::enqueue_source_rechecks(&mut tx, &mut source.retargeted, actor).await?;
        let organization: Uuid =
            sqlx::query_scalar("SELECT organization_id FROM repositories WHERE id = $1")
                .bind(repository)
                .fetch_one(&mut *tx)
                .await?;
        crate::locks::audit_chains(
            &mut tx,
            std::iter::once(organization).chain(source.cancelled.iter().map(|&(_, org)| org)),
        )
        .await?;
        crate::auto_merge::audit_source_cancellations(&mut tx, source.cancelled, audit_actor)
            .await?;
        event_with(
            &mut tx,
            Some(organization),
            actor,
            "pull_request.suggestion_applied",
            serde_json::json!({
                "repository_id": repository,
                "journal_sequence": sequence,
                "operation_id": prepared.operation,
                "ref": update.reference,
                "old": update.old,
                "new": update.new,
            }),
        )
        .await?;
        // A suggestion commit is also a push: emit the same `repository.pushed`
        // audit + outbox pair a normal push emits, so push webhooks fire.
        let audit_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO audit_events (id, organization_id, actor_id, kind) \
             VALUES ($1, $3, $2, 'repository.pushed')",
        )
        .bind(audit_id)
        .bind(actor)
        .bind(organization)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO outbox_events (id, organization_id, kind, payload) \
             VALUES ($1, $3, 'repository.pushed', $2)",
        )
        .bind(audit_id)
        .bind(serde_json::json!({
            "repository_id": repository,
            "journal_sequence": sequence,
            "operation_id": prepared.operation,
            "actor_id": actor,
            "credential_kind": null,
            "credential_id": null,
            "updates": [{
                "ref": update.reference,
                "old": update.old,
                "new": update.new,
            }],
        }))
        .bind(organization)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_names_cannot_name_other_refs_or_expressions() {
        for ok in ["main", "feature/x", "release-1.2", "a_b"] {
            assert!(valid_branch(ok), "{ok}");
        }
        for bad in [
            "",
            "refs/heads/main",
            "-x",
            "a..b",
            "a~1",
            "a^",
            "a@{1}",
            "@",
            "a b",
            "a:b",
            "x.lock",
            "/a",
            "a/",
            "a//b",
            "a/.b",
            ".a",
            "a.",
            "a*",
            "a?",
            "a[",
            "a\\b",
        ] {
            assert!(!valid_branch(bad), "{bad}");
        }
        assert!(!valid_branch(&"a".repeat(256)));
    }

    #[test]
    fn blob_line_counts_match_text_lines() {
        assert_eq!(line_count(b""), 0);
        assert_eq!(line_count(b"feature\n"), 1);
        assert_eq!(line_count(b"a\nb"), 2);
        assert_eq!(line_count(b"a\nb\n"), 2);
        assert_eq!(line_count(b"a\nb\nc\n"), 3);
    }

    #[test]
    fn comment_anchors_are_all_or_nothing() {
        let id = "a".repeat(40);
        let ok = |v: serde_json::Value| new_comment(v.to_string().as_bytes()).is_ok();
        assert!(ok(serde_json::json!({"body": "x"})));
        assert!(ok(
            serde_json::json!({"body": "x", "commit_id": id, "path": "a.rs", "line": 3})
        ));
        assert!(!ok(
            serde_json::json!({"body": "x", "commit_id": id, "path": "a.rs"})
        ));
        assert!(!ok(
            serde_json::json!({"body": "x", "path": "a.rs", "line": 1})
        ));
        assert!(!ok(
            serde_json::json!({"body": "x", "commit_id": id.to_uppercase(), "path": "a", "line": 1})
        ));
        assert!(!ok(
            serde_json::json!({"body": "x", "commit_id": id, "path": "../a", "line": 1})
        ));
        assert!(!ok(
            serde_json::json!({"body": "x", "commit_id": id, "path": "a", "line": 0})
        ));
        assert!(!ok(
            serde_json::json!({"body": " ", "in_reply_to": Uuid::nil()})
        ));
        assert!(!ok(serde_json::json!({
            "body": "x", "commit_id": id, "path": "a", "line": 1, "in_reply_to": Uuid::nil()
        })));
    }

    #[test]
    fn comment_side_is_old_or_new_and_anchored_only() {
        let id = "a".repeat(40);
        let ok = |v: serde_json::Value| new_comment(v.to_string().as_bytes()).is_ok();
        assert!(ok(
            serde_json::json!({"body": "x", "commit_id": id, "path": "a.rs", "line": 3, "side": "new"})
        ));
        assert!(ok(
            serde_json::json!({"body": "x", "commit_id": id, "path": "a.rs", "line": 3, "side": "old"})
        ));
        // A side without an anchor is invalid.
        assert!(!ok(serde_json::json!({"body": "x", "side": "new"})));
        // An unknown side is invalid.
        assert!(!ok(
            serde_json::json!({"body": "x", "commit_id": id, "path": "a.rs", "line": 3, "side": "both"})
        ));
    }

    #[test]
    fn comment_reviews_need_a_body() {
        let id = "b".repeat(64);
        let ok = |v: serde_json::Value| new_review(v.to_string().as_bytes()).is_ok();
        assert!(ok(
            serde_json::json!({"verdict": "approved", "commit_id": id})
        ));
        assert!(ok(
            serde_json::json!({"verdict": "changes_requested", "commit_id": id})
        ));
        assert!(!ok(
            serde_json::json!({"verdict": "commented", "commit_id": id})
        ));
        assert!(ok(
            serde_json::json!({"verdict": "commented", "commit_id": id, "body": "hm"})
        ));
        assert!(!ok(
            serde_json::json!({"verdict": "merged", "commit_id": id})
        ));
        assert!(!ok(
            serde_json::json!({"verdict": "approved", "commit_id": "main"})
        ));
    }

    #[test]
    fn suggestion_storage_errors_map_to_api_statuses() {
        use githearth_git::StorageError;

        let invalid = suggestion_storage_error(StorageError::Invalid("x".into()));
        assert_eq!(invalid.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            invalid.message(),
            "the suggestion no longer applies to the file"
        );

        let too_large = suggestion_storage_error(StorageError::TooLarge { size: 1, limit: 0 });
        assert_eq!(too_large.status_code(), StatusCode::PAYLOAD_TOO_LARGE);

        let timeout = suggestion_storage_error(StorageError::Timeout);
        assert_eq!(timeout.status_code(), StatusCode::SERVICE_UNAVAILABLE);

        let other = suggestion_storage_error(StorageError::Git("boom".into()));
        assert_eq!(other.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn require_open_locks_and_rejects_a_closed_pull_request() {
        use sqlx::{ConnectOptions, postgres::PgPoolOptions};
        use std::str::FromStr;

        let url =
            std::env::var("GITHEARTH_TEST_DATABASE_URL").expect("set GITHEARTH_TEST_DATABASE_URL");
        let options = sqlx::postgres::PgConnectOptions::from_str(&url)
            .unwrap()
            .disable_statement_logging();
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await
            .unwrap();
        crate::MIGRATOR.run(&pool).await.unwrap();

        let account = Uuid::new_v4();
        sqlx::query("INSERT INTO accounts (id,username,password_hash) VALUES ($1,$2,'unused')")
            .bind(account)
            .bind(format!("rq-{}", Uuid::new_v4().simple()))
            .execute(&pool)
            .await
            .unwrap();
        let org = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO organizations (id,slug,name) VALUES ($1,$2,'Fixture Organization')",
        )
        .bind(org)
        .bind(format!("o-{}", Uuid::new_v4().simple()))
        .execute(&pool)
        .await
        .unwrap();
        let repo = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO repositories (id,organization_id,name,created_by,operation_id,status,visibility) \
             VALUES ($1,$2,'r',$3,$4,'active','private')",
        )
        .bind(repo)
        .bind(org)
        .bind(account)
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
        let pull = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO pull_requests (id,repository_id,number,title,body,author_id,source_branch,target_branch,source_repository_id) \
             VALUES ($1,$2,1,'t','',$3,'src','dst',$2)",
        )
        .bind(pull)
        .bind(repo)
        .bind(account)
        .execute(&pool)
        .await
        .unwrap();

        let mut conn = pool.acquire().await.unwrap();
        require_open(&mut conn, pull).await.unwrap();

        sqlx::query("UPDATE pull_requests SET state = 'closed', closed_at = now() WHERE id = $1")
            .bind(pull)
            .execute(&pool)
            .await
            .unwrap();
        let error = require_open(&mut conn, pull).await.unwrap_err();
        assert_eq!(error.status_code(), StatusCode::CONFLICT);
        assert_eq!(error.message(), "pull request is not open");

        // close() waits for every checked-out connection, so return ours first.
        drop(conn);
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn apply_permission_is_rechecked_under_the_lock() {
        use sqlx::{ConnectOptions, postgres::PgPoolOptions};
        use std::str::FromStr;

        let url =
            std::env::var("GITHEARTH_TEST_DATABASE_URL").expect("set GITHEARTH_TEST_DATABASE_URL");
        let options = sqlx::postgres::PgConnectOptions::from_str(&url)
            .unwrap()
            .disable_statement_logging();
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .unwrap();
        crate::MIGRATOR.run(&pool).await.unwrap();

        let account = Uuid::new_v4();
        sqlx::query("INSERT INTO accounts (id,username,password_hash) VALUES ($1,$2,'unused')")
            .bind(account)
            .bind(format!("al-{}", Uuid::new_v4().simple()))
            .execute(&pool)
            .await
            .unwrap();
        let org = Uuid::new_v4();
        let org_slug = format!("o-{}", Uuid::new_v4().simple());
        sqlx::query(
            "INSERT INTO organizations (id,slug,name) VALUES ($1,$2,'Fixture Organization')",
        )
        .bind(org)
        .bind(&org_slug)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO memberships (organization_id,account_id,role) VALUES ($1,$2,'member')",
        )
        .bind(org)
        .bind(account)
        .execute(&pool)
        .await
        .unwrap();
        let grant_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO grants (id,role,subject_kind,subject_id,scope_kind,scope_id,granted_by) \
             VALUES ($1,'write','account',$2,'organization',$3,$2)",
        )
        .bind(grant_id)
        .bind(account)
        .bind(org)
        .execute(&pool)
        .await
        .unwrap();
        let repo = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO repositories (id,organization_id,name,created_by,operation_id,status,visibility) \
             VALUES ($1,$2,'r',$3,$4,'active','private')",
        )
        .bind(repo)
        .bind(org)
        .bind(account)
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
        let pull = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO pull_requests (id,repository_id,number,title,body,author_id,source_branch,target_branch,source_repository_id) \
             VALUES ($1,$2,1,'t','',$3,'src','dst',$2)",
        )
        .bind(pull)
        .bind(repo)
        .bind(account)
        .execute(&pool)
        .await
        .unwrap();

        let storage_root =
            std::env::temp_dir().join(format!("githearth-apply-lock-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&storage_root).unwrap();
        let config = crate::Config {
            database_url: url,
            database_max_connections: 4,
            database_timeout_seconds: 3,
            storage_root: storage_root.clone(),
            ..crate::Config::default()
        };
        let state = crate::AppState::new(pool.clone(), config).await.unwrap();

        let loaded = repository_api::load_repo(&state, account, 0, &org_slug, "r")
            .await
            .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        let pull = find_pull(&mut conn, repo, 1).await.unwrap().unwrap();
        drop(conn);

        // The write grant admits the early check.
        require_apply_permission(&state, &loaded, &pull)
            .await
            .unwrap();

        // Revoke the write grant and leave only read access. The early check's
        // facts are stale, but the under-lock re-check reloads them and refuses.
        sqlx::query(
            "UPDATE grants SET revoked_at = clock_timestamp(), revoked_by = $1 WHERE id = $2",
        )
        .bind(account)
        .bind(grant_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO grants (id,role,subject_kind,subject_id,scope_kind,scope_id,granted_by) \
             VALUES ($1,'read','account',$2,'organization',$3,$2)",
        )
        .bind(Uuid::new_v4())
        .bind(account)
        .bind(org)
        .execute(&pool)
        .await
        .unwrap();

        let error = require_apply_permission_locked(&state, &loaded, &pull)
            .await
            .unwrap_err();
        assert_eq!(error.status_code(), StatusCode::FORBIDDEN);

        std::fs::remove_dir_all(&storage_root).unwrap();
        pool.close().await;
    }
}
