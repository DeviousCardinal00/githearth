//! Prepare the immutable commit that protected review and checks will evaluate.

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use githearth_authz::Action;
use githearth_git::merge::{Candidate, Method};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use std::sync::Arc;
use uuid::Uuid;

use crate::{
    ApiError, AppState, authenticate, browse, idempotency, invalid, issues, merge, merge_intents,
    pulls, repositories, repository_api,
};

pub(crate) fn router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}/merge_candidate",
        axum::routing::post(prepare).get(list),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    method: String,
    expected_head_oid: String,
    expected_target_oid: String,
}

pub(crate) fn method(name: &str) -> Option<Method> {
    match name {
        "merge" => Some(Method::Merge),
        "squash" => Some(Method::Squash),
        "rebase" => Some(Method::Rebase),
        "ff_only" => Some(Method::FastForward),
        _ => None,
    }
}

#[derive(Deserialize, Serialize, sqlx::FromRow)]
pub(crate) struct Prepared {
    pub(crate) id: Uuid,
    pub(crate) method: String,
    pub(crate) source_oid: String,
    pub(crate) target_oid: String,
    pub(crate) candidate_oid: String,
}

const COLUMNS: &str = "id, method, source_oid, target_oid, candidate_oid";

/// Protection switches to commit-bound evidence whenever it requires a review
/// or a status. Other rules have no required evidence to bind.
pub(crate) fn required(protection: Option<&githearth_authz::Protection>) -> bool {
    protection.is_some_and(|p| {
        p.required_approvals > 0 || p.require_checks || p.require_code_owner_review
    })
}

pub(crate) fn missing() -> ApiError {
    ApiError(
        StatusCode::FORBIDDEN,
        "prepare and evaluate the current merge candidate",
    )
}

pub(crate) fn moved() -> ApiError {
    conflict("merge candidate or branch tip changed")
}

fn conflict(message: &'static str) -> ApiError {
    ApiError(StatusCode::CONFLICT, message)
}

fn storage() -> ApiError {
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage operation failed",
    )
}

pub(crate) async fn for_tips(
    conn: &mut PgConnection,
    pull_id: Uuid,
    head: &str,
    target: &str,
) -> Result<Vec<Prepared>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM current_pull_request_merge_candidates WHERE pull_request_id = $1 AND source_oid = $2 AND target_oid = $3 ORDER BY method"
    ))
    .bind(pull_id)
    .bind(head)
    .bind(target)
    .fetch_all(conn)
    .await
}

async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo, number)): Path<(String, String, i32)>,
) -> Result<Json<Vec<Prepared>>, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let loaded = repository_api::load_repo(&state, actor.id, auth_age, &org, &repo).await?;
    issues::require_readable_repo(&loaded)?;
    let mut conn = state.pool.acquire().await?;
    let pull = pulls::find_pull(&mut conn, loaded.repo.id, number)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not found"))?;
    drop(conn);
    pulls::require_pull(&state, &loaded, &pull, Action::PullRequestRead)?;
    if pull.state != "open" || pull.draft {
        return Ok(Json(Vec::new()));
    }
    let (head, target) = tips(&state, loaded.org_id, loaded.repo.id, &pull).await?;
    let (Some(head), Some(target)) = (head, target) else {
        return Ok(Json(Vec::new()));
    };
    let mut conn = state.pool.acquire().await?;
    Ok(Json(for_tips(&mut conn, pull.id, &head, &target).await?))
}

pub(crate) async fn tips(
    state: &AppState,
    org_id: Uuid,
    repo_id: Uuid,
    pull: &pulls::PullJson,
) -> Result<(Option<String>, Option<String>), ApiError> {
    let head = pulls::branch_tip(
        state,
        org_id,
        pull.source_repository_id,
        &pull.source_branch,
    )
    .await?;
    let target = pulls::branch_tip(state, org_id, repo_id, &pull.target_branch).await?;
    Ok((head, target))
}

async fn prepare(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo, number)): Path<(String, String, i32)>,
    body: Bytes,
) -> Result<(StatusCode, Json<Prepared>), ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let key = idempotency::extract_key(&headers).transpose()?;
    prepare_candidate(&state, actor.id, auth_age, &org, &repo, number, &body, key)
        .await
        .map(|(status, candidate)| (status, Json(candidate)))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_candidate(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org: &str,
    repo: &str,
    number: i32,
    body: &[u8],
    key: Option<&str>,
) -> Result<(StatusCode, Prepared), ApiError> {
    let input: Prepare = serde_json::from_slice(body).map_err(|_| invalid())?;
    let method = method(&input.method).ok_or_else(invalid)?;
    for oid in [&input.expected_head_oid, &input.expected_target_oid] {
        if !browse::is_commit_id(oid) || oid.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(invalid());
        }
    }
    let path =
        format!("/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}/merge_candidate");
    let (status, value) = repository_api::run_idempotent(
        state,
        actor_id,
        "POST",
        &path,
        body,
        key,
        repository_api::LegacyRepositoryReceipt::Empty,
        |idem| async move {
            let loaded = repository_api::load_current(state, actor_id, auth_age, org, repo).await?;
            issues::require_readable_repo(&loaded)?;
            if loaded.repo.status != githearth_core::RepositoryStatus::Active {
                return Err(issues::not_active());
            }
            let repo_id = loaded.repo.id;
            let mut conn = state.pool.acquire().await?;
            let pull = pulls::find_pull(&mut conn, repo_id, number)
                .await?
                .ok_or(ApiError(StatusCode::NOT_FOUND, "not found"))?;
            drop(conn);
            pulls::require_pull(state, &loaded, &pull, Action::PullRequestRead)?;
            merge_intents::require_merge(state, &loaded, &pull, None, u32::MAX, true, true)?;
            if pull.state != "open" {
                return Err(pulls::not_open());
            }
            if pull.draft {
                return Err(pulls::not_ready());
            }

            // Copy via the bounded fork path before taking the pair of locks.
            pulls::fetch_cross_repo_head(
                state,
                loaded.org_id,
                repo_id,
                pull.source_repository_id,
                &pull.source_branch,
            )
            .await?;
            let source_guard = if pull.source_repository_id != repo_id {
                Some(
                    state
                        .storage
                        .lock_repository(pull.source_repository_id)
                        .await
                        .map_err(|_| storage())?,
                )
            } else {
                None
            };
            let target_guard = state
                .storage
                .lock_repository(repo_id)
                .await
                .map_err(|_| storage())?;
            let guards = Arc::new((source_guard, target_guard));
            let (head, target) = tips(state, loaded.org_id, repo_id, &pull).await?;
            if head.as_ref() != Some(&input.expected_head_oid)
                || target.as_ref() != Some(&input.expected_target_oid)
            {
                return Err(moved());
            }
            // Reconcile committed ref updates before capturing either generation.
            if pull.source_repository_id != repo_id {
                crate::pushes::replay_with_deferred_auto_merge(state, pull.source_repository_id)
                    .await
                    .map_err(|_| storage())?;
            }
            crate::pushes::replay_with_deferred_auto_merge(state, repo_id)
                .await
                .map_err(|_| storage())?;
            let head = &input.expected_head_oid;
            let target = &input.expected_target_oid;
            let mut conn = state.pool.acquire().await?;
            let rules = crate::protection::load_rules(&mut conn, repo_id).await?;
            let protection =
                crate::protection::matching(&rules, &format!("refs/heads/{}", pull.target_branch));
            if !required(protection.as_ref()) {
                return Err(ApiError(
                    StatusCode::CONFLICT,
                    "branch protection does not require a merge candidate",
                ));
            }
            let existing = for_tips(&mut conn, pull.id, head, target)
                .await?
                .into_iter()
                .find(|candidate| candidate.method == input.method);

            drop(conn);
            let existing = if let Some(candidate) = existing {
                let oid = candidate.candidate_oid.clone();
                let present =
                    browse::git_read(state, loaded.org_id, repo_id, move |path, timeout| {
                        githearth_git::browse::resolve(path, &oid, timeout)
                            .map(|resolved| resolved.as_ref() == Some(&oid))
                    })
                    .await?;
                present.then_some(candidate)
            } else {
                None
            };
            let candidate = if let Some(candidate) = existing {
                candidate
            } else {
                let (actor_name, author_name): (String, String) = sqlx::query_as(
                    "SELECT COALESCE(a.username, a.id::text), COALESCE(b.username, b.id::text) FROM accounts a CROSS JOIN accounts b
                     WHERE a.id = $1 AND b.id = $2",
                )
                .bind(actor_id)
                .bind(pull.author_id)
                .fetch_one(&state.pool)
                .await?;
                let permit = browse::acquire_permit(state, loaded.org_id).await?;
                let result = merge::build_candidate(
                    state,
                    repo_id,
                    &pull,
                    method,
                    target,
                    head,
                    actor_name,
                    author_name,
                    (guards.clone(), permit),
                )
                .await
                .map_err(|error| {
                    tracing::warn!(%repo_id, %error, "merge candidate preparation failed");
                    storage()
                })?;
                let candidate_oid = match result {
                    Candidate::Ready { oid } => oid,
                    Candidate::Conflicts(_) => {
                        return Err(conflict("merge candidate has conflicts"));
                    }
                    Candidate::UpToDate => return Err(conflict("nothing to merge")),
                    Candidate::NotFastForward => {
                        return Err(conflict("target is not an ancestor of the source"));
                    }
                    Candidate::Unrelated => {
                        return Err(conflict("branches have no common history"));
                    }
                    Candidate::RebaseMergeCommit => {
                        return Err(conflict("cannot rebase merge commits"));
                    }
                };
                let quota = merge::storage_quota_exceeded(state, loaded.org_id, repo_id)
                    .await
                    .map_err(|_| storage())?;
                if quota.is_some() {
                    return Err(ApiError(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "merge candidate exceeds storage quota",
                    ));
                }
                Prepared {
                    id: Uuid::new_v4(),
                    method: input.method,
                    source_oid: head.clone(),
                    target_oid: target.clone(),
                    candidate_oid,
                }
            };

            let mut tx = state.pool.begin().await?;
            if !repositories::lock_active(&mut tx, repo_id, false).await? {
                return Err(issues::not_active());
            }
            pulls::require_ready(&mut tx, pull.id).await?;
            sqlx::query(
                "INSERT INTO pull_request_merge_candidates
                    (id, pull_request_id, method, source_oid, target_oid, candidate_oid,
                     source_generation, target_generation)
                 SELECT $1, $2, $3, $4, $5, $6, source_generation, target_generation
                 FROM pull_request_ref_generations WHERE pull_request_id = $2
                 ON CONFLICT (pull_request_id, method) DO UPDATE
                 SET id = EXCLUDED.id, source_oid = EXCLUDED.source_oid,
                     target_oid = EXCLUDED.target_oid, candidate_oid = EXCLUDED.candidate_oid,
                     source_generation = EXCLUDED.source_generation,
                     target_generation = EXCLUDED.target_generation
                 WHERE pull_request_merge_candidates.id <> EXCLUDED.id",
            )
            .bind(candidate.id)
            .bind(pull.id)
            .bind(&candidate.method)
            .bind(&candidate.source_oid)
            .bind(&candidate.target_oid)
            .bind(&candidate.candidate_oid)
            .execute(&mut *tx)
            .await?;
            let status = StatusCode::CREATED;
            let value = serde_json::to_value(&candidate).unwrap();
            if !idem.store(&mut tx, repo_id, status, &value).await? {
                return Err(idempotency::claim_lost());
            }
            repositories::commit_with_repository_lock(tx, guards).await?;
            Ok((status, value))
        },
    )
    .await?;
    Ok((status, serde_json::from_value(value).unwrap()))
}
