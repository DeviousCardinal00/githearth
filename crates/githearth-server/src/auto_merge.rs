//! Auto-merge (M3).
//!
//! A user with merge permission enables auto-merge on an open pull request,
//! choosing a merge method. The server raises a merge intent automatically once
//! the pull request becomes mergeable (approvals, required checks, and, when a
//! branch protection rule demands it, a merge-queue entry). Auto-merge is
//! cancelled when the head changes by someone other than the enabler, when the
//! pull request closes, or when the enabler loses permission; a cancelled (or
//! merged) auto-merge records an audit event.
//!
//! Raising the intent reuses [`crate::merge_intents::create_intent`], so the
//! intent is validated, authorized and audited exactly like a manual merge. The
//! digest recorded by that path still binds the approvals/checks to the exact
//! source head, so a stale approval can never authorize a moved head.

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use githearth_authz::{Action, Resource};
use githearth_core::RepositoryStatus;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};
use std::time::Duration;
use uuid::Uuid;

use crate::{
    ApiError, AppState, AuditActor, authenticate, idempotency, invalid, issues, merge_intents,
    pulls, repositories, repository_api,
};

pub fn router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}/auto_merge",
        axum::routing::post(enable).get(read).delete(cancel),
    )
}

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not found")
}
fn branch_missing() -> ApiError {
    ApiError(StatusCode::UNPROCESSABLE_ENTITY, "branch not found")
}

const AUTO_MERGE_COLUMNS: &str = "pull_request_id, method, source_oid, enabled_by, \
 to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at, \
 to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS updated_at";

#[derive(Serialize, Deserialize, sqlx::FromRow)]
pub(crate) struct AutoMergeJson {
    pub(crate) pull_request_id: Uuid,
    pub(crate) method: String,
    pub(crate) source_oid: String,
    pub(crate) enabled_by: Uuid,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewAutoMerge {
    method: String,
}

fn new_auto_merge(body: &[u8]) -> Result<NewAutoMerge, ApiError> {
    let input: NewAutoMerge = serde_json::from_slice(body).map_err(|_| invalid())?;
    if !matches!(
        input.method.as_str(),
        "merge" | "squash" | "rebase" | "ff_only"
    ) {
        return Err(invalid());
    }
    Ok(input)
}

pub(crate) async fn find_auto_merge(
    conn: &mut PgConnection,
    pull_request_id: Uuid,
) -> Result<Option<AutoMergeJson>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {AUTO_MERGE_COLUMNS} FROM auto_merges WHERE pull_request_id = $1"
    ))
    .bind(pull_request_id)
    .fetch_optional(&mut *conn)
    .await
}

/// Whether `actor_id` may enable auto-merge on this pull request right now:
/// merge permission, checked independent of the current approvals (which is
/// what `merge_intents::may_merge` folds in). Reports false for a closed or
/// merged pull request too.
pub(crate) async fn may_enable(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
) -> Result<bool, ApiError> {
    let loaded = repository_api::load_repo(state, actor_id, auth_age, org_slug, repo_name).await?;
    issues::require_readable_repo(&loaded)?;
    let mut conn = state.pool.acquire().await?;
    let pull = pulls::find_pull(&mut conn, loaded.repo.id, number)
        .await?
        .ok_or_else(not_found)?;
    if pull.state != "open" {
        return Ok(false);
    }
    if pull.draft {
        return Ok(false);
    }
    let (rules, _generation) =
        crate::protection::load_rules_with_generation(&mut conn, loaded.repo.id).await?;
    drop(conn);

    // A deleted source branch has no head; enabling auto-merge would refuse
    // with 422 "branch not found", so the form must not offer it.
    if pulls::branch_tip(
        state,
        loaded.org_id,
        pull.source_repository_id,
        &pull.source_branch,
    )
    .await?
    .is_none()
    {
        return Ok(false);
    }

    let target_ref = format!("refs/heads/{}", pull.target_branch);
    let protection = crate::protection::matching(&rules, &target_ref);
    let required = protection.as_ref().map_or(0, |p| p.required_approvals);
    Ok(merge_intents::merge_allowed(
        state,
        &loaded.facts,
        &loaded.repo,
        &pull,
        protection,
        required,
        true,
        true,
        Some(Duration::from_secs(auth_age)),
    ))
}

/// The merge permission check for enabling: satisfied approval/check facts, so
/// the decision hinges on the account's grants alone. A denial reads as 403 to
/// a reader and 404 to anyone else, matching [`merge_intents::require_merge`].
fn require_enable_permission(
    state: &AppState,
    loaded: &repository_api::Loaded,
    pull: &pulls::PullJson,
    protection: Option<githearth_authz::Protection>,
) -> Result<(), ApiError> {
    let required = protection.as_ref().map_or(0, |p| p.required_approvals);
    if merge_intents::merge_allowed(
        state,
        &loaded.facts,
        &loaded.repo,
        pull,
        protection,
        required,
        true,
        true,
        Some(Duration::from_secs(loaded.auth_age)),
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

async fn enable(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number)): Path<(String, String, i32)>,
    body: Bytes,
) -> Result<(StatusCode, Json<AutoMergeJson>), ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let key = idempotency::extract_key(&headers).transpose()?;
    let (status, am) = enable_auto_merge(
        &state, actor.id, auth_age, &org_slug, &repo_name, number, &body, key,
    )
    .await?;
    Ok((status, Json(am)))
}

/// Enables (or re-enables, choosing a fresh method and head) auto-merge as
/// `actor_id`. Shared by the JSON handler and the browser form.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn enable_auto_merge(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
    body: &[u8],
    key: Option<&str>,
) -> Result<(StatusCode, AutoMergeJson), ApiError> {
    let input = new_auto_merge(body)?;
    let path_str = format!(
        "/api/v1/organizations/{org_slug}/repositories/{repo_name}/pulls/{number}/auto_merge"
    );
    let (status, value) = repository_api::run_idempotent(
        state,
        actor_id,
        "POST",
        &path_str,
        body,
        key,
        repository_api::LegacyRepositoryReceipt::AutoMerge,
        |idem| async move {
            let loaded =
                repository_api::load_current(state, actor_id, auth_age, org_slug, repo_name)
                    .await?;
            issues::require_readable_repo(&loaded)?;
            if loaded.repo.status != RepositoryStatus::Active {
                return Err(issues::not_active());
            }

            let mut conn = state.pool.acquire().await?;
            let pull = pulls::find_pull(&mut conn, loaded.repo.id, number)
                .await?
                .ok_or_else(not_found)?;
            pulls::require_pull(state, &loaded, &pull, Action::PullRequestRead)?;
            drop(conn);
            if pull.state != "open" {
                return Err(pulls::not_open());
            }
            if pull.draft {
                return Err(pulls::not_ready());
            }

            let mut conn = state.pool.acquire().await?;
            let (rules, _generation) =
                crate::protection::load_rules_with_generation(&mut conn, loaded.repo.id).await?;
            drop(conn);
            let target_ref = format!("refs/heads/{}", pull.target_branch);
            let protection = crate::protection::matching(&rules, &target_ref);
            require_enable_permission(state, &loaded, &pull, protection)?;

            // Bind the enable to a source tip whose journal is already applied.
            let _source_guard = state
                .storage
                .lock_repository(pull.source_repository_id)
                .await
                .map_err(|_| pulls::storage_error())?;
            if !state.storage.has_repository(pull.source_repository_id) {
                return Err(branch_missing());
            }
            crate::pushes::replay_with_deferred_auto_merge(state, pull.source_repository_id)
                .await
                .map_err(|_| pulls::storage_error())?;
            let head = pulls::branch_tip(
                state,
                loaded.org_id,
                pull.source_repository_id,
                &pull.source_branch,
            )
            .await?;
            let Some(head) = head else {
                return Err(branch_missing());
            };

            let mut tx = state.pool.begin().await?;
            if !repositories::lock_active(&mut tx, loaded.repo.id, false).await? {
                return Err(issues::not_active());
            }
            pulls::require_ready(&mut tx, pull.id).await?;
            sqlx::query(
                "INSERT INTO auto_merges (pull_request_id, method, source_oid, enabled_by) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (pull_request_id) DO UPDATE \
                 SET method = $2, source_oid = $3, enabled_by = $4, \
                     generation = gen_random_uuid(), updated_at = now()",
            )
            .bind(pull.id)
            .bind(&input.method)
            .bind(&head)
            .bind(actor_id)
            .execute(&mut *tx)
            .await?;
            enqueue_recheck(&mut tx, pull.id, actor_id, 0).await?;
            crate::event(
                &mut tx,
                Some(loaded.org_id),
                actor_id,
                "pull_request.auto_merge_enabled",
            )
            .await?;

            let row: AutoMergeJson = sqlx::query_as(&format!(
                "SELECT {AUTO_MERGE_COLUMNS} FROM auto_merges WHERE pull_request_id = $1"
            ))
            .bind(pull.id)
            .fetch_one(&mut *tx)
            .await?;
            let status = StatusCode::CREATED;
            let body = serde_json::to_value(&row).unwrap();
            if !idem.store(&mut tx, loaded.repo.id, status, &body).await? {
                return Err(idempotency::claim_lost());
            }
            tx.commit().await?;
            Ok((status, body))
        },
    )
    .await?;
    let am: AutoMergeJson = serde_json::from_value(value).unwrap();
    // If the pull request is already mergeable, raise the intent right away.
    crate::merge_worker::recheck_pull(state, am.pull_request_id).await;
    Ok((status, am))
}

async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number)): Path<(String, String, i32)>,
) -> Result<Json<AutoMergeJson>, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let loaded =
        repository_api::load_repo(&state, actor.id, auth_age, &org_slug, &repo_name).await?;
    issues::require_readable_repo(&loaded)?;
    let mut conn = state.pool.acquire().await?;
    let pull = pulls::find_pull(&mut conn, loaded.repo.id, number)
        .await?
        .ok_or_else(not_found)?;
    pulls::require_pull(&state, &loaded, &pull, Action::PullRequestRead)?;
    let am = find_auto_merge(&mut conn, pull.id)
        .await?
        .ok_or_else(not_found)?;
    Ok(Json(am))
}

async fn cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, repo_name, number)): Path<(String, String, i32)>,
) -> Result<Json<AutoMergeJson>, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    cancel_auto_merge(
        &state, actor.id, auth_age, &org_slug, &repo_name, number, None,
    )
    .await
    .map(Json)
}

/// Cancels the auto-merge on `number` as `actor_id`. Shared by the JSON DELETE
/// handler and the browser cancel form (which uses the same idempotency layer
/// with its per-form key).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn cancel_auto_merge(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    repo_name: &str,
    number: i32,
    key: Option<&str>,
) -> Result<AutoMergeJson, ApiError> {
    let path_str = format!(
        "/api/v1/organizations/{org_slug}/repositories/{repo_name}/pulls/{number}/auto_merge"
    );
    let (_, value) = repository_api::run_idempotent(
        state,
        actor_id,
        "DELETE",
        &path_str,
        b"",
        key,
        repository_api::LegacyRepositoryReceipt::AutoMerge,
        |idem| async move {
            let loaded =
                repository_api::load_current(state, actor_id, auth_age, org_slug, repo_name)
                    .await?;
            issues::require_readable_repo(&loaded)?;

            let mut conn = state.pool.acquire().await?;
            let pull = pulls::find_pull(&mut conn, loaded.repo.id, number)
                .await?
                .ok_or_else(not_found)?;
            drop(conn);
            pulls::require_pull(state, &loaded, &pull, Action::PullRequestClose)?;

            let mut tx = state.pool.begin().await?;
            if !repositories::lock_active(&mut tx, loaded.repo.id, false).await? {
                return Err(issues::not_active());
            }
            let row: Option<AutoMergeJson> = sqlx::query_as(&format!(
                "SELECT {AUTO_MERGE_COLUMNS} FROM auto_merges WHERE pull_request_id = $1 FOR UPDATE"
            ))
            .bind(pull.id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else {
                return Err(not_found());
            };
            cancel_in_tx(
                &mut tx,
                loaded.org_id,
                AuditActor::account(actor_id),
                pull.id,
                None,
                None,
            )
            .await?;

            let status = StatusCode::OK;
            let body = serde_json::to_value(&row).unwrap();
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

/// Deletes the auto-merge row and records the cancellation audit event, all in
/// the caller's transaction. Returns whether a row was actually deleted.
/// `reason`, when set, names why the auto-merge was cancelled; an
/// auto-cancellation passes it, while a user's manual cancel passes `None`.
/// An asynchronous recheck supplies its observed generation. Callers that
/// already serialized the pull or auto-merge row can use the current one.
pub(crate) async fn cancel_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    actor: AuditActor,
    pull_request_id: Uuid,
    reason: Option<&str>,
    generation: Option<Uuid>,
) -> Result<bool, sqlx::Error> {
    let deleted = remove_pending(tx, pull_request_id, generation).await?;
    if deleted {
        audit_cancellation(tx, org_id, actor, pull_request_id, reason).await?;
    }
    Ok(deleted)
}

pub(crate) async fn remove_pending(
    tx: &mut Transaction<'_, Postgres>,
    pull_request_id: Uuid,
    generation: Option<Uuid>,
) -> Result<bool, sqlx::Error> {
    let deleted = sqlx::query(
        "DELETE FROM auto_merges WHERE pull_request_id = $1
           AND generation = COALESCE($2, (SELECT generation FROM auto_merges WHERE pull_request_id = $1))",
    )
    .bind(pull_request_id)
    .bind(generation)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        > 0;
    Ok(deleted)
}

pub(crate) async fn audit_cancellation(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    actor: AuditActor,
    pull_request_id: Uuid,
    reason: Option<&str>,
) -> Result<(), sqlx::Error> {
    let mut extra = serde_json::json!({ "pull_request_id": pull_request_id });
    if let Some(reason) = reason {
        extra["reason"] = serde_json::json!(reason);
    }
    crate::event_with_actor(
        tx,
        Some(org_id),
        actor,
        "pull_request.auto_merge_cancelled",
        extra,
    )
    .await
}

pub(crate) enum Recheck {
    Done,
    Queued,
    Waiting(Uuid),
    Retry,
}

/// Evaluate the current auto-merge generation. Journal replay owns source
/// changes, so a ref ahead of its metadata simply leaves the trigger pending.
pub(crate) async fn maybe_auto_merge(
    state: &AppState,
    actor: AuditActor,
    pull_request_id: Uuid,
    trigger_version: Uuid,
) -> Result<Recheck, ApiError> {
    let mut conn = state.pool.acquire().await?;
    let am: Option<(String, String, Uuid, Uuid)> = sqlx::query_as(
        "SELECT method, source_oid, enabled_by, generation FROM auto_merges WHERE pull_request_id = $1",
    )
    .bind(pull_request_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((method, source_oid, enabled_by, generation)) = am else {
        return Ok(Recheck::Done);
    };
    let waiting = Recheck::Waiting(generation);
    let Some(pull) = pulls::fetch_pull(&mut conn, pull_request_id).await? else {
        return Ok(waiting);
    };
    let repository_id: Uuid =
        sqlx::query_scalar("SELECT repository_id FROM pull_requests WHERE id = $1")
            .bind(pull_request_id)
            .fetch_one(&mut *conn)
            .await?;
    let Some(repo) = repositories::get(&mut conn, repository_id).await? else {
        return Ok(waiting);
    };
    let org_slug: String = sqlx::query_scalar("SELECT slug FROM organizations WHERE id = $1")
        .bind(repo.organization_id)
        .fetch_one(&mut *conn)
        .await?;
    drop(conn);

    if pull.state != "open" || pull.draft {
        let reason = if pull.draft {
            "pull request is a draft"
        } else {
            "pull request closed"
        };
        return cancel_generation(
            state,
            repo.organization_id,
            actor,
            pull_request_id,
            generation,
            reason,
        )
        .await;
    }

    let head = pulls::branch_tip(
        state,
        repo.organization_id,
        pull.source_repository_id,
        &pull.source_branch,
    )
    .await?;
    if head.as_deref() != Some(source_oid.as_str()) {
        return Ok(Recheck::Retry);
    }

    let mut conn = state.pool.acquire().await?;
    let (rules, _generation) =
        crate::protection::load_rules_with_generation(&mut conn, repository_id).await?;
    let facts = crate::facts::load(&mut conn, enabled_by, repo.organization_id).await?;
    drop(conn);
    let target_ref = format!("refs/heads/{}", pull.target_branch);
    let protection = crate::protection::matching(&rules, &target_ref);
    let required = protection.as_ref().map_or(0, |p| p.required_approvals);

    let reason = match facts {
        None => Some("enabler removed"),
        Some(facts)
            if !merge_intents::merge_allowed(
                state, &facts, &repo, &pull, protection, required, true, true, None,
            ) =>
        {
            Some("permission lost")
        }
        Some(_) => None,
    };
    if let Some(reason) = reason {
        return cancel_generation(
            state,
            repo.organization_id,
            actor,
            pull_request_id,
            generation,
            reason,
        )
        .await;
    }

    let input = merge_intents::NewMerge {
        method,
        expected_head_oid: source_oid,
    };
    let body = serde_json::json!({
        "method": &input.method,
        "expected_head_oid": &input.expected_head_oid,
    })
    .to_string();
    match merge_intents::create_intent(
        state,
        enabled_by,
        0,
        &org_slug,
        &repo.name,
        pull.number,
        body.as_bytes(),
        None,
        &input,
        Some(merge_intents::AutoMergeClaim {
            generation,
            trigger_version,
        }),
    )
    .await
    {
        Ok((StatusCode::CREATED, _)) => Ok(Recheck::Queued),
        Err(error) if merge_intents::retry_auto_merge(&error) => Ok(Recheck::Retry),
        Err(error)
            if error.status_code().is_server_error()
                || error.status_code() == StatusCode::TOO_MANY_REQUESTS =>
        {
            Err(error)
        }
        _ => Ok(waiting),
    }
}

async fn cancel_generation(
    state: &AppState,
    org_id: Uuid,
    actor: AuditActor,
    pull_request_id: Uuid,
    generation: Uuid,
    reason: &str,
) -> Result<Recheck, ApiError> {
    let mut tx = state.pool.begin().await?;
    let deleted = cancel_in_tx(
        &mut tx,
        org_id,
        actor,
        pull_request_id,
        Some(reason),
        Some(generation),
    )
    .await?;
    tx.commit().await?;
    Ok(if deleted {
        Recheck::Done
    } else {
        Recheck::Retry
    })
}

/// Schedule a recheck in the transaction that changes auto-merge or frees an
/// intent slot. A new version supersedes any in-flight evaluation.
pub(crate) async fn enqueue_recheck(
    tx: &mut Transaction<'_, Postgres>,
    pull_request_id: Uuid,
    actor: Uuid,
    delay_seconds: i32,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO auto_merge_triggers (pull_request_id, actor_id, version, run_after)
         SELECT p.id, $2, gen_random_uuid(), now() + $3 * interval '1 second'
         FROM pull_requests p JOIN auto_merges am ON am.pull_request_id = p.id
         WHERE p.id = $1 AND p.state = 'open' AND NOT p.draft
         ON CONFLICT (pull_request_id) DO UPDATE
         SET actor_id = EXCLUDED.actor_id, actor_kind = EXCLUDED.actor_kind, version = EXCLUDED.version, run_after = LEAST(auto_merge_triggers.run_after, EXCLUDED.run_after)",
    )
    .bind(pull_request_id)
    .bind(actor)
    .bind(delay_seconds)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Record a status-triggered recheck in the evidence transaction. A prepared
/// candidate names its pull directly, including when auto-merge is concurrently
/// being enabled. Preserve rechecks for ordinary statuses on pending heads.
pub(crate) async fn enqueue_status_trigger(
    tx: &mut Transaction<'_, Postgres>,
    repository_id: Uuid,
    oid: &str,
    candidate_pull: Option<Uuid>,
    actor: AuditActor,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO auto_merge_triggers (pull_request_id, actor_id, actor_kind, version)
         SELECT p.id, $4, $5, gen_random_uuid()
         FROM pull_requests p
         WHERE p.repository_id = $1 AND p.state = 'open' AND NOT p.draft
           AND (p.id = $3 OR ($3 IS NULL AND EXISTS (
               SELECT 1 FROM auto_merges am WHERE am.pull_request_id = p.id AND am.source_oid = $2
           )))
         ORDER BY p.id
         ON CONFLICT (pull_request_id) DO UPDATE
         SET actor_id = EXCLUDED.actor_id, actor_kind = EXCLUDED.actor_kind, version = EXCLUDED.version, run_after = now()",
    )
    .bind(repository_id)
    .bind(oid)
    .bind(candidate_pull)
    .bind(actor.id)
    .bind(actor.kind)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Default)]
pub(crate) struct SourceUpdate {
    pub retargeted: Vec<Uuid>,
    pub cancelled: Vec<(Uuid, Uuid)>,
}

pub(crate) async fn audit_source_cancellations(
    tx: &mut Transaction<'_, Postgres>,
    cancelled: Vec<(Uuid, Uuid)>,
    actor: AuditActor,
) -> Result<(), sqlx::Error> {
    for (pull_request_id, organization) in cancelled {
        audit_cancellation(
            tx,
            organization,
            actor,
            pull_request_id,
            Some("head changed"),
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn enqueue_source_rechecks(
    tx: &mut Transaction<'_, Postgres>,
    pulls: &mut [Uuid],
    actor: Uuid,
) -> Result<(), sqlx::Error> {
    // Status-triggered rechecks can touch the same rows without pull locks.
    pulls.sort_unstable();
    for &pull in pulls.iter() {
        enqueue_recheck(tx, pull, actor, 0).await?;
    }
    Ok(())
}

/// Apply a committed journal ref update to auto-merges at its expected old
/// tip. An enabler's update retargets and schedules a recheck. Any other
/// change, including a ref deletion, cancels. Return the retargeted pulls for
/// callers that also recheck immediately. The caller holds the pull locks and
/// batches cancellation audits with the other events for the journal record.
pub(crate) async fn apply_source_update(
    tx: &mut Transaction<'_, Postgres>,
    locked_pulls: &[Uuid],
    repository_id: Uuid,
    ref_name: &str,
    old_oid: &str,
    new_oid: &str,
    actor: crate::AuditActor,
) -> Result<SourceUpdate, sqlx::Error> {
    let Some(branch) = ref_name.strip_prefix("refs/heads/") else {
        return Ok(SourceUpdate::default());
    };
    if old_oid == new_oid || locked_pulls.is_empty() {
        return Ok(SourceUpdate::default());
    }
    let pulls: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM pull_requests
         WHERE source_repository_id = $1 AND source_branch = $2 AND state = 'open' AND NOT draft
           AND id = ANY($3)",
    )
    .bind(repository_id)
    .bind(branch)
    .bind(locked_pulls)
    .fetch_all(&mut **tx)
    .await?;
    let deleted_ref = new_oid.bytes().all(|byte| byte == b'0');
    let retargeted: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE auto_merges SET source_oid = $1, generation = gen_random_uuid(), updated_at = now()
         WHERE pull_request_id = ANY($2) AND source_oid = $3 AND enabled_by = $4 AND NOT $5
         RETURNING pull_request_id",
    )
    .bind(new_oid)
    .bind(&pulls)
    .bind(old_oid)
    .bind(actor.id)
    .bind(deleted_ref)
    .fetch_all(&mut **tx)
    .await?;

    // Cancellation belongs to the pull's target organization, which can
    // differ from the organization receiving the push.
    let cancelled = sqlx::query_as(
        "DELETE FROM auto_merges am USING pull_requests p, repositories r
         WHERE am.pull_request_id = ANY($1) AND am.source_oid = $2 AND (am.enabled_by <> $3 OR $4)
           AND p.id = am.pull_request_id AND r.id = p.repository_id
         RETURNING p.id, r.organization_id",
    )
    .bind(&pulls)
    .bind(old_oid)
    .bind(actor.id)
    .bind(deleted_ref)
    .fetch_all(&mut **tx)
    .await?;

    Ok(SourceUpdate {
        retargeted,
        cancelled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_merge_accepts_only_known_methods() {
        for method in ["merge", "squash", "rebase", "ff_only"] {
            let body = serde_json::json!({ "method": method }).to_string();
            assert!(new_auto_merge(body.as_bytes()).is_ok(), "{method}");
        }
        for body in [
            r#"{"method":"fast-forward"}"#,
            r#"{"method":""}"#,
            r#"{"method":"MERGE"}"#,
            r#"{"unexpected":true}"#,
        ] {
            assert!(new_auto_merge(body.as_bytes()).is_err(), "{body}");
        }
    }
}
