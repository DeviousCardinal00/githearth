//! Logical deletion commits before irreversible custody and storage cleanup.
//! A pending tombstone is already denied admission and can be resumed by the
//! API or by reconciliation after interruption.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::delete,
};
use githearth_git::object_store::TenantId;
use serde_json::json;
use uuid::Uuid;

use crate::{
    ApiError, ApiResult, AppState, account_admin, data_keys, event_with, event_with_audit_metadata,
    membership,
};

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/admin/accounts/{id}", delete(delete_account))
        .route("/api/v1/organizations/{id}", delete(delete_organization))
}

async fn delete_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<Response> {
    let (actor, credential) = account_admin::administrator(&state, &headers).await?;
    let (mut tx, target, organizations) = loop {
        let mut tx = state.pool.begin().await?;
        account_admin::lock_enabled_admins(&mut tx).await?;
        require_current_administrator(&mut tx, &credential).await?;
        let ids = member_organizations(&mut tx, id).await?;
        let organizations =
            crate::locks::organizations(&mut tx, &ids, crate::locks::Mode::Write).await?;
        // Fence membership and identity writes while allowing an invitation
        // that already holds an email lock to finish its recipient FK check.
        let target: (bool, bool, Option<String>) = sqlx::query_as(
            "SELECT is_admin, deleted_at IS NOT NULL, username FROM accounts
             WHERE id = $1 FOR NO KEY UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(not_found)?;
        // Membership inserts take an account share lock. If one committed
        // while we were acquiring the locks, retry with its organization too.
        if member_organizations(&mut tx, id)
            .await?
            .iter()
            .all(|id| ids.contains(id))
        {
            break (tx, target, organizations);
        }
        tx.rollback().await?;
    };
    let (is_admin, deleted, username) = target;
    if !deleted {
        if is_admin && !account_admin::another_enabled_admin(&mut tx, id).await? {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "the last enabled administrator cannot be deleted",
            ));
        }
        let mut stranded = Vec::new();
        for row in organizations.into_iter().filter(|row| !row.deleted) {
            if membership::owns_organization(&mut tx, row.id, id).await?
                && membership::reachable_owner_count(&mut tx, row.id, id).await? == 0
            {
                stranded.push(row.slug);
            }
        }
        if !stranded.is_empty() {
            return Ok((
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "transfer ownership before deleting the last owner",
                    "organizations": stranded
                })),
            )
                .into_response());
        }
        // Collect addresses while their account is locked and before clearing
        // any records. Superseded requests can be the sole record of an address.
        let addresses: Vec<String> = sqlx::query_scalar(
            "SELECT email, lock_verified_email(email) FROM (
                 SELECT DISTINCT lower(btrim(email)) AS email FROM (
                     SELECT email FROM accounts WHERE id = $1
                     UNION ALL SELECT email FROM verified_email_history WHERE account_id = $1
                     UNION ALL SELECT email FROM restored_email_history WHERE account_id = $1
                     UNION ALL SELECT email FROM email_verifications WHERE account_id = $1
                     UNION ALL SELECT previous_email FROM email_changes WHERE account_id = $1
                     UNION ALL SELECT new_email FROM email_changes WHERE account_id = $1
                     UNION ALL SELECT email FROM password_reset_tokens WHERE account_id = $1
                     UNION ALL SELECT email FROM external_identities WHERE account_id = $1
                     UNION ALL SELECT email FROM invitations
                         WHERE recipient_account_id = $1 OR used_by = $1
                 ) sources WHERE email IS NOT NULL
             ) addresses ORDER BY email",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        // Clearing the unique username upgrades the account lock after every
        // address lock has been acquired.
        sqlx::query(
            "UPDATE accounts SET deleted_at = clock_timestamp(), suspended = true,
             is_admin = false, must_change_password = false, username = NULL,
             password_hash = NULL, email = NULL, email_verified_at = NULL WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE grants SET revoked_at = clock_timestamp(), revoked_by = $2
             WHERE subject_kind = 'account' AND subject_id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .bind(actor.id)
        .execute(&mut *tx)
        .await?;
        crate::workflows::invalidate_runs(&mut tx, crate::workflows::RemovedScope::Account, id)
            .await?;
        // These are account-owned records. Authored content and audit actor
        // references keep their UUID; owned envelopes are removed separately.
        for table in [
            "sessions",
            "access_tokens",
            "ssh_keys",
            "password_reset_tokens",
            "email_verifications",
            "email_changes",
            "external_identities",
            "totp_secrets",
            "webauthn_credentials",
            "recovery_codes",
            "team_members",
            "memberships",
            "notification_preferences",
            "email_intents",
            "verified_email_history",
            "restored_email_history",
        ] {
            sqlx::query(&format!("DELETE FROM {table} WHERE account_id = $1"))
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("DELETE FROM pull_request_review_requests WHERE reviewer_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        // Bound and accepted offers follow their recipient across address changes.
        // A live unbound offer can still be used by the current address holder.
        let invitations: Vec<Uuid> = sqlx::query_scalar(
            "DELETE FROM invitations i WHERE i.used_by = $1 OR i.recipient_account_id = $1
             OR (i.recipient_account_id IS NULL AND i.used_by IS NULL AND i.email = ANY($2)
                 AND NOT (i.used_at IS NULL AND i.revoked_at IS NULL
                          AND i.expires_at > statement_timestamp()
                          AND EXISTS (SELECT 1 FROM accounts a WHERE a.email IS NOT NULL
                                      AND lower(btrim(a.email)) = i.email
                                      AND a.id <> $1 AND a.deleted_at IS NULL)))
             RETURNING i.id",
        )
        .bind(id)
        .bind(&addresses)
        .fetch_all(&mut *tx)
        .await?;
        let invitations: Vec<String> = invitations.into_iter().map(|id| id.to_string()).collect();
        sqlx::query(
            "DELETE FROM operations WHERE response_body->>'account_id' = $1
             OR jsonb_path_exists(response_body, '$.**.username ? (@ == $name)',
                                  jsonb_build_object('name', $2::text))",
        )
        .bind(id.to_string())
        .bind(&username)
        .execute(&mut *tx)
        .await?;
        // Scrub queued copies in a separate statement so that copies made
        // while the relay held a lock on the original event are visible here.
        sqlx::query(
            "UPDATE outbox_events SET payload = payload - 'username'
             WHERE payload ? 'username' AND (payload->>'account_id' = $1 OR payload->>'username' = $2)",
        )
        .bind(id.to_string())
        .bind(&username)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE jobs SET payload = payload #- '{event,username}'
             WHERE (payload->'event') ? 'username'
               AND (payload#>>'{event,account_id}' = $1 OR payload#>>'{event,username}' = $2)",
        )
        .bind(id.to_string())
        .bind(&username)
        .execute(&mut *tx)
        .await?;
        // Legacy events can outlive the invitation row. A surviving invitation
        // takes precedence over the address match if it belongs to someone else.
        sqlx::query(
            "WITH scrubbed AS (
                 UPDATE outbox_events e SET payload = payload - 'email'
                 WHERE e.kind = 'organization.invitation_created' AND e.payload ? 'email'
                   AND (e.payload->>'invitation_id' = ANY($1)
                        OR (lower(btrim(e.payload->>'email')) = ANY($2)
                            AND NOT EXISTS (SELECT 1 FROM invitations i
                                            WHERE i.id::text = e.payload->>'invitation_id')))
                 RETURNING e.id
             )
             UPDATE jobs j SET payload = payload #- '{event,email}'
             WHERE (j.payload->'event') ? 'email'
               AND (j.payload->>'event_id' IN (SELECT id::text FROM scrubbed)
                    OR (j.payload->>'event_kind' = 'organization.invitation_created'
                        AND (j.payload#>>'{event,invitation_id}' = ANY($1)
                             OR (lower(btrim(j.payload#>>'{event,email}')) = ANY($2)
                                 AND NOT EXISTS (SELECT 1 FROM invitations i
                                                 WHERE i.id::text = j.payload#>>'{event,invitation_id}')))))",
        )
        .bind(&invitations)
        .bind(&addresses)
        .execute(&mut *tx)
        .await?;
        remove_envelopes(&mut tx, "account", id).await?;
        event_with_audit_metadata(
            &mut tx,
            None,
            actor.id,
            "account.deleted",
            json!({"account_id": id}),
        )
        .await?;
    }
    tx.commit().await?;
    finish_account(&state, id).await.map_err(cleanup_error)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn member_organizations(
    conn: &mut sqlx::PgConnection,
    account: Uuid,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT m.organization_id FROM memberships m JOIN organizations o ON o.id = m.organization_id
         WHERE m.account_id = $1 AND o.deleted_at IS NULL",
    )
    .bind(account)
    .fetch_all(conn)
    .await
}

async fn delete_organization(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let (actor, credential) = account_admin::administrator(&state, &headers).await?;
    let mut tx = state.pool.begin().await?;
    account_admin::lock_enabled_admins(&mut tx).await?;
    let rows = crate::locks::organizations(&mut tx, &[id], crate::locks::Mode::Write).await?;
    require_current_administrator(&mut tx, &credential).await?;
    if !rows.first().ok_or_else(not_found)?.deleted {
        sqlx::query(
            "UPDATE organizations SET suspended = true, deleted_at = clock_timestamp(),
             name = '[deleted]' WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "WITH locked AS MATERIALIZED (
                 SELECT id FROM service_accounts WHERE organization_id = $1 AND disabled_at IS NULL
                 ORDER BY id FOR NO KEY UPDATE
             )
             UPDATE service_accounts s SET disabled_at = clock_timestamp()
             FROM locked WHERE s.id = locked.id",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        // The lifecycle rows are kept because historical pushes, reviews and
        // audit records still refer to them. All public paths stop resolving.
        sqlx::query(
            "WITH locked AS MATERIALIZED (
                 SELECT id FROM repositories WHERE organization_id = $1 AND status <> 'deleted'
                 ORDER BY id FOR NO KEY UPDATE
             )
             UPDATE repositories r SET status = 'deleted', deleted_at = COALESCE(r.deleted_at, now()),
             updated_at = now() FROM locked WHERE r.id = locked.id",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        for table in ["repository_redirects", "repository_claims"] {
            sqlx::query(&format!("DELETE FROM {table} WHERE organization_id = $1"))
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(
            "UPDATE grants SET revoked_at = clock_timestamp(), revoked_by = $2
             WHERE scope_id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .bind(actor.id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "WITH locked AS MATERIALIZED (
                 SELECT id FROM ci_runners WHERE organization_id = $1 AND revoked_at IS NULL
                 ORDER BY id FOR NO KEY UPDATE
             )
             UPDATE ci_runners r SET revoked_at = clock_timestamp() FROM locked WHERE r.id = locked.id",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        // Runner rows precede runs, and both precede the audit chain (ADR 0018).
        crate::workflows::invalidate_runs(
            &mut tx,
            crate::workflows::RemovedScope::Organization,
            id,
        )
        .await?;
        for table in ["access_tokens", "ssh_keys"] {
            sqlx::query(&format!(
                "DELETE FROM {table} WHERE service_account_id IN
                 (SELECT id FROM service_accounts WHERE organization_id = $1)"
            ))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }
        remove_envelopes(&mut tx, "organization", id).await?;
        event_with(
            &mut tx,
            Some(id),
            actor.id,
            "organization.deleted",
            json!({"organization_id": id}),
        )
        .await?;
    }
    tx.commit().await?;
    finish_organization(&state, id)
        .await
        .map_err(cleanup_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn require_current_administrator(
    conn: &mut sqlx::PgConnection,
    credential: &[u8],
) -> ApiResult<()> {
    if !crate::lookup_session(conn, credential).await?.0.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "not permitted"));
    }
    Ok(())
}

async fn remove_envelopes(conn: &mut sqlx::PgConnection, kind: &str, id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "DELETE FROM stored_secrets WHERE data_key_id IN
         (SELECT id FROM secret_data_keys WHERE owner_kind = $1 AND owner_id = $2)",
    )
    .bind(kind)
    .bind(id)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM secret_data_keys WHERE owner_kind = $1 AND owner_id = $2")
        .bind(kind)
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not found")
}

fn cleanup_error(error: anyhow::Error) -> ApiError {
    tracing::warn!(%error, "identity erasure cleanup will retry");
    ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity erasure cleanup pending",
    )
}

async fn pending(pool: &sqlx::PgPool, table: &str, id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(&format!(
        "SELECT EXISTS (SELECT 1 FROM {table} WHERE id = $1
         AND deleted_at IS NOT NULL AND erasure_completed_at IS NULL)"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
}

async fn complete(pool: &sqlx::PgPool, table: &str, id: Uuid) -> sqlx::Result<()> {
    sqlx::query(&format!(
        "UPDATE {table} SET erasure_completed_at = clock_timestamp()
         WHERE id = $1 AND erasure_completed_at IS NULL"
    ))
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn shred(state: &AppState, kind: data_keys::OwnerKind, id: Uuid) -> anyhow::Result<()> {
    let directory = state.config.data_key_directory();
    if directory.as_os_str().is_empty() {
        let table = match kind {
            data_keys::OwnerKind::Account => "accounts",
            data_keys::OwnerKind::Organization => "organizations",
        };
        let has_key: bool = sqlx::query_scalar(&format!(
            "SELECT data_key_id IS NOT NULL FROM {table} WHERE id = $1"
        ))
        .bind(id)
        .fetch_one(&state.pool)
        .await?;
        anyhow::ensure!(!has_key, "owner-key custody directory is unavailable");
        return Ok(());
    }
    tokio::task::spawn_blocking(move || data_keys::shred(&directory, kind, id)).await??;
    Ok(())
}

async fn finish_account(state: &AppState, id: Uuid) -> anyhow::Result<()> {
    if pending(&state.pool, "accounts", id).await? {
        shred(state, data_keys::OwnerKind::Account, id).await?;
        complete(&state.pool, "accounts", id).await?;
    }
    Ok(())
}

async fn finish_organization(state: &AppState, id: Uuid) -> anyhow::Result<()> {
    if !pending(&state.pool, "organizations", id).await? {
        return Ok(());
    }
    shred(state, data_keys::OwnerKind::Organization, id).await?;
    let repositories: Vec<(Uuid, Uuid, Uuid)> = sqlx::query_as(
        "SELECT id, operation_id, created_by FROM repositories WHERE organization_id = $1 ORDER BY id",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    for (repository, operation, creator) in repositories {
        let storage = state.storage.clone();
        let guard = storage.lock_repository(repository).await?;
        let _guard = tokio::task::spawn_blocking(move || {
            storage.erase_repository(repository, operation)?;
            crate::changesets::erase_repository_payloads(storage.root(), repository)?;
            Ok::<_, anyhow::Error>(guard)
        })
        .await??;
        let mut tx = state.pool.begin().await?;
        sqlx::query("SET LOCAL synchronous_commit = on")
            .execute(&mut *tx)
            .await?;
        crate::journal_auth::retire_erased(&mut tx, repository).await?;
        for table in [
            "scion_edit_bindings",
            "scion_operations",
            "scion_refs",
            "scion_index_rebuilds",
            "cutover_revisions",
            "scion_changeset_files",
            "scion_changeset_parents",
            "scion_changesets",
        ] {
            sqlx::query(&format!("DELETE FROM {table} WHERE repository_id = $1"))
                .bind(repository)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;

        let mut tx = state.pool.begin().await?;
        crate::repositories::close_fork_pull_requests(
            &mut tx,
            repository,
            creator,
            "source organization deleted",
        )
        .await?;
        tx.commit().await?;
    }
    let objects = state.objects.clone();
    tokio::task::spawn_blocking(move || objects.erase_tenant(TenantId::new(id))).await??;
    complete(&state.pool, "organizations", id).await?;
    Ok(())
}

pub(crate) async fn require_storage_erasure_complete(
    conn: &mut sqlx::PgConnection,
) -> anyhow::Result<()> {
    let pending_erasure: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM repositories r JOIN organizations o ON o.id = r.organization_id \
         WHERE o.deleted_at IS NOT NULL AND o.erasure_completed_at IS NULL)",
    )
    .fetch_one(conn)
    .await?;
    anyhow::ensure!(!pending_erasure, "repository storage erasure is pending");
    Ok(())
}

pub(crate) async fn reconcile(state: &AppState) -> sqlx::Result<usize> {
    let mut errors = 0;
    for (table, account) in [("accounts", true), ("organizations", false)] {
        let ids: Vec<Uuid> = sqlx::query_scalar(&format!(
            "SELECT id FROM {table} WHERE deleted_at IS NOT NULL
             AND erasure_completed_at IS NULL ORDER BY id"
        ))
        .fetch_all(&state.pool)
        .await?;
        for id in ids {
            let result = if account {
                finish_account(state, id).await
            } else {
                finish_organization(state, id).await
            };
            if let Err(error) = result {
                errors += 1;
                let _ = cleanup_error(error);
            }
        }
    }
    Ok(errors)
}
