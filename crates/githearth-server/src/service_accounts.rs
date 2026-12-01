//! Organization-owned principals. The row survives revocation so audit
//! actors resolve after credential destruction.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, post},
};
use githearth_authz::Action;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    ApiError, ApiResult, AppState, AuditActor, event_with_actor, invalid, membership, ssh_keys,
};

const PATH: &str = "/api/v1/organizations/{org}/service-accounts";

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(PATH, post(create).get(list))
        .route(&format!("{PATH}/{{id}}"), delete(revoke))
        .route(&format!("{PATH}/{{id}}/grants"), post(grant))
        .route(&format!("{PATH}/{{id}}/ssh-keys"), post(register_ssh_key))
        .route(
            &format!("{PATH}/{{id}}/ssh-keys/{{key}}"),
            delete(revoke_ssh_key),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewService {
    name: String,
}

#[derive(Serialize, sqlx::FromRow)]
struct Service {
    id: Uuid,
    name: String,
    disabled: bool,
}

async fn owner(state: &AppState, headers: &HeaderMap, org: &str) -> ApiResult<membership::Loaded> {
    let (account, age) = crate::tokens::session_auth(&state.pool, headers).await?;
    let loaded = membership::load(state, account, age, org).await?;
    loaded.require(state, Action::OrganizationManageMembers)?;
    Ok(loaded)
}

async fn lock_owner<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
    org: &str,
) -> ApiResult<(Transaction<'a, Postgres>, membership::Loaded)> {
    let loaded = owner(state, headers, org).await?;
    let mut tx = state.pool.begin().await?;
    membership::lock_organization(&mut tx, loaded.org_id).await?;
    crate::locks::audit_actor(&mut tx, AuditActor::account(loaded.account.id)).await?;
    let loaded = membership::reauthorize(&mut tx, &loaded).await?;
    loaded.require(state, Action::OrganizationManageMembers)?;
    Ok((tx, loaded))
}

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "service account not found")
}

async fn require_live(tx: &mut Transaction<'_, Postgres>, org: Uuid, id: Uuid) -> ApiResult<()> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM service_accounts WHERE id = $1 AND organization_id = $2
         AND disabled_at IS NULL FOR NO KEY UPDATE",
    )
    .bind(id)
    .bind(org)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(not_found)?;
    Ok(())
}

async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org): Path<String>,
    axum::extract::Query(page): axum::extract::Query<crate::Page>,
) -> ApiResult<Json<Vec<Service>>> {
    let loaded = owner(&state, &headers, &org).await?;
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(invalid());
    }
    Ok(Json(
        sqlx::query_as(
            "SELECT id, name, disabled_at IS NOT NULL AS disabled FROM service_accounts
             WHERE organization_id = $1 AND ($2::uuid IS NULL OR id > $2)
             ORDER BY id LIMIT $3",
        )
        .bind(loaded.org_id)
        .bind(page.after)
        .bind(limit)
        .fetch_all(&state.pool)
        .await?,
    ))
}

async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org): Path<String>,
    Json(input): Json<NewService>,
) -> ApiResult<(StatusCode, Json<Service>)> {
    if !crate::tokens::name_ok(&input.name) {
        return Err(invalid());
    }
    let (mut tx, loaded) = lock_owner(&state, &headers, &org).await?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO service_accounts (id, organization_id, name, created_by) VALUES ($1,$2,$3,$4)",
    )
    .bind(id)
    .bind(loaded.org_id)
    .bind(&input.name)
    .bind(loaded.account.id)
    .execute(&mut *tx)
    .await?;
    event_with_actor(
        &mut tx,
        Some(loaded.org_id),
        AuditActor::service_account(id),
        "service_account.created",
        json!({"operator_id": loaded.account.id}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(Service {
            id,
            name: input.name,
            disabled: false,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewGrant {
    repository_id: Uuid,
    role: String,
}

async fn grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, id)): Path<(String, Uuid)>,
    Json(input): Json<NewGrant>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    if !matches!(input.role.as_str(), "read" | "write") {
        return Err(invalid());
    }
    let (mut tx, loaded) = lock_owner(&state, &headers, &org).await?;
    require_live(&mut tx, loaded.org_id, id).await?;
    let repository = crate::repositories::get(&mut tx, input.repository_id)
        .await?
        .filter(|repo| repo.organization_id == loaded.org_id)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "repository not found"))?;
    if !crate::repositories::lock_active(&mut tx, repository.id, false).await? {
        return Err(ApiError(StatusCode::NOT_FOUND, "repository not found"));
    }
    let grant = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO grants (id, role, subject_kind, subject_id, scope_kind, scope_id,
                              repository_id, granted_by)
         VALUES ($1, $2, 'service_account', $3, 'repository', $4, $5, $6)",
    )
    .bind(grant)
    .bind(input.role)
    .bind(id)
    .bind(loaded.org_id)
    .bind(repository.id)
    .bind(loaded.account.id)
    .execute(&mut *tx)
    .await?;
    event_with_actor(
        &mut tx,
        Some(loaded.org_id),
        AuditActor::service_account(id),
        "service_account.granted",
        json!({"operator_id": loaded.account.id, "grant_id": grant, "repository_id": repository.id}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({"id": grant}))))
}

async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, loaded) = lock_owner(&state, &headers, &org).await?;
    let disabled: Option<bool> = sqlx::query_scalar(
        "SELECT disabled_at IS NOT NULL FROM service_accounts WHERE id = $1 AND organization_id = $2 FOR NO KEY UPDATE",
    )
    .bind(id)
    .bind(loaded.org_id)
    .fetch_optional(&mut *tx)
    .await?;
    if !disabled.ok_or_else(not_found)? {
        sqlx::query("UPDATE service_accounts SET disabled_at = clock_timestamp() WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for table in ["access_tokens", "ssh_keys"] {
            sqlx::query(&format!(
                "DELETE FROM {table} WHERE service_account_id = $1"
            ))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "UPDATE grants SET revoked_at = clock_timestamp(), revoked_by = $2
             WHERE subject_kind = 'service_account' AND subject_id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .bind(loaded.account.id)
        .execute(&mut *tx)
        .await?;
        event_with_actor(
            &mut tx,
            Some(loaded.org_id),
            AuditActor::service_account(id),
            "service_account.deleted",
            json!({"operator_id": loaded.account.id}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn register_ssh_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, id)): Path<(String, Uuid)>,
    Json(input): Json<ssh_keys::NewSshKey>,
) -> ApiResult<(StatusCode, Json<ssh_keys::CreatedSshKey>)> {
    let (mut tx, loaded) = lock_owner(&state, &headers, &org).await?;
    require_live(&mut tx, loaded.org_id, id).await?;
    let key = ssh_keys::insert_key(
        &mut tx,
        AuditActor::service_account(id),
        Some(loaded.org_id),
        input,
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(key)))
}

async fn revoke_ssh_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, id, key)): Path<(String, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, loaded) = lock_owner(&state, &headers, &org).await?;
    require_live(&mut tx, loaded.org_id, id).await?;
    if sqlx::query(
        "UPDATE ssh_keys SET revoked_at = clock_timestamp()
         WHERE id = $1 AND service_account_id = $2 AND revoked_at IS NULL",
    )
    .bind(key)
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 0
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "ssh key not found"));
    }
    event_with_actor(
        &mut tx,
        Some(loaded.org_id),
        AuditActor::service_account(id),
        "ssh_key.revoked",
        json!({"key_id": key, "operator_id": loaded.account.id}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
