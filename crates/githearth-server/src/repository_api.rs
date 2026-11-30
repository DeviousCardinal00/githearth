use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use githearth_authz::{Action, Resource};
use githearth_core::RepositoryStatus;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Row};
use std::time::Duration;
use uuid::Uuid;

use crate::{
    ApiError, AppState, Page, authenticate, event, facts, has_nul, idempotency, invalid,
    repositories::{self, PathLookup},
    valid_path_param,
};

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not found")
}
fn org_not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not found")
}
/// The address belonged to a repository that moved to another organization.
fn moved_away() -> ApiError {
    ApiError(StatusCode::GONE, "this repository has moved")
}
pub(crate) fn is_moved_away(error: &ApiError) -> bool {
    error.status_code() == StatusCode::GONE && error.message() == moved_away().message()
}
fn not_active() -> ApiError {
    ApiError(StatusCode::CONFLICT, "repository is not active")
}
fn name_taken() -> ApiError {
    ApiError(StatusCode::CONFLICT, "repository name already taken")
}
pub(crate) fn gone() -> ApiError {
    ApiError(StatusCode::GONE, "repository is gone")
}

fn storage_error() -> ApiError {
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage operation failed",
    )
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewRepository {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    visibility: Option<String>,
    #[serde(default)]
    object_format: Option<String>,
}

pub(crate) fn valid_repo_name(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && name != "new"
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        && name != "."
        && name != ".."
        && !name.ends_with(".git")
}

#[derive(Serialize, Deserialize)]
pub(crate) struct RepositoryJson {
    id: Uuid,
    organization_id: Uuid,
    name: String,
    description: String,
    visibility: String,
    archived: bool,
    status: String,
    parent_repository_id: Option<Uuid>,
}

impl From<&repositories::RepositoryRow> for RepositoryJson {
    fn from(row: &repositories::RepositoryRow) -> Self {
        Self {
            id: row.id,
            organization_id: row.organization_id,
            name: row.name.clone(),
            description: row.description.clone(),
            visibility: row.visibility.clone(),
            archived: row.archived,
            status: row.status.as_str().to_owned(),
            parent_repository_id: row.parent_repository_id,
        }
    }
}

pub(crate) struct Loaded {
    pub(crate) actor_id: Uuid,
    pub(crate) auth_age: u64,
    pub(crate) org_id: Uuid,
    pub(crate) facts: crate::facts::Facts,
    pub(crate) repo: repositories::RepositoryRow,
}

pub(crate) async fn load_repo(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    name: &str,
) -> Result<Loaded, ApiError> {
    load_repo_with_facts(
        state,
        actor_id,
        auth_age,
        org_slug,
        name,
        async |conn, org_id| facts::load_in_transaction(conn, actor_id, org_id).await,
    )
    .await
}

async fn load_repo_with_facts(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    name: &str,
    load_facts: impl AsyncFnOnce(&mut PgConnection, Uuid) -> Result<Option<facts::Facts>, sqlx::Error>,
) -> Result<Loaded, ApiError> {
    let mut conn = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let loaded = load_repo_from_snapshot(
        state, &mut conn, actor_id, auth_age, org_slug, name, load_facts,
    )
    .await?;
    conn.commit().await?;
    Ok(loaded)
}

pub(crate) async fn load_repo_from_snapshot(
    state: &AppState,
    conn: &mut PgConnection,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    name: &str,
    load_facts: impl AsyncFnOnce(&mut PgConnection, Uuid) -> Result<Option<facts::Facts>, sqlx::Error>,
) -> Result<Loaded, ApiError> {
    if !valid_path_param(org_slug) || !valid_path_param(name) {
        return Err(invalid());
    }
    let org_id = sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
        .bind(org_slug)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(org_not_found)?;

    let path = repositories::lookup_path(conn, org_id, name).await?;
    let (org_id, repo, moved, exact) = match path {
        Some(PathLookup::Moved(repo, _)) => (repo.organization_id, Some(repo), true, false),
        Some(PathLookup::Repository { row, exact }) => (org_id, Some(row), false, exact),
        None => (org_id, None, false, false),
    };
    // Load the same principal (including token confinement) for the resolved
    // organization. A tombstone is visible only to readers of its destination.
    let facts = load_facts(conn, org_id).await?.ok_or_else(not_found)?;
    if facts::federation_unavailable(conn, &facts).await? {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            facts::FEDERATION_UNAVAILABLE,
        ));
    }
    let loaded = Loaded {
        actor_id,
        auth_age,
        org_id,
        facts,
        repo: repo.ok_or_else(not_found)?,
    };
    if !exact && !permitted(state, &loaded, Action::RepositoryRead) {
        return Err(not_found());
    }
    if moved {
        return Err(moved_away());
    }

    if is_gone(loaded.repo.status) {
        return if may_see_gone(state, &loaded) {
            Err(gone())
        } else {
            Err(not_found())
        };
    }

    Ok(loaded)
}

/// Whether a caller may learn that the path is gone rather than missing: it
/// may read the row, or it may restore it.
fn may_see_gone(state: &AppState, loaded: &Loaded) -> bool {
    permitted(state, loaded, Action::RepositoryRead)
        || permitted(state, loaded, Action::RepositoryRestore)
}

/// Whether the policy engine permits `action` for this row, with no
/// read-fallback rewriting of the result (unlike [`require`]).
pub(crate) fn permitted(state: &AppState, loaded: &Loaded, action: Action) -> bool {
    let authz_repo = repositories::authz_repository(&loaded.repo);
    state
        .authz
        .authorize(&loaded.facts.request(
            action,
            Resource::Repository(&authz_repo),
            Some(Duration::from_secs(loaded.auth_age)),
        ))
        .is_allowed()
}

fn is_gone(status: RepositoryStatus) -> bool {
    matches!(
        status,
        RepositoryStatus::Deleted | RepositoryStatus::Restoring
    )
}

/// Mutations must name the repository's current name; renamed-away names only redirect reads.
pub(crate) async fn load_current(
    state: &AppState,
    actor_id: Uuid,
    auth_age: u64,
    org_slug: &str,
    name: &str,
) -> Result<Loaded, ApiError> {
    let loaded = load_repo(state, actor_id, auth_age, org_slug, name).await?;
    if !loaded.repo.name.eq_ignore_ascii_case(name) {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found"));
    }
    Ok(loaded)
}

pub(crate) async fn load_current_account(
    state: &AppState,
    actor: &crate::Account,
    auth_age: u64,
    org_slug: &str,
    name: &str,
) -> Result<Loaded, ApiError> {
    let loaded = load_repo_with_facts(
        state,
        actor.id,
        auth_age,
        org_slug,
        name,
        async |conn, org_id| {
            facts::account_snapshot(
                conn,
                actor.id,
                org_id,
                actor.is_read_only(),
                actor.confinement.clone(),
            )
            .await
        },
    )
    .await?;
    if !loaded.repo.name.eq_ignore_ascii_case(name) {
        return Err(not_found());
    }
    Ok(loaded)
}

/// Resolve a repository by its immutable creation operation id, for resuming a
/// crashed mutation against the exact row it started on (never a newer repository
/// that has since reused the name).
pub(crate) async fn load_by_operation(
    state: &AppState,
    actor: &crate::Account,
    auth_age: u64,
    operation_id: Uuid,
) -> Result<Loaded, ApiError> {
    let mut conn = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let Some(repo) = repositories::find_by_operation(&mut conn, operation_id).await? else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found"));
    };
    let org_id = repo.organization_id;
    let Some(facts) = facts::account_snapshot(
        &mut conn,
        actor.id,
        org_id,
        actor.is_read_only(),
        actor.confinement.clone(),
    )
    .await?
    else {
        return Err(org_not_found());
    };
    conn.commit().await?;
    Ok(Loaded {
        actor_id: actor.id,
        auth_age,
        org_id,
        facts,
        repo,
    })
}

pub(crate) async fn require_destination_read(
    state: &AppState,
    conn: &mut PgConnection,
    actor: &crate::Account,
    auth_age: u64,
    repo: &repositories::RepositoryRow,
) -> Result<(), ApiError> {
    let facts = facts::account_snapshot(
        conn,
        actor.id,
        repo.organization_id,
        actor.is_read_only(),
        actor.confinement.clone(),
    )
    .await?
    .ok_or_else(not_found)?;
    repository_read_allowed(state, &facts, repo, Some(Duration::from_secs(auth_age)))
        .then_some(())
        .ok_or_else(not_found)
}

pub(crate) fn repository_read_allowed(
    state: &AppState,
    facts: &facts::Facts,
    repo: &repositories::RepositoryRow,
    auth_age: Option<Duration>,
) -> bool {
    let resource = repositories::authz_repository(repo);
    state
        .authz
        .authorize(&facts.request(
            Action::RepositoryRead,
            Resource::Repository(&resource),
            auth_age,
        ))
        .is_allowed()
}

pub(crate) async fn lock_requested_repository(
    conn: &mut PgConnection,
    loaded: &Loaded,
    writes_row: bool,
) -> Result<repositories::RepositoryRow, ApiError> {
    repositories::lock_row(conn, loaded.repo.id, writes_row)
        .await?
        .filter(|row| {
            row.organization_id == loaded.org_id && row.name.eq_ignore_ascii_case(&loaded.repo.name)
        })
        .ok_or_else(not_found)
}

pub(crate) async fn read_creation_state(
    state: &AppState,
    actor: &crate::Account,
    auth_age: u64,
    id: Uuid,
    org_id: Uuid,
    name: &str,
) -> Result<RepositoryStatus, ApiError> {
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let row = repositories::get(&mut tx, id)
        .await?
        .ok_or_else(not_found)?;
    if row.organization_id != org_id || !row.name.eq_ignore_ascii_case(name) {
        return Err(not_found());
    }
    // Creating is an unfinished mutation. An active row is a recovered
    // success, and any other status can produce a conflict.
    if row.status != RepositoryStatus::Creating {
        require_destination_read(state, &mut tx, actor, auth_age, &row).await?;
    }
    tx.commit().await?;
    Ok(row.status)
}

pub(crate) async fn authorize_name_conflict(
    state: &AppState,
    actor: &crate::Account,
    auth_age: u64,
    org_id: Uuid,
    name: &str,
) -> Result<(), ApiError> {
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    match repositories::lookup_path(&mut tx, org_id, name).await? {
        Some(PathLookup::Moved(row, _) | PathLookup::Repository { row, .. }) => {
            require_destination_read(state, &mut tx, actor, auth_age, &row).await?;
        }
        None => {}
    }
    tx.commit().await?;
    Ok(())
}

/// How to recover the repository identity from responses stored before it was
/// recorded separately. An empty legacy receipt has no trustworthy identity.
pub(crate) enum LegacyRepositoryReceipt {
    RepositoryId,
    Pull,
    PullComment,
    PullReview,
    AutoMerge,
    Issue,
    IssueComment,
    Empty,
}

impl LegacyRepositoryReceipt {
    async fn repository_id(
        self,
        conn: &mut PgConnection,
        value: &serde_json::Value,
    ) -> Result<Uuid, ApiError> {
        use LegacyRepositoryReceipt::*;

        let (field, query) = match self {
            RepositoryId => return receipt_id(value, "repository_id"),
            Empty => return Err(not_found()),
            Pull => (
                "id",
                "SELECT repository_id FROM pull_requests WHERE id = $1",
            ),
            PullComment => (
                "id",
                "SELECT p.repository_id FROM pull_request_comments c \
                 JOIN pull_requests p ON p.id = c.pull_request_id WHERE c.id = $1",
            ),
            PullReview => (
                "id",
                "SELECT p.repository_id FROM pull_request_reviews r \
                 JOIN pull_requests p ON p.id = r.pull_request_id WHERE r.id = $1",
            ),
            AutoMerge => (
                "pull_request_id",
                "SELECT repository_id FROM pull_requests WHERE id = $1",
            ),
            Issue => ("id", "SELECT repository_id FROM issues WHERE id = $1"),
            IssueComment => (
                "id",
                "SELECT i.repository_id FROM issue_comments c \
                 JOIN issues i ON i.id = c.issue_id WHERE c.id = $1",
            ),
        };
        sqlx::query_scalar(query)
            .bind(receipt_id(value, field)?)
            .fetch_optional(conn)
            .await?
            .ok_or_else(not_found)
    }
}

pub(crate) fn receipt_id(value: &serde_json::Value, field: &str) -> Result<Uuid, ApiError> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .and_then(|id| id.parse().ok())
        .ok_or_else(not_found)
}

/// Run a repository-scoped mutation. Reauthorize completed receipts against
/// their original repository, reading the repository and grants in one snapshot.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_idempotent<F, Fut>(
    state: &AppState,
    actor_id: Uuid,
    method: &str,
    path: &str,
    body: &[u8],
    key: Option<&str>,
    legacy: LegacyRepositoryReceipt,
    mutate: F,
) -> Result<(StatusCode, serde_json::Value), ApiError>
where
    F: FnOnce(idempotency::RepositoryIdem) -> Fut,
    Fut: std::future::Future<Output = Result<(StatusCode, serde_json::Value), ApiError>>,
{
    let (status, body, replay) =
        idempotency::run_with_replay(&state.pool, actor_id, method, path, body, key, |idem| {
            mutate(idempotency::RepositoryIdem(idem))
        })
        .await?;
    idempotency::authorize_repository_replay(
        state,
        replay,
        async |conn| legacy.repository_id(conn, &body).await,
        async |conn, org_id| facts::load_in_transaction(conn, actor_id, org_id).await,
        |_, _, _| Ok(()),
    )
    .await?;
    Ok((status, body))
}

/// Completed repository mutations identify their target by its stable id.
/// Delete receipts carry the creation operation id and access receipts use the
/// grant id, including for operations recorded before replay authorization.
pub(crate) async fn authorize_replay(
    state: &AppState,
    actor: &crate::Account,
    value: &serde_json::Value,
    replay: Option<idempotency::Replay>,
    grant_id: Option<Uuid>,
) -> Result<(), ApiError> {
    let Some(replay) = replay else {
        return Ok(());
    };
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let repo = if let Some(grant_id) = grant_id {
        let id = sqlx::query_scalar::<_, Uuid>(
            "SELECT repository_id FROM grants WHERE id = $1 AND repository_id IS NOT NULL",
        )
        .bind(grant_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(not_found)?;
        repositories::get(&mut tx, id).await?
    } else if let Some(id) = value.get("id") {
        let id = id
            .as_str()
            .and_then(|id| id.parse().ok())
            .ok_or_else(not_found)?;
        repositories::get(&mut tx, id).await?
    } else if let Some(operation_id) = replay.operation_id {
        repositories::find_by_operation(&mut tx, operation_id).await?
    } else {
        None
    }
    .ok_or_else(not_found)?;
    let recorded_org = value
        .get("organization_id")
        .map(|id| {
            id.as_str()
                .and_then(|id| id.parse().ok())
                .ok_or_else(not_found)
        })
        .transpose()?;
    authorize_receipt(state, &mut tx, actor, &repo, recorded_org, false).await?;
    tx.commit().await?;
    Ok(())
}

/// A receipt follows its repository id. A historical destination in another
/// organization also discloses that organization, so check its read policy.
pub(crate) async fn authorize_receipt(
    state: &AppState,
    conn: &mut PgConnection,
    actor: &crate::Account,
    repo: &repositories::RepositoryRow,
    recorded_org: Option<Uuid>,
    allow_restore: bool,
) -> Result<(), ApiError> {
    let facts = facts::account_snapshot(
        conn,
        actor.id,
        repo.organization_id,
        actor.is_read_only(),
        actor.confinement.clone(),
    )
    .await?
    .ok_or_else(not_found)?;
    // For an unchanged restore path, check restore authority without the
    // freshness gate. Returning a stored receipt performs no mutation.
    let can_read_receipt = repository_read_allowed(state, &facts, repo, None)
        || (allow_restore && crate::repository_restore::may_restore(state, &facts, repo, 0));
    if !can_read_receipt {
        return Err(not_found());
    }
    if let Some(org_id) = recorded_org.filter(|org_id| *org_id != repo.organization_id) {
        let facts = facts::account_snapshot(
            conn,
            actor.id,
            org_id,
            actor.is_read_only(),
            actor.confinement.clone(),
        )
        .await?
        .ok_or_else(not_found)?;
        if !state
            .authz
            .authorize(&facts.on_organization(Action::OrganizationRead, None))
            .is_allowed()
        {
            return Err(not_found());
        }
    }
    Ok(())
}

pub(crate) fn require(state: &AppState, loaded: &Loaded, action: Action) -> Result<(), ApiError> {
    let authz_repo = repositories::authz_repository(&loaded.repo);
    let request = loaded.facts.request(
        action,
        Resource::Repository(&authz_repo),
        Some(Duration::from_secs(loaded.auth_age)),
    );
    let decision = state.authz.authorize(&request);
    if decision.is_allowed() {
        return Ok(());
    }
    // Keep the engine's reason: a `sensitive` action refused only because the
    // session is stale becomes the re-authentication envelope, so the API and
    // the pages can prompt for a password instead of reporting a plain denial.
    // The forbid fires for every stale caller, so the engine is also asked
    // whether a fresh password would actually allow it; a caller without the
    // grant is still denied and falls through to the ordinary refusal below.
    if decision.denied_for_fresh_auth() && state.authz.allows_if_fresh(&request) {
        return Err(crate::reauthentication_required());
    }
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

/// The same load as [`load_repo`], for an authenticated token subject. The API
/// read path accepts a service-account or run token as well as an account.
pub(crate) async fn load_repo_actor(
    state: &AppState,
    actor: &crate::Actor,
    auth_age: u64,
    org_slug: &str,
    name: &str,
) -> Result<Loaded, ApiError> {
    load_repo_with_facts(
        state,
        actor.account_id().unwrap_or(Uuid::nil()),
        auth_age,
        org_slug,
        name,
        async |conn, org_id| facts::load_actor_in_transaction(conn, actor, org_id).await,
    )
    .await
}

pub(crate) async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_slug): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<RepositoryJson>), ApiError> {
    let input: NewRepository = serde_json::from_slice(&body).map_err(|_| invalid())?;

    if !valid_path_param(&org_slug) {
        return Err(invalid());
    }
    if !valid_repo_name(&input.name)
        || input.description.chars().count() > 1000
        || has_nul(&input.description)
    {
        return Err(invalid());
    }
    if let Some(ref v) = input.visibility
        && !matches!(v.as_str(), "private" | "internal" | "public")
    {
        return Err(invalid());
    }
    if let Some(ref v) = input.object_format
        && !matches!(v.as_str(), "sha1" | "sha256")
    {
        return Err(invalid());
    }
    if state.scion.is_some() && input.object_format.is_some() {
        return Err(invalid());
    }
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let actor = &actor;

    let mut conn = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let org_id = sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
        .bind(&org_slug)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(org_not_found)?;

    // The per-organization API budget is charged by the `/api/v1` middleware,
    // after resolving this path's organization, so every route is charged once.

    let Some(facts) = facts::account_snapshot(
        &mut conn,
        actor.id,
        org_id,
        actor.is_read_only(),
        actor.confinement.clone(),
    )
    .await?
    else {
        return Err(org_not_found());
    };
    let decision = state.authz.authorize(&facts.request(
        Action::RepositoryCreate,
        Resource::Organization,
        Some(Duration::from_secs(auth_age)),
    ));
    if !decision.is_allowed() {
        // Do not mask an authorization failure as a missing organization: an
        // organization member who lacks the grant gets 403, only a stranger
        // gets 404 (issue #133).
        if facts.account.organizations.contains(&org_id) {
            return Err(ApiError(StatusCode::FORBIDDEN, "not permitted"));
        }
        return Err(org_not_found());
    }

    conn.commit().await?;
    let state = &state;
    let key = idempotency::extract_key(&headers).transpose()?;
    let name = input.name.as_str();
    let (status, value, replay) = idempotency::run_with_replay(
        &state.pool,
        actor.id,
        "POST",
        &format!("/api/v1/organizations/{org_slug}/repositories"),
        &body,
        key,
        |idem| async move {
            let visibility = input.visibility.as_deref().unwrap_or("private");
            let object_format = input.object_format.as_deref().unwrap_or("sha1");
            let object_format_enum = repositories::object_format(object_format);
            let description = &input.description;

            let mut tx = state.pool.begin().await?;
            let repo = match idem.prior_operation_id {
                // An abandoned attempt left a `creating` row; continue it instead of a second one.
                Some(operation_id) => {
                    let repo = repositories::find_by_operation(&mut tx, operation_id)
                        .await?
                        .ok_or_else(not_found)?;
                    if repo.organization_id != org_id || !repo.name.eq_ignore_ascii_case(name) {
                        return Err(not_found());
                    }
                    // A previously deleted repository must never be resurrected.
                    if matches!(
                        repo.status,
                        RepositoryStatus::Deleted | RepositoryStatus::Deleting
                    ) {
                        return Err(not_found());
                    }
                    // Refresh updated_at before storage so the reconciler (which
                    // visits only rows older than its grace) does not redo this
                    // create against the same tmp/<operation> while we build it.
                    if !repositories::touch(&mut tx, repo.id).await? {
                        return Err(not_found());
                    }
                    repo
                }
                None => {
                    let operation_id = Uuid::new_v4();
                    if !idem.record_operation(&mut tx, operation_id).await? {
                        return Err(idempotency::claim_lost());
                    }
                    match repositories::insert_creating_with_format(
                        &mut tx,
                        org_id,
                        name,
                        actor.id,
                        operation_id,
                        visibility,
                        description,
                        object_format,
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(e) => {
                            // 23505 is the name already being taken; `RowNotFound`
                            // is a name a transfer has just claimed at `org_id`.
                            if e.as_database_error()
                                .is_some_and(|d| d.code().as_deref() == Some("23505"))
                                || matches!(e, sqlx::Error::RowNotFound)
                            {
                                tx.rollback().await?;
                                authorize_name_conflict(state, actor, auth_age, org_id, name)
                                    .await?;
                                return Err(name_taken());
                            }
                            return Err(e.into());
                        }
                    }
                }
            };
            if state.scion.is_some() {
                // Native storage is allocated by the first edit. Activate the
                // repository before taking the audit-chain lock.
                repositories::set_status(
                    &mut tx,
                    repo.id,
                    RepositoryStatus::Creating,
                    RepositoryStatus::Active,
                )
                .await?;
            }
            // Only the first attempt emits repository.created; a resume reuses
            // the already-committed row and must not replay the event.
            if idem.prior_operation_id.is_none() {
                event(&mut tx, Some(org_id), actor.id, "repository.created").await?;
            }
            if state.scion.is_some() {
                // Publish the empty repository and receipt in one commit.
                let row = repositories::get(&mut tx, repo.id)
                    .await?
                    .ok_or_else(not_found)?;
                let status = StatusCode::CREATED;
                let body = serde_json::to_value(RepositoryJson::from(&row)).unwrap();
                if !idem.store(&mut tx, status, &body).await? {
                    return Err(idempotency::claim_lost());
                }
                tx.commit().await?;
                return Ok((status, body));
            }
            let operation_id = repo.operation_id;
            tx.commit().await?;

            // Acquire the per-repository filesystem lock and re-check the
            // row's status: a later delete may have already removed it, and
            // a stale handler must never recreate the directory of a deleted
            // repository. The guard is then moved into the blocking worker,
            // so a cancelled request cannot drop the lock while the directory
            // operator is still running.
            let repo_id = repo.id;
            let storage = state.storage.clone();
            let guard = storage
                .lock_repository(repo_id)
                .await
                .map_err(|_| storage_error())?;
            let current_status =
                read_creation_state(state, actor, auth_age, repo_id, org_id, name).await?;
            match current_status {
                RepositoryStatus::Creating => {
                    tokio::task::spawn_blocking(move || {
                        let _guard = guard;
                        storage.create(repo_id, operation_id, object_format_enum)
                    })
                    .await
                    .map_err(|_| {
                        ApiError(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "storage operation failed",
                        )
                    })?
                    // ADR 0003: stay `creating` so the reconciler redoes the create; `failed` only after repeated failures.
                    .map_err(|_| {
                        ApiError(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "repository storage unavailable",
                        )
                    })?;
                }
                // Finished elsewhere (a concurrent retry): nothing to create.
                RepositoryStatus::Active => drop(guard),
                _ => {
                    drop(guard);
                    return Err(not_active());
                }
            }

            // Store the response atomically with the mark-active step (ADR 0003).
            let mut tx = state.pool.begin().await?;
            repositories::set_status(
                &mut tx,
                repo.id,
                RepositoryStatus::Creating,
                RepositoryStatus::Active,
            )
            .await?;
            let row = repositories::get(&mut tx, repo.id)
                .await?
                .ok_or(ApiError(StatusCode::NOT_FOUND, "not found"))?;
            if row.organization_id != org_id
                || !row.name.eq_ignore_ascii_case(name)
                || row.status != RepositoryStatus::Active
            {
                return Err(not_found());
            }
            let result = RepositoryJson::from(&row);
            let status = StatusCode::CREATED;
            let body = serde_json::to_value(&result).unwrap();
            if !idem.store(&mut tx, status, &body).await? {
                return Err(idempotency::claim_lost());
            }
            tx.commit().await?;
            Ok((status, body))
        },
    )
    .await?;
    authorize_replay(state, actor, &value, replay, None).await?;
    Ok((status, Json(serde_json::from_value(value).unwrap())))
}

pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_slug): Path<String>,
    Query(page): Query<Page>,
) -> Result<Json<Vec<RepositoryJson>>, ApiError> {
    if !valid_path_param(&org_slug) {
        return Err(invalid());
    }
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(invalid());
    }

    let mut conn = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let org_id = sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
        .bind(&org_slug)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(org_not_found)?;

    let Some(facts) = facts::account_snapshot(
        &mut conn,
        actor.id,
        org_id,
        actor.is_read_only(),
        actor.confinement.clone(),
    )
    .await?
    else {
        return Err(org_not_found());
    };
    if !state
        .authz
        .authorize(&facts.request(
            Action::OrganizationRead,
            Resource::Organization,
            Some(Duration::from_secs(auth_age)),
        ))
        .is_allowed()
    {
        return Err(org_not_found());
    }

    let rows = repositories::list(&mut conn, org_id, page.after, limit).await?;
    let mut result = Vec::new();
    for row in &rows {
        let authz_repo = repositories::authz_repository(row);
        let decision = state.authz.authorize(&facts.request(
            Action::RepositoryRead,
            Resource::Repository(&authz_repo),
            Some(Duration::from_secs(auth_age)),
        ));
        if decision.is_allowed() {
            result.push(RepositoryJson::from(row));
        }
    }
    conn.commit().await?;
    Ok(Json(result))
}

pub(crate) async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, name)): Path<(String, String)>,
) -> Result<Json<RepositoryJson>, ApiError> {
    let (actor, auth_age) =
        crate::authenticate_actor(&state.pool, &headers, crate::Transport::Api).await?;
    let loaded = load_repo_actor(&state, &actor, auth_age, &org_slug, &name).await?;
    require(&state, &loaded, Action::RepositoryRead)?;
    Ok(Json(RepositoryJson::from(&loaded.repo)))
}

/// Where a transfer target stands, relative to the source organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetAccess {
    /// The caller may create repositories in the target organization.
    MayCreate,
    /// A member of the target who lacks `repository.create`.
    Denied,
    /// Not a member at all: the target is reported exactly as a missing one.
    Unknown,
}

/// Whether the caller may create in `target_org`, asked of the engine the same
/// way the create and fork handlers ask it, including the in-transaction
/// re-authorization every mutation does after locking.
pub(crate) async fn target_access(
    conn: &mut PgConnection,
    state: &AppState,
    actor: Uuid,
    auth_age: u64,
    target_org: Uuid,
    in_transaction: bool,
) -> Result<TargetAccess, ApiError> {
    let facts = if in_transaction {
        facts::load_in_transaction(conn, actor, target_org).await?
    } else {
        facts::load(conn, actor, target_org).await?
    };
    let Some(facts) = facts else {
        return Ok(TargetAccess::Unknown);
    };
    let permitted = state
        .authz
        .authorize(&facts.request(
            Action::RepositoryCreate,
            Resource::Organization,
            Some(Duration::from_secs(auth_age)),
        ))
        .is_allowed();
    if permitted {
        return Ok(TargetAccess::MayCreate);
    }
    // A member who lacks the grant is a refusal; a stranger to the target only
    // learns that it does not exist, like every other organization endpoint.
    if facts.account.organizations.contains(&target_org) {
        Ok(TargetAccess::Denied)
    } else {
        Ok(TargetAccess::Unknown)
    }
}

/// The refusal a target the caller may not create in gives. Both the outer
/// check and the in-transaction re-check answer the same way.
pub(crate) fn target_refusal(access: TargetAccess) -> ApiError {
    match access {
        // The route names the source repository: a stranger to the target must
        // not be able to tell it apart from a missing source.
        TargetAccess::MayCreate => not_found(),
        TargetAccess::Denied => ApiError(StatusCode::FORBIDDEN, "not permitted"),
        TargetAccess::Unknown => not_found(),
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateRepository {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

pub(crate) async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, name)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<RepositoryJson>, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let actor = &actor;
    let state = &state;
    let body = &body;
    let key = idempotency::extract_key(&headers).transpose()?;
    let path_str = format!("/api/v1/organizations/{org_slug}/repositories/{name}");

    let (org_slug, name) = (org_slug.as_str(), name.as_str());
    let (_, value, replay) = idempotency::run_with_replay(
        &state.pool,
        actor.id,
        "PATCH",
        &path_str,
        body,
        key,
        |idem| async move {
            let input: UpdateRepository = serde_json::from_slice(body).map_err(|_| invalid())?;

            if let Some(ref new_name) = input.name
                && !valid_repo_name(new_name)
            {
                return Err(invalid());
            }
            if let Some(ref desc) = input.description
                && (desc.chars().count() > 1000 || has_nul(desc))
            {
                return Err(invalid());
            }

            let loaded = load_current_account(state, actor, auth_age, org_slug, name).await?;
            require(state, &loaded, Action::RepositoryUpdate)?;

            if loaded.repo.status != RepositoryStatus::Active {
                require(state, &loaded, Action::RepositoryRead)?;
                return Err(not_active());
            }

            let mut tx = state.pool.begin().await?;
            crate::locks::audit_actor(&mut tx, crate::AuditActor::account(loaded.actor_id)).await?;
            if let Some(ref new_name) = input.name {
                repositories::lock_name(&mut tx, loaded.org_id, new_name).await?;
            }
            let current = lock_requested_repository(&mut tx, &loaded, true).await?;
            if current.status != RepositoryStatus::Active {
                tx.rollback().await?;
                authorize_name_conflict(state, actor, auth_age, loaded.org_id, name).await?;
                return Err(not_active());
            }
            if let Some(ref new_name) = input.name {
                match repositories::rename_locked(&mut tx, &current, new_name).await {
                    Err(e)
                        if e.as_database_error()
                            .is_some_and(|d| d.code().as_deref() == Some("23505"))
                            || matches!(e, sqlx::Error::RowNotFound) =>
                    {
                        tx.rollback().await?;
                        authorize_name_conflict(state, actor, auth_age, loaded.org_id, new_name)
                            .await?;
                        return Err(name_taken());
                    }
                    Err(e) => return Err(e.into()),
                    Ok(_) => {}
                }
            }
            if let Some(ref desc) = input.description {
                repositories::set_description(&mut tx, loaded.repo.id, desc).await?;
            }
            event(
                &mut tx,
                Some(loaded.org_id),
                loaded.actor_id,
                "repository.updated",
            )
            .await?;
            let updated = repositories::get(&mut tx, loaded.repo.id).await?.unwrap();
            let result_json = RepositoryJson::from(&updated);
            let status = StatusCode::OK;
            let body = serde_json::to_value(&result_json).unwrap();
            if !idem.store(&mut tx, status, &body).await? {
                return Err(idempotency::claim_lost());
            }
            tx.commit().await?;
            Ok((status, body))
        },
    )
    .await?;
    authorize_replay(state, actor, &value, replay, None).await?;
    Ok(Json(serde_json::from_value(value).unwrap()))
}

macro_rules! archive_handler {
    ($name:ident, $archived:literal) => {
        pub(crate) async fn $name(
            State(state): State<AppState>,
            headers: HeaderMap,
            Path((org_slug, name)): Path<(String, String)>,
        ) -> Result<(StatusCode, Json<RepositoryJson>), ApiError> {
            let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
            let actor = &actor;

            let suffix = if $archived { "archive" } else { "unarchive" };
            let path_str = format!("/api/v1/organizations/{org_slug}/repositories/{name}/{suffix}");
            let state = &state;
            let key = idempotency::extract_key(&headers).transpose()?;

            let (org_slug, name) = (org_slug.as_str(), name.as_str());
            let (status, value, replay) = idempotency::run_with_replay(
                &state.pool,
                actor.id,
                "POST",
                &path_str,
                b"",
                key,
                |idem| async move {
                    let loaded = load_current_account(state, actor, auth_age, org_slug, name).await?;
                    let action = if $archived {
                        Action::RepositoryArchive
                    } else {
                        Action::RepositoryUnarchive
                    };
                    require(state, &loaded, action)?;

                    if loaded.repo.status != RepositoryStatus::Active {
                        require(state, &loaded, Action::RepositoryRead)?;
                        return Err(not_active());
                    }

                    let mut tx = state.pool.begin().await?;
                    let current = lock_requested_repository(&mut tx, &loaded, true).await?;
                    if current.status != RepositoryStatus::Active {
                        tx.rollback().await?;
                        authorize_name_conflict(state, actor, auth_age, loaded.org_id, name).await?;
                        return Err(not_active());
                    }
                    if current.archived == $archived {
                        let result_json = RepositoryJson::from(&current);
                        let status = StatusCode::OK;
                        let body = serde_json::to_value(&result_json).unwrap();
                        if !idem.store(&mut tx, status, &body).await? {
                            return Err(idempotency::claim_lost());
                        }
                        tx.commit().await?;
                        return Ok((status, body));
                    }

                    repositories::set_archived(&mut tx, loaded.repo.id, $archived).await?;
                    let event_kind = if $archived {
                        "repository.archived"
                    } else {
                        "repository.unarchived"
                    };
                    event(&mut tx, Some(loaded.org_id), loaded.actor_id, event_kind).await?;
                    // Maintenance skips archived repositories (ADR 0013), so an
                    // unarchive asks for a run rather than waiting a whole
                    // interval. The dedupe key keeps it to one run either way.
                    if !$archived {
                        crate::jobs::enqueue(
                            &mut tx,
                            Some(loaded.org_id),
                            crate::housekeeping::JOB_KIND,
                            serde_json::json!({ "repository_id": loaded.repo.id }),
                            &loaded.repo.id.to_string(),
                            None,
                        )
                        .await?;
                    }
                    let updated = repositories::get(&mut tx, loaded.repo.id).await?.unwrap();
                    let result_json = RepositoryJson::from(&updated);
                    let status = StatusCode::OK;
                    let body = serde_json::to_value(&result_json).unwrap();
                    if !idem.store(&mut tx, status, &body).await? {
                        return Err(idempotency::claim_lost());
                    }
                    tx.commit().await?;
                    Ok((status, body))
                },
            )
            .await?;
            authorize_replay(state, actor, &value, replay, None).await?;
            Ok((status, Json(serde_json::from_value(value).unwrap())))
        }
    };
}

archive_handler!(archive, true);
archive_handler!(unarchive, false);

pub(crate) async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, name)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let actor = &actor;
    let state = &state;
    let path_str = format!("/api/v1/organizations/{org_slug}/repositories/{name}");
    let key = idempotency::extract_key(&headers).transpose()?;

    let (org_slug, name) = (org_slug.as_str(), name.as_str());
    let (status, value, replay) = idempotency::run_with_replay(
        &state.pool,
        actor.id,
        "DELETE",
        &path_str,
        b"",
        key,
        |idem| async move {
            // A crashed delete records the target's operation id, so the retry
            // resolves the exact repository (never a newer one reusing its name)
            // and resumes instead of starting over.
            let resuming = idem.prior_operation_id.is_some();
            let loaded = match idem.prior_operation_id {
                Some(operation_id) => {
                    load_by_operation(state, actor, auth_age, operation_id).await?
                }
                None => load_current_account(state, actor, auth_age, org_slug, name).await?,
            };
            require(state, &loaded, Action::RepositoryDelete)?;

            if resuming {
                require(state, &loaded, Action::RepositoryRead)?;
            }

            let mut was_failed = false;
            if !resuming {
                // A `failed` repository must be deletable, or its name stays reserved forever.
                if !matches!(
                    loaded.repo.status,
                    RepositoryStatus::Active | RepositoryStatus::Failed
                ) {
                    require(state, &loaded, Action::RepositoryRead)?;
                    return Err(not_active());
                }
                was_failed = loaded.repo.status == RepositoryStatus::Failed;

                let mut tx = state.pool.begin().await?;
                if !crate::locks::live_organizations(
                    &mut tx,
                    &[loaded.org_id],
                    crate::locks::Mode::Share,
                )
                .await?
                {
                    return Err(not_found());
                }
                crate::locks::audit_actor(&mut tx, crate::AuditActor::account(loaded.actor_id))
                    .await?;
                lock_requested_repository(&mut tx, &loaded, true).await?;
                if !repositories::set_status(
                    &mut tx,
                    loaded.repo.id,
                    loaded.repo.status,
                    RepositoryStatus::Deleting,
                )
                .await?
                {
                    tx.rollback().await?;
                    authorize_name_conflict(state, actor, auth_age, loaded.org_id, name).await?;
                    return Err(not_active());
                }
                let closed = if state.scion.is_some() {
                    // A Scion deletion is a database tombstone. Housekeeping
                    // expires the history and then removes its content.
                    repositories::mark_deleted(&mut tx, loaded.repo.id, loaded.actor_id)
                        .await?
                        .ok_or_else(not_active)?
                } else {
                    Vec::new()
                };
                crate::workflows::invalidate_runs(
                    &mut tx,
                    crate::workflows::RemovedScope::Repository,
                    loaded.repo.id,
                )
                .await?;
                if !idem
                    .record_operation(&mut tx, loaded.repo.operation_id)
                    .await?
                {
                    return Err(idempotency::claim_lost());
                }
                repositories::audit_repository_deletion(
                    &mut tx,
                    loaded.actor_id,
                    Some(loaded.org_id),
                    closed,
                )
                .await?;
                if state.scion.is_some() {
                    let status = StatusCode::NO_CONTENT;
                    let body = serde_json::Value::Null;
                    if !idem.store(&mut tx, status, &body).await? {
                        return Err(idempotency::claim_lost());
                    }
                    sqlx::query("SET LOCAL synchronous_commit = on")
                        .execute(&mut *tx)
                        .await?;
                    repositories::commit_with_repository_lock(tx, state.maintenance.track_write())
                        .await?;
                    return Ok((status, body));
                }
                tx.commit().await?;
            } else {
                if !matches!(
                    loaded.repo.status,
                    RepositoryStatus::Deleting | RepositoryStatus::Deleted
                ) {
                    require(state, &loaded, Action::RepositoryRead)?;
                    return Err(not_active());
                }
                // Refresh updated_at before storage so the reconciler (which
                // visits only rows older than its grace) does not move the same
                // directory to trash while we trash it below.
                let mut tx = state.pool.begin().await?;
                if !repositories::touch(&mut tx, loaded.repo.id).await? {
                    return Err(not_found());
                }
                tx.commit().await?;
            }

            // A failed create never produced a directory; a resumed delete may
            // already have moved it to trash, so a missing source is not an error.
            // The per-repository lock is held by the blocking worker so a
            // cancelled request cannot drop it while the directory operator is
            // still running.
            let repo_id = loaded.repo.id;
            let storage = state.storage.clone();
            let guard = storage
                .lock_repository(repo_id)
                .await
                .map_err(|_| storage_error())?;
            let trash_result = tokio::task::spawn_blocking(move || {
                let _guard = guard;
                if was_failed {
                    return Ok(());
                }
                match storage.trash(repo_id) {
                    Ok(_) => Ok(()),
                    Err(githearth_git::StorageError::Io(e))
                        if e.kind() == std::io::ErrorKind::NotFound =>
                    {
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            })
            .await
            .map_err(|_| {
                ApiError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "storage operation failed",
                )
            })?;

            match trash_result {
                Ok(_) => {
                    // Store the response atomically with the mark-deleted step.
                    let mut tx = state.pool.begin().await?;
                    repositories::finish_delete(&mut tx, repo_id, loaded.actor_id).await?;
                    let status = StatusCode::NO_CONTENT;
                    let body = serde_json::Value::Null;
                    if !idem.store(&mut tx, status, &body).await? {
                        return Err(idempotency::claim_lost());
                    }
                    tx.commit().await?;
                    Ok((status, body))
                }
                Err(_) => Err(ApiError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "repository storage unavailable",
                )),
            }
        },
    )
    .await?;
    authorize_replay(state, actor, &value, replay, None).await?;
    Ok(status)
}

/// Restore a deleted repository from trash (U23c). Shares the operation with
/// the browser form and the CLI; this handler adds authentication,
/// idempotency and the JSON envelope only.
pub(crate) async fn restore(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, name)): Path<(String, String)>,
) -> Result<(StatusCode, Json<RepositoryJson>), ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let actor = &actor;
    let state = &state;
    let path_str = format!("/api/v1/organizations/{org_slug}/repositories/{name}/restore");
    let key = idempotency::extract_key(&headers).transpose()?;

    let (org_slug, name) = (org_slug.as_str(), name.as_str());
    let (status, value, replay) = idempotency::run_with_replay(
        &state.pool,
        actor.id,
        "POST",
        &path_str,
        b"",
        key,
        |idem| async move {
            let row = crate::repository_restore::restore_repository_scoped(
                state,
                actor,
                auth_age,
                org_slug,
                name,
                idem.prior_operation_id,
                Some(&idem),
            )
            .await?;
            let result_json = RepositoryJson::from(&row);
            let status = StatusCode::OK;
            let body = serde_json::to_value(&result_json).unwrap();
            let mut tx = state.pool.begin().await?;
            if !idem.store(&mut tx, status, &body).await? {
                return Err(idempotency::claim_lost());
            }
            tx.commit().await?;
            Ok((status, body))
        },
    )
    .await?;
    let receipt: RepositoryJson = serde_json::from_value(value).unwrap();
    if replay.is_some() {
        let mut tx = state
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let org_id: Uuid = sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
            .bind(org_slug)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(not_found)?;
        let repo = repositories::get(&mut tx, receipt.id)
            .await?
            .ok_or_else(not_found)?;
        let unchanged = org_id == receipt.organization_id
            && repo.organization_id == org_id
            && receipt.name.eq_ignore_ascii_case(name)
            && repo.name.eq_ignore_ascii_case(name);
        authorize_receipt(
            state,
            &mut tx,
            actor,
            &repo,
            Some(receipt.organization_id),
            unchanged,
        )
        .await?;
        tx.commit().await?;
    }
    Ok((status, Json(receipt)))
}

#[derive(Serialize, Deserialize)]
pub(crate) struct AccessGrant {
    id: Uuid,
    subject_kind: String,
    subject_id: Uuid,
    role: String,
    expires_at: Option<String>,
    granted_by: Uuid,
    created_at: Option<String>,
}

// Timestamps are rendered in UTC whatever the session time zone is.
const GRANT_COLUMNS: &str = "id, subject_kind, subject_id, role, granted_by, \
 to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS expires_at, \
 to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at";

impl AccessGrant {
    fn from_row(row: &sqlx::postgres::PgRow) -> Self {
        AccessGrant {
            id: row.get("id"),
            subject_kind: row.get("subject_kind"),
            subject_id: row.get("subject_id"),
            role: row.get("role"),
            expires_at: row.get("expires_at"),
            granted_by: row.get("granted_by"),
            created_at: row.get("created_at"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantAccessBody {
    subject_kind: String,
    subject_id: Uuid,
    role: String,
    expires_at: Option<String>,
}

pub(crate) async fn list_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, name)): Path<(String, String)>,
    Query(page): Query<Page>,
) -> Result<Json<Vec<AccessGrant>>, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let loaded = load_repo_from_snapshot(
        &state,
        &mut tx,
        actor.id,
        auth_age,
        &org_slug,
        &name,
        async |conn, org_id| {
            facts::account_snapshot(
                conn,
                actor.id,
                org_id,
                actor.is_read_only(),
                actor.confinement.clone(),
            )
            .await
        },
    )
    .await?;
    require(&state, &loaded, Action::RepositoryManageAccess)?;

    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(invalid());
    }

    let rows = sqlx::query::<sqlx::Postgres>(&format!(
        "SELECT {GRANT_COLUMNS} FROM grants \
         WHERE repository_id = $1 AND revoked_at IS NULL \
         AND (expires_at IS NULL OR expires_at > clock_timestamp()) \
         AND ($2::uuid IS NULL OR id > $2) ORDER BY id LIMIT $3"
    ))
    .bind(loaded.repo.id)
    .bind(page.after)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;
    let grants = rows.iter().map(AccessGrant::from_row).collect();
    Ok(Json(grants))
}

pub(crate) async fn grant_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, name)): Path<(String, String)>,
    body: Bytes,
) -> Result<(StatusCode, Json<AccessGrant>), ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let actor = &actor;
    let state = &state;
    let body = &body;
    let key = idempotency::extract_key(&headers).transpose()?;
    let path_str = format!("/api/v1/organizations/{org_slug}/repositories/{name}/access");

    let (org_slug, name) = (org_slug.as_str(), name.as_str());
    let (status, value, replay) = idempotency::run_with_replay(
        &state.pool,
        actor.id,
        "POST",
        &path_str,
        body,
        key,
        |idem| async move {
            let input: GrantAccessBody =
                serde_json::from_slice(body).map_err(|_| invalid())?;

            if !matches!(input.subject_kind.as_str(), "account" | "team") {
                return Err(invalid());
            }
            if !matches!(
                input.role.as_str(),
                "read" | "triage" | "write" | "maintain" | "admin"
            ) {
                return Err(invalid());
            }

            let loaded = load_current_account(state, actor, auth_age, org_slug, name).await?;
            require(state, &loaded, Action::RepositoryManageAccess)?;

            if loaded.repo.status != RepositoryStatus::Active {
                require(state, &loaded, Action::RepositoryRead)?;
                return Err(not_active());
            }

            let mut tx = state.pool.begin().await?;
            let current = lock_requested_repository(&mut tx, &loaded, false).await?;
            if current.status != RepositoryStatus::Active {
                tx.rollback().await?;
                authorize_name_conflict(state, actor, auth_age, loaded.org_id, name).await?;
                return Err(not_active());
            }

            sqlx::query(
                "UPDATE grants SET revoked_at = clock_timestamp(), revoked_by = $1 \
                 WHERE repository_id = $2 AND subject_kind = $3 AND subject_id = $4 \
                 AND revoked_at IS NULL",
            )
            .bind(actor.id)
            .bind(loaded.repo.id)
            .bind(&input.subject_kind)
            .bind(input.subject_id)
            .execute(&mut *tx)
            .await?;

            let grant_id = Uuid::new_v4();
            // The trigger rejects bad subjects/roles (23514); PostgreSQL rejects a bad expires_at (22007/22008).
            sqlx::query(
                "INSERT INTO grants (id, role, subject_kind, subject_id, scope_kind, scope_id, repository_id, expires_at, granted_by) \
                 VALUES ($1, $2, $3, $4, 'repository', $5, $6, $7::timestamptz, $8)",
            )
            .bind(grant_id)
            .bind(&input.role)
            .bind(&input.subject_kind)
            .bind(input.subject_id)
            .bind(loaded.org_id)
            .bind(loaded.repo.id)
            .bind(input.expires_at.as_deref())
            .bind(actor.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                if e.as_database_error().is_some_and(|d| {
                    matches!(d.code().as_deref(), Some("23514" | "22007" | "22008"))
                })
                {
                    ApiError(StatusCode::BAD_REQUEST, "invalid grant")
                } else {
                    e.into()
                }
            })?;

            event(
                &mut tx,
                Some(loaded.org_id),
                loaded.actor_id,
                "repository.access_granted",
            )
            .await?;
            let row = sqlx::query(&format!("SELECT {GRANT_COLUMNS} FROM grants WHERE id = $1"))
                .bind(grant_id)
                .fetch_one(&mut *tx)
                .await?;
            let grant = AccessGrant::from_row(&row);
            let status = StatusCode::CREATED;
            let body = serde_json::to_value(&grant).unwrap();
            if !idem.store(&mut tx, status, &body).await? {
                return Err(idempotency::claim_lost());
            }
            tx.commit().await?;
            Ok((status, body))
        },
    )
    .await?;
    let grant: AccessGrant = serde_json::from_value(value.clone()).unwrap();
    authorize_replay(state, actor, &value, replay, Some(grant.id)).await?;
    Ok((status, Json(grant)))
}

pub(crate) async fn revoke_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_slug, name, grant_id)): Path<(String, String, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let (actor, auth_age) = authenticate(&state.pool, &headers).await?;
    let actor = &actor;
    let state = &state;
    let path_str =
        format!("/api/v1/organizations/{org_slug}/repositories/{name}/access/{grant_id}");
    let key = idempotency::extract_key(&headers).transpose()?;

    let (org_slug, name) = (org_slug.as_str(), name.as_str());
    let (status, value, replay) = idempotency::run_with_replay(
        &state.pool,
        actor.id,
        "DELETE",
        &path_str,
        b"",
        key,
        |idem| async move {
            let loaded = load_current_account(state, actor, auth_age, org_slug, name).await?;
            require(state, &loaded, Action::RepositoryManageAccess)?;

            // Unlike granting, revoking is allowed while the repository is `deleting`: removing access is always safe.
            let mut tx = state.pool.begin().await?;
            lock_requested_repository(&mut tx, &loaded, false).await?;
            let result = sqlx::query(
                "UPDATE grants SET revoked_at = clock_timestamp(), revoked_by = $1 \
                 WHERE id = $2 AND repository_id = $3 AND revoked_at IS NULL",
            )
            .bind(actor.id)
            .bind(grant_id)
            .bind(loaded.repo.id)
            .execute(&mut *tx)
            .await?;

            if result.rows_affected() == 0 {
                return Err(ApiError(StatusCode::NOT_FOUND, "not found"));
            }

            event(
                &mut tx,
                Some(loaded.org_id),
                loaded.actor_id,
                "repository.access_revoked",
            )
            .await?;
            let status = StatusCode::NO_CONTENT;
            let body = serde_json::Value::Null;
            if !idem.store(&mut tx, status, &body).await? {
                return Err(idempotency::claim_lost());
            }
            tx.commit().await?;
            Ok((status, body))
        },
    )
    .await?;
    authorize_replay(state, actor, &value, replay, Some(grant_id)).await?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use githearth_git::layout::Storage;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use uuid::Uuid;

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn transfer_commit_during_path_load_does_not_expose_deleted_duplicate() {
        use super::*;
        use crate::{MIGRATOR, config::Config, connect, git_admission};

        let storage = tempfile::tempdir().unwrap();
        let config = Config {
            database_url: std::env::var("GITHEARTH_TEST_DATABASE_URL")
                .expect("set GITHEARTH_TEST_DATABASE_URL"),
            storage_root: storage.path().to_owned(),
            ..Config::default()
        };
        let pool = connect(&config).await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();
        let state = AppState::new(pool.clone(), config).await.unwrap();
        let actor = Uuid::new_v4();
        let source = Uuid::new_v4();
        let target = Uuid::new_v4();
        let repo = Uuid::new_v4();
        let slug = format!("src-{}", source.simple());
        let name = "duplicate";
        sqlx::query("INSERT INTO accounts (id,username,password_hash) VALUES ($1,$2,'hash')")
            .bind(actor)
            .bind(format!("actor-{}", actor.simple()))
            .execute(&pool)
            .await
            .unwrap();
        for (id, slug) in [
            (source, slug.clone()),
            (target, format!("dst-{}", target.simple())),
        ] {
            sqlx::query("INSERT INTO organizations (id,slug,name) VALUES ($1,$2,$2)")
                .bind(id)
                .bind(slug)
                .execute(&pool)
                .await
                .unwrap();
        }
        for (id, status, visibility) in [
            (repo, "active", "private"),
            (Uuid::new_v4(), "deleted", "public"),
        ] {
            sqlx::query(
                "INSERT INTO repositories (id,organization_id,name,status,operation_id,created_by,visibility) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7)",
            )
            .bind(id)
            .bind(source)
            .bind(name)
            .bind(status)
            .bind(Uuid::new_v4())
            .bind(actor)
            .bind(visibility)
            .execute(&pool)
            .await
            .unwrap();
        }

        let mut transfer = pool.begin().await.unwrap();
        repositories::TransferRows {
            old_name: name.to_owned(),
            new_name: name.to_owned(),
            source_org: source,
            target_org: target,
            repository_id: repo,
            actor,
        }
        .apply(&mut transfer)
        .await
        .unwrap();

        // Commit at the facts load, which used to sit between the tombstone
        // check and the live lookup. The old code fell through to the public
        // deleted duplicate and returned 410.
        let before = load_repo_with_facts(&state, actor, 0, &slug, name, async move |conn, org| {
            assert_eq!(org, source);
            transfer.commit().await?;
            facts::load_in_transaction(conn, actor, org).await
        })
        .await
        .unwrap();
        assert_eq!(before.repo.id, repo);
        assert_eq!(before.repo.status, RepositoryStatus::Active);

        for path in [name, "missing"] {
            let error = load_repo(&state, actor, 0, &slug, path)
                .await
                .err()
                .unwrap();
            assert_eq!(error.status_code(), StatusCode::NOT_FOUND);
            assert_eq!(error.message(), "not found");
            let error = git_admission::admit_account(
                &state,
                actor,
                false,
                git_admission::CredentialRef::Password,
                &slug,
                path,
                git_admission::Want::Fetch,
            )
            .await
            .unwrap_err();
            assert_eq!(error.0, StatusCode::NOT_FOUND);
            assert_eq!(error.1, "not found");
        }
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn tombstone_resolution_and_destination_grants_share_a_snapshot() {
        use super::*;
        use crate::{MIGRATOR, config::Config, connect};

        let storage = tempfile::tempdir().unwrap();
        let config = Config {
            database_url: std::env::var("GITHEARTH_TEST_DATABASE_URL").unwrap(),
            storage_root: storage.path().to_owned(),
            ..Config::default()
        };
        let pool = connect(&config).await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();
        let state = AppState::new(pool.clone(), config).await.unwrap();
        let actor = Uuid::new_v4();
        let source = Uuid::new_v4();
        let intermediate = Uuid::new_v4();
        let destination = Uuid::new_v4();
        let repo = Uuid::new_v4();
        let slug = format!("org-{}", source.simple());
        let name = "snapshot";
        sqlx::query("INSERT INTO accounts (id,username,password_hash) VALUES ($1,$2,'hash')")
            .bind(actor)
            .bind(format!("actor-{}", actor.simple()))
            .execute(&pool)
            .await
            .unwrap();
        for id in [source, intermediate, destination] {
            sqlx::query("INSERT INTO organizations (id,slug,name) VALUES ($1,$2,$2)")
                .bind(id)
                .bind(format!("org-{}", id.simple()))
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO repositories (id,organization_id,name,status,operation_id,created_by,visibility) \
             VALUES ($1,$2,$3,'active',$4,$5,'private')",
        )
        .bind(repo)
        .bind(source)
        .bind(name)
        .bind(Uuid::new_v4())
        .bind(actor)
        .execute(&pool)
        .await
        .unwrap();
        let transfer = |source_org, target_org| repositories::TransferRows {
            old_name: name.to_owned(),
            new_name: name.to_owned(),
            source_org,
            target_org,
            repository_id: repo,
            actor,
        };
        let mut tx = pool.begin().await.unwrap();
        transfer(source, intermediate).apply(&mut tx).await.unwrap();
        tx.commit().await.unwrap();

        let error = load_repo_with_facts(&state, actor, 0, &slug, name, async |conn, org_id| {
            assert_eq!(org_id, intermediate);
            let mut tx = pool.begin().await?;
            transfer(intermediate, destination).apply(&mut tx).await?;
            tx.commit().await?;
            sqlx::query("INSERT INTO memberships (organization_id,account_id,role) VALUES ($1,$2,'member')")
                .bind(intermediate)
                .bind(actor)
                .execute(&pool)
                .await?;
            sqlx::query(
                "INSERT INTO grants (id,role,subject_kind,subject_id,scope_kind,scope_id,granted_by) \
                 VALUES ($1,'read','account',$2,'organization',$3,$2)",
            )
            .bind(Uuid::new_v4())
            .bind(actor)
            .bind(intermediate)
            .execute(&pool)
            .await?;
            facts::load_in_transaction(conn, actor, org_id).await
        })
        .await
        .err()
        .expect("the tombstone is hidden throughout the move");

        let missing = load_repo(&state, actor, 0, &slug, "missing")
            .await
            .err()
            .unwrap();
        assert_eq!(missing.status_code(), StatusCode::NOT_FOUND);
        assert_eq!(error.status_code(), missing.status_code());
        assert_eq!(error.message(), missing.message());
    }

    /// The repository lock must live inside the blocking worker, not the
    /// awaiting task: if the awaiting task is cancelled the worker must keep
    /// the lock until it exits, so a re-claimed handler cannot start the same
    /// directory operation concurrently.
    #[tokio::test]
    async fn storage_lock_lives_in_the_blocking_worker_until_it_exits() {
        let temp =
            std::env::temp_dir().join(format!("githearth-lock-test-{}", Uuid::new_v4().simple()));
        let storage = Storage::open(&temp).unwrap();
        let repo_id = Uuid::new_v4();

        let entered = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));

        let entered_w = entered.clone();
        let release_w = release.clone();
        let lock = storage.repository_lock(repo_id);
        let guard = lock.lock_owned().await;
        let worker = tokio::task::spawn_blocking(move || {
            let _held = guard;
            entered_w.store(true, Ordering::SeqCst);
            while !release_w.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
        });

        // Detach the handle ("cancel" the awaiting task): the worker keeps the lock.
        drop(worker);

        while !entered.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }

        let acquired = Arc::new(AtomicBool::new(false));
        let acquired_w = acquired.clone();
        let lock2 = storage.repository_lock(repo_id);
        let waiter = tokio::spawn(async move {
            let _g = lock2.lock_owned().await;
            acquired_w.store(true, Ordering::SeqCst);
        });

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            !acquired.load(Ordering::SeqCst),
            "second acquisition won the lock while the worker still held it"
        );

        release.store(true, Ordering::SeqCst);
        waiter.await.unwrap();
        assert!(acquired.load(Ordering::SeqCst));

        // Cleanup.
        std::fs::remove_dir_all(&temp).unwrap();
    }
}
