//! Base-relative Git edits published as a single-ref push.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{Extension, OriginalUri, Path, State},
    http::{HeaderMap, StatusCode},
    routing::post,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use githearth_core::{ObjectId, RevisionId};
use githearth_git::{StorageError, edits, merge::Identity};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Actor, ApiError, ApiResult, AppState, Credential, Transport, authenticate_access_token_actor,
    authenticate_credential, bearer_credential, facts,
    git_admission::{self, Admitted, CredentialRef},
    git_http::{self, GitHttpError},
    idempotency::{self, RepositoryIdem},
    invalid,
};

mod scion;

pub(crate) fn router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/organizations/{org}/repositories/{repo}/edits",
        post(publish),
    )
}

const MAX_EDITS: usize = 100;
const MAX_MESSAGE_BYTES: usize = 64 * 1024;
const MAX_PACK_BYTES: usize = 8 * 1024 * 1024;
const CREATED: StatusCode = StatusCode::CREATED;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditRequest {
    base: String,
    target_ref: String,
    expected_target: String,
    message: String,
    edits: Vec<Change>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    Add {
        path: String,
        content: String,
        #[serde(default)]
        executable: bool,
    },
    Modify {
        path: String,
        content: String,
    },
    Delete {
        path: String,
    },
    Rename {
        from: String,
        to: String,
    },
}

impl TryFrom<EditRequest> for edits::Request {
    type Error = ApiError;

    fn try_from(request: EditRequest) -> Result<Self, Self::Error> {
        let base = request
            .base
            .to_ascii_lowercase()
            .parse::<ObjectId>()
            .map_err(|_| invalid())?;
        let expected_target = request
            .expected_target
            .to_ascii_lowercase()
            .parse::<ObjectId>()
            .map_err(|_| invalid())?;
        if base.format() != expected_target.format()
            || base.as_str().bytes().all(|byte| byte == b'0')
            || request.message.trim().is_empty()
            || crate::has_nul(&request.message)
            || request.edits.is_empty()
        {
            return Err(invalid());
        }
        if request.edits.len() > MAX_EDITS || request.message.len() > MAX_MESSAGE_BYTES {
            return Err(ApiError(
                StatusCode::PAYLOAD_TOO_LARGE,
                "edit request exceeds limit",
            ));
        }

        let mut changes = Vec::with_capacity(request.edits.len());
        let decode = |content: String| {
            STANDARD.decode(content).map_err(|_| {
                ApiError(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid base64 file content",
                )
            })
        };
        for change in request.edits {
            changes.push(match change {
                Change::Add {
                    path,
                    content,
                    executable,
                } => edits::Edit::Add {
                    path,
                    content: decode(content)?,
                    executable,
                },
                Change::Modify { path, content } => edits::Edit::Modify {
                    path,
                    content: decode(content)?,
                },
                Change::Delete { path } => edits::Edit::Delete { path },
                Change::Rename { from, to } => edits::Edit::Rename { from, to },
            });
        }
        Ok(Self {
            base,
            expected_target,
            reference: request.target_ref,
            message: request.message,
            edits: changes,
        })
    }
}

async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
) -> ApiResult<(Actor, u64, CredentialRef)> {
    Ok(match bearer_credential(headers)? {
        session @ Credential::Session { .. } => {
            let (account, auth_age) = authenticate_credential(&state.pool, session).await?;
            (
                Actor::Account {
                    account,
                    confinement: None,
                },
                auth_age,
                CredentialRef::Session,
            )
        }
        Credential::AccessToken { token_hash } => {
            let (actor, id) =
                authenticate_access_token_actor(&state.pool, token_hash, Transport::Api).await?;
            (actor, u64::MAX, CredentialRef::Token(id))
        }
    })
}

async fn publish(
    State(state): State<AppState>,
    Path((org, repo)): Path<(String, String)>,
    OriginalUri(uri): OriginalUri,
    Extension(crate::browse::ReadDeadline(deadline)): Extension<crate::browse::ReadDeadline>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if state.scion.is_some() {
        return scion::publish(state, org, repo, headers, body, deadline).await;
    }
    let (actor, auth_age, credential) = authenticate(&state, &headers).await?;
    let key = idempotency::extract_key(&headers)
        .transpose()?
        .ok_or(ApiError(
            StatusCode::BAD_REQUEST,
            "Idempotency-Key is required",
        ))?
        .to_owned();
    let actor_id = actor.audit_actor().id;
    let maintenance = state.maintenance.track_write();
    let keys = state.installation_keys.clone();
    // A disconnected API client cannot cancel an admitted ref transaction.
    let (status, response) = tokio::spawn(crate::secrets::scope(keys, async move {
        crate::testseam::hold("HYBRID_EDIT_ADMITTED").await;
        let (status, response, replay) = idempotency::run_with_recovery_authorization(
            &state.pool,
            actor_id,
            Some(&key),
            idempotency::request_hash("POST", uri.path(), &body),
            async |replay| {
                if replay.operation_id.is_some() || replay.repository_id.is_some() {
                    authorize_replay(&state, &actor, Some(replay)).await?;
                }
                Ok(())
            },
            |idem| async {
                let request: EditRequest = serde_json::from_slice(&body).map_err(|_| invalid())?;
                let request = edits::Request::try_from(request)?;
                let idem = RepositoryIdem(idem);
                let prior = idem.0.prior_operation_id;
                let (organization, repository) = if prior.is_some() {
                    let repository = idem.0.prior_repository_id.ok_or_else(not_found)?;
                    let row =
                        crate::repositories::get(&mut *state.pool.acquire().await?, repository)
                            .await?
                            .ok_or_else(not_found)?;
                    (row.organization_id, repository)
                } else {
                    let admitted = git_admission::admit_api_push(
                        &state,
                        actor.clone(),
                        auth_age,
                        credential,
                        &org,
                        &repo,
                    )
                    .await?;
                    (admitted.organization, admitted.repository.id)
                };
                let session = git_http::prepare_push(&state, organization, repository, maintenance)
                    .await
                    .map_err(push_error)?;
                let (actor, auth_age, credential) = authenticate(&state, &headers).await?;
                if actor.audit_actor().id != actor_id {
                    return Err(not_found());
                }
                if let Some(operation) = prior {
                    authorize_replay(&state, &actor, Some(replay_for(repository))).await?;
                    if let Some(commit) =
                        recovered_commit(&state, repository, actor_id, operation, &request).await?
                    {
                        return store_receipt(
                            &state,
                            &idem,
                            repository,
                            operation,
                            &request.reference,
                            commit,
                        )
                        .await;
                    }
                }

                // A fresh write must still resolve to the same repository after
                // preflight, even if a path was renamed or reused in the meantime.
                let fresh = git_admission::admit_api_push(
                    &state,
                    actor.clone(),
                    auth_age,
                    credential,
                    &org,
                    &repo,
                )
                .await?;
                if fresh.repository.id != repository {
                    return Err(not_found());
                }
                if prior.is_some() {
                    clear_operation(&state, &idem).await?;
                }
                execute(&state, fresh, actor, session, idem, request).await
            },
        )
        .await?;
        authorize_replay(&state, &actor, replay).await?;
        Ok::<_, ApiError>((status, response))
    }))
    .await
    .map_err(|_| internal())??;
    Ok((status, Json(response)))
}

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not found")
}

fn replay_for(repository: Uuid) -> idempotency::Replay {
    idempotency::Replay {
        operation_id: None,
        repository_id: Some(repository),
    }
}

async fn authorize_replay(
    state: &AppState,
    actor: &Actor,
    replay: Option<idempotency::Replay>,
) -> ApiResult<()> {
    idempotency::authorize_repository_replay(
        state,
        replay,
        async |_| Err(not_found()),
        async |conn, org_id| facts::load_actor_in_transaction(conn, actor, org_id).await,
        git_admission::authorize_edit_replay,
    )
    .await
}

/// Preflight applies the original repository's journal before this lookup.
async fn recovered_commit(
    state: &AppState,
    repository: Uuid,
    actor: Uuid,
    operation: Uuid,
    request: &edits::Request,
) -> ApiResult<Option<ObjectId>> {
    let committed: Option<String> = sqlx::query_scalar(
        "SELECT u.new_oid FROM repository_pushes p
         JOIN ref_updates u USING (repository_id, journal_sequence)
         WHERE p.operation_id = $1 AND p.repository_id = $2 AND p.actor_id = $3
           AND u.ref_name = $4 AND u.old_oid = $5",
    )
    .bind(operation)
    .bind(repository)
    .bind(actor)
    .bind(&request.reference)
    .bind(request.expected_target.as_str())
    .fetch_optional(&state.pool)
    .await?;
    committed
        .map(|oid| oid.parse().map_err(|_| internal()))
        .transpose()
}

async fn execute(
    state: &AppState,
    admitted: Admitted,
    actor: Actor,
    session: git_http::PushSession,
    idem: RepositoryIdem,
    request: edits::Request,
) -> ApiResult<(StatusCode, Value)> {
    let repository = admitted.repository.id;
    let operation = Uuid::new_v4();
    let reference = request.reference.clone();
    let deadline = Instant::now() + Duration::from_secs(state.config.git_timeout_seconds);
    let rpc_limit = state.config.git_push_limit_bytes.min(MAX_PACK_BYTES);
    let storage = state.storage.clone();
    let identity = identity(&actor);
    let prepared = tokio::task::spawn_blocking(move || {
        let repo = storage.read_path(repository)?;
        let scratch = storage.scratch_dir()?;
        edits::prepare(
            &repo,
            scratch.path(),
            request,
            &identity,
            rpc_limit,
            deadline,
        )
    })
    .await
    .map_err(|_| internal())?
    .map_err(storage_error)?;

    if !idem
        .record_operation(&mut *state.pool.acquire().await?, repository, operation)
        .await?
    {
        return Err(idempotency::claim_lost());
    }

    let response = match git_http::receive_admitted(
        state.clone(),
        admitted,
        HeaderMap::new(),
        Body::from(prepared.rpc),
        session,
        operation,
        Some(deadline.into()),
    )
    .await
    {
        Ok(response) => response,
        Err(GitHttpError::MissingReceiveStatus) => return Err(unknown()),
        Err(error) => {
            clear_operation(state, &idem).await?;
            return Err(push_error(error));
        }
    };
    let reply = to_bytes(response.into_body(), 8192)
        .await
        .map_err(|_| unknown())?;
    match receive_status(&reply, &reference)? {
        ReceiveStatus::Committed => {
            store_receipt(
                state,
                &idem,
                repository,
                operation,
                &reference,
                prepared.commit,
            )
            .await
        }
        ReceiveStatus::Refused(error) => {
            clear_operation(state, &idem).await?;
            Err(error)
        }
    }
}

async fn clear_operation(state: &AppState, idem: &RepositoryIdem) -> ApiResult<()> {
    if !idem
        .0
        .clear_operation(&mut *state.pool.acquire().await?)
        .await?
    {
        return Err(idempotency::claim_lost());
    }
    Ok(())
}

async fn store_receipt(
    state: &AppState,
    idem: &RepositoryIdem,
    repository: Uuid,
    operation: Uuid,
    reference: &str,
    commit: ObjectId,
) -> ApiResult<(StatusCode, Value)> {
    let body = json!({
        "operation_id": operation,
        "ref": reference,
        "commit": commit.as_str(),
        "revision": RevisionId::Git(commit.clone()).to_string(),
    });
    if !idem
        .store(
            &mut *state.pool.acquire().await?,
            repository,
            CREATED,
            &body,
        )
        .await?
    {
        return Err(idempotency::claim_lost());
    }
    Ok((CREATED, body))
}

pub(crate) fn identity(actor: &Actor) -> Identity {
    let (name, domain) = match actor {
        Actor::Account { account, .. } => (account.username.clone(), "users"),
        Actor::ServiceAccount { id, .. } => (id.to_string(), "services"),
        Actor::Run { id, .. } => (id.to_string(), "runs"),
    };
    Identity {
        email: format!("{name}@{domain}.noreply.githearth.invalid"),
        name,
        time: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64,
        offset: "+0000".into(),
    }
}

enum ReceiveStatus {
    Committed,
    Refused(ApiError),
}

/// Native report-status sends an unpack result, one ref result, then a flush.
fn receive_status(mut reply: &[u8], reference: &str) -> ApiResult<ReceiveStatus> {
    fn packet<'a>(reply: &mut &'a [u8]) -> Option<&'a str> {
        let prefix = std::str::from_utf8(reply.get(..4)?).ok()?;
        let len = usize::from_str_radix(prefix, 16).ok()?;
        let data = std::str::from_utf8(reply.get(4..len)?).ok()?;
        *reply = reply.get(len..)?;
        Some(data.trim_end_matches('\n'))
    }

    let unpack = packet(&mut reply).ok_or_else(unknown)?;
    let result = packet(&mut reply).ok_or_else(unknown)?;
    if reply != b"0000" {
        return Err(unknown());
    }
    if unpack == "unpack ok" && result.strip_prefix("ok ") == Some(reference) {
        return Ok(ReceiveStatus::Committed);
    }
    let (_, reason) = result
        .strip_prefix("ng ")
        .and_then(|line| line.split_once(' '))
        .filter(|(name, reason)| *name == reference && !reason.is_empty())
        .ok_or_else(unknown)?;
    let error = match (unpack, reason) {
        ("unpack ok", "pre-receive hook declined") => {
            ApiError(StatusCode::FORBIDDEN, "push refused by repository policy")
        }
        ("unpack ok", _) => ApiError(StatusCode::CONFLICT, "ref update was rejected"),
        ("unpack unpack-objects abnormal exit" | "unpack index-pack abnormal exit", _) => ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Git rejected the edit objects",
        ),
        _ if unpack
            .strip_prefix("unpack ")
            .is_some_and(|reason| !reason.is_empty()) =>
        {
            internal()
        }
        _ => return Err(unknown()),
    };
    Ok(ReceiveStatus::Refused(error))
}

fn internal() -> ApiError {
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage operation failed",
    )
}

fn unknown() -> ApiError {
    ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "edit outcome unknown; retry with the same key",
    )
}

fn push_error(error: GitHttpError) -> ApiError {
    match error {
        GitHttpError::Diverged => ApiError(StatusCode::CONFLICT, "repository needs repair"),
        GitHttpError::ConcurrencyExhausted => {
            ApiError(StatusCode::SERVICE_UNAVAILABLE, "git requests busy")
        }
        GitHttpError::ReceiveDeadline => storage_error(StorageError::Timeout),
        GitHttpError::StorageQuota(_) => {
            ApiError(StatusCode::PAYLOAD_TOO_LARGE, "storage quota exceeded")
        }
        GitHttpError::PayloadTooLarge => {
            ApiError(StatusCode::PAYLOAD_TOO_LARGE, "edit pack exceeds limit")
        }
        _ => internal(),
    }
}

fn storage_error(error: StorageError) -> ApiError {
    match error {
        StorageError::RefMoved(_) => ApiError(StatusCode::CONFLICT, "target branch moved"),
        StorageError::Invalid(_) => ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "edit does not apply to base or target",
        ),
        StorageError::TooLarge { .. } => {
            ApiError(StatusCode::PAYLOAD_TOO_LARGE, "edit exceeds Git limits")
        }
        StorageError::Timeout | StorageError::MemoryLimit => ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "edit exceeds Git resource limits",
        ),
        _ => {
            tracing::error!(%error, "cannot prepare Git edit");
            internal()
        }
    }
}
