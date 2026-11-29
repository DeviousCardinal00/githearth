use std::collections::{BTreeMap, BTreeSet};

use crate::changesets::{EDIT_TOO_LARGE, EditAdmission, FileChange, Publication, RefUpdate};

use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(deserialize_with = "nullable_revision")]
    base: Option<String>,

    target_ref: String,
    #[serde(deserialize_with = "nullable_revision")]
    expected_target: Option<String>,
    message: String,
    edits: Vec<Change>,
}

fn nullable_revision<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Option::deserialize(deserializer)
}

const BAD_EDIT: ApiError = ApiError(
    StatusCode::UNPROCESSABLE_ENTITY,
    "edit does not apply to base",
);

fn put(content: String, executable: bool) -> ApiResult<FileChange> {
    let bytes = STANDARD.decode(content).map_err(|_| {
        ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid base64 file content",
        )
    })?;
    Ok(FileChange::Put { bytes, executable })
}

pub(super) async fn publish(
    state: AppState,
    org: String,
    repo: String,
    headers: HeaderMap,
    body: Bytes,
    deadline: Instant,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (actor, auth_age, _) = authenticate(&state, &headers).await?;
    let body_over_limit = body.len() > state.config.body_limit_bytes;
    let operation_id = idempotency::extract_key(&headers)
        .transpose()
        .and_then(|key| {
            key.and_then(|key| Uuid::parse_str(key).ok())
                .filter(|id| !id.is_nil())
                .ok_or(ApiError(
                    StatusCode::BAD_REQUEST,
                    "Idempotency-Key must be a non-nil UUID",
                ))
        })
        .map_err(|error| {
            if body_over_limit {
                EDIT_TOO_LARGE
            } else {
                error
            }
        })?;
    let store = state.scion.as_ref().expect("Scion preview");
    let load_repo =
        || crate::repository_api::load_repo_actor(&state, &actor, auth_age, &org, &repo);
    let oversized_repo = if body_over_limit {
        let loaded = match load_repo().await {
            Err(error) if error.status_code().is_client_error() => return Err(EDIT_TOO_LARGE),
            result => result?,
        };
        // An oversized body can only replay a receipt. Leave fingerprint and
        // authorization checks to the locked publication transaction.
        if !store
            .has_edit_receipt(&actor, loaded.repo.id, operation_id)
            .await?
        {
            return Err(EDIT_TOO_LARGE);
        }
        Some(loaded)
    } else {
        None
    };
    let request: Request = serde_json::from_slice(&body).map_err(|_| invalid())?;
    let parse = |value: Option<&str>| -> ApiResult<Option<RevisionId>> {
        value
            .map(|value| match value.parse() {
                Ok(id @ RevisionId::Scion(_)) => Ok(id),
                _ => Err(invalid()),
            })
            .transpose()
    };
    let base = parse(request.base.as_deref())?;
    let expected = parse(request.expected_target.as_deref())?;
    if request.edits.is_empty() || expected.is_some() && expected != base {
        return Err(invalid());
    }
    if request.edits.len() > MAX_EDITS || request.message.len() > MAX_MESSAGE_BYTES {
        return Err(EDIT_TOO_LARGE);
    }

    let loaded = match oversized_repo {
        Some(loaded) => loaded,
        None => load_repo().await?,
    };
    let repository = loaded.repo.id;
    let mut paths = BTreeSet::new();
    for change in &request.edits {
        let unique = match change {
            Change::Add { path, .. } | Change::Modify { path, .. } | Change::Delete { path } => {
                paths.insert(path.clone())
            }
            Change::Rename { from, to } => paths.insert(from.clone()) && paths.insert(to.clone()),
        };
        if !unique {
            return Err(BAD_EDIT);
        }
    }
    if paths.len() > MAX_EDITS {
        return Err(EDIT_TOO_LARGE);
    }
    if !paths
        .iter()
        .all(|path| crate::changesets::valid_edit_path(path))
    {
        return Err(invalid());
    }
    let paths: Vec<String> = paths.into_iter().collect();
    let mut source = store.source(&state, &actor, repository, deadline).await?;
    let entries = match &base {
        Some(base) => {
            source.require_revision(base).await?;
            source.entries(base, &paths).await?
        }
        None => BTreeMap::new(),
    };
    drop(source);

    let mut changes = BTreeMap::new();
    let mut renamed = BTreeMap::new();
    for change in request.edits {
        match change {
            Change::Add {
                path,
                content,
                executable,
            } if !entries.contains_key(&path) => {
                changes.insert(path, put(content, executable)?);
            }
            Change::Modify { path, content } => {
                let entry = entries.get(&path).ok_or(BAD_EDIT)?;
                changes.insert(path, put(content, entry.executable)?);
            }
            Change::Delete { path } if entries.contains_key(&path) => {
                changes.insert(path, FileChange::Delete);
            }
            Change::Rename { from, to } if !entries.contains_key(&to) => {
                let entry = entries.get(&from).ok_or(BAD_EDIT)?;
                changes.insert(from, FileChange::Delete);
                renamed.insert(to, entry.clone());
            }
            _ => return Err(BAD_EDIT),
        }
    }

    let (fresh, auth_age, _) = authenticate(&state, &headers).await?;
    let fresh_repo =
        crate::repository_api::load_repo_actor(&state, &fresh, auth_age, &org, &repo).await?;
    if fresh.audit_actor().id != actor.audit_actor().id || fresh_repo.repo.id != repository {
        return Err(not_found());
    }
    let credential = bearer_credential(&headers)?;
    store
        .authorize_edit(
            &fresh,
            &credential,
            &fresh_repo.repo,
            &request.target_ref,
            expected.is_some(),
        )
        .await?;
    let permit = tokio::time::timeout_at(
        deadline.into(),
        git_http::acquire_git_permit(&state, fresh_repo.repo.organization_id),
    )
    .await
    .map_err(|_| crate::changesets::PUBLICATION_TIMEOUT)?
    .map_err(push_error)?;
    let maintenance = state.maintenance.track_write();
    let store = store.clone();
    let keys = state.installation_keys.clone();
    let byte_limit = state.config.git_push_limit_bytes.min(MAX_PACK_BYTES);
    let receipt = tokio::spawn(crate::secrets::scope(keys, async move {
        let _maintenance = maintenance;
        let _permit = permit;
        store
            .publish_authenticated(
                &fresh,
                repository,
                Publication {
                    operation_id,
                    parents: base.into_iter().collect(),
                    target: Some(RefUpdate {
                        name: request.target_ref,
                        expected_tip: expected,
                    }),
                    message: request.message,
                    changes,
                },
                EditAdmission {
                    credential: &credential,
                    deadline,
                    requested_name: &repo,
                    renamed,
                    byte_limit,
                    body_over_limit,
                },
            )
            .await
    }))
    .await
    .map_err(|_| internal())??;
    Ok((
        CREATED,
        Json(json!({
            "operation_id": receipt.operation_id,
            "ref": receipt.reference,
            "revision": receipt.revision.to_string(),
        })),
    ))
}
