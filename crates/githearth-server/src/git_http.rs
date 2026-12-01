//! Git Smart HTTP transport: clone/fetch via git-upload-pack and push via
//! git-receive-pack (ADR 0003 push transaction: admission, per-repository
//! serialization, journal replay, hooks, bounded streaming).
use axum::{
    Router,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{AppState, config::Config, git_admission, pushes};

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(_config: &Config) -> Router<AppState> {
    Router::new()
        .route("/{org}/{repo}/info/refs", axum::routing::get(info_refs))
        .route(
            "/{org}/{repo}/git-upload-pack",
            axum::routing::post(upload_pack),
        )
        .route(
            "/{org}/{repo}/git-receive-pack",
            axum::routing::post(receive_pack),
        )
}

// ---------------------------------------------------------------------------
// Path helpers
// ---------------------------------------------------------------------------

pub(crate) fn strip_dot_git(raw: &str) -> Option<&str> {
    raw.strip_suffix(".git").filter(|s| !s.is_empty())
}

#[derive(serde::Deserialize)]
struct InfoRefsQuery {
    service: Option<String>,
}

// ---------------------------------------------------------------------------
// GET /{org}/{repo}/info/refs
// ---------------------------------------------------------------------------

async fn info_refs(
    State(state): State<AppState>,
    Path((org, repo)): Path<(String, String)>,
    Query(query): Query<InfoRefsQuery>,
    headers: HeaderMap,
    client: crate::client_ip::ResolvedIp,
) -> Result<Response, GitHttpError> {
    let repo_name = strip_dot_git(&repo).ok_or(GitHttpError::NotFound)?;

    let service = query.service.as_deref().unwrap_or("");
    let (want, svc, content_type) = match service {
        "git-upload-pack" => (
            git_admission::Want::Fetch,
            "git-upload-pack",
            "application/x-git-upload-pack-advertisement",
        ),
        "git-receive-pack" => (
            git_admission::Want::Push,
            "git-receive-pack",
            "application/x-git-receive-pack-advertisement",
        ),
        _ => {
            return Err(GitHttpError::BadRequest(
                "dumb HTTP protocol is not supported",
            ));
        }
    };

    let (repo_id, organization, account, fetch_credential) = match want {
        git_admission::Want::Fetch => {
            let admission = git_admission::admit_fetch(&state, &headers, &org, repo_name)
                .await
                .inspect(|_| git_admission::record_admission(&state, Ok(())))
                .map_err(|e| {
                    git_admission::record_admission(&state, Err(e.1));
                    GitHttpError::Auth(e.0, e.1)
                })?;
            (
                admission.repository.id,
                admission.repository.organization_id,
                admission.account,
                admission.credential,
            )
        }
        git_admission::Want::Push => {
            let admitted = git_admission::admit(&state, &headers, &org, repo_name, want)
                .await
                .inspect(|_| git_admission::record_admission(&state, Ok(())))
                .map_err(|e| {
                    git_admission::record_admission(&state, Err(e.1));
                    GitHttpError::Auth(e.0, e.1)
                })?;
            (
                admitted.repository.id,
                admitted.organization,
                Some(admitted.account),
                None,
            )
        }
    };
    charge_git_request(&state, organization, account, &client)?;

    let permit = acquire_git_permit(&state, organization).await?;
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(state.config.git_timeout_seconds);

    // Git protocol v2 is a fetch-only capability. A receive-pack client that
    // sends `Git-Protocol: version=2` (real Git does not) must still receive
    // the v0 advertisement, including the `# service=` header.
    let is_fetch = want == git_admission::Want::Fetch;
    let git_protocol = is_fetch.then(|| extract_git_protocol(&headers)).flatten();

    let cmd = if is_fetch {
        state.storage.upload_pack(
            repo_id,
            githearth_git::layout::PackMode::Advertise,
            git_protocol.as_deref(),
        )
    } else {
        let hooks_dir = state.config.storage_root.join("hooks");
        state.storage.receive_pack(
            repo_id,
            githearth_git::layout::PackMode::Advertise,
            None,
            &hooks_dir,
        )
    }
    .map_err(|e| {
        tracing::error!(
            category = "git",
            repository_id = %repo_id,
            "storage error: {e}"
        );
        GitHttpError::ServerError
    })?;

    if is_fetch {
        git_admission::recheck_fetch(
            &state,
            repo_id,
            organization,
            &org,
            repo_name,
            fetch_credential
                .as_ref()
                .map(|(actor, credential)| (actor, credential)),
        )
        .await
        .map_err(|e| GitHttpError::Auth(e.0, e.1))?;
    }

    let mut child = tokio::process::Command::from(cmd)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| {
            tracing::error!(
                category = "git",
                repository_id = %repo_id,
                "cannot spawn git: {e}"
            );
            GitHttpError::ServerError
        })?;

    let stdout = child.stdout.take().expect("stdout piped");
    let stderr = child.stderr.take().expect("stderr piped");

    let use_v2 = is_fetch && is_protocol_v2(git_protocol.as_deref());
    let prefix: Vec<u8> = if use_v2 {
        Vec::new()
    } else {
        let svc_line = format!("# service={svc}\n");
        let len = svc_line.len() + 4;
        let mut buf = Vec::with_capacity(len + 4);
        buf.extend_from_slice(format!("{len:04x}").as_bytes());
        buf.extend_from_slice(svc_line.as_bytes());
        buf.extend_from_slice(b"0000");
        buf
    };

    let token = CancellationToken::new();
    let body = Body::from_stream(stream_git_output(
        child, None, stdout, stderr, prefix, repo_id, deadline, permit, None, None, token, None,
        true, None,
    ));

    let mut response = Response::new(body);
    response
        .headers_mut()
        .insert("Content-Type", content_type.parse().unwrap());
    response
        .headers_mut()
        .insert("Cache-Control", "no-cache".parse().unwrap());
    Ok(response)
}

// ---------------------------------------------------------------------------
// POST /{org}/{repo}/git-upload-pack
// ---------------------------------------------------------------------------

async fn upload_pack(
    State(state): State<AppState>,
    Path((org, repo)): Path<(String, String)>,
    headers: HeaderMap,
    client: crate::client_ip::ResolvedIp,
    body: axum::body::Body,
) -> Result<Response, GitHttpError> {
    let repo_name = strip_dot_git(&repo).ok_or(GitHttpError::NotFound)?;

    let admission = git_admission::admit_fetch(&state, &headers, &org, repo_name)
        .await
        .inspect(|_| git_admission::record_admission(&state, Ok(())))
        .map_err(|e| {
            git_admission::record_admission(&state, Err(e.1));
            GitHttpError::Auth(e.0, e.1)
        })?;
    let repo_id = admission.repository.id;
    let organization = admission.repository.organization_id;
    charge_git_request(&state, organization, admission.account, &client)?;

    let permit = acquire_git_permit(&state, organization).await?;
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(state.config.git_timeout_seconds);
    let limit = state.config.git_request_limit_bytes;

    // Content-Length check — reject before spawning git.
    let content_encoding = headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase());
    let is_identity = matches!(content_encoding.as_deref(), None | Some("identity"));
    if is_identity
        && let Some(cl) = headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
        && cl > limit
    {
        return Err(GitHttpError::PayloadTooLarge);
    }

    // Refuse an unknown encoding before spawning git.
    let is_gzip = matches!(content_encoding.as_deref(), Some("gzip" | "x-gzip"));
    if !is_identity && !is_gzip {
        return Err(GitHttpError::UnsupportedContentEncoding);
    }

    let git_protocol = extract_git_protocol(&headers);

    let cmd = state
        .storage
        .upload_pack(
            repo_id,
            githearth_git::layout::PackMode::Rpc,
            git_protocol.as_deref(),
        )
        .map_err(|e| {
            tracing::error!(
                category = "git",
                repository_id = %repo_id,
                "storage error: {e}"
            );
            GitHttpError::ServerError
        })?;

    git_admission::recheck_fetch(
        &state,
        repo_id,
        organization,
        &org,
        repo_name,
        admission
            .credential
            .as_ref()
            .map(|(actor, credential)| (actor, credential)),
    )
    .await
    .map_err(|e| GitHttpError::Auth(e.0, e.1))?;

    let mut child = tokio::process::Command::from(cmd)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| {
            tracing::error!(
                category = "git",
                repository_id = %repo_id,
                "cannot spawn git: {e}"
            );
            GitHttpError::ServerError
        })?;

    let stdin = child.stdin.take().expect("stdin piped");
    let stdout = child.stdout.take().expect("stdout piped");
    let stderr = child.stderr.take().expect("stderr piped");

    // Kill channel: stdin feeder sends when the decoded body exceeds the limit.
    let (kill_tx, kill_rx) = oneshot::channel::<()>();
    let limit_exceeded = Arc::new(AtomicBool::new(false));
    let decode_failed = Arc::new(AtomicBool::new(false));

    // CancellationToken: one per request.  The supervisor cancels it after git
    // exits so the feeder stops promptly.  The response body holds a drop-guard
    // so client disconnect also cancels.
    let token = CancellationToken::new();
    let feeder_token = token.clone();
    let (body_polled_tx, body_polled_rx) = oneshot::channel::<()>();

    // Spawn stdin feeder, storing its JoinHandle.
    let feeder_handle: tokio::task::JoinHandle<()> = if is_gzip {
        tokio::spawn(stream_gzip_body_to_stdin(
            repo_id,
            body,
            stdin,
            limit,
            kill_tx,
            feeder_token,
            limit_exceeded.clone(),
            decode_failed.clone(),
            Some(body_polled_tx),
        ))
    } else {
        tokio::spawn(stream_body_to_stdin(
            repo_id,
            body,
            stdin,
            limit,
            kill_tx,
            feeder_token,
            limit_exceeded.clone(),
            decode_failed.clone(),
            Some(body_polled_tx),
        ))
    };

    let output = stream_git_output(
        child,
        None,
        stdout,
        stderr,
        Vec::new(),
        repo_id,
        deadline,
        permit,
        Some(kill_rx),
        Some(feeder_handle),
        token,
        None,
        true,
        None,
    );
    // Do not wait for git's first output: it cannot produce any until it has
    // read the request, and a client may keep the body open indefinitely
    // (e.g. a disconnect test, or a slow upload). Waiting only for the feeder
    // to poll the body is enough for hyper to answer `Expect: 100-continue`
    // before the response headers go out, without holding the response back.
    // If the feeder is cancelled before polling (git already exited), the
    // sender is dropped and this resolves with an error, so it never hangs.
    let _ = body_polled_rx.await;
    if limit_exceeded.load(Ordering::SeqCst) {
        return Err(GitHttpError::PayloadTooLarge);
    }
    if decode_failed.load(Ordering::SeqCst) {
        return Err(GitHttpError::BadRequest("invalid git request body"));
    }
    let body = Body::from_stream(output);

    let mut response = Response::new(body);
    response.headers_mut().insert(
        "Content-Type",
        "application/x-git-upload-pack-result".parse().unwrap(),
    );
    response
        .headers_mut()
        .insert("Cache-Control", "no-cache".parse().unwrap());
    Ok(response)
}

// ---------------------------------------------------------------------------
// POST /{org}/{repo}/git-receive-pack
// ---------------------------------------------------------------------------

async fn receive_pack(
    State(state): State<AppState>,
    Path((org, repo)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Result<Response, GitHttpError> {
    let repo_name = strip_dot_git(&repo).ok_or(GitHttpError::NotFound)?;

    // The request middleware admits a write atomically with the fence check,
    // but a push keeps committing after the response headers are written. This
    // second permit is moved into the task that owns the journal replay, so
    // `maintenance status` cannot say drained while receive-pack is still
    // updating refs. It never checks the fence again: a push admitted before
    // the fence must be drained, not refused mid-flight.
    let maintenance_permit = state.maintenance.track_write();

    let admitted =
        git_admission::admit(&state, &headers, &org, repo_name, git_admission::Want::Push)
            .await
            .inspect(|_| git_admission::record_admission(&state, Ok(())))
            .map_err(|e| {
                git_admission::record_admission(&state, Err(e.1));
                GitHttpError::Auth(e.0, e.1)
            })?;

    // Authenticated Git has its own organization and account budgets,
    // separate from the API's (ADR 0014 §5). The charge is after admission so
    // a scanner cannot spend it with requests for a repository that does not
    // exist.
    if !state
        .limits
        .allow_git(admitted.organization, Some(admitted.account))
    {
        return Err(GitHttpError::RateLimited);
    }

    let session = prepare_push(
        &state,
        admitted.organization,
        admitted.repository.id,
        maintenance_permit,
    )
    .await?;
    receive_admitted(
        state,
        admitted,
        headers,
        body,
        session,
        Uuid::new_v4(),
        None,
    )
    .await
}

pub(crate) struct PushSession {
    permit: crate::fairness::GitPermit,
    repo_guard: githearth_git::layout::RepositoryGuard,
    maintenance_permit: crate::maintenance::WritePermit,
}

/// Serialize every writer with journal preflight before accepting a pack.
pub(crate) async fn prepare_push(
    state: &AppState,
    organization: Uuid,
    repo_id: Uuid,
    maintenance_permit: crate::maintenance::WritePermit,
) -> Result<PushSession, GitHttpError> {
    let permit = acquire_git_permit(state, organization).await?;
    // Per-repository lock BEFORE any pool connection (see reconcile.rs lock
    // ordering).  Held until the response stream finishes so the journal
    // records of one ref transaction stay adjacent.
    let repo_guard = state
        .storage
        .lock_repository(repo_id)
        .await
        .map_err(|_| GitHttpError::ServerError)?;

    // Remove lock files left by a receive-pack killed mid-update (we hold the
    // per-repository lock, so nothing else can be writing refs).
    if let Err(e) = state.storage.remove_stale_locks(repo_id) {
        tracing::warn!(repository_id = %repo_id, error = %e, "cannot remove stale ref locks");
    }

    // Stage 6 pre-flight: apply any journaled-but-unapplied pushes first.
    if let Err(e) = pushes::replay(state, repo_id).await {
        return Err(match e {
            pushes::ReplayError::Diverged { .. } => GitHttpError::Diverged,
            other => {
                tracing::error!(repository_id = %repo_id, error = %other, "pre-push journal replay failed");
                GitHttpError::ServerError
            }
        });
    }

    Ok(PushSession {
        permit,
        repo_guard,
        maintenance_permit,
    })
}

pub(crate) async fn receive_admitted(
    state: AppState,
    admitted: git_admission::Admitted,
    headers: HeaderMap,
    body: axum::body::Body,
    session: PushSession,
    operation: Uuid,
    edit_deadline: Option<tokio::time::Instant>,
) -> Result<Response, GitHttpError> {
    let PushSession {
        permit,
        repo_guard,
        maintenance_permit,
    } = session;
    let repo_id = admitted.repository.id;
    let deadline = edit_deadline.unwrap_or_else(|| {
        tokio::time::Instant::now() + Duration::from_secs(state.config.git_timeout_seconds)
    });
    let limit = state.config.git_push_limit_bytes;

    // Content-Length check — reject before spawning git.
    let content_encoding = headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase());
    let is_identity = matches!(content_encoding.as_deref(), None | Some("identity"));
    if is_identity
        && let Some(cl) = headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
        && cl > limit
    {
        return Err(GitHttpError::PayloadTooLarge);
    }

    let is_gzip = matches!(content_encoding.as_deref(), Some("gzip" | "x-gzip"));
    if !is_identity && !is_gzip {
        return Err(GitHttpError::UnsupportedContentEncoding);
    }

    let git_protocol = extract_git_protocol(&headers);
    let hooks_dir = state.config.storage_root.join("hooks");

    let cmd = state
        .storage
        .receive_pack(
            repo_id,
            githearth_git::layout::PackMode::Rpc,
            git_protocol.as_deref(),
            &hooks_dir,
        )
        .map_err(|e| {
            tracing::error!(
                category = "git",
                repository_id = %repo_id,
                "storage error: {e}"
            );
            GitHttpError::ServerError
        })?;

    let (actor, principal) = admitted.actor.journal_actor();
    let repo_guard = Arc::new(repo_guard);
    let maintenance_permit = Arc::new(maintenance_permit);
    let (journal_guard, publication) = crate::journal_auth::Publication::register(
        &state,
        repo_id,
        operation,
        actor,
        principal,
        None,
        Arc::new((repo_guard.clone(), maintenance_permit.clone())),
    );
    let token_guard = register_push_admission(&state, admitted.clone(), publication.clone());
    let mut hook_cmd = tokio::process::Command::from(cmd);
    hook_cmd
        .env("GITHEARTH_HOOK_SOCKET", &state.hook_socket_path)
        .env("GITHEARTH_HOOK_TOKEN", token_guard.token())
        .env("GITHEARTH_JOURNAL_TOKEN", journal_guard.token())
        .env(
            "GITHEARTH_QUOTA_BYTES",
            state.config.repository_quota_bytes.to_string(),
        )
        .env(
            "GITHEARTH_ORGANIZATION_QUOTA_BYTES",
            state.config.organization_quota_bytes.to_string(),
        );
    // coverage: let the hook subprocess (the same instrumented binary) record
    // its own profile under the test harness.
    if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
        hook_cmd.env("LLVM_PROFILE_FILE", profile);
    }
    if edit_deadline.is_some() {
        hook_cmd.process_group(0);
    }
    // Record the credential before spawning git: if this insert fails the push
    // is refused, never leaving an untraced push. Fetches insert nothing.
    {
        let (kind, cred_id) = match &admitted.credential {
            git_admission::CredentialRef::Password
            | git_admission::CredentialRef::VerifiedPassword(_) => ("password", None),
            git_admission::CredentialRef::Session => ("session", None),
            git_admission::CredentialRef::Token(id) => ("token", Some(*id)),
            git_admission::CredentialRef::SshKey(id) => ("ssh_key", Some(*id)),
        };
        sqlx::query(
            "INSERT INTO push_credentials (operation_id, credential_kind, credential_id) VALUES ($1, $2, $3) \
             ON CONFLICT (operation_id) DO UPDATE SET credential_kind = EXCLUDED.credential_kind, \
             credential_id = EXCLUDED.credential_id",
        )
        .bind(operation)
        .bind(kind)
        .bind(cred_id)
        .execute(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(category = "database", operation_id = %operation, error = %e, "cannot insert push credential");
            GitHttpError::ServerError
        })?;
    }

    // Once the pack is fully fed, a client that went away must not kill
    // receive-pack mid-ref-update (that would leave stale lock files); the
    // deadline still bounds it.  So: no kill on drop, no kill on disconnect.
    let spawned = if edit_deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
        Err(GitHttpError::ReceiveDeadline)
    } else {
        hook_cmd
            .kill_on_drop(false)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| {
                tracing::error!(
                    category = "git",
                    repository_id = %repo_id,
                    "cannot spawn git: {e}"
                );
                GitHttpError::ServerError
            })
    };
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            drop(token_guard);
            // The credential was recorded before spawning; a push that never
            // starts must not leave it dangling (issue #143).
            let _ = sqlx::query("DELETE FROM push_credentials WHERE operation_id = $1")
                .bind(operation)
                .execute(&state.pool)
                .await;
            return Err(error);
        }
    };

    let stdin = child.stdin.take().expect("stdin piped");
    let stdout = child.stdout.take().expect("stdout piped");
    let stderr = child.stderr.take().expect("stderr piped");

    // Kill channel: stdin feeder sends when the decoded body exceeds the limit.
    // A separate flag lets the handler return a clean 413 for chunked/gzip
    // bodies whose size is only known while streaming (issue #142).
    let (kill_tx, kill_rx) = oneshot::channel::<()>();
    let limit_exceeded = Arc::new(AtomicBool::new(false));
    let decode_failed = Arc::new(AtomicBool::new(false));
    let token = CancellationToken::new();
    let feeder_token = token.clone();

    let feeder_handle: tokio::task::JoinHandle<()> = if is_gzip {
        tokio::spawn(stream_gzip_body_to_stdin(
            repo_id,
            body,
            stdin,
            limit,
            kill_tx,
            feeder_token,
            limit_exceeded.clone(),
            decode_failed.clone(),
            None,
        ))
    } else {
        tokio::spawn(stream_body_to_stdin(
            repo_id,
            body,
            stdin,
            limit,
            kill_tx,
            feeder_token,
            limit_exceeded.clone(),
            decode_failed.clone(),
            None,
        ))
    };

    // Stage 7: after git exits, apply the committed push to metadata.  The
    // repository lock and the one-use hook token are released by their guards
    // when this future drops (RAII), so a client that went away cannot skip
    // the replay or leak the token.
    let after_exit: futures_util::future::BoxFuture<'static, ()> = {
        let state = state.clone();
        let keys = state.installation_keys.clone();
        Box::pin(crate::secrets::scope(keys, async move {
            // Guards live inside the future: they drop when it completes or is
            // itself dropped, never before the hook has had a chance to run.
            let _guard = repo_guard;
            let _token_guard = token_guard;
            let _maintenance_permit = maintenance_permit;
            if matches!(
                journal_guard.finish().await,
                crate::journal_auth::PublicationFinish::TimedOut
            ) {
                return;
            }
            // Tests hold here to prove the permit outlives the client's
            // response and the journal replay; a no-op unless set.
            crate::testseam::hold("HTTP_PUSH_AFTER_EXIT").await;
            match pushes::replay(&state, repo_id).await {
                Ok(_) => {
                    // A refused push leaves no `repository_pushes` row; remove
                    // the credential recorded before spawning so it does not
                    // overstate push activity (issue #143).
                    if let Err(e) = sqlx::query(
                        "DELETE FROM push_credentials \
                         WHERE operation_id = $1 AND NOT EXISTS (\
                           SELECT 1 FROM repository_pushes p WHERE p.operation_id = $1)",
                    )
                    .bind(operation)
                    .execute(&state.pool)
                    .await
                    {
                        tracing::warn!(
                            repository_id = %repo_id,
                            error = %e,
                            "cannot remove the credential of a refused push"
                        );
                    }
                }
                Err(e) => {
                    // A metadata failure after git succeeded never changes the
                    // client's result; the reconciler applies it later.
                    tracing::warn!(
                        repository_id = %repo_id,
                        error = %e,
                        "post-push journal replay failed; reconciler will retry"
                    );
                }
            }
        }))
    };

    let process_group = edit_deadline
        .and_then(|_| child.id())
        .and_then(|pid| i32::try_from(pid).ok())
        .and_then(rustix::process::Pid::from_raw);
    let (done_tx, done_rx) = oneshot::channel();
    let mut output = Box::pin(futures_util::StreamExt::peekable(stream_git_output(
        child,
        process_group,
        stdout,
        stderr,
        Vec::new(),
        repo_id,
        deadline,
        permit,
        Some(kill_rx),
        Some(feeder_handle),
        token,
        Some(after_exit),
        false,
        Some(done_tx),
    )));
    // Half-duplex proxies (nginx) stop forwarding the request body once response
    // headers arrive. receive-pack writes nothing until it has read the whole pack,
    // so wait for its first output (or end, or the deadline) before responding.
    // The supervisor already owns git and the post-push replay, so a client that
    // disconnects here still gets its push applied.
    let first_output = output.as_mut().peek().await;
    // Once the body has been fully fed (git produces nothing until then), a
    // chunked or gzip body that exceeded the limit can be refused with a clean
    // 413 instead of a dropped connection (issue #142).
    if limit_exceeded.load(Ordering::SeqCst) {
        return Err(GitHttpError::PayloadTooLarge);
    }
    // A decode failure or a body shorter than its framing is invalid input, not
    // an empty successful push. When git produced no stdout at all, wait for it
    // to exit and turn that failure into a 400 (#154).
    if decode_failed.load(Ordering::SeqCst) {
        return Err(GitHttpError::BadRequest("invalid git request body"));
    }
    // Internal edits use report-status without sideband. Admission has
    // already decided quota when receive-pack emits its first status packet.
    if edit_deadline.is_some()
        && let Some(reason) = publication.quota_refusal()
    {
        return Err(GitHttpError::StorageQuota(reason.into()));
    }
    if first_output.is_none() && matches!(done_rx.await, Ok(false)) {
        // A denied reference-transaction hook can make Git exit before
        // emitting a receive status. Preserve the definitive refusal reason.
        if let Some(reason) = publication.quota_refusal() {
            return Err(GitHttpError::StorageQuota(reason.into()));
        }
        if publication.frame_too_large() {
            return Err(GitHttpError::BadRequest(
                "ref transaction exceeds the journal frame limit",
            ));
        }
        return Err(GitHttpError::MissingReceiveStatus);
    }
    let body = Body::from_stream(output);

    let mut response = Response::new(body);
    response.headers_mut().insert(
        "Content-Type",
        "application/x-git-receive-pack-result".parse().unwrap(),
    );
    response
        .headers_mut()
        .insert("Cache-Control", "no-cache".parse().unwrap());
    Ok(response)
}

// ---------------------------------------------------------------------------
// Hook admission socket (one per AppState)
// ---------------------------------------------------------------------------

const HOOK_REQUEST_LIMIT: usize = 1024 * 1024;
// Journal callbacks carry JSON, which can double the size of the admitted
// ref lines through field names and escaping. The checkpoint limits the frame.
const JOURNAL_HOOK_REQUEST_LIMIT: usize = 2 * HOOK_REQUEST_LIMIT;
const HOOK_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) fn new_hook_token() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    hex::encode(bytes)
}

#[doc(hidden)]
pub enum HookCapability {
    Admission(Box<PushAdmission>),
    Journal(Arc<crate::journal_auth::Publication>),
}

#[doc(hidden)]
pub struct PushAdmission {
    admitted: git_admission::Admitted,
    publication: Arc<crate::journal_auth::Publication>,
}

/// Register a one-use pre-receive admission capability.
pub(crate) fn register_push_admission(
    state: &AppState,
    admitted: git_admission::Admitted,
    publication: Arc<crate::journal_auth::Publication>,
) -> HookTokenGuard {
    let token = new_hook_token();
    state
        .hook_tokens
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            token.clone(),
            HookCapability::Admission(Box::new(PushAdmission {
                admitted,
                publication,
            })),
        );
    HookTokenGuard::new(state.hook_tokens.clone(), token)
}

type HookTokens = Arc<std::sync::Mutex<std::collections::HashMap<String, HookCapability>>>;

/// Removes a hook capability when the Git child finishes.
pub(crate) struct HookTokenGuard {
    tokens: HookTokens,
    token: String,
}

impl HookTokenGuard {
    pub(crate) fn new(tokens: HookTokens, token: String) -> Self {
        Self { tokens, token }
    }

    pub(crate) fn token(&self) -> &str {
        &self.token
    }
}

impl HookTokenGuard {
    pub(crate) async fn finish(self) -> crate::journal_auth::PublicationFinish {
        if let Some(HookCapability::Journal(publication)) = self.remove() {
            return publication.close().await;
        }
        crate::journal_auth::PublicationFinish::Drained(None)
    }

    fn remove(&self) -> Option<HookCapability> {
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.token)
    }
}

impl Drop for HookTokenGuard {
    fn drop(&mut self) {
        self.remove();
    }
}

pub(crate) async fn hook_accept_loop(listener: tokio::net::UnixListener, state: AppState) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let state = state.clone();
                tokio::spawn(handle_hook_connection(stream, state));
            }
            Err(e) => {
                tracing::warn!(error = %e, "hook admission socket accept failed");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn handle_hook_connection(mut stream: tokio::net::UnixStream, state: AppState) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut is_journal = false;
    let decision = tokio::time::timeout(HOOK_TIMEOUT, async {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    is_journal =
                        buf.starts_with(crate::git_hooks::CHECKPOINT_REQUEST_PREFIX.as_bytes());
                    let limit = if is_journal {
                        JOURNAL_HOOK_REQUEST_LIMIT
                    } else {
                        HOOK_REQUEST_LIMIT
                    };
                    if buf.len() > limit {
                        return Err("request too large".to_owned());
                    }
                }
                Err(_) => return Err("cannot read the hook request".to_owned()),
            }
        }

        let text = String::from_utf8_lossy(&buf);
        let (token, rest) = text.split_once('\n').unwrap_or((text.as_ref(), ""));
        if let Some(token) = token.strip_prefix(crate::git_hooks::CHECKPOINT_REQUEST_PREFIX) {
            let publication = {
                let tokens = state
                    .hook_tokens
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match tokens.get(token) {
                    Some(HookCapability::Journal(publication)) => publication.clone(),
                    _ => return Err("invalid or expired journal token".to_owned()),
                }
            };
            let (kind, payload) = rest.split_once('\n').ok_or("malformed journal request")?;
            let kind = match kind {
                "prepared" => githearth_git::journal::Kind::Prepared,
                "committed" => githearth_git::journal::Kind::Committed,
                "aborted" => githearth_git::journal::Kind::Aborted,
                _ => return Err("invalid journal stage".into()),
            };
            let updates = serde_json::from_str(payload).map_err(|_| "malformed journal updates")?;
            // The socket deadline can expire independently of the database
            // operation. The callback owns the repository and maintenance
            // guards through its disk writes so replay and backup can wait.
            let state = state.clone();
            return tokio::spawn(async move { publication.journal(&state, kind, updates).await })
                .await
                .map_err(|_| "journal callback panicked".to_owned())?;
        }
        // Admission capabilities are single use, even when admission fails.
        let admitted = {
            let mut tokens = state
                .hook_tokens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(HookCapability::Admission(admitted)) = tokens.remove(token.trim_end()) else {
                return Err("invalid or expired hook token".to_owned());
            };
            admitted
        };

        // The hook passes the object size it measured and the quarantine
        // directory where signature verification can read incoming commits.
        let (object_bytes, rest) = rest.split_once('\n').ok_or("missing object usage")?;
        let object_bytes = object_bytes.parse().map_err(|_| "invalid object usage")?;
        let (incoming_bytes, rest) = rest.split_once('\n').ok_or("missing quarantine usage")?;
        let incoming_bytes = incoming_bytes
            .parse()
            .map_err(|_| "invalid quarantine usage")?;
        let (object_dir, rest) = rest.split_once('\n').unwrap_or((rest, ""));
        let object_dir = object_dir.trim();
        let updates = parse_hook_updates(rest)?;

        let fresh = git_admission::reload(&state, &admitted.admitted)
            .await
            .map_err(|e| match e.0 {
                StatusCode::NOT_FOUND => "repository is no longer available".to_owned(),
                _ => "authentication unavailable".to_owned(),
            })?;
        for (update, fast_forward) in &updates {
            if let Err(reason) = git_admission::decide_ref(&state, &fresh, update, *fast_forward) {
                return Err(reason.to_owned());
            }
        }
        verify_signed_commits(&state, &fresh, object_dir, &updates).await?;
        admitted
            .publication
            .reserve_receive(
                &state,
                fresh.organization,
                object_bytes,
                incoming_bytes,
                &updates,
            )
            .await?;
        let operation = admitted.publication.operation();
        if let (crate::Actor::ServiceAccount { .. }, git_admission::CredentialRef::SshKey(key)) =
            (&fresh.actor, &fresh.credential)
        {
            // Record admission before receive-pack can move any refs. The
            // pushed event is still emitted only for a committed transaction.
            let audit = async {
                let mut tx = state.pool.begin().await?;
                crate::event_with_actor(
                    &mut tx,
                    Some(fresh.organization),
                    fresh.actor.audit_actor(),
                    "repository.push_admitted",
                    serde_json::json!({
                        "repository_id": fresh.repository.id,
                        "operation_id": operation,
                        "credential_kind": "ssh_key",
                        "credential_id": key,
                    }),
                )
                .await?;
                tx.commit().await
            };
            audit.await.map_err(|error| {
                tracing::warn!(%operation, %error, "cannot audit service SSH push admission");
                "cannot audit push admission".to_owned()
            })?;
        }
        Ok(())
    })
    .await;

    // Count every ref-update decision by its outcome only. The reason text is
    // deliberately not a label here: it can name a ref or an object id.
    if !is_journal && let Some(recorder) = &state.recorder {
        let outcome = match &decision {
            Ok(Ok(())) => "succeeded",
            Ok(Err(_)) => "refused",
            Err(_) => "failed",
        };
        recorder.push_admission(outcome);
    }
    let response = match decision {
        Ok(Ok(())) => "OK\n".to_owned(),
        Ok(Err(reason)) => format!("DENIED {reason}\n"),
        Err(_) => "ERROR hook service timed out\n".to_owned(),
    };
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Parse the ref-update lines after the leading token line.
fn parse_hook_updates(
    rest: &str,
) -> Result<Vec<(githearth_git::journal::Update, bool)>, &'static str> {
    let mut updates = Vec::new();
    for line in rest.lines() {
        let mut parts = line.split(' ');
        let (Some(old), Some(new), Some(reference), Some(ff)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("malformed ref update");
        };
        if parts.next().is_some() {
            return Err("malformed ref update");
        }
        updates.push((
            githearth_git::journal::Update {
                old: old.to_owned(),
                new: new.to_owned(),
                reference: reference.to_owned(),
            },
            ff == "1",
        ));
    }
    if updates.is_empty() {
        return Err("no ref updates in the hook request");
    }
    Ok(updates)
}

/// Refuses pushes that bring unsigned commits into a protected branch whose
/// rule has `require_signed_commits`. Server-created merge commits do not go
/// through `receive-pack`, so this check only gates direct pushes; the merge
/// exception is documented in `docs/decisions/0007-signed-commits-and-stale-approvals.md`.
async fn verify_signed_commits(
    state: &AppState,
    admitted: &git_admission::Admitted,
    object_dir: &str,
    updates: &[(githearth_git::journal::Update, bool)],
) -> Result<(), String> {
    let repo_path = state.storage.repository_path(admitted.repository.id);
    let quarantine = (!object_dir.is_empty()).then(|| std::path::PathBuf::from(object_dir));
    let timeout = Duration::from_secs(state.config.git_timeout_seconds);

    // Collect every new commit across the protected, signed-commit branches.
    let mut oids: Vec<String> = Vec::new();
    for (update, _) in updates {
        if update.new.bytes().all(|b| b == b'0') {
            continue;
        }
        let Some(protection) = crate::protection::matching(&admitted.rules, &update.reference)
        else {
            continue;
        };
        if !protection.require_signed_commits {
            continue;
        }

        let commits = tokio::task::spawn_blocking({
            let repo = repo_path.clone();
            let quarantine = quarantine.clone();
            let old = update.old.clone();
            let new = update.new.clone();
            move || {
                githearth_git::signature::new_commits(
                    &repo,
                    &old,
                    &new,
                    quarantine.as_deref(),
                    timeout,
                )
            }
        })
        .await
        .map_err(|_| "signature verification failed".to_owned())?
        .map_err(|e| format!("cannot inspect the push: {e}"))?;
        oids.extend(commits);
    }

    if oids.is_empty() {
        return Ok(());
    }

    // One database connection for the whole push; one allowed-signers file per
    // committer, so each commit is checked only against its own committer's keys.
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(|_| "database unavailable".to_owned())?;
    let signers_dir = std::env::temp_dir().join(format!("githearth-signers-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&signers_dir)
        .map_err(|_| "signature verification failed".to_owned())?;
    // RAII: the temporary signers directory is removed even if this future is
    // cancelled (for example by `HOOK_TIMEOUT`), not just on the happy path.
    let _signers_guard = SignersDirGuard(signers_dir.clone());

    verify_all(
        &repo_path,
        quarantine.as_deref(),
        &oids,
        &mut conn,
        &signers_dir,
        timeout,
    )
    .await
}

/// Removes the temporary allowed-signers directory when dropped, so a cancelled
/// hook (e.g. `HOOK_TIMEOUT`) does not leave it behind.
struct SignersDirGuard(std::path::PathBuf);

impl Drop for SignersDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Resolves every commit's committer, collects the SSH keys registered to each
/// committer's account, and verifies each commit's signature against an
/// allowed-signers file containing only that committer's keys. `git
/// verify-commit` accepts a signature from any key in its allowed-signers file,
/// so a shared file would let a pusher sign a commit that names someone else's
/// email with the pusher's own key. A committer email must map to an account
/// named `<username>@users.noreply.githearth.invalid`.
async fn verify_all(
    repo_path: &std::path::Path,
    quarantine: Option<&std::path::Path>,
    oids: &[String],
    conn: &mut sqlx::PgConnection,
    signers_dir: &std::path::Path,
    timeout: Duration,
) -> Result<(), String> {
    // Group the new commits by committer email, so each committer gets a file
    // holding only that committer's keys.
    let mut by_email: Vec<(String, Vec<String>)> = Vec::new();
    for oid in oids {
        let email = tokio::task::spawn_blocking({
            let repo = repo_path.to_path_buf();
            let quarantine = quarantine.map(std::path::Path::to_path_buf);
            let oid = oid.to_owned();
            move || {
                githearth_git::signature::committer_email(
                    &repo,
                    &oid,
                    quarantine.as_deref(),
                    timeout,
                )
            }
        })
        .await
        .map_err(|_| "signature verification failed".to_owned())?
        .map_err(|e| format!("cannot inspect commit {oid}: {e}"))?;

        match by_email.iter().position(|(existing, _)| existing == &email) {
            Some(index) => by_email[index].1.push(oid.clone()),
            None => by_email.push((email, vec![oid.clone()])),
        }
    }

    for (index, (email, commits)) in by_email.iter().enumerate() {
        let keys = registered_keys(conn, email, &commits[0]).await?;
        // One allowed-signers file per committer: a shared file would accept a
        // signature from any key in it, regardless of the committer.
        let mut signers = String::new();
        for key in &keys {
            signers.push_str(email);
            signers.push(' ');
            signers.push_str(key);
            signers.push('\n');
        }
        let signers_file = signers_dir.join(format!("allowed_signers_{index}"));
        std::fs::write(&signers_file, signers)
            .map_err(|_| "signature verification failed".to_owned())?;

        for oid in commits {
            let ok = tokio::task::spawn_blocking({
                let repo = repo_path.to_path_buf();
                let quarantine = quarantine.map(std::path::Path::to_path_buf);
                let oid = oid.clone();
                let signers = signers_file.clone();
                move || {
                    githearth_git::signature::verify_ssh_signature(
                        &repo,
                        &oid,
                        quarantine.as_deref(),
                        &signers,
                        timeout,
                    )
                }
            })
            .await
            .map_err(|_| "signature verification failed".to_owned())?
            .map_err(|e| format!("cannot verify commit {oid}: {e}"))?;
            if !ok {
                return Err(format!(
                    "commit {oid} is not signed by a registered committer"
                ));
            }
        }
    }
    Ok(())
}

/// The SSH public keys registered to the account named by `email`'s local part.
async fn registered_keys(
    conn: &mut sqlx::PgConnection,
    email: &str,
    oid: &str,
) -> Result<Vec<String>, String> {
    let username = match email.rsplit_once('@') {
        Some((local, "users.noreply.githearth.invalid")) => local,
        _ => {
            return Err(format!(
                "commit {oid} is not signed by a registered committer"
            ));
        }
    };

    let account_id: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM accounts WHERE username = $1")
            .bind(username)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|_| "database unavailable".to_owned())?;
    let Some(account_id) = account_id else {
        return Err(format!(
            "commit {oid} is not signed by a registered committer"
        ));
    };
    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT public_key FROM ssh_keys \
         WHERE account_id = $1 AND revoked_at IS NULL \
           AND (expires_at IS NULL OR expires_at > clock_timestamp())",
    )
    .bind(account_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| "database unavailable".to_owned())?;

    if keys.is_empty() {
        return Err(format!(
            "commit {oid} is not signed by a registered committer"
        ));
    }
    Ok(keys)
}

// ---------------------------------------------------------------------------
// Concurrency permit
// ---------------------------------------------------------------------------

/// Charge one Git transport request. An authenticated caller spends the
/// organization and account Git budgets; an anonymous fetch spends the
/// per-address and installation budgets. Charged only after admission, when
/// the repository (and so the organization) is known to exist.
fn charge_git_request(
    state: &AppState,
    organization: Uuid,
    account: Option<Uuid>,
    client: &crate::client_ip::ResolvedIp,
) -> Result<(), GitHttpError> {
    let allowed = match account {
        Some(account) => state.limits.allow_git(organization, Some(account)),
        None => state
            .limits
            .allow_anonymous_fetch(client.0.map(|c| c.addr())),
    };
    if allowed {
        Ok(())
    } else {
        Err(GitHttpError::RateLimited)
    }
}

pub(crate) async fn acquire_git_permit(
    state: &AppState,
    organization: Uuid,
) -> Result<crate::fairness::GitPermit, GitHttpError> {
    // Wait up to `git_wait_millis` for this organization's share. A release
    // serves an organization below its floor first, so a busy tenant cannot
    // make a newcomer's requests wait behind its whole queue. The bounded wait
    // keeps the transport's existing `Retry-After` refusal for a genuinely
    // saturated installation.
    match tokio::time::timeout(
        Duration::from_millis(state.config.git_wait_millis),
        state.git_scheduler.acquire(organization),
    )
    .await
    {
        Ok(permit) => Ok(permit),
        Err(_) => Err(GitHttpError::ConcurrencyExhausted),
    }
}

// ---------------------------------------------------------------------------
// Git-Protocol header
// ---------------------------------------------------------------------------

fn extract_git_protocol(headers: &HeaderMap) -> Option<String> {
    let value = headers.get("git-protocol")?.to_str().ok()?;
    githearth_git::layout::validate_git_protocol(value).ok()?;
    Some(value.to_owned())
}

fn is_protocol_v2(protocol: Option<&str>) -> bool {
    protocol.is_some_and(|p| p.split(':').any(|part| part == "version=2"))
}

// ---------------------------------------------------------------------------
// Stdin feeders — cancellable via CancellationToken
// ---------------------------------------------------------------------------

use futures_util::StreamExt;
use tokio::io::AsyncWriteExt;

#[allow(clippy::too_many_arguments)]
async fn stream_body_to_stdin(
    repo_id: Uuid,
    body: axum::body::Body,
    mut stdin: tokio::process::ChildStdin,
    limit: usize,
    kill_tx: oneshot::Sender<()>,
    token: CancellationToken,
    limit_exceeded: Arc<AtomicBool>,
    decode_failed: Arc<AtomicBool>,
    mut body_polled: Option<oneshot::Sender<()>>,
) {
    let mut stream = body.into_data_stream();
    let mut total: usize = 0;
    loop {
        tokio::select! {
            chunk = stream.next() => {
                let chunk = match chunk {
                    None => {
                        // Polling the body once is what makes hyper emit
                        // `100 Continue` for an `Expect` request.
                        signal_body_polled(&mut body_polled);
                        break;
                    }
                    Some(Ok(c)) => c,
                    Some(Err(_)) => {
                        // A short or broken HTTP body is malformed input, not a
                        // clean end of the push (#154).
                        decode_failed.store(true, Ordering::SeqCst);
                        signal_body_polled(&mut body_polled);
                        break;
                    }
                };
                total += chunk.len();
                if total > limit {
                    limit_exceeded.store(true, Ordering::SeqCst);
                    tracing::warn!(
                        repository_id = %repo_id, total, limit,
                        "git request body exceeds limit; signalling kill"
                    );
                    signal_body_polled(&mut body_polled);
                    let _ = kill_tx.send(());
                    return;
                }
                signal_body_polled(&mut body_polled);
                if stdin.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            _ = token.cancelled() => {
                return;
            }
        }
    }
    drop(stdin);
}

fn signal_body_polled(sender: &mut Option<oneshot::Sender<()>>) {
    if let Some(tx) = sender.take() {
        let _ = tx.send(());
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_gzip_body_to_stdin(
    repo_id: Uuid,
    body: axum::body::Body,
    mut stdin: tokio::process::ChildStdin,
    limit: usize,
    kill_tx: oneshot::Sender<()>,
    token: CancellationToken,
    limit_exceeded: Arc<AtomicBool>,
    decode_failed: Arc<AtomicBool>,
    mut body_polled: Option<oneshot::Sender<()>>,
) {
    use async_compression::tokio::bufread::GzipDecoder;
    use tokio::io::{AsyncReadExt, BufReader};
    use tokio_util::io::StreamReader;

    let body_stream = body
        .into_data_stream()
        .map(|r| r.map_err(std::io::Error::other));
    let reader = StreamReader::new(body_stream);
    let mut decoder = GzipDecoder::new(BufReader::new(reader));
    let mut total: usize = 0;
    let mut buf = [0u8; 8192];
    loop {
        tokio::select! {
            result = decoder.read(&mut buf) => {
                match result {
                    Ok(0) => {
                        signal_body_polled(&mut body_polled);
                        break;
                    }
                    Ok(n) => {
                        total += n;
                        if total > limit {
                            limit_exceeded.store(true, Ordering::SeqCst);
                            tracing::warn!(
                                repository_id = %repo_id, total, limit,
                                "git decoded request body exceeds limit; signalling kill"
                            );
                            signal_body_polled(&mut body_polled);
                            let _ = kill_tx.send(());
                            return;
                        }
                        signal_body_polled(&mut body_polled);
                        if stdin.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        decode_failed.store(true, Ordering::SeqCst);
                        tracing::warn!(repository_id = %repo_id, "gzip decode failed: {e}; signalling kill");
                        signal_body_polled(&mut body_polled);
                        let _ = kill_tx.send(());
                        return;
                    }
                }
            }
            _ = token.cancelled() => {
                return;
            }
        }
    }
    drop(stdin);
}

// ---------------------------------------------------------------------------
// Git output stream — supervisor + deadline-aware response body
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn stream_git_output(
    mut child: tokio::process::Child,
    process_group: Option<rustix::process::Pid>,
    stdout: tokio::process::ChildStdout,
    stderr: tokio::process::ChildStderr,
    prefix: Vec<u8>,
    repo_id: Uuid,
    deadline: tokio::time::Instant,
    permit: crate::fairness::GitPermit,
    kill_rx: Option<oneshot::Receiver<()>>,
    feeder_handle: Option<tokio::task::JoinHandle<()>>,
    token: CancellationToken,
    after_exit: Option<futures_util::future::BoxFuture<'static, ()>>,
    kill_on_disconnect: bool,
    completion: Option<oneshot::Sender<bool>>,
) -> impl futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> {
    use futures_util::stream;
    use tokio_util::io::ReaderStream;

    // Supervisor task: drains stderr concurrently, waits for child exit /
    // deadline / kill signal / cancel, then stops the feeder and drops permit.
    let supervisor_token = token.clone();
    tokio::spawn(async move {
        // Drain stderr concurrently (capped at 64 KiB).
        let stderr_task = tokio::spawn(drain_stderr(stderr));

        // A future that resolves only on an explicit kill request.
        let kill_requested = async {
            match kill_rx {
                Some(rx) => {
                    if rx.await.is_ok() {
                        return;
                    }
                    std::future::pending::<()>().await;
                }
                None => {
                    std::future::pending::<()>().await;
                }
            }
        };

        let kill = |child: &mut tokio::process::Child| {
            if let Some(group) = process_group {
                let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
            } else {
                let _ = child.start_kill();
            }
        };
        let status = tokio::select! {
            s = child.wait() => {
                if process_group.is_some() {
                    kill(&mut child);
                }
                s
            },
            _ = tokio::time::sleep_until(deadline) => {
                tracing::warn!(repository_id = %repo_id, "git deadline exceeded; killing");
                kill(&mut child);
                child.wait().await
            }
            _ = kill_requested => {
                kill(&mut child);
                child.wait().await
            }
            _ = supervisor_token.cancelled(), if kill_on_disconnect => {
                // Client disconnected (response body dropped its guard).
                kill(&mut child);
                child.wait().await
            }
        };

        // After child exits (for any reason), cancel the token so the feeder
        // stops promptly.
        supervisor_token.cancel();

        // Stop the feeder: abort its handle and await it.
        if let Some(handle) = feeder_handle {
            handle.abort();
            let _ = handle.await;
        }

        // Join stderr with a short bound.
        let stderr_bytes = tokio::time::timeout(Duration::from_secs(5), stderr_task)
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();

        if let Some(tx) = completion {
            let _ = tx.send(status.as_ref().is_ok_and(std::process::ExitStatus::success));
        }

        if let Ok(s) = status
            && !s.success()
        {
            let stderr_str = String::from_utf8_lossy(&stderr_bytes);
            tracing::warn!(
                repository_id = %repo_id,
                exit_code = s.code(),
                stderr = %stderr_str.trim(),
                "git exited non-zero"
            );
        }

        // Post-push metadata replay (stage 7), still holding the repository
        // lock and git permit.
        if let Some(after_exit) = after_exit {
            after_exit.await;
        }

        drop(permit);
    });

    // Build the full output stream first (prefix + stdout if needed), then
    // wrap it in DeadlineStream so the prefix is also governed by the deadline.
    let stdout_stream = ReaderStream::new(stdout);
    let full_stream: Box<
        dyn futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Unpin + Send,
    > = if prefix.is_empty() {
        Box::new(stdout_stream)
    } else {
        use futures_util::{future, stream};
        let prefix_item = stream::once(future::ready(Ok(bytes::Bytes::from(prefix))));
        Box::new(prefix_item.chain(stdout_stream))
    };

    let guard = kill_on_disconnect.then(|| token.clone().drop_guard());
    let sleep = Box::pin(tokio::time::sleep_until(deadline));
    let deadline_stream = DeadlineStream {
        inner: full_stream,
        sleep,
        token,
        guard,
        finished: false,
    };

    stream::StreamExt::boxed(deadline_stream)
}

async fn drain_stderr(stderr: tokio::process::ChildStderr) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut reader = tokio::io::BufReader::new(stderr);
    let mut buf = Vec::new();
    let mut cap = [0u8; 4096];
    loop {
        match reader.read(&mut cap).await {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < 65536 {
                    let remaining: usize = 65536usize.saturating_sub(buf.len());
                    buf.extend_from_slice(&cap[..n.min(remaining)]);
                }
            }
            Err(_) => break,
        }
    }
    buf
}

// ---------------------------------------------------------------------------
// DeadlineStream — wraps a stdout stream, enforcing the deadline on every poll.
// Holds a CancellationToken drop-guard so client disconnect cancels the token.
// ---------------------------------------------------------------------------

struct DeadlineStream<S> {
    inner: S,
    /// A sleep that fires at the deadline.  Polled first on every poll so the
    /// deadline wakes a pending inner read.
    sleep: Pin<Box<tokio::time::Sleep>>,
    token: CancellationToken,
    /// Disarmed when the stream ends normally (EOF).  If the stream is dropped
    /// before reaching EOF (client disconnect, deadline error), the guard
    /// cancels the token so the supervisor kills git.
    guard: Option<tokio_util::sync::DropGuard>,
    /// Set after the deadline error so the stream ends instead of repeating it.
    finished: bool,
}

impl<S, E> futures_util::Stream for DeadlineStream<S>
where
    S: futures_util::Stream<Item = Result<bytes::Bytes, E>> + Unpin,
    E: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Item = Result<bytes::Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.finished {
            return Poll::Ready(None);
        }
        // Poll the deadline sleep first.  If it fires, end the stream with
        // TimedOut — even if the inner stream still has data pending.
        match self.sleep.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.finished = true;
                self.token.cancel();
                self.guard.take();
                return Poll::Ready(Some(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "git deadline exceeded",
                ))));
            }
            Poll::Pending => {}
        }
        // Deadline hasn't fired yet — poll the inner stream.
        match Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(bytes))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(std::io::Error::other(e)))),
            Poll::Ready(None) => {
                // Normal EOF — disarm guard so token is NOT cancelled.
                if let Some(g) = self.guard.take() {
                    g.disarm();
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: Unpin> Unpin for DeadlineStream<S> {}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

pub(crate) enum GitHttpError {
    NotFound,
    BadRequest(&'static str),
    Auth(StatusCode, &'static str),
    ConcurrencyExhausted,
    RateLimited,
    PayloadTooLarge,
    StorageQuota(String),
    ServerError,
    UnsupportedContentEncoding,
    Diverged,
    MissingReceiveStatus,
    ReceiveDeadline,
}

impl IntoResponse for GitHttpError {
    fn into_response(self) -> Response {
        match self {
            Self::NotFound => (StatusCode::NOT_FOUND, "not found").into_response(),
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
            Self::Auth(status, msg) => git_admission::AuthError(status, msg).into_response(),
            Self::ConcurrencyExhausted => {
                let mut response =
                    (StatusCode::SERVICE_UNAVAILABLE, "git requests busy").into_response();
                response
                    .headers_mut()
                    .insert("Retry-After", "5".parse().unwrap());
                response
            }
            Self::RateLimited => {
                let mut response =
                    (StatusCode::TOO_MANY_REQUESTS, "request rate limit exceeded").into_response();
                response
                    .headers_mut()
                    .insert("Retry-After", "60".parse().unwrap());
                response
            }
            Self::PayloadTooLarge => {
                (StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds limit").into_response()
            }
            Self::StorageQuota(reason) => (StatusCode::PAYLOAD_TOO_LARGE, reason).into_response(),
            Self::ServerError => {
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
            }
            Self::UnsupportedContentEncoding => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported Content-Encoding",
            )
                .into_response(),
            Self::MissingReceiveStatus => {
                (StatusCode::BAD_REQUEST, "invalid git request body").into_response()
            }
            Self::ReceiveDeadline => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            Self::Diverged => (StatusCode::CONFLICT, "repository needs repair").into_response(),
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    #[test]
    fn hook_request_parsing_accepts_and_rejects() {
        let ok = parse_hook_updates(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb refs/heads/main 1\n",
        )
        .unwrap();
        assert_eq!(ok.len(), 1);
        assert!(ok[0].1, "ff flag parsed as true");

        let no_ff = parse_hook_updates(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb refs/heads/main 0\n",
        )
        .unwrap();
        assert!(!no_ff[0].1);

        assert_eq!(
            parse_hook_updates("short line\n").unwrap_err(),
            "malformed ref update"
        );
        assert_eq!(
            parse_hook_updates("a a refs/heads/main 1 extra\n").unwrap_err(),
            "malformed ref update"
        );
        assert_eq!(
            parse_hook_updates("").unwrap_err(),
            "no ref updates in the hook request"
        );
    }

    #[test]
    fn protocol_v2_detection_by_component() {
        assert!(is_protocol_v2(Some("version=2")));
        assert!(is_protocol_v2(Some("version=1:version=2")));
        assert!(is_protocol_v2(Some("version=2:version=1")));
        assert!(!is_protocol_v2(Some("version=1")));
        assert!(!is_protocol_v2(Some("version=0")));
        assert!(!is_protocol_v2(None));
    }

    #[tokio::test]
    async fn git_permit_exhausted_when_semaphore_full() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let _held = sem.clone().try_acquire_owned().unwrap();
        assert!(sem.clone().try_acquire_owned().is_err());
        drop(_held);
        assert!(sem.clone().try_acquire_owned().is_ok());
    }

    /// DeadlineStream over a never-yielding inner stream: the sleep must fire
    /// and produce a TimedOut error, then None on the next poll.
    #[tokio::test]
    async fn deadline_stream_timed_out() {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        let token = CancellationToken::new();
        let guard = token.clone().drop_guard();
        let inner: Box<
            dyn futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Unpin + Send,
        > = Box::new(futures_util::stream::pending());
        let sleep = Box::pin(tokio::time::sleep_until(deadline));
        let mut stream = DeadlineStream {
            inner,
            sleep,
            token,
            guard: Some(guard),
            finished: false,
        };

        let start = tokio::time::Instant::now();

        // First poll must yield TimedOut around 200 ms.
        let item = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("stream hung")
            .expect("stream ended without item");
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(150) && elapsed <= Duration::from_secs(1),
            "TimedOut arrived at {:.0} ms, expected ~200 ms",
            elapsed.as_millis()
        );
        assert_eq!(item.unwrap_err().kind(), std::io::ErrorKind::TimedOut);

        // Next poll must return None.
        let next = tokio::time::timeout(Duration::from_millis(100), stream.next())
            .await
            .unwrap_or(None);
        assert!(next.is_none(), "second poll must return None, got {next:?}");
    }

    /// When the deadline is already in the past, the sleep fires immediately and
    /// the inner stream's ready item is never yielded.
    #[tokio::test]
    async fn deadline_stream_past_deadline_skips_inner() {
        let deadline = tokio::time::Instant::now() - Duration::from_secs(1);
        let token = CancellationToken::new();
        let guard = token.clone().drop_guard();
        let inner: Box<
            dyn futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Unpin + Send,
        > = Box::new(futures_util::stream::once(futures_util::future::ready(Ok(
            bytes::Bytes::from("should not appear"),
        ))));
        let sleep = Box::pin(tokio::time::sleep_until(deadline));
        let mut stream = DeadlineStream {
            inner,
            sleep,
            token,
            guard: Some(guard),
            finished: false,
        };

        let item = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("stream hung")
            .expect("stream ended without item");
        assert_eq!(item.unwrap_err().kind(), std::io::ErrorKind::TimedOut);

        let next = stream.next().await;
        assert!(next.is_none(), "second poll must return None, got {next:?}");
    }
}
