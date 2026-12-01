use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use githearth_authz::{Action, Organization, Principal, Ref, Request, Resource};
use githearth_git::journal::Update;
use std::time::Duration;
use uuid::Uuid;

use crate::{AppState, repositories, repositories::RepositoryRow};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    Fetch,
    Push,
}

#[derive(Clone)]
pub enum CredentialRef {
    Password,
    VerifiedPassword([u8; 32]),
    Session,
    Token(Uuid),
    SshKey(Uuid),
}

#[derive(Clone)]
pub struct Admitted {
    pub account: Uuid,
    pub organization: Uuid,
    pub repository: RepositoryRow,
    pub facts: crate::facts::Facts,
    pub rules: Vec<crate::protection::ProtectionRule>,
    pub tag_rules: Vec<crate::tag_protection::TagProtectionRule>,
    /// True when the credential was a read-only scoped access token.
    pub read_only: bool,
    pub credential: CredentialRef,
    /// The authenticated subject, kept so a pre-receive reload re-reads the
    /// same principal (a service account or run is not an account row).
    pub actor: crate::Actor,
}

impl std::fmt::Debug for Admitted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admitted")
            .field("account", &self.account)
            .field("organization", &self.organization)
            .field("repository", &self.repository)
            .finish()
    }
}

#[derive(Debug)]
pub struct AuthError(pub StatusCode, pub &'static str);

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let AuthError(status, msg) = self;
        let mut response = (status, Json(serde_json::json!({"error": msg}))).into_response();
        // Git prompts for credentials only on a 401 challenge.
        if status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                "www-authenticate",
                "Basic realm=\"githearth\"".parse().unwrap(),
            );
        }
        response
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|_| ())
}

fn parse_basic(headers: &HeaderMap) -> Result<(String, String), AuthError> {
    let header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(AuthError(
            StatusCode::UNAUTHORIZED,
            "invalid or expired credentials",
        ))?;
    // RFC 7235: the scheme name is case-insensitive.
    let credentials = header
        .split_once(' ')
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Basic"))
        .map(|(_, rest)| rest)
        .ok_or(AuthError(
            StatusCode::UNAUTHORIZED,
            "invalid or expired credentials",
        ))?;
    let decoded = base64_decode(credentials.trim())
        .map_err(|_| AuthError(StatusCode::UNAUTHORIZED, "invalid or expired credentials"))?;
    let text = std::str::from_utf8(&decoded)
        .map_err(|_| AuthError(StatusCode::UNAUTHORIZED, "invalid or expired credentials"))?;
    let (user, pass) = text.split_once(':').ok_or(AuthError(
        StatusCode::UNAUTHORIZED,
        "invalid or expired credentials",
    ))?;
    Ok((user.to_owned(), pass.to_owned()))
}

/// Git URLs are decoded before this point, so a `%00` in a path segment arrives
/// as NUL. PostgreSQL cannot store it, and querying with it must never happen.
fn reject_nul_path(org_slug: &str, repo_name: &str) -> Result<(), AuthError> {
    if crate::valid_path_param(org_slug) && crate::valid_path_param(repo_name) {
        Ok(())
    } else {
        Err(AuthError(StatusCode::BAD_REQUEST, "invalid input"))
    }
}

pub async fn admit(
    state: &AppState,
    headers: &HeaderMap,
    org_slug: &str,
    repo_name: &str,
    want: Want,
) -> Result<Admitted, AuthError> {
    reject_nul_path(org_slug, repo_name)?;
    let (username, password) = parse_basic(headers)?;
    // A token may be supplied as the Basic password (or the username when only
    // the token is embedded in the URL). Detect `gth_` and short-circuit to the
    // access-token path before password verification.
    if password.starts_with("gth_") || username.starts_with("gth_") {
        let token = if password.starts_with("gth_") {
            &password
        } else {
            &username
        };
        return match crate::authenticate_access_token_plaintext(
            &state.pool,
            token,
            crate::Transport::Git,
        )
        .await
        {
            Ok((actor, token_id)) => {
                admit_actor(
                    state,
                    actor,
                    CredentialRef::Token(token_id),
                    org_slug,
                    repo_name,
                    want,
                )
                .await
            }
            Err(e) if e.status_code() == StatusCode::UNAUTHORIZED => Err(AuthError(
                StatusCode::UNAUTHORIZED,
                "invalid or expired credentials",
            )),
            Err(_) => Err(AuthError(
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication unavailable",
            )),
        };
    }
    // The same throttled sign-in as the API and the browser form (M4.1
    // U03); the resolved client address comes from the client-IP
    // middleware, which wraps this route too.
    let Some(verified) = crate::sign_in(
        state,
        &username,
        &password,
        crate::login_throttle::Request::from_current(),
    )
    .await
    // Busy or unavailable is not a bad password: the client must not re-prompt.
    .map_err(|e| match e.0 {
        StatusCode::TOO_MANY_REQUESTS => AuthError(e.0, e.message()),
        _ => AuthError(
            StatusCode::SERVICE_UNAVAILABLE,
            "authentication unavailable",
        ),
    })?
    else {
        return Err(AuthError(
            StatusCode::UNAUTHORIZED,
            "invalid or expired credentials",
        ));
    };

    admit_account(
        state,
        verified.id,
        false,
        CredentialRef::VerifiedPassword(verified.fingerprint()),
        org_slug,
        repo_name,
        want,
    )
    .await
}

/// Admit any token subject. The credential has already been authenticated on
/// the Git transport; this loads the right principal's facts and runs the same
/// fetch/push decision an account gets.
async fn admit_actor(
    state: &AppState,
    actor: crate::Actor,
    credential: CredentialRef,
    org_slug: &str,
    repo_name: &str,
    want: Want,
) -> Result<Admitted, AuthError> {
    match &actor {
        crate::Actor::Account {
            account,
            confinement,
        } => {
            admit_account_scoped(
                state,
                account.id,
                account.is_read_only(),
                confinement.clone(),
                credential,
                org_slug,
                repo_name,
                want,
            )
            .await
        }
        crate::Actor::ServiceAccount { .. } | crate::Actor::Run { .. } => {
            admit_subject(state, actor, credential, org_slug, repo_name, want).await
        }
    }
}

/// Admit a fetch. A request without an Authorization header may read a public
/// repository anonymously; anything else must authenticate.
/// A fetch admission: the repository, plus the account when the request was
/// authenticated. The transport charges the organization and account Git
/// budgets from it (ADR 0014 §5's "separate budgets for the API and for Git
/// operations"); an anonymous fetch has no account and uses the per-address
/// and installation budgets instead.
pub struct FetchAdmission {
    pub repository: RepositoryRow,
    pub account: Option<Uuid>,
    pub(crate) credential: Option<(crate::Actor, CredentialRef)>,
}

pub async fn admit_fetch(
    state: &AppState,
    headers: &HeaderMap,
    org_slug: &str,
    repo_name: &str,
) -> Result<FetchAdmission, AuthError> {
    if headers.contains_key("authorization") {
        admit(state, headers, org_slug, repo_name, Want::Fetch)
            .await
            .map(|a| FetchAdmission {
                repository: a.repository,
                account: Some(a.account),
                credential: Some((a.actor, a.credential)),
            })
    } else {
        admit_anonymous(state, org_slug, repo_name)
            .await
            .map(|repository| FetchAdmission {
                repository,
                account: None,
                credential: None,
            })
    }
}

/// Counts one Git admission decision, labelling a refusal by its reason
/// category (never by its message).
pub(crate) fn record_admission(state: &AppState, outcome: Result<(), &'static str>) {
    if let Some(recorder) = &state.recorder {
        match outcome {
            Ok(()) => recorder.admission(true, "none"),
            Err(message) => recorder.admission(false, crate::metrics::admission_reason(message)),
        }
    }
}

/// Refresh the credential and repository decision after the scheduler wait.
pub(crate) async fn recheck_fetch(
    state: &AppState,
    repository: Uuid,
    organization: Uuid,
    org_slug: &str,
    repo_name: &str,
    identity: Option<(&crate::Actor, &CredentialRef)>,
) -> Result<(), AuthError> {
    let Some((actor, credential)) = identity else {
        let fresh = admit_anonymous(state, org_slug, repo_name).await?;
        return if fresh.id == repository && fresh.organization_id == organization {
            Ok(())
        } else {
            Err(AuthError(
                StatusCode::UNAUTHORIZED,
                "invalid or expired credentials",
            ))
        };
    };
    let unavailable = |_| AuthError(StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
    let unauthorized = || AuthError(StatusCode::UNAUTHORIZED, "invalid or expired credentials");
    let mut conn = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(unavailable)?;
    let actor = match credential {
        CredentialRef::Token(id) => {
            let (current, _) = crate::lookup_access_token_actor(
                &mut *conn,
                None,
                Some(*id),
                crate::Transport::Git,
            )
            .await
            .map_err(|e| match e.0 {
                StatusCode::UNAUTHORIZED => unauthorized(),
                _ => AuthError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authentication unavailable",
                ),
            })?;
            current
        }
        CredentialRef::VerifiedPassword(fingerprint) => {
            let valid: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM accounts WHERE id = $1 AND NOT suspended
                 AND NOT must_change_password AND sha256(convert_to(password_hash, 'UTF8')) = $2)",
            )
            .bind(actor.account_id())
            .bind(fingerprint.as_slice())
            .fetch_one(&mut *conn)
            .await
            .map_err(unavailable)?;
            if !valid {
                return Err(unauthorized());
            }
            actor.clone()
        }
        CredentialRef::Password | CredentialRef::Session | CredentialRef::SshKey(_) => {
            return Err(unauthorized());
        }
    };
    let missing = || AuthError(StatusCode::NOT_FOUND, "not found");
    let facts = crate::facts::load_actor_in_transaction(&mut conn, &actor, organization)
        .await
        .map_err(unavailable)?
        .ok_or_else(missing)?;
    let current =
        authorize_account_fetch(state, &mut conn, &facts, org_slug, repo_name, true).await?;
    if current.id != repository {
        return Err(missing());
    }
    conn.commit().await.map_err(unavailable)
}

/// The requester of a fetch: a signed-in account (whose facts were already
/// loaded) or an anonymous visitor.
#[derive(Clone, Copy)]
enum Requester<'a> {
    Account(&'a crate::facts::Facts),
    Anonymous,
}

/// Outcome of the shared fetch authorization, neutral about the caller's error
/// shape so the authenticated and anonymous paths map refusals their own way.
pub(crate) enum FetchAuth {
    Admitted(RepositoryRow),
    /// Missing, inactive, or not readable.
    Denied,
    /// The row is `deleted` or `restoring`: the path exists but the repository
    /// is gone, so the caller answers `410 Gone` (or the SSH equivalent).
    Gone,
    /// A browser visitor who can read the destination of a transfer.
    Moved,
    /// Readable but not clonable (only produced when a clone is requested).
    NotClonable,
}

/// The row is `deleted` or `restoring`: the path exists but the repository is
/// gone, so an authorized caller answers `410 Gone` (or the SSH equivalent).
fn is_gone(status: githearth_core::RepositoryStatus) -> bool {
    matches!(
        status,
        githearth_core::RepositoryStatus::Deleted | githearth_core::RepositoryStatus::Restoring
    )
}

fn fetch_may_read(
    state: &AppState,
    requester: Requester<'_>,
    organization: &Organization,
    row: &RepositoryRow,
) -> bool {
    let authz_repo = repositories::authz_repository(row);
    let read = match requester {
        Requester::Account(facts) => facts.request(
            Action::RepositoryRead,
            Resource::Repository(&authz_repo),
            Some(Duration::from_secs(0)),
        ),
        Requester::Anonymous => Request {
            principal: Principal::Anonymous,
            teams: &[],
            grants: &[],
            action: Action::RepositoryRead,
            organization,
            resource: Resource::Repository(&authz_repo),
            merge: None,
            auth_age: None,
            read_only: false,
        },
    };
    state.authz.authorize(&read).is_allowed()
}

/// Whether a fetch caller may be told that the path is gone.
///
/// Same rule as the API's `410`: the caller must be able to see the
/// repository anyway — read it (public for an anonymous visitor, or a grant)
/// or restore it (an account owner or site administrator). Otherwise the
/// refusal is the ordinary `401`/`404`, so `410` is not an existence oracle
/// for a deleted private repository. Git credentials count as fresh (ADR
/// 0002's stated exception), so the recency passed to the engine is zero.
fn fetch_may_see_gone(
    state: &AppState,
    requester: Requester<'_>,
    organization: &Organization,
    row: &RepositoryRow,
) -> bool {
    if fetch_may_read(state, requester, organization, row) {
        return true;
    }
    let authz_repo = repositories::authz_repository(row);
    match requester {
        Requester::Account(facts) => state
            .authz
            .authorize(&facts.request(
                Action::RepositoryRestore,
                Resource::Repository(&authz_repo),
                Some(Duration::from_secs(0)),
            ))
            .is_allowed(),
        Requester::Anonymous => false,
    }
}

/// Loads the organization and repository for a fetch and runs the read (and,
/// when `clone` is set, the clone) authorization checks. Shared by the
/// authenticated ([`admit_account`]) and anonymous ([`admit_anonymous`]) paths
/// so the lookup and permission checks cannot drift apart. A database failure
/// surfaces as `SERVICE_UNAVAILABLE`; every refusal is reported through the
/// returned enum so each caller maps it to its own status code.
async fn authorize_fetch(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    requester: Requester<'_>,
    org_slug: &str,
    repo_name: &str,
    clone: bool,
) -> Result<FetchAuth, AuthError> {
    reject_nul_path(org_slug, repo_name)?;
    let unavailable = |_| AuthError(StatusCode::SERVICE_UNAVAILABLE, "database unavailable");

    // The account path already loaded its facts, and therefore the organization;
    // the anonymous path looks the organization up by slug.
    let organization = match requester {
        Requester::Account(facts) => {
            if crate::facts::federation_unavailable(conn, facts)
                .await
                .map_err(unavailable)?
            {
                return Err(AuthError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    crate::facts::FEDERATION_UNAVAILABLE,
                ));
            }
            facts.organization.clone()
        }
        Requester::Anonymous => {
            let row: Option<(Uuid, bool)> = sqlx::query_as(
                "SELECT id, suspended OR EXISTS (SELECT 1 FROM organization_identity_policies p
                     WHERE p.organization_id = o.id AND p.policy = 'required')
                     FROM organizations o WHERE slug = $1 AND deleted_at IS NULL",
            )
            .bind(org_slug)
            .fetch_optional(&mut *conn)
            .await
            .map_err(unavailable)?;
            match row {
                Some((id, suspended)) => Organization { id, suspended },
                None => return Ok(FetchAuth::Denied),
            }
        }
    };

    let browser = !clone && matches!(requester, Requester::Anonymous);
    let (repo, exact) = match repositories::lookup_path(conn, organization.id, repo_name)
        .await
        .map_err(unavailable)?
    {
        Some(repositories::PathLookup::Repository { row, exact }) => (row, exact),
        Some(repositories::PathLookup::Moved(repo, destination))
            if browser && fetch_may_read(state, requester, &destination, &repo) =>
        {
            return Ok(FetchAuth::Moved);
        }
        _ => return Ok(FetchAuth::Denied),
    };
    if is_gone(repo.status) {
        // The anonymous browser only shows the gone page for an exact name.
        if browser && !exact {
            return Ok(FetchAuth::Denied);
        }
        return Ok(
            if (exact && fetch_may_see_gone(state, requester, &organization, &repo))
                || (!exact && fetch_may_read(state, requester, &organization, &repo))
            {
                FetchAuth::Gone
            } else {
                FetchAuth::Denied
            },
        );
    }
    if repo.status != githearth_core::RepositoryStatus::Active {
        return Ok(FetchAuth::Denied);
    }

    if !fetch_may_read(state, requester, &organization, &repo) {
        return Ok(FetchAuth::Denied);
    }

    if clone {
        let authz_repo = repositories::authz_repository(&repo);
        let clone_req = match requester {
            Requester::Account(facts) => facts.request(
                Action::RepositoryClone,
                Resource::Repository(&authz_repo),
                Some(Duration::from_secs(0)),
            ),
            Requester::Anonymous => Request {
                principal: Principal::Anonymous,
                teams: &[],
                grants: &[],
                action: Action::RepositoryClone,
                organization: &organization,
                resource: Resource::Repository(&authz_repo),
                merge: None,
                auth_age: None,
                read_only: false,
            },
        };
        if !state.authz.authorize(&clone_req).is_allowed() {
            return Ok(FetchAuth::NotClonable);
        }
    }

    Ok(FetchAuth::Admitted(repo))
}

async fn authorize_anonymous_fetch(
    state: &AppState,
    org_slug: &str,
    repo_name: &str,
    clone: bool,
) -> Result<FetchAuth, AuthError> {
    let unavailable = |_| AuthError(StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(unavailable)?;
    let result = authorize_fetch(
        state,
        &mut tx,
        Requester::Anonymous,
        org_slug,
        repo_name,
        clone,
    )
    .await?;
    tx.commit().await.map_err(unavailable)?;
    Ok(result)
}

/// An anonymous visitor may fetch a public repository only; push is never
/// anonymous.
///
/// Every denial fails with 401 rather than 404: an unauthenticated client must
/// be challenged for credentials (and a missing repository must not be
/// distinguishable from a private one).
async fn admit_anonymous(
    state: &AppState,
    org_slug: &str,
    repo_name: &str,
) -> Result<RepositoryRow, AuthError> {
    reject_nul_path(org_slug, repo_name)?;
    let unauthorized = || AuthError(StatusCode::UNAUTHORIZED, "invalid or expired credentials");
    match authorize_anonymous_fetch(state, org_slug, repo_name, true).await? {
        FetchAuth::Admitted(repo) => Ok(repo),
        FetchAuth::Gone => Err(AuthError(StatusCode::GONE, "repository is gone")),
        FetchAuth::Denied | FetchAuth::Moved | FetchAuth::NotClonable => Err(unauthorized()),
    }
}

/// Anonymous browser reads share Git's public-read decision. A readable
/// tombstone yields the moved page, while other refusals prompt sign-in.
pub(crate) async fn anonymous_repository(
    state: &AppState,
    org_slug: &str,
    repo_name: &str,
) -> FetchAuth {
    authorize_anonymous_fetch(state, org_slug, repo_name, false)
        .await
        .unwrap_or(FetchAuth::Denied)
}

/// Authorization after authentication, shared by HTTP and SSH transports (ADR 0005).
pub async fn admit_account(
    state: &AppState,
    account_id: Uuid,
    read_only: bool,
    credential: CredentialRef,
    org_slug: &str,
    repo_name: &str,
    want: Want,
) -> Result<Admitted, AuthError> {
    admit_account_scoped(
        state, account_id, read_only, None, credential, org_slug, repo_name, want,
    )
    .await
}

/// Admit an SSH identity: an account key keeps the historical path, a service
/// account's own key is a principal with its grants and no token confinement.
pub async fn admit_identity(
    state: &AppState,
    identity: &crate::ssh::SshIdentity,
    credential: CredentialRef,
    org_slug: &str,
    repo_name: &str,
    want: Want,
) -> Result<Admitted, AuthError> {
    let Some(service_account) = identity.service_account else {
        return admit_account(
            state,
            identity.account,
            identity.read_only,
            credential,
            org_slug,
            repo_name,
            want,
        )
        .await;
    };
    let unavailable = |_| AuthError(StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
    let mut conn = state.pool.acquire().await.map_err(unavailable)?;
    let organization: Option<Uuid> = sqlx::query_scalar(
        "SELECT sa.organization_id FROM service_accounts sa
         JOIN organizations o ON o.id = sa.organization_id
         JOIN ssh_keys k ON k.service_account_id = sa.id
         WHERE sa.id = $1 AND sa.disabled_at IS NULL AND NOT o.suspended
           AND k.id = $2 AND k.revoked_at IS NULL
           AND (k.expires_at IS NULL OR k.expires_at > clock_timestamp())",
    )
    .bind(service_account)
    .bind(identity.key_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(unavailable)?;
    drop(conn);
    let Some(organization) = organization else {
        return Err(AuthError(
            StatusCode::UNAUTHORIZED,
            "invalid or expired credentials",
        ));
    };
    admit_subject(
        state,
        crate::Actor::ServiceAccount {
            id: service_account,
            organization,
            confinement: None,
        },
        credential,
        org_slug,
        repo_name,
        want,
    )
    .await
}

/// The account path with a scoped token's resource set and scopes attached.
#[allow(clippy::too_many_arguments)]
pub async fn admit_account_scoped(
    state: &AppState,
    account_id: Uuid,
    read_only: bool,
    confinement: Option<githearth_authz::Confinement>,
    credential: CredentialRef,
    org_slug: &str,
    repo_name: &str,
    want: Want,
) -> Result<Admitted, AuthError> {
    reject_nul_path(org_slug, repo_name)?;
    let unavailable = |_| AuthError(StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
    let mut conn = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(unavailable)?;
    // An account that must change its password after an administrator reset may
    // take no Git action, whatever credential admitted it. Sign-in, sessions,
    // access tokens and SSH keys already refuse it; this keeps the transport
    // itself fail-closed.
    let may_use_git: Option<bool> =
        sqlx::query_scalar("SELECT NOT must_change_password FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(unavailable)?;
    if may_use_git != Some(true) {
        return Err(AuthError(
            StatusCode::UNAUTHORIZED,
            "invalid or expired credentials",
        ));
    }
    let org_id = sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
        .bind(org_slug)
        .fetch_optional(&mut *conn)
        .await
        .map_err(unavailable)?
        .ok_or(AuthError(StatusCode::NOT_FOUND, "not found"))?;

    let Some(facts) =
        crate::facts::account_snapshot(&mut conn, account_id, org_id, read_only, confinement)
            .await
            .map_err(unavailable)?
    else {
        return Err(AuthError(StatusCode::NOT_FOUND, "not found"));
    };
    let repo = authorize_account_fetch(
        state,
        &mut conn,
        &facts,
        org_slug,
        repo_name,
        want == Want::Fetch,
    )
    .await?;
    conn.commit().await.map_err(unavailable)?;
    let actor = crate::Actor::Account {
        account: crate::Account {
            id: account_id,
            username: String::new(),
            is_admin: false,
            read_only,
            confinement: facts.account.confinement.clone(),
        },
        confinement: facts.account.confinement.clone(),
    };
    admit_facts(
        state, facts, actor, account_id, read_only, credential, repo, want,
    )
    .await
}

/// A service account's token or SSH key, or a run token. The principal's
/// organization must match the requested path; its grants determine what it may
/// do, and a token's confinement narrows it further inside the engine.
async fn admit_subject(
    state: &AppState,
    actor: crate::Actor,
    credential: CredentialRef,
    org_slug: &str,
    repo_name: &str,
    want: Want,
) -> Result<Admitted, AuthError> {
    reject_nul_path(org_slug, repo_name)?;
    let unavailable = |_| AuthError(StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
    let subject_org = match &actor {
        crate::Actor::ServiceAccount { organization, .. } => *organization,
        crate::Actor::Run { organization, .. } => *organization,
        crate::Actor::Account { .. } => unreachable!("account goes through admit_account"),
    };
    let mut conn = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(unavailable)?;
    let org_id = sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
        .bind(org_slug)
        .fetch_optional(&mut *conn)
        .await
        .map_err(unavailable)?
        .ok_or(AuthError(StatusCode::NOT_FOUND, "not found"))?;
    if org_id != subject_org {
        return Err(AuthError(StatusCode::NOT_FOUND, "not found"));
    }
    let Some(facts) = crate::facts::load_actor_in_transaction(&mut conn, &actor, org_id)
        .await
        .map_err(unavailable)?
    else {
        return Err(AuthError(StatusCode::NOT_FOUND, "not found"));
    };
    let repo = authorize_account_fetch(
        state,
        &mut conn,
        &facts,
        org_slug,
        repo_name,
        want == Want::Fetch,
    )
    .await?;
    conn.commit().await.map_err(unavailable)?;
    let account = actor.account_id().unwrap_or(Uuid::nil());
    admit_facts(state, facts, actor, account, false, credential, repo, want).await
}

async fn authorize_account_fetch(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    facts: &crate::facts::Facts,
    org_slug: &str,
    repo_name: &str,
    clone: bool,
) -> Result<RepositoryRow, AuthError> {
    // Archived repositories stay readable; the engine refuses their ref updates.
    match authorize_fetch(
        state,
        conn,
        Requester::Account(facts),
        org_slug,
        repo_name,
        clone,
    )
    .await?
    {
        FetchAuth::Admitted(repo) => Ok(repo),
        FetchAuth::Gone => Err(AuthError(StatusCode::GONE, "repository is gone")),
        FetchAuth::Denied | FetchAuth::Moved => Err(AuthError(StatusCode::NOT_FOUND, "not found")),
        FetchAuth::NotClonable => Err(AuthError(StatusCode::FORBIDDEN, "not permitted")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn admit_facts(
    state: &AppState,
    facts: crate::facts::Facts,
    actor: crate::Actor,
    account: Uuid,
    read_only: bool,
    credential: CredentialRef,
    repo: RepositoryRow,
    want: Want,
) -> Result<Admitted, AuthError> {
    let org_id = facts.organization.id;

    complete_admission(
        state,
        Admitted {
            account,
            organization: org_id,
            repository: repo,
            facts,
            rules: Vec::new(),
            tag_rules: Vec::new(),
            read_only,
            credential,
            actor,
        },
        want,
    )
    .await
}

pub(crate) async fn admit_api_push(
    state: &AppState,
    actor: crate::Actor,
    auth_age: u64,
    credential: CredentialRef,
    org_slug: &str,
    name: &str,
) -> crate::ApiResult<Admitted> {
    use crate::repository_api;
    let loaded = repository_api::load_repo_actor(state, &actor, auth_age, org_slug, name).await?;
    repository_api::require(state, &loaded, Action::RepositoryRead)?;
    if loaded.repo.status != githearth_core::RepositoryStatus::Active
        || !loaded.repo.name.eq_ignore_ascii_case(name)
    {
        return Err(crate::ApiError(StatusCode::NOT_FOUND, "not found"));
    }
    let read_only = loaded.facts.read_only;
    complete_admission(
        state,
        Admitted {
            account: loaded.actor_id,
            organization: loaded.org_id,
            repository: loaded.repo,
            facts: loaded.facts,
            rules: Vec::new(),
            tag_rules: Vec::new(),
            read_only,
            credential,
            actor,
        },
        Want::Push,
    )
    .await
    .map_err(|err| crate::ApiError(err.0, err.1))
}

async fn complete_admission(
    state: &AppState,
    mut admitted: Admitted,
    want: Want,
) -> Result<Admitted, AuthError> {
    if want == Want::Push {
        require_push(state, &admitted.facts, &admitted.repository)?;
    }

    let unavailable = |_| AuthError(StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
    let mut conn = state.pool.acquire().await.map_err(unavailable)?;
    admitted.rules = crate::protection::load_rules(&mut conn, admitted.repository.id)
        .await
        .map_err(unavailable)?;
    admitted.tag_rules = crate::tag_protection::load_rules(&mut conn, admitted.repository.id)
        .await
        .map_err(unavailable)?;
    Ok(admitted)
}

/// Check general push authority before accepting or building a pack. The
/// pre-receive hook reloads facts and decides the actual ref update.
fn require_push(
    state: &AppState,
    facts: &crate::facts::Facts,
    repository: &RepositoryRow,
) -> Result<(), AuthError> {
    let authz_repo = repositories::authz_repository(repository);
    let reference = Ref {
        repository: repository.id,
        name: "refs/heads/githearth-admission".to_owned(),
        protection: None,
        exists: true,
    };
    let decision = state.authz.authorize(&facts.request(
        Action::RefPush,
        Resource::Ref(&authz_repo, &reference),
        Some(Duration::from_secs(0)),
    ));
    if decision.is_allowed() {
        Ok(())
    } else {
        Err(AuthError(StatusCode::FORBIDDEN, "not permitted"))
    }
}

pub(crate) fn authorize_edit_replay(
    state: &AppState,
    facts: &crate::facts::Facts,
    repository: &RepositoryRow,
) -> crate::ApiResult<()> {
    if repository.status != githearth_core::RepositoryStatus::Active {
        return Err(crate::ApiError(StatusCode::NOT_FOUND, "not found"));
    }
    require_push(state, facts, repository).map_err(|err| crate::ApiError(err.0, err.1))
}

/// Re-reads the repository row and facts. The pre-receive hook runs after the whole pack has
/// uploaded, so call this before `decide_ref` to honour an archive or revoke made meanwhile.
pub async fn reload(state: &AppState, admitted: &Admitted) -> Result<Admitted, AuthError> {
    let unavailable = |_| AuthError(StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
    let mut conn = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(unavailable)?;
    if let crate::Actor::ServiceAccount { id, .. } = &admitted.actor {
        let valid: bool = match admitted.credential {
            CredentialRef::Token(token) => sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM access_tokens WHERE id = $1 AND service_account_id = $2
                 AND revoked_at IS NULL AND expires_at > clock_timestamp())",
            ).bind(token).bind(id).fetch_one(&mut *conn).await.map_err(unavailable)?,
            CredentialRef::SshKey(key) => sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM ssh_keys WHERE id = $1 AND service_account_id = $2
                 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > clock_timestamp()))",
            ).bind(key).bind(id).fetch_one(&mut *conn).await.map_err(unavailable)?,
            _ => false,
        };
        if !valid {
            return Err(AuthError(
                StatusCode::UNAUTHORIZED,
                "invalid or expired credentials",
            ));
        }
    }
    let facts =
        crate::facts::load_actor_in_transaction(&mut conn, &admitted.actor, admitted.organization)
            .await
            .map_err(unavailable)?
            .ok_or(AuthError(StatusCode::NOT_FOUND, "not found"))?;
    let repository = match repositories::get(&mut conn, admitted.repository.id)
        .await
        .map_err(unavailable)?
    {
        Some(row) if row.organization_id != admitted.organization => {
            return Err(AuthError(StatusCode::NOT_FOUND, "not found"));
        }
        Some(row) if row.status == githearth_core::RepositoryStatus::Active => row,
        Some(row)
            if matches!(
                row.status,
                githearth_core::RepositoryStatus::Deleted
                    | githearth_core::RepositoryStatus::Restoring
            ) =>
        {
            return if fetch_may_see_gone(
                state,
                Requester::Account(&facts),
                &facts.organization,
                &row,
            ) {
                Err(AuthError(StatusCode::GONE, "repository is gone"))
            } else {
                Err(AuthError(StatusCode::NOT_FOUND, "not found"))
            };
        }
        _ => return Err(AuthError(StatusCode::NOT_FOUND, "not found")),
    };
    let rules = crate::protection::load_rules(&mut conn, admitted.repository.id)
        .await
        .map_err(unavailable)?;
    let tag_rules = crate::tag_protection::load_rules(&mut conn, admitted.repository.id)
        .await
        .map_err(unavailable)?;
    conn.commit().await.map_err(unavailable)?;
    Ok(Admitted {
        account: admitted.account,
        organization: admitted.organization,
        repository,
        facts,
        rules,
        tag_rules,
        read_only: admitted.read_only,
        credential: admitted.credential.clone(),
        actor: admitted.actor.clone(),
    })
}

pub fn decide_ref(
    state: &AppState,
    admitted: &Admitted,
    update: &Update,
    fast_forward: bool,
) -> Result<(), &'static str> {
    if !crate::pushes::valid_ref_name(&update.reference) {
        return Err("ref namespace is read-only");
    }

    let is_all_zero_new = update.new.bytes().all(|b| b == b'0');
    let all_zero_old = update.old.bytes().all(|b| b == b'0');

    // Tag protection (M3): a matching tag rule restricts create/update/delete.
    // This runs before the Cedar decision so both transports (and the shared
    // admission socket) agree on the reason.
    if let Some(rule) = crate::tag_protection::matching_rule(&admitted.tag_rules, &update.reference)
    {
        crate::tag_protection::decide(
            &admitted.facts,
            admitted.repository.id,
            admitted.organization,
            rule,
            !is_all_zero_new && all_zero_old,
            is_all_zero_new,
        )?;
    }

    let action = if is_all_zero_new {
        Action::RefDelete
    } else if !all_zero_old && !fast_forward {
        Action::RefForcePush
    } else {
        Action::RefPush
    };

    let authz_repo = repositories::authz_repository(&admitted.repository);
    let reference = Ref {
        repository: admitted.repository.id,
        name: update.reference.clone(),
        protection: crate::protection::matching(&admitted.rules, &update.reference),
        // A create (old oid all zeros) may target a protected glob; the rule
        // then applies to every later push.
        exists: !all_zero_old,
    };
    let decision = state.authz.authorize(&admitted.facts.request(
        action,
        Resource::Ref(&authz_repo, &reference),
        Some(Duration::from_secs(0)),
    ));

    if decision.is_allowed() {
        return Ok(());
    }

    // The deny reason names the policy id that refused the update. Branch
    // protection forbids report their own ids, which map to clearer reasons;
    // everything else keeps the existing `permission denied:` strings.
    let denied_by = |id: &str| match &decision {
        githearth_authz::Decision::Deny(reasons) => reasons.iter().any(|r| r == id),
        _ => false,
    };
    let reason = match action {
        _ if denied_by("protected-no-force-push")
            || denied_by("protected-requires-pull-request") =>
        {
            if action == Action::RefForcePush {
                "protected branch: ref.force_push"
            } else {
                "protected branch: ref.push"
            }
        }
        _ if denied_by("protected-no-deletion") => "protected branch: ref.delete",
        Action::RefDelete => "permission denied: ref.delete",
        Action::RefForcePush => "permission denied: ref.force_push",
        _ => "permission denied: ref.push",
    };
    Err(reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use githearth_authz::{BuiltinRole, Engine, Grant, Organization, Role, Scope, Subject};
    use githearth_core::RepositoryStatus;
    use sqlx::postgres::PgPoolOptions;
    use std::sync::Arc;

    const ZERO: &str = "0000000000000000000000000000000000000000";
    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn test_state() -> AppState {
        let engine = Engine::new().unwrap();
        let root = std::env::temp_dir().join(format!("githearth-gad-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let storage = githearth_git::layout::Storage::open(&root).unwrap();
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://localhost/unused")
            .unwrap();
        let config = crate::config::Config {
            storage_root: root.clone(),
            database_url: "postgres://localhost/unused".into(),
            ..crate::config::Config::default()
        };
        let git_slots = Arc::new(tokio::sync::Semaphore::new(10));
        let limits = Arc::new(crate::limits::Limits::from_config(&config));
        AppState {
            serve_lease: None,
            checkpoint_pool: crate::journal_auth::checkpoint_pool(&pool),
            scion: None,
            pool,
            ssh_listeners: Arc::default(),
            config,
            auth_slots: Arc::new(tokio::sync::Semaphore::new(10)),
            git_scheduler: crate::fairness::GitScheduler::new(git_slots.clone(), 10, 1, 6),
            git_slots,
            limits,
            housekeeping_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            dummy_hash: Arc::new(String::new()),
            authz: Arc::new(engine),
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
            maintenance: crate::maintenance::Maintenance::new(
                std::env::temp_dir().join(format!("githearth-maint-{}.json", uuid::Uuid::new_v4())),
            ),
            maintenance_token: Arc::from("test-token"),
            installation_keys: None,
        }
    }

    /// An admitted account; `owner` gives an organization Owner grant, otherwise no grants.
    fn admitted(owner: bool, archived: bool) -> Admitted {
        let org_id = uuid::Uuid::new_v4();
        let account_id = uuid::Uuid::new_v4();
        let organization = Organization {
            id: org_id,
            suspended: false,
        };
        let account = githearth_authz::Account {
            id: account_id,
            suspended: false,
            site_admin: owner,
            organizations: vec![org_id],
            teams: vec![],
            confinement: None,
        };
        let grants = if owner {
            vec![Grant {
                role: Role::Builtin(BuiltinRole::Owner),
                subject: Subject::Account(account_id),
                scope: Scope::Organization(org_id),
            }]
        } else {
            vec![]
        };
        Admitted {
            account: account_id,
            organization: org_id,
            repository: RepositoryRow {
                id: uuid::Uuid::new_v4(),
                organization_id: org_id,
                name: "test".into(),
                description: "".into(),
                visibility: "private".into(),
                archived,
                status: RepositoryStatus::Active,
                operation_id: uuid::Uuid::new_v4(),
                created_by: uuid::Uuid::new_v4(),
                object_format: "sha1".into(),
                parent_repository_id: None,
            },
            facts: crate::facts::Facts {
                account,
                principal: None,
                teams: vec![],
                grants,
                organization,
                read_only: false,
            },
            rules: vec![],
            tag_rules: vec![],
            read_only: false,
            credential: CredentialRef::Password,
            actor: crate::Actor::Account {
                account: crate::Account {
                    id: account_id,
                    username: String::new(),
                    is_admin: owner,
                    read_only: false,
                    confinement: None,
                },
                confinement: None,
            },
        }
    }

    fn update(old: &str, new: &str, reference: &str) -> Update {
        Update {
            old: old.into(),
            new: new.into(),
            reference: reference.into(),
        }
    }

    #[tokio::test]
    async fn decide_ref_push_ok() {
        let u = update(ZERO, A, "refs/heads/main");
        assert!(decide_ref(&test_state(), &admitted(true, false), &u, true).is_ok());
    }

    #[tokio::test]
    async fn decide_ref_delete() {
        let u = update(A, ZERO, "refs/heads/main");
        assert!(decide_ref(&test_state(), &admitted(true, false), &u, false).is_ok());
    }

    #[tokio::test]
    async fn decide_ref_non_ff() {
        let u = update(
            A,
            "cccccccccccccccccccccccccccccccccccccccc",
            "refs/heads/main",
        );
        assert!(decide_ref(&test_state(), &admitted(true, false), &u, false).is_ok());
    }

    #[tokio::test]
    async fn decide_ref_rejects_foreign_and_empty_refs() {
        for reference in ["refs/notes/review", "refs/heads/", "refs/tags/"] {
            let u = update(ZERO, A, reference);
            assert_eq!(
                decide_ref(&test_state(), &admitted(true, false), &u, true).unwrap_err(),
                "ref namespace is read-only",
                "{reference}"
            );
        }
    }

    #[tokio::test]
    async fn decide_ref_archived_denied() {
        let u = update(ZERO, A, "refs/heads/main");
        assert!(decide_ref(&test_state(), &admitted(true, true), &u, true).is_err());
    }

    #[tokio::test]
    async fn decide_ref_without_grant_denied() {
        let u = update(ZERO, A, "refs/heads/main");
        assert_eq!(
            decide_ref(&test_state(), &admitted(false, false), &u, true).unwrap_err(),
            "permission denied: ref.push"
        );
    }

    fn protected_rule(
        pattern: &str,
        require_pull_request: bool,
    ) -> crate::protection::ProtectionRule {
        crate::protection::ProtectionRule {
            id: uuid::Uuid::new_v4(),
            repository_id: uuid::Uuid::new_v4(),
            pattern: pattern.to_owned(),
            allow_force_push: false,
            allow_deletion: false,
            require_pull_request,
            required_approvals: 0,
            required_status_checks: Vec::new(),
            required_check_producers: Default::default(),
            dismiss_stale_approvals: true,
            require_signed_commits: false,
            require_merge_queue: false,
            require_code_owner_review: false,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[tokio::test]
    async fn decide_ref_creation_of_a_protected_branch_is_allowed_but_updates_are_refused() {
        let mut a = admitted(true, false);
        a.rules = vec![protected_rule("release/*", true)];

        // Creating release/2.0 (old all zeros) is allowed; the rule applies
        // from the next push onward.
        let create = update(ZERO, A, "refs/heads/release/2.0");
        assert!(decide_ref(&test_state(), &a, &create, false).is_ok());

        // A fast-forward push to the now-existing branch is refused.
        let push = update(
            A,
            "cccccccccccccccccccccccccccccccccccccccc",
            "refs/heads/release/2.0",
        );
        assert_eq!(
            decide_ref(&test_state(), &a, &push, true).unwrap_err(),
            "protected branch: ref.push"
        );
    }

    fn tag_rule(
        pattern: &str,
        allow_update: bool,
        allow_delete: bool,
    ) -> crate::tag_protection::TagProtectionRule {
        crate::tag_protection::TagProtectionRule {
            id: uuid::Uuid::new_v4(),
            repository_id: uuid::Uuid::new_v4(),
            pattern: pattern.to_owned(),
            allowed_to_create: "admin".to_owned(),
            allow_update,
            allow_delete,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[tokio::test]
    async fn protected_tag_create_requires_the_configured_role() {
        // An owner (admin) may create a protected tag; a member without a
        // write-or-higher grant may not.
        let mut a = admitted(true, false);
        a.tag_rules = vec![tag_rule("v*", false, false)];
        let create = update(ZERO, A, "refs/tags/v1.0.0");
        assert!(decide_ref(&test_state(), &a, &create, false).is_ok());

        let mut nobody = admitted(false, false);
        nobody.tag_rules = vec![tag_rule("v*", false, false)];
        assert_eq!(
            decide_ref(&test_state(), &nobody, &create, false).unwrap_err(),
            "protected tag: ref.create"
        );
    }

    #[tokio::test]
    async fn protected_tag_update_and_delete_are_refused_by_default() {
        let mut a = admitted(true, false);
        a.tag_rules = vec![tag_rule("v*", false, false)];

        // Move (update): both oids non-zero.
        let mv = update(
            A,
            "cccccccccccccccccccccccccccccccccccccccc",
            "refs/tags/v1.0.0",
        );
        assert_eq!(
            decide_ref(&test_state(), &a, &mv, false).unwrap_err(),
            "protected tag: ref.update"
        );

        // Delete: new oid all zeros.
        let del = update(A, ZERO, "refs/tags/v1.0.0");
        assert_eq!(
            decide_ref(&test_state(), &a, &del, false).unwrap_err(),
            "protected tag: ref.delete"
        );
    }

    #[tokio::test]
    async fn unprotected_tags_are_unaffected() {
        // No matching tag rule: the owner may create, move and delete a tag.
        let a = admitted(true, false);
        let create = update(ZERO, A, "refs/tags/v2.0.0");
        assert!(decide_ref(&test_state(), &a, &create, false).is_ok());
        let mv = update(
            A,
            "cccccccccccccccccccccccccccccccccccccccc",
            "refs/tags/v2.0.0",
        );
        assert!(decide_ref(&test_state(), &a, &mv, false).is_ok());
        let del = update(A, ZERO, "refs/tags/v2.0.0");
        assert!(decide_ref(&test_state(), &a, &del, false).is_ok());
    }

    #[test]
    fn basic_scheme_is_case_insensitive() {
        let mut headers = HeaderMap::new();
        // "u:p" in base64
        headers.insert("authorization", "bAsIc dTpw".parse().unwrap());
        assert_eq!(parse_basic(&headers).unwrap(), ("u".into(), "p".into()));
        headers.insert("authorization", "Bearer dTpw".parse().unwrap());
        assert!(parse_basic(&headers).is_err());
    }
}
