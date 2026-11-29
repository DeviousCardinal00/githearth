use axum::http::{HeaderMap, StatusCode};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use std::future::Future;
use std::time::Duration;
use uuid::Uuid;

use crate::{ApiError, AppState, facts, repositories, repository_api};

/// A `running` claim older than this is abandoned and may be re-claimed.
const RUNNING_LEASE: Duration = Duration::from_secs(60);

/// Internal marker distinguishing a lost claim from other handler errors.
const LOST_CLAIM: &str = "idempotency claim lost";

/// A key whose first submit is still running.
pub const KEY_CONFLICT: &str = "idempotency key conflict";
/// A key reused with a different request body.
pub const KEY_REUSED: &str = "idempotency key reused with different request";

pub(crate) fn is_key_refusal(error: &ApiError) -> bool {
    matches!(error.message(), KEY_CONFLICT | KEY_REUSED)
}

pub fn extract_key(headers: &HeaderMap) -> Option<Result<&str, ApiError>> {
    let key = headers.get("Idempotency-Key")?;
    let key = match key.to_str() {
        Ok(s) => s,
        Err(_) => {
            return Some(Err(ApiError(
                StatusCode::BAD_REQUEST,
                "invalid idempotency key",
            )));
        }
    };
    if !valid_key(key) {
        return Some(Err(ApiError(
            StatusCode::BAD_REQUEST,
            "invalid idempotency key",
        )));
    }
    Some(Ok(key))
}

/// 1 to 128 visible ASCII characters, the same rule for headers and form fields.
pub fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 128 && key.bytes().all(|b| (33..=126).contains(&b))
}

pub fn request_hash(method: &str, path: &str, body: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(method.as_bytes());
    hasher.update(path.as_bytes());
    hasher.update(body);
    hasher.finalize().to_vec()
}

/// Owns the current claim so the handler writes the stored response in the SAME
/// transaction as its mutation. `key` is `None` when the request carried no
/// idempotency key, in which case every method is a no-op.
pub struct Idem {
    actor_id: Uuid,
    key: Option<String>,
    /// Ownership generation: set when the claim was (freshly or by re-claim)
    /// acquired. Every mutation of the claim row is fenced on it.
    claim_id: Uuid,
    /// Set when an abandoned `running` claim was re-claimed: the operation id
    /// the previous attempt stored, for the handler to reuse its row.
    pub prior_operation_id: Option<Uuid>,
    /// The immutable repository bound to an interrupted repository operation.
    pub(crate) prior_repository_id: Option<Uuid>,
}

/// The earliest error a handler can return when its claim was reclaimed from
/// under it; `run` resolves it against the new owner instead of releasing the key.
pub fn claim_lost() -> ApiError {
    ApiError(StatusCode::CONFLICT, LOST_CLAIM)
}

impl Idem {
    /// Fence the final response store on ownership; returns false (and the
    /// handler must roll back and fail) when the claim was re-claimed. Unkeyed
    /// requests have nothing to store, so it always reports success.
    pub async fn store(
        &self,
        conn: &mut PgConnection,
        status: StatusCode,
        body: &Value,
    ) -> Result<bool, sqlx::Error> {
        self.store_response(conn, status, body, None).await
    }

    async fn store_response(
        &self,
        conn: &mut PgConnection,
        status: StatusCode,
        body: &Value,
        repository_id: Option<Uuid>,
    ) -> Result<bool, sqlx::Error> {
        let Some(key) = &self.key else {
            return Ok(true);
        };
        let result = sqlx::query(
            "UPDATE operations SET status = 'done', response_status = $1, response_body = $2, \
                    receipt_repository_id = $6 \
             WHERE actor_id = $3 AND key = $4 AND claim_id = $5 AND status = 'running'",
        )
        .bind(status.as_u16() as i32)
        .bind(body)
        .bind(self.actor_id)
        .bind(key)
        .bind(self.claim_id)
        .bind(repository_id)
        .execute(conn)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Persist the created object's operation id on the claim, in the same
    /// transaction that creates the object, so a retry can find it. Returns false
    /// when ownership was lost (re-claimed), aborting the mutation transaction.
    pub async fn record_operation(
        &self,
        conn: &mut PgConnection,
        operation_id: Uuid,
    ) -> Result<bool, sqlx::Error> {
        self.set_operation(conn, Some(operation_id), None).await
    }

    /// Forget an operation once its writer has proven there was no mutation.
    pub(crate) async fn clear_operation(
        &self,
        conn: &mut PgConnection,
    ) -> Result<bool, sqlx::Error> {
        self.set_operation(conn, None, None).await
    }

    async fn set_operation(
        &self,
        conn: &mut PgConnection,
        operation_id: Option<Uuid>,
        repository_id: Option<Uuid>,
    ) -> Result<bool, sqlx::Error> {
        let Some(key) = &self.key else {
            return Ok(true);
        };
        let result = sqlx::query(
            "UPDATE operations SET operation_id = $1, receipt_repository_id = $5
             WHERE actor_id = $2 AND key = $3 AND claim_id = $4 AND status = 'running'",
        )
        .bind(operation_id)
        .bind(self.actor_id)
        .bind(key)
        .bind(self.claim_id)
        .bind(repository_id)
        .execute(conn)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}

/// A repository-scoped mutation must bind its receipt to the mutated row.
pub(crate) struct RepositoryIdem(pub(crate) Idem);

impl RepositoryIdem {
    pub(crate) async fn record_operation(
        &self,
        conn: &mut PgConnection,
        repository_id: Uuid,
        operation_id: Uuid,
    ) -> Result<bool, sqlx::Error> {
        self.0
            .set_operation(conn, Some(operation_id), Some(repository_id))
            .await
    }

    pub(crate) async fn store(
        &self,
        conn: &mut PgConnection,
        repository_id: Uuid,
        status: StatusCode,
        body: &Value,
    ) -> Result<bool, sqlx::Error> {
        self.0
            .store_response(conn, status, body, Some(repository_id))
            .await
    }
}

/// Release a claim a handler failed to complete. Fenced by ownership so a stale
/// handler can never delete a re-claimed claim. A claim whose operation id was
/// already committed is kept `running` so a retry can resume that exact row
/// instead of starting over.
async fn release(
    conn: &mut PgConnection,
    actor_id: Uuid,
    key: &str,
    claim_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM operations WHERE actor_id = $1 AND key = $2 AND claim_id = $3 AND operation_id IS NULL",
    )
    .bind(actor_id)
    .bind(key)
    .bind(claim_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Try to claim the key atomically. Returns the stored reply, 409/422, or runs
/// the handler (carrying the claim ownership and the operation id of a re-claimed claim).
enum Outcome {
    Run {
        claim_id: Uuid,
        prior_operation_id: Option<Uuid>,
        prior_repository_id: Option<Uuid>,
    },
    Reply(StatusCode, Value, Replay),
    Conflict,
    Unprocessable,
}

/// For callers that already authorized the resource addressed by the receipt.
/// Holds no connection while `f` runs, so a request never needs two at once.
pub(crate) async fn run_pre_authorized<F, Fut>(
    pool: &PgPool,
    actor_id: Uuid,
    method: &str,
    path: &str,
    raw_body: &[u8],
    key: Option<&str>,
    f: F,
) -> Result<(StatusCode, Value), ApiError>
where
    F: FnOnce(Idem) -> Fut,
    Fut: Future<Output = Result<(StatusCode, Value), ApiError>>,
{
    run_with_replay(pool, actor_id, method, path, raw_body, key, f)
        .await
        .map(|(status, body, _)| (status, body))
}

#[derive(Clone, Copy)]
pub(crate) struct Replay {
    pub(crate) operation_id: Option<Uuid>,
    pub(crate) repository_id: Option<Uuid>,
}

/// Reauthorize against the receipt's immutable repository and the principal's
/// current grants in one snapshot. Legacy receipts resolve their id here too.
pub(crate) async fn authorize_repository_replay(
    state: &AppState,
    replay: Option<Replay>,
    legacy_id: impl AsyncFnOnce(&mut PgConnection) -> Result<Uuid, ApiError>,
    load_facts: impl AsyncFnOnce(&mut PgConnection, Uuid) -> Result<Option<facts::Facts>, sqlx::Error>,
    authorize: impl FnOnce(
        &AppState,
        &facts::Facts,
        &repositories::RepositoryRow,
    ) -> Result<(), ApiError>,
) -> Result<(), ApiError> {
    let Some(replay) = replay else {
        return Ok(());
    };
    let not_found = || ApiError(StatusCode::NOT_FOUND, "not found");
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let id = match replay.repository_id {
        Some(id) => id,
        None => legacy_id(&mut tx).await?,
    };
    let repo = repositories::get(&mut tx, id)
        .await?
        .ok_or_else(not_found)?;
    let facts = load_facts(&mut tx, repo.organization_id)
        .await?
        .ok_or_else(not_found)?;
    if !repository_api::repository_read_allowed(state, &facts, &repo, None) {
        return Err(not_found());
    }
    authorize(state, &facts, &repo)?;
    tx.commit().await?;
    Ok(())
}

/// Reports whether the result came from a stored reply so the caller can
/// reauthorize any resources the reply discloses.
pub(crate) async fn run_with_replay<F, Fut>(
    pool: &PgPool,
    actor_id: Uuid,
    method: &str,
    path: &str,
    raw_body: &[u8],
    key: Option<&str>,
    f: F,
) -> Result<(StatusCode, Value, Option<Replay>), ApiError>
where
    F: FnOnce(Idem) -> Fut,
    Fut: Future<Output = Result<(StatusCode, Value), ApiError>>,
{
    run_with_recovery_authorization(
        pool,
        actor_id,
        key,
        request_hash(method, path, raw_body),
        async |_| Ok(()),
        f,
    )
    .await
}

/// Authorize an abandoned claim's recorded resource before taking ownership.
pub(crate) async fn run_with_recovery_authorization<F, Fut, Auth, AuthFut>(
    pool: &PgPool,
    actor_id: Uuid,
    key: Option<&str>,
    hash: Vec<u8>,
    authorize_recovery: Auth,
    f: F,
) -> Result<(StatusCode, Value, Option<Replay>), ApiError>
where
    F: FnOnce(Idem) -> Fut,
    Fut: Future<Output = Result<(StatusCode, Value), ApiError>>,
    Auth: FnOnce(Replay) -> AuthFut,
    AuthFut: Future<Output = Result<(), ApiError>>,
{
    let Some(key) = key else {
        return f(Idem {
            actor_id,
            key: None,
            claim_id: Uuid::nil(),
            prior_operation_id: None,
            prior_repository_id: None,
        })
        .await
        .map(|(status, body)| (status, body, None));
    };
    let claimed = check(
        pool,
        actor_id,
        key,
        &hash,
        RUNNING_LEASE.as_secs() as f64,
        authorize_recovery,
    )
    .await?;
    match claimed {
        Outcome::Reply(status, body, replay) => Ok((status, body, Some(replay))),
        Outcome::Conflict => Err(ApiError(StatusCode::CONFLICT, KEY_CONFLICT)),
        Outcome::Unprocessable => Err(ApiError(StatusCode::UNPROCESSABLE_ENTITY, KEY_REUSED)),
        Outcome::Run {
            claim_id,
            prior_operation_id,
            prior_repository_id,
        } => {
            let idem = Idem {
                actor_id,
                key: Some(key.to_string()),
                claim_id,
                prior_operation_id,
                prior_repository_id,
            };
            let result = f(idem).await;
            match result {
                Err(ApiError(StatusCode::CONFLICT, LOST_CLAIM)) => {
                    // Re-claimed from under us: do not release, do not corrupt.
                    resolve_lost(pool, actor_id, key, &hash)
                        .await
                        .map(|(status, body, replay)| (status, body, Some(replay)))
                }
                Err(error) => {
                    // Failing handler still releases the key (fenced by ownership).
                    let mut conn = pool.acquire().await?;
                    let _ = release(&mut conn, actor_id, key, claim_id).await;
                    Err(error)
                }
                Ok((status, body)) => Ok((status, body, None)),
            }
        }
    }
}

/// After losing ownership, return the new owner's stored response (if it has
/// finished this same request) or 409 (still running).
async fn resolve_lost(
    pool: &PgPool,
    actor_id: Uuid,
    key: &str,
    hash: &[u8],
) -> Result<(StatusCode, Value, Replay), ApiError> {
    let mut conn = pool.acquire().await?;
    let row: Option<StoredRow> = sqlx::query_as(
        "SELECT request_hash, status, response_status, response_body, operation_id, receipt_repository_id FROM operations WHERE actor_id = $1 AND key = $2",
    )
    .bind(actor_id)
    .bind(key)
    .fetch_optional(&mut *conn)
    .await?;
    match row {
        Some((request_hash, status, Some(code), Some(body), operation_id, repository_id))
            if status == "done" =>
        {
            if request_hash.as_slice() == hash {
                let code = StatusCode::from_u16(code as u16).unwrap_or(StatusCode::OK);
                Ok((
                    code,
                    body,
                    Replay {
                        operation_id,
                        repository_id,
                    },
                ))
            } else {
                Err(ApiError(StatusCode::UNPROCESSABLE_ENTITY, KEY_REUSED))
            }
        }
        _ => Err(ApiError(StatusCode::CONFLICT, KEY_CONFLICT)),
    }
}

/// request_hash, status, response_status, response_body, operation_id, receipt_repository_id
type StoredRow = (
    Vec<u8>,
    String,
    Option<i32>,
    Option<Value>,
    Option<Uuid>,
    Option<Uuid>,
);

#[derive(sqlx::FromRow)]
struct ClaimRow {
    request_hash: Vec<u8>,
    status: String,
    response_status: Option<i32>,
    response_body: Option<Value>,
    claim_id: Uuid,
    operation_id: Option<Uuid>,
    receipt_repository_id: Option<Uuid>,
    age_seconds: f64,
}

async fn check<AuthFut: Future<Output = Result<(), ApiError>>>(
    pool: &PgPool,
    actor_id: Uuid,
    key: &str,
    hash: &[u8],
    lease_seconds: f64,
    authorize_recovery: impl FnOnce(Replay) -> AuthFut,
) -> Result<Outcome, ApiError> {
    let mut conn = pool.acquire().await?;
    sqlx::query(
        "DELETE FROM operations WHERE actor_id = $1 AND key = $2 AND expires_at < clock_timestamp()",
    )
    .bind(actor_id)
    .bind(key)
    .execute(&mut *conn)
    .await?;

    let claim_id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO operations (actor_id, key, request_hash, status, claim_id, expires_at) VALUES ($1, $2, $3, 'running', $4, clock_timestamp() + interval '24 hours') ON CONFLICT (actor_id, key) DO NOTHING",
    )
    .bind(actor_id)
    .bind(key)
    .bind(hash)
    .bind(claim_id)
    .execute(&mut *conn)
    .await?;

    if inserted.rows_affected() > 0 {
        return Ok(Outcome::Run {
            claim_id,
            prior_operation_id: None,
            prior_repository_id: None,
        });
    }

    let row: Option<ClaimRow> = sqlx::query_as(
        "SELECT request_hash, status, response_status, response_body, claim_id, operation_id, receipt_repository_id, \
                EXTRACT(EPOCH FROM (clock_timestamp() - created_at))::float8 AS age_seconds \
         FROM operations WHERE actor_id = $1 AND key = $2",
    )
    .bind(actor_id)
    .bind(key)
    .fetch_optional(&mut *conn)
    .await?;
    // Released by a failing concurrent attempt between our insert and read: still in flight.
    let Some(row) = row else {
        return Ok(Outcome::Conflict);
    };

    if row.status == "done" {
        if row.request_hash.as_slice() == hash {
            let status = row
                .response_status
                .and_then(|s| StatusCode::from_u16(s as u16).ok())
                .unwrap_or(StatusCode::OK);
            let body = row.response_body.unwrap_or(Value::Null);
            return Ok(Outcome::Reply(
                status,
                body,
                Replay {
                    operation_id: row.operation_id,
                    repository_id: row.receipt_repository_id,
                },
            ));
        }
        return Ok(Outcome::Unprocessable);
    }

    // Still running. Only the same request may re-claim an expired claim; a
    // different-body retry must not renew the lease or it blocks the rightful retry.
    if row.request_hash.as_slice() != hash || row.age_seconds < lease_seconds {
        return Ok(Outcome::Conflict);
    }

    // Recovery authorization can use the same pool.
    drop(conn);
    authorize_recovery(Replay {
        operation_id: row.operation_id,
        repository_id: row.receipt_repository_id,
    })
    .await?;

    // A concurrent retry can take ownership, and the old owner can change the
    // operation binding while authorization runs. Reclaim only the claim and
    // binding that were checked.
    let new_claim = Uuid::new_v4();
    let reclaimed = sqlx::query(
        "UPDATE operations SET claim_id = $1, created_at = clock_timestamp(), expires_at = clock_timestamp() + interval '24 hours' \
         WHERE actor_id = $2 AND key = $3 AND status = 'running' AND claim_id = $4 \
           AND operation_id IS NOT DISTINCT FROM $5 AND receipt_repository_id IS NOT DISTINCT FROM $6",
    )
    .bind(new_claim)
    .bind(actor_id)
    .bind(key)
    .bind(row.claim_id)
    .bind(row.operation_id)
    .bind(row.receipt_repository_id)
    .execute(pool)
    .await?;
    if reclaimed.rows_affected() > 0 {
        Ok(Outcome::Run {
            claim_id: new_claim,
            prior_operation_id: row.operation_id,
            prior_repository_id: row.receipt_repository_id,
        })
    } else {
        Ok(Outcome::Conflict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::{ConnectOptions, postgres::PgConnectOptions};
    use std::str::FromStr;

    async fn test_pool() -> (PgPool, Uuid) {
        let options = PgConnectOptions::from_str(
            &std::env::var("GITHEARTH_TEST_DATABASE_URL").expect("set GITHEARTH_TEST_DATABASE_URL"),
        )
        .unwrap()
        .disable_statement_logging();
        let pool = PgPool::connect_with(options).await.unwrap();
        crate::MIGRATOR.run(&pool).await.unwrap();
        let actor = Uuid::new_v4();
        sqlx::query("INSERT INTO accounts (id,username,password_hash) VALUES ($1,$2,'hash')")
            .bind(actor)
            .bind(format!("idem-{}", Uuid::new_v4().simple()))
            .execute(&pool)
            .await
            .unwrap();
        (pool, actor)
    }

    fn idem(actor: Uuid, key: &str, claim_id: Uuid) -> Idem {
        Idem {
            actor_id: actor,
            key: Some(key.to_string()),
            claim_id,
            prior_operation_id: None,
            prior_repository_id: None,
        }
    }

    async fn insert_abandoned(
        pool: &PgPool,
        actor: Uuid,
        key: &str,
        hash: &[u8],
        operation_id: Option<Uuid>,
    ) -> Uuid {
        let claim = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO operations (actor_id, key, request_hash, status, claim_id, operation_id, created_at, expires_at) \
             VALUES ($1,$2,$3,'running',$4,$5,clock_timestamp() - interval '120 seconds',clock_timestamp() + interval '24 hours')",
        )
        .bind(actor)
        .bind(key)
        .bind(hash)
        .bind(claim)
        .bind(operation_id)
        .execute(pool)
        .await
        .unwrap();
        claim
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn different_body_does_not_renew_lease_and_same_body_still_reclaims() {
        let (pool, actor) = test_pool().await;
        let key = "k-diff";
        let h1 = vec![1u8; 32];
        let h2 = vec![2u8; 32];
        insert_abandoned(&pool, actor, key, &h1, None).await;

        // A different-body retry of an abandoned claim must not renew the lease.
        let outcome = check(&pool, actor, key, &h2, 60.0, async |_| Ok(()))
            .await
            .unwrap();
        assert!(matches!(outcome, Outcome::Conflict));
        let age: f64 = sqlx::query_scalar(
            "SELECT EXTRACT(EPOCH FROM (clock_timestamp() - created_at))::float8 FROM operations WHERE actor_id=$1 AND key=$2",
        )
        .bind(actor)
        .bind(key)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            age >= 60.0,
            "different-body retry renewed the lease: age={age}"
        );

        // The rightful same-body retry still re-claims.
        let outcome = check(&pool, actor, key, &h1, 60.0, async |_| Ok(()))
            .await
            .unwrap();
        assert!(matches!(outcome, Outcome::Run { .. }));
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn stale_claim_cannot_store_or_release_a_reclaimed_claim() {
        let (pool, actor) = test_pool().await;
        let key = "k-fence";
        let hash = vec![1u8; 32];
        let operation_id = Uuid::new_v4();
        let old_claim = insert_abandoned(&pool, actor, key, &hash, Some(operation_id)).await;

        let outcome = check(&pool, actor, key, &hash, 60.0, async |_| Ok(()))
            .await
            .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        let Outcome::Run {
            claim_id: new_claim,
            prior_operation_id,
            prior_repository_id,
        } = outcome
        else {
            panic!("expected reclaim");
        };
        assert_ne!(new_claim, old_claim);
        assert_eq!(prior_operation_id, Some(operation_id));

        // The old handler (still running) stores its own response: it must fail.
        let stale = idem(actor, key, old_claim);
        let stored = stale
            .store(
                &mut conn,
                StatusCode::OK,
                &serde_json::json!({"stale": true}),
            )
            .await
            .unwrap();
        assert!(!stored, "stale handler stored over the reclaimed claim");

        // The new owner stores fine and the claim is marked done.
        let owner = Idem {
            actor_id: actor,
            key: Some(key.to_string()),
            claim_id: new_claim,
            prior_operation_id,
            prior_repository_id,
        };
        let stored = owner
            .store(
                &mut conn,
                StatusCode::CREATED,
                &serde_json::json!({"ok": true}),
            )
            .await
            .unwrap();
        assert!(stored);
        let status: String =
            sqlx::query_scalar("SELECT status FROM operations WHERE actor_id=$1 AND key=$2")
                .bind(actor)
                .bind(key)
                .fetch_one(&mut *conn)
                .await
                .unwrap();
        assert_eq!(status, "done");
        drop(conn);
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn release_is_fenced_and_preserves_resumable_claims() {
        let (pool, actor) = test_pool().await;
        let mut conn = pool.acquire().await.unwrap();

        // A claim whose operation id was committed is kept `running` for resume.
        let resumable_key = "k-resume";
        let resumable_claim = insert_abandoned(
            &pool,
            actor,
            resumable_key,
            &[1u8; 32],
            Some(Uuid::new_v4()),
        )
        .await;
        release(&mut conn, actor, resumable_key, resumable_claim)
            .await
            .unwrap();
        let kept: i64 =
            sqlx::query_scalar("SELECT count(*) FROM operations WHERE actor_id=$1 AND key=$2")
                .bind(actor)
                .bind(resumable_key)
                .fetch_one(&mut *conn)
                .await
                .unwrap();
        assert_eq!(kept, 1, "a resumable claim must survive a failed handler");

        // A claim with no operation id is released, but only by its owner.
        let blank_key = "k-blank";
        let blank_claim = insert_abandoned(&pool, actor, blank_key, &[1u8; 32], None).await;
        let stale = Uuid::new_v4();
        release(&mut conn, actor, blank_key, stale).await.unwrap();
        let still: i64 =
            sqlx::query_scalar("SELECT count(*) FROM operations WHERE actor_id=$1 AND key=$2")
                .bind(actor)
                .bind(blank_key)
                .fetch_one(&mut *conn)
                .await
                .unwrap();
        assert_eq!(
            still, 1,
            "a stale handler must not delete a re-claimed claim"
        );
        release(&mut conn, actor, blank_key, blank_claim)
            .await
            .unwrap();
        let gone: i64 =
            sqlx::query_scalar("SELECT count(*) FROM operations WHERE actor_id=$1 AND key=$2")
                .bind(actor)
                .bind(blank_key)
                .fetch_one(&mut *conn)
                .await
                .unwrap();
        assert_eq!(gone, 0, "the owner releases a blank claim");

        drop(conn);
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn a_delayed_request_resolves_against_the_attempt_that_reclaimed_it() {
        let (pool, actor) = test_pool().await;
        let path = "/operations/fixture";
        let body = b"attempt";
        let hash = request_hash("POST", path, body);
        let reply = serde_json::json!({"receipt": "replacement"});
        for finished in [false, true] {
            let key = if finished {
                "handed-off-completed"
            } else {
                "handed-off-running"
            };
            let pool = &pool;
            let result = run_pre_authorized(pool, actor, "POST", path, body, Some(key), async |stale| {
                sqlx::query("UPDATE operations SET created_at=clock_timestamp()-interval '1 hour' WHERE actor_id=$1 AND key=$2")
                    .bind(actor).bind(key).execute(pool).await.unwrap();
                let lease = RUNNING_LEASE.as_secs() as f64;
                let Outcome::Run { claim_id, .. } = check(pool, actor, key, &hash, lease, async |_| Ok(())).await.unwrap() else {
                    panic!("the replacement should own the expired lease");
                };
                let mut conn = pool.acquire().await.unwrap();
                let replacement = idem(actor, key, claim_id);
                if finished {
                    assert!(replacement.store(&mut conn, StatusCode::ACCEPTED, &reply).await.unwrap());
                }
                assert!(!stale.store(&mut conn, StatusCode::OK, &Value::Null).await.unwrap());
                Err(claim_lost())
            }).await;
            if finished {
                let (status, observed) = result.unwrap();
                assert_eq!(status, StatusCode::ACCEPTED);
                assert_eq!(observed, reply);
            } else {
                assert_eq!(result.unwrap_err().status_code(), StatusCode::CONFLICT);
            }
        }
        pool.close().await;
    }
}
