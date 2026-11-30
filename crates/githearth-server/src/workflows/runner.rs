use super::{Error, JobSpec, format::refuse, is_owner, settle};
use crate::jobs::BoxFuture;
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, types::Json};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const LEASE_SECONDS: i32 = 15;
const CONTROL_POLL: Duration = Duration::from_millis(500);

/// Issues a bearer credential once, returning its runner ID and plaintext.
pub async fn enroll(
    pool: &PgPool,
    organization: Uuid,
    owner: Uuid,
    ttl: Duration,
) -> Result<(Uuid, String), Error> {
    if ttl < Duration::from_secs(1) || ttl > Duration::from_secs(90 * 86_400) {
        return Err(refuse(
            "invalid_enrollment_lifetime",
            "expected 1 second to 90 days",
        )
        .into());
    }
    let mut tx = pool.begin().await?;
    if !is_owner(&mut tx, organization, owner).await? {
        return Err(refuse("enrollment_denied", "organization owner required").into());
    }
    let id = Uuid::new_v4();
    let mut secret = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    let credential = format!("ghr_{}", hex::encode(secret));
    sqlx::query(
        "INSERT INTO ci_runners (id, organization_id, credential_hash, expires_at)
         VALUES ($1, $2, $3, clock_timestamp() + make_interval(secs => $4))",
    )
    .bind(id)
    .bind(organization)
    .bind(&Sha256::digest(credential.as_bytes())[..])
    .bind(ttl.as_secs_f64())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((id, credential))
}

pub async fn revoke(
    pool: &PgPool,
    organization: Uuid,
    owner: Uuid,
    runner: Uuid,
) -> Result<bool, Error> {
    let mut tx = pool.begin().await?;
    if !is_owner(&mut tx, organization, owner).await? {
        return Err(refuse("enrollment_denied", "organization owner required").into());
    }
    let changed = sqlx::query(
        "UPDATE ci_runners SET revoked_at = clock_timestamp()
         WHERE id = $1 AND organization_id = $2 AND revoked_at IS NULL",
    )
    .bind(runner)
    .bind(organization)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(changed == 1)
}

async fn lock_runner(
    conn: &mut PgConnection,
    credential: &str,
) -> Result<Option<(Uuid, Uuid)>, sqlx::Error> {
    if credential.len() != 68 || !credential.starts_with("ghr_") {
        return Ok(None);
    }
    // A concurrent revoke must serialize with the runner write. Expiry is
    // checked again in the fenced update in case time passed acquiring locks.
    // Recovery clears the marker and revokes restored credentials atomically.
    sqlx::query_as(
        "SELECT id, organization_id FROM ci_runners WHERE credential_hash = $1
         AND revoked_at IS NULL AND expires_at > clock_timestamp()
         AND NOT EXISTS (SELECT 1 FROM restore_access_pending) FOR SHARE",
    )
    .bind(&Sha256::digest(credential.as_bytes())[..])
    .fetch_optional(conn)
    .await
}

pub struct Claim {
    pub job_id: Uuid,
    pub attempt: i32,
    pub run_id: Uuid,
    pub organization_id: Uuid,
    pub repository_id: Uuid,
    pub source_repository_id: Uuid,
    pub commit_oid: String,
    pub untrusted: bool,
    pub name: String,
    pub plan: JobSpec,
}

#[derive(sqlx::FromRow)]
struct ReadyJob {
    id: Uuid,
    run_id: Uuid,
    repository_id: Uuid,
    source_repository_id: Uuid,
    commit_oid: String,
    untrusted: bool,
    name: String,
    plan: Json<JobSpec>,
}

/// Claims a due job whose dependencies succeeded, in the credential's org.
pub async fn claim(pool: &PgPool, credential: &str) -> Result<Option<Claim>, Error> {
    let mut tx = pool.begin().await?;
    let Some((runner, organization)) = lock_runner(&mut tx, credential).await? else {
        return Ok(None);
    };
    let candidate: Option<ReadyJob> = sqlx::query_as(
        "SELECT j.id, c.run_id, w.repository_id, w.source_repository_id, w.commit_oid,
                w.untrusted, c.name, c.plan
         FROM jobs j JOIN ci_workflow_jobs c ON c.job_id = j.id
         JOIN ci_workflow_runs w ON w.run_id = c.run_id JOIN ci_runs r ON r.id = c.run_id
         JOIN repositories p ON p.id = w.repository_id
         WHERE j.kind = 'ci.workflow' AND j.organization_id = $1
           AND p.organization_id = $1 AND r.organization_id = $1 AND r.status = 'running'
           AND j.state = 'pending' AND j.not_before <= statement_timestamp()
           AND j.attempt < j.max_attempts
           AND (c.deadline_at IS NULL OR c.deadline_at > statement_timestamp())
           AND NOT EXISTS (
               SELECT 1 FROM ci_workflow_jobs d JOIN jobs dep ON dep.id = d.job_id
               WHERE d.run_id = c.run_id AND d.name = ANY(c.needs) AND dep.state <> 'done'
           )
         ORDER BY j.not_before, j.id LIMIT 1 FOR NO KEY UPDATE OF r SKIP LOCKED",
    )
    .bind(organization)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(job) = candidate else {
        return Ok(None);
    };
    sqlx::query(
        "UPDATE ci_workflow_jobs SET deadline_at = COALESCE(
             deadline_at, clock_timestamp() + make_interval(mins => $2)
         ) WHERE job_id = $1",
    )
    .bind(job.id)
    .bind(i32::from(job.plan.timeout_minutes))
    .execute(&mut *tx)
    .await?;
    // Recheck pending after acquiring the run lock. A competing transaction
    // could have changed the job between the claim snapshot and that lock.
    let attempt: Option<i32> = sqlx::query_scalar(
        "UPDATE jobs j SET state = 'running', attempt = attempt + 1, lease_holder = $2,
         lease_expires_at = LEAST(w.deadline_at, r.expires_at,
                                  clock_timestamp() + $3 * interval '1 second'),
         last_error = NULL, updated_at = clock_timestamp()
         FROM ci_workflow_jobs w, ci_runners r
         WHERE j.id = $1 AND w.job_id = j.id AND r.id = $2 AND j.state = 'pending'
           AND r.expires_at > clock_timestamp() AND w.deadline_at > clock_timestamp()
         RETURNING attempt",
    )
    .bind(job.id)
    .bind(runner)
    .bind(LEASE_SECONDS)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(attempt) = attempt else {
        return Ok(None);
    };
    tx.commit().await?;
    Ok(Some(Claim {
        job_id: job.id,
        attempt,
        run_id: job.run_id,
        organization_id: organization,
        repository_id: job.repository_id,
        source_repository_id: job.source_repository_id,
        commit_oid: job.commit_oid,
        untrusted: job.untrusted,
        name: job.name,
        plan: job.plan.0,
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionOutcome {
    Succeeded,
    Failed,
    IsolationUnavailable,
}

impl ExecutionOutcome {
    fn error(self) -> Option<&'static str> {
        match self {
            Self::Succeeded => None,
            Self::Failed => Some("execution_failed"),
            Self::IsolationUnavailable => Some("isolation_unavailable"),
        }
    }
}

/// Renew a live claim. False instructs the executor to stop work.
pub async fn renew(pool: &PgPool, credential: &str, claim: &Claim) -> Result<bool, Error> {
    update(pool, credential, claim, None).await
}

/// Records one terminal outcome. A stale or duplicate attempt changes nothing.
pub async fn finish(
    pool: &PgPool,
    credential: &str,
    claim: &Claim,
    outcome: ExecutionOutcome,
) -> Result<bool, Error> {
    update(pool, credential, claim, Some(outcome)).await
}

async fn update(
    pool: &PgPool,
    credential: &str,
    claim: &Claim,
    outcome: Option<ExecutionOutcome>,
) -> Result<bool, Error> {
    let mut tx = pool.begin().await?;
    let Some((runner, organization)) = lock_runner(&mut tx, credential).await? else {
        return Ok(false);
    };
    if super::lock_run(&mut tx, organization, claim.run_id)
        .await?
        .as_deref()
        != Some("running")
    {
        return Ok(false);
    }
    let state = outcome.map(|result| {
        if result.error().is_some() {
            "dead"
        } else {
            "done"
        }
    });
    let changed = sqlx::query(
        "UPDATE jobs j SET state = COALESCE($5, j.state), last_error = $6,
         lease_holder = CASE WHEN $5 IS NULL THEN j.lease_holder END,
         lease_expires_at = CASE WHEN $5 IS NULL THEN LEAST(
             w.deadline_at, r.expires_at, clock_timestamp() + $7 * interval '1 second'
         ) END, updated_at = clock_timestamp()
         FROM ci_workflow_jobs w, ci_runners r
         WHERE j.id = $1 AND w.job_id = j.id AND w.run_id = $2 AND j.attempt = $3
           AND j.lease_holder = $4 AND r.id = $4 AND j.state = 'running'
           AND j.lease_expires_at > clock_timestamp() AND w.deadline_at > clock_timestamp()
           AND r.expires_at > clock_timestamp()",
    )
    .bind(claim.job_id)
    .bind(claim.run_id)
    .bind(claim.attempt)
    .bind(runner)
    .bind(state)
    .bind(outcome.and_then(ExecutionOutcome::error))
    .bind(LEASE_SECONDS)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed == 1 && outcome.is_some() {
        settle(&mut tx, claim.run_id).await?;
    }
    tx.commit().await?;
    Ok(changed == 1)
}

/// Trusted executor adapter. Implementations must stop on cancellation or
/// future drop, including killing any guests they started. No forge credential,
/// database handle, shared storage handle or secret is passed to the backend.
pub trait Executor: Sync {
    fn execute<'a>(
        &'a self,
        claim: &'a Claim,
        stop: CancellationToken,
    ) -> BoxFuture<'a, ExecutionOutcome>;
}

/// Fail closed wherever a qualified isolation backend is unavailable.
pub struct UnavailableExecutor;

impl Executor for UnavailableExecutor {
    fn execute<'a>(
        &'a self,
        _: &'a Claim,
        _: CancellationToken,
    ) -> BoxFuture<'a, ExecutionOutcome> {
        Box::pin(async { ExecutionOutcome::IsolationUnavailable })
    }
}

/// Poll, execute, and publish through the same fenced path used by explicit
/// runner operations. Returns whether work was claimed.
pub async fn work_once(
    pool: &PgPool,
    credential: &str,
    executor: &dyn Executor,
) -> Result<bool, Error> {
    let Some(claim) = claim(pool, credential).await? else {
        return Ok(false);
    };
    let stop = CancellationToken::new();
    let mut execution = executor.execute(&claim, stop.clone());
    let _cancel_on_exit = stop.drop_guard();
    loop {
        tokio::select! {
            result = &mut execution => {
                finish(pool, credential, &claim, result).await?;
                return Ok(true);
            }
            () = tokio::time::sleep(CONTROL_POLL) => {
                match tokio::time::timeout(CONTROL_POLL, renew(pool, credential, &claim)).await {
                    Ok(Ok(true)) => {},
                    Ok(Err(error)) => return Err(error),
                    Ok(Ok(false)) | Err(_) => return Ok(true),
                }
            }
        }
    }
}
