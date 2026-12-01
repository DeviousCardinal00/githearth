//! Workflow control plane. Trusted forge callers resolve repository revisions
//! and authorize dispatch/cancel/retry before calling this module.
mod format;
mod runner;

pub use format::{Action, Event, JobSpec, MAX_WORKFLOW_BYTES, Refusal, Step, Workflow, parse};
pub use runner::{
    Claim, ExecutionOutcome, Executor, UnavailableExecutor, claim, enroll, finish, renew, revoke,
    work_once,
};

use crate::{jobs, pushes::valid_oid};
use format::refuse;
use sqlx::{PgConnection, PgPool};
use std::{fmt, time::Duration};
use uuid::Uuid;

const JOB_KIND: &str = "ci.workflow";

#[derive(Debug)]
pub enum Error {
    Refused(Refusal),
    Database(sqlx::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(error) => error.fmt(f),
            Self::Database(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<Refusal> for Error {
    fn from(error: Refusal) -> Self {
        Self::Refused(error)
    }
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// The event ID is also the run ID. Reusing it never schedules a second run;
/// callers dispatching multiple definitions for one event give each its own ID.
pub struct Dispatch<'a> {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub triggered_by: Uuid,
    pub event: Event,
    pub commit: &'a str,
    pub branch: &'a str,
    pub pull_request_id: Option<Uuid>,
    pub delay: Duration,
}

#[derive(sqlx::FromRow)]
struct Pull {
    source_repository_id: Uuid,
    source_branch: String,
    target_branch: String,
}

async fn lock_pull(
    conn: &mut PgConnection,
    repository: Uuid,
    pull_id: Uuid,
    commit: &str,
) -> Result<(Pull, i64), Error> {
    let pull: Pull = sqlx::query_as(
        "SELECT source_repository_id, source_branch, target_branch
         FROM pull_requests WHERE id = $1 AND repository_id = $2 AND state = 'open'
         FOR NO KEY UPDATE",
    )
    .bind(pull_id)
    .bind(repository)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| refuse("pull_request_unavailable", pull_id.to_string()))?;
    // A fork can inherit its initial head before the first journal entry. For
    // that case the trusted caller supplies the source revision it resolved.
    let latest: Option<(i64, String)> = sqlx::query_as(
        "SELECT journal_sequence, new_oid FROM ref_updates WHERE repository_id = $1 AND ref_name = $2
         ORDER BY journal_sequence DESC LIMIT 1",
    )
    .bind(pull.source_repository_id)
    .bind(format!("refs/heads/{}", pull.source_branch))
    .fetch_optional(conn)
    .await?;
    let generation = match latest {
        Some((sequence, head)) if head == commit => sequence,
        Some(_) => return Err(refuse("stale_pull_request_head", commit).into()),
        None => 0,
    };
    Ok((pull, generation))
}

async fn is_owner(
    conn: &mut PgConnection,
    organization: Uuid,
    account: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id
         WHERE m.organization_id = $1 AND m.account_id = $2 AND m.role = 'owner'
           AND NOT a.suspended AND NOT a.must_change_password)",
    )
    .bind(organization)
    .bind(account)
    .fetch_one(conn)
    .await
}

pub(crate) async fn lock_account(conn: &mut PgConnection, account: Uuid) -> sqlx::Result<bool> {
    Ok(
        sqlx::query("SELECT 1 FROM accounts WHERE id = $1 AND deleted_at IS NULL FOR SHARE")
            .bind(account)
            .fetch_optional(conn)
            .await?
            .is_some(),
    )
}

enum ScopeLock {
    Locked(Uuid),
    AccountUnavailable,
    RepositoryUnavailable,
}

/// Lock the organization, account, and repository lifecycle gates in ADR 0018 order.
async fn lock_workflow_repositories(
    conn: &mut PgConnection,
    account: Uuid,
    repository: Uuid,
    source: Uuid,
    dispatch: bool,
) -> sqlx::Result<ScopeLock> {
    let organizations: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT p.organization_id, s.organization_id
         FROM repositories p, repositories s WHERE p.id = $1 AND s.id = $2",
    )
    .bind(repository)
    .bind(source)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((organization, source_org)) = organizations else {
        return Ok(ScopeLock::RepositoryUnavailable);
    };
    if !crate::locks::live_organizations(
        conn,
        &[organization, source_org],
        crate::locks::Mode::Share,
    )
    .await?
    {
        return Ok(ScopeLock::RepositoryUnavailable);
    }
    if !lock_account(conn, account).await? {
        return Ok(ScopeLock::AccountUnavailable);
    }
    let locked: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM repositories WHERE status = 'active' AND (
             (id = $1 AND organization_id = $2 AND (NOT $5 OR NOT archived))
             OR (id = $3 AND $3 <> $1 AND organization_id = $4)
         ) ORDER BY id FOR SHARE",
    )
    .bind(repository)
    .bind(organization)
    .bind(source)
    .bind(source_org)
    .bind(dispatch)
    .fetch_all(conn)
    .await?;
    Ok(
        if locked.len() == if repository == source { 1 } else { 2 } {
            ScopeLock::Locked(organization)
        } else {
            ScopeLock::RepositoryUnavailable
        },
    )
}

#[derive(sqlx::FromRow)]
struct RunScope {
    triggered_by: Uuid,
    repository_id: Uuid,
    source_repository_id: Uuid,
}

impl RunScope {
    async fn load(
        conn: &mut PgConnection,
        organization: Uuid,
        run: Uuid,
    ) -> sqlx::Result<Option<Self>> {
        sqlx::query_as(
            "SELECT r.triggered_by, w.repository_id, w.source_repository_id
             FROM ci_runs r JOIN ci_workflow_runs w ON w.run_id = r.id
             WHERE r.id = $1 AND r.organization_id = $2",
        )
        .bind(run)
        .bind(organization)
        .fetch_optional(conn)
        .await
    }

    async fn lock(&self, conn: &mut PgConnection, organization: Uuid) -> sqlx::Result<bool> {
        Ok(matches!(
            lock_workflow_repositories(conn, self.triggered_by, self.repository_id,
                                       self.source_repository_id, false).await?,
            ScopeLock::Locked(id) if id == organization
        ))
    }
}

fn check_commit(commit: &str) -> Result<(), Refusal> {
    if !valid_oid(commit) || commit.bytes().all(|c| c == b'0') {
        return Err(refuse("invalid_commit", "expected a full commit ID"));
    }
    Ok(())
}

/// Approves the current head of an open fork pull request for this generation.
pub async fn approve_fork(
    pool: &PgPool,
    repository: Uuid,
    pull_id: Uuid,
    actor: Uuid,
    commit: &str,
) -> Result<(), Error> {
    check_commit(commit)?;
    let mut tx = pool.begin().await?;
    let organization =
        match lock_workflow_repositories(&mut tx, actor, repository, repository, true).await? {
            ScopeLock::Locked(id) => id,
            ScopeLock::AccountUnavailable => {
                return Err(refuse("approval_denied", "target organization owner required").into());
            }
            ScopeLock::RepositoryUnavailable => {
                return Err(refuse("repository_unavailable", repository.to_string()).into());
            }
        };
    if !is_owner(&mut tx, organization, actor).await? {
        return Err(refuse("approval_denied", "target organization owner required").into());
    }
    let (pull, generation) = lock_pull(&mut tx, repository, pull_id, commit).await?;
    if pull.source_repository_id == repository {
        return Err(refuse("not_a_fork", pull_id.to_string()).into());
    }
    sqlx::query(
        "INSERT INTO ci_fork_approvals
         (pull_request_id, target_repository_id, target_organization_id, generation, head_oid, approved_by)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (pull_request_id) DO UPDATE
         SET target_repository_id = EXCLUDED.target_repository_id,
             target_organization_id = EXCLUDED.target_organization_id,
             generation = EXCLUDED.generation, head_oid = EXCLUDED.head_oid,
             approved_by = EXCLUDED.approved_by",
    )
    .bind(pull_id)
    .bind(repository)
    .bind(organization)
    .bind(generation)
    .bind(commit)
    .bind(actor)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Stores all jobs and the run atomically. Returns false when the workflow
/// filter does not match or the dispatch ID was already consumed.
pub async fn dispatch(
    pool: &PgPool,
    input: Dispatch<'_>,
    workflow: &Workflow,
) -> Result<bool, Error> {
    check_commit(input.commit)?;
    if input.pull_request_id.is_some() != (input.event == Event::PullRequest)
        || (!input.delay.is_zero() && input.event != Event::Schedule)
        || input.delay > Duration::from_secs(30 * 86_400)
    {
        return Err(refuse("invalid_dispatch", "event, pull request or delay").into());
    }
    let mut tx = pool.begin().await?;
    let source = match input.pull_request_id {
        Some(pull_id) => sqlx::query_scalar(
            "SELECT source_repository_id FROM pull_requests WHERE id = $1 AND repository_id = $2",
        )
        .bind(pull_id)
        .bind(input.repository_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| refuse("pull_request_unavailable", pull_id.to_string()))?,
        None => input.repository_id,
    };
    let organization = match lock_workflow_repositories(
        &mut tx,
        input.triggered_by,
        input.repository_id,
        source,
        true,
    )
    .await?
    {
        ScopeLock::Locked(id) => id,
        ScopeLock::AccountUnavailable => {
            return Err(refuse("account_unavailable", input.triggered_by.to_string()).into());
        }
        ScopeLock::RepositoryUnavailable => {
            return Err(refuse("repository_unavailable", input.repository_id.to_string()).into());
        }
    };
    let pull = if let Some(pull_id) = input.pull_request_id {
        Some(lock_pull(&mut tx, input.repository_id, pull_id, input.commit).await?)
    } else {
        None
    };
    let branch = pull
        .as_ref()
        .map_or(input.branch, |(p, _)| &p.target_branch);
    if !workflow.matches(input.event, branch) {
        return Ok(false);
    }
    if let Some((pull, _)) = &pull
        && pull.source_repository_id != source
    {
        return Err(refuse("pull_request_unavailable", "pull source changed").into());
    }
    let untrusted = source != input.repository_id;
    let fork_generation = pull.filter(|_| untrusted).map(|(_, generation)| generation);
    if let Some(generation) = fork_generation {
        let approved: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM ci_fork_approvals
             WHERE pull_request_id = $1 AND generation = $2 AND head_oid = $3
               AND target_repository_id = $4 AND target_organization_id = $5)",
        )
        .bind(input.pull_request_id)
        .bind(generation)
        .bind(input.commit)
        .bind(input.repository_id)
        .bind(organization)
        .fetch_one(&mut *tx)
        .await?;
        if !approved {
            return Err(refuse("fork_approval_required", input.commit).into());
        }
    }
    let inserted = sqlx::query(
        "INSERT INTO ci_runs (id, organization_id, triggered_by) VALUES ($1, $2, $3)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(input.id)
    .bind(organization)
    .bind(input.triggered_by)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO ci_workflow_runs
         (run_id, repository_id, source_repository_id, commit_oid, event, pull_request_id, untrusted, fork_generation)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(input.id)
    .bind(input.repository_id)
    .bind(source)
    .bind(input.commit)
    .bind(input.event.name())
    .bind(input.pull_request_id)
    .bind(untrusted)
    .bind(fork_generation)
    .execute(&mut *tx)
    .await?;
    for (name, plan) in &workflow.jobs {
        let job = jobs::enqueue_job(
            &mut tx,
            Some(organization),
            JOB_KIND,
            serde_json::json!({"run_id": input.id}),
            &format!("{}:{name}", input.id),
            Some(input.delay),
            jobs::EnqueueOptions {
                max_attempts: Some(3),
                ..Default::default()
            },
        )
        .await?
        .ok_or_else(|| refuse("duplicate_workflow_job", name))?;
        sqlx::query(
            "INSERT INTO ci_workflow_jobs (job_id, run_id, name, plan, needs)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(job)
        .bind(input.id)
        .bind(name)
        .bind(sqlx::types::Json(plan))
        .bind(&plan.needs)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Lock the run before touching its jobs, per ADR 0018.
async fn lock_run(
    conn: &mut PgConnection,
    organization: Uuid,
    run: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT r.status FROM ci_runs r JOIN ci_workflow_runs w ON w.run_id = r.id
         JOIN repositories p ON p.id = w.repository_id
         WHERE r.id = $1 AND r.organization_id = $2 AND p.organization_id = $2
         FOR NO KEY UPDATE OF r",
    )
    .bind(run)
    .bind(organization)
    .fetch_optional(conn)
    .await
}

async fn cancel_locked(conn: &mut PgConnection, run: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE ci_runs SET status = 'cancelled', ended_at = clock_timestamp()
         WHERE id = $1 AND status = 'running'",
    )
    .bind(run)
    .execute(&mut *conn)
    .await?;
    cancel_jobs(conn, &[run]).await
}

async fn cancel_jobs(conn: &mut PgConnection, runs: &[Uuid]) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE jobs j SET state = 'dead', last_error = 'cancelled', lease_holder = NULL,
         lease_expires_at = NULL, updated_at = clock_timestamp()
         FROM ci_workflow_jobs w WHERE w.run_id = ANY($1) AND w.job_id = j.id
           AND j.state IN ('pending', 'running')",
    )
    .bind(runs)
    .execute(conn)
    .await?;
    Ok(())
}

pub(crate) enum RemovedScope {
    Account,
    Organization,
    Repository,
}

/// Call while holding the lifecycle write lock. Failed workflows can have
/// pending descendants, and a repository restore must also fence their retry.
pub(crate) async fn invalidate_runs(
    conn: &mut PgConnection,
    scope: RemovedScope,
    id: Uuid,
) -> sqlx::Result<()> {
    let predicate = match scope {
        RemovedScope::Account => "r.triggered_by = $1",
        RemovedScope::Organization => {
            "r.organization_id = $1 OR EXISTS (
                SELECT 1 FROM ci_workflow_runs w JOIN repositories s ON s.id = w.source_repository_id
                WHERE w.run_id = r.id AND s.organization_id = $1
            )"
        }
        RemovedScope::Repository => {
            "EXISTS (SELECT 1 FROM ci_workflow_runs w WHERE w.run_id = r.id
                AND (w.repository_id = $1 OR w.source_repository_id = $1))"
        }
    };
    let runs: Vec<Uuid> = sqlx::query_scalar(&format!(
        "SELECT r.id FROM ci_runs r WHERE ({predicate})
         ORDER BY r.id FOR NO KEY UPDATE",
    ))
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE ci_runs SET status = 'cancelled', ended_at = COALESCE(ended_at, clock_timestamp())
         WHERE id = ANY($1) AND (status = 'running' OR ($2 AND status = 'failed'))",
    )
    .bind(&runs)
    .bind(matches!(scope, RemovedScope::Repository))
    .execute(&mut *conn)
    .await?;
    cancel_jobs(conn, &runs).await?;
    sqlx::query("DELETE FROM access_tokens WHERE run_id = ANY($1)")
        .bind(&runs)
        .execute(conn)
        .await?;
    Ok(())
}

/// Transfer holds the repository write lock, which excludes approvals,
/// dispatch and retry. The run locks serialize cancellation with runner writes.
pub(crate) async fn repository_transferred(
    conn: &mut PgConnection,
    repository: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM ci_fork_approvals WHERE target_repository_id = $1")
        .bind(repository)
        .execute(&mut *conn)
        .await?;
    let runs: Vec<Uuid> = sqlx::query_scalar(
        "SELECT r.id FROM ci_workflow_runs w JOIN ci_runs r ON r.id = w.run_id
         WHERE w.repository_id = $1 AND (r.status = 'running' OR (
             r.status = 'failed' AND EXISTS (
                 SELECT 1 FROM ci_workflow_jobs c JOIN jobs j ON j.id = c.job_id
                 WHERE c.run_id = r.id AND j.state IN ('pending', 'running')
             )
         ))
         ORDER BY r.id FOR NO KEY UPDATE OF r",
    )
    .bind(repository)
    .fetch_all(&mut *conn)
    .await?;
    for run in runs {
        cancel_locked(conn, run).await?;
    }
    Ok(())
}

pub async fn cancel(pool: &PgPool, organization: Uuid, run: Uuid) -> Result<bool, Error> {
    let mut tx = pool.begin().await?;
    if lock_run(&mut tx, organization, run).await?.as_deref() != Some("running") {
        return Ok(false);
    }
    cancel_locked(&mut tx, run).await?;
    tx.commit().await?;
    Ok(true)
}

/// Lock every pull the ref update can affect, including the pull being merged,
/// in the same UUID order as transfer and deletion. Fork pulls need locks even
/// without approvals so dispatch serializes with invalidation. Return the
/// locked IDs so auto-merge can reuse them across the journal record.
pub(crate) async fn source_pushed(
    conn: &mut PgConnection,
    repository: Uuid,
    branches: &[&str],
    merged_pull: Option<Uuid>,
) -> Result<Vec<Uuid>, sqlx::Error> {
    let locked: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT id, source_repository_id = $1 AND source_branch = ANY($2)
                    AND repository_id <> $1
         FROM pull_requests
         WHERE (source_repository_id = $1 AND source_branch = ANY($2)
                AND (repository_id <> $1 OR (state = 'open' AND NOT draft)))
            OR id = $3
         ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(repository)
    .bind(branches)
    .bind(merged_pull)
    .fetch_all(&mut *conn)
    .await?;
    let fork_pulls: Vec<Uuid> = locked
        .iter()
        .filter_map(|&(id, fork_source)| fork_source.then_some(id))
        .collect();
    if !fork_pulls.is_empty() {
        sqlx::query("DELETE FROM ci_fork_approvals WHERE pull_request_id = ANY($1)")
            .bind(&fork_pulls)
            .execute(&mut *conn)
            .await?;
        let runs: Vec<Uuid> = sqlx::query_scalar(
            "SELECT r.id FROM ci_runs r JOIN ci_workflow_runs w ON w.run_id = r.id
             WHERE w.untrusted AND w.pull_request_id = ANY($1) AND r.status = 'running'
             ORDER BY r.id FOR NO KEY UPDATE OF r",
        )
        .bind(&fork_pulls)
        .fetch_all(&mut *conn)
        .await?;
        for run in runs {
            cancel_locked(conn, run).await?;
        }
    }
    Ok(locked.into_iter().map(|(id, _)| id).collect())
}

/// Only the selected failed job is reset. Keep attempt numbers monotonic, and
/// restore its recovery budget without reviving a cancelled run or done jobs.
pub async fn retry_failed(
    pool: &PgPool,
    organization: Uuid,
    run: Uuid,
    name: &str,
) -> Result<bool, Error> {
    let mut tx = pool.begin().await?;
    let Some(scope) = RunScope::load(&mut tx, organization, run).await? else {
        return Ok(false);
    };
    if !scope.lock(&mut tx, organization).await? {
        return Ok(false);
    }
    // Serialize a fork retry with source updates before taking the run lock.
    sqlx::query(
        "SELECT p.id FROM ci_workflow_runs w JOIN pull_requests p ON p.id = w.pull_request_id
         JOIN ci_runs r ON r.id = w.run_id
         WHERE w.run_id = $1 AND w.untrusted AND r.organization_id = $2
         FOR NO KEY UPDATE OF p",
    )
    .bind(run)
    .bind(organization)
    .fetch_optional(&mut *tx)
    .await?;
    let status = lock_run(&mut tx, organization, run).await?;
    if !matches!(status.as_deref(), Some("running" | "failed")) {
        return Ok(false);
    }
    // Require the approval to match both the current target and source generation.
    let job: Option<Uuid> = sqlx::query_scalar(
        "UPDATE jobs j SET state = 'pending', max_attempts = attempt + 3,
         last_error = NULL, not_before = clock_timestamp(), updated_at = clock_timestamp()
         FROM ci_workflow_jobs w, ci_workflow_runs r
         WHERE w.run_id = $1 AND w.name = $2 AND w.job_id = j.id AND j.state = 'dead'
           AND r.run_id = w.run_id AND (NOT r.untrusted OR EXISTS (
               SELECT 1 FROM pull_requests p
               JOIN ci_fork_approvals a ON a.pull_request_id = p.id
               JOIN pull_request_ref_generations g ON g.pull_request_id = p.id
               WHERE p.id = r.pull_request_id AND p.repository_id = r.repository_id
                 AND p.state = 'open'
                 AND a.target_repository_id = r.repository_id AND a.target_organization_id = $3
                 AND g.source_generation = r.fork_generation
                 AND a.generation = r.fork_generation AND a.head_oid = r.commit_oid
           )) RETURNING j.id",
    )
    .bind(run)
    .bind(name)
    .bind(organization)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(job) = job else {
        return Ok(false);
    };
    sqlx::query("UPDATE ci_workflow_jobs SET deadline_at = NULL WHERE job_id = $1")
        .bind(job)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE ci_runs SET status = 'running', ended_at = NULL WHERE id = $1")
        .bind(run)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// Blocked descendants stay pending so that retry can reuse the existing DAG.
async fn settle(conn: &mut PgConnection, run: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE ci_runs r SET ended_at = clock_timestamp(),
         status = CASE WHEN EXISTS (
             SELECT 1 FROM ci_workflow_jobs w JOIN jobs j ON j.id = w.job_id
             WHERE w.run_id = r.id AND j.state = 'dead'
         ) THEN 'failed' ELSE 'succeeded' END
         WHERE r.id = $1 AND r.status = 'running' AND NOT EXISTS (
             SELECT 1 FROM ci_workflow_jobs w JOIN jobs j ON j.id = w.job_id
             WHERE w.run_id = r.id AND (j.state = 'running' OR (
                 j.state = 'pending' AND NOT EXISTS (
                     SELECT 1 FROM ci_workflow_jobs d JOIN jobs dep ON dep.id = d.job_id
                     WHERE d.run_id = r.id AND d.name = ANY(w.needs) AND dep.state <> 'done'
                 )
             ))
         )",
    )
    .bind(run)
    .execute(conn)
    .await?;
    Ok(())
}

/// Reap expired deadlines and lost leases in bounded batches. This is also
/// driven by the server when no runner is online.
pub async fn sweep(pool: &PgPool) -> Result<(), Error> {
    let mut tx = pool.begin().await?;
    let runs: Vec<Uuid> = sqlx::query_scalar(
        "SELECT r.id FROM ci_runs r JOIN (
             SELECT c.run_id FROM ci_workflow_jobs c JOIN jobs j ON j.id = c.job_id
             WHERE c.deadline_at <= statement_timestamp() AND j.state IN ('running', 'pending')
             UNION
             SELECT c.run_id FROM jobs j JOIN ci_workflow_jobs c ON j.id = c.job_id
             WHERE j.state = 'running' AND j.lease_expires_at <= statement_timestamp()
         ) expired ON expired.run_id = r.id
         WHERE r.status = 'running'
         ORDER BY r.id LIMIT 32 FOR NO KEY UPDATE OF r SKIP LOCKED",
    )
    .fetch_all(&mut *tx)
    .await?;
    for run in runs {
        sqlx::query(
            "UPDATE jobs j SET
                 state = CASE WHEN w.deadline_at <= clock_timestamp() OR attempt >= max_attempts
                              THEN 'dead' ELSE 'pending' END,
                 last_error = CASE WHEN w.deadline_at <= clock_timestamp()
                                   THEN 'deadline_exceeded' ELSE 'lease_expired' END,
                 lease_holder = NULL, lease_expires_at = NULL, updated_at = clock_timestamp()
             FROM ci_workflow_jobs w WHERE w.run_id = $1 AND w.job_id = j.id
               AND ((j.state IN ('running', 'pending') AND w.deadline_at <= clock_timestamp())
                    OR (j.state = 'running' AND j.lease_expires_at <= clock_timestamp()))",
        )
        .bind(run)
        .execute(&mut *tx)
        .await?;
        settle(&mut tx, run).await?;
    }
    tx.commit().await?;
    Ok(())
}

pub fn spawn_reaper(
    pool: PgPool,
    shutdown: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut poll = tokio::time::interval(Duration::from_secs(1));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = poll.tick() => {
                    if let Err(error) = sweep(&pool).await {
                        tracing::warn!(%error, "CI lease and deadline sweep failed");
                    }
                }
            }
        }
    })
}
