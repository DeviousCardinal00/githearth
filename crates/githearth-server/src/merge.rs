//! Merge-record replay and `execute_intent` (ADR 0004 "Execution", "Duplicate
//! delivery and concurrent workers", "Lost metadata after the Git commit").

use githearth_git::journal::Record;
use githearth_git::merge::{Candidate, Identity, Method, Request};
use sqlx::PgConnection;
use std::collections::HashSet;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use uuid::Uuid;

use crate::{AppState, pulls, pushes::ReplayError};

/// Applies a committed merge journal record to PostgreSQL metadata.
///
/// `record_merge_result` (ADR 0004) is idempotent per journal
/// sequence, so applying the same record twice changes nothing. A merge record
/// journals exactly one ref update; anything else is invalid.
pub(crate) async fn apply_merge_record(
    conn: &mut PgConnection,
    repository: Uuid,
    prepared: &Record,
    pin_retention_days: u64,
) -> Result<(), ReplayError> {
    let [update] = prepared.updates.as_slice() else {
        return Err(ReplayError::Invalid(
            "merge record must contain exactly one ref update",
        ));
    };
    let actor = prepared
        .actor
        .ok_or(ReplayError::Invalid("merge record actor is required"))?;
    crate::merge_intents::record_merge_result(
        conn,
        repository,
        prepared.sequence,
        prepared.operation,
        actor,
        &update.old,
        &update.new,
        &update.reference,
        pin_retention_days,
    )
    .await?;
    Ok(())
}

/// The business outcome of an intent execution. Every possibility is a
/// variant; only infrastructure failures use [`MergeError`].
#[derive(Debug, PartialEq, Eq)]
pub enum MergeOutcome {
    Merged {
        oid: String,
    },
    AlreadyMerged {
        oid: String,
    },
    Conflicted {
        paths: Vec<String>,
    },
    Stale {
        reason: String,
    },
    /// A merge-queue intent's target moved; the worker re-targets it and
    /// retries instead of failing it.
    Retarget {
        new_target: String,
    },
    Failed {
        reason: String,
    },
}

/// Infrastructure failures only: database, storage and join errors. Every
/// business outcome is a [`MergeOutcome`].
#[derive(Debug)]
pub enum MergeError {
    Database(sqlx::Error),
    Storage(githearth_git::StorageError),
    Replay(ReplayError),
    Join(tokio::task::JoinError),
    /// Storage accounting could not measure the repository or organization, so
    /// the quota cannot be checked and the merge is refused rather than allowed.
    Accounting(String),
    /// A run stopped at an injected test point; never returned in production
    /// unless a test armed it with [`fail_after_candidate`].
    Injected(&'static str),
}

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MergeError::Database(e) => write!(f, "database error: {e}"),
            MergeError::Storage(e) => write!(f, "storage error: {e}"),
            MergeError::Replay(e) => write!(f, "journal replay error: {e}"),
            MergeError::Join(e) => write!(f, "blocking task failed: {e}"),
            MergeError::Accounting(e) => write!(f, "storage accounting failed: {e}"),
            MergeError::Injected(point) => write!(f, "merge execution interrupted at {point}"),
        }
    }
}

impl std::error::Error for MergeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            MergeError::Database(e) => Some(e),
            MergeError::Storage(e) => Some(e),
            MergeError::Replay(e) => Some(e),
            MergeError::Join(e) => Some(e),
            MergeError::Accounting(_) => None,
            MergeError::Injected(_) => None,
        }
    }
}

impl From<sqlx::Error> for MergeError {
    fn from(e: sqlx::Error) -> Self {
        MergeError::Database(e)
    }
}

impl From<githearth_git::StorageError> for MergeError {
    fn from(e: githearth_git::StorageError) -> Self {
        MergeError::Storage(e)
    }
}

impl From<ReplayError> for MergeError {
    fn from(e: ReplayError) -> Self {
        MergeError::Replay(e)
    }
}

impl From<tokio::task::JoinError> for MergeError {
    fn from(e: tokio::task::JoinError) -> Self {
        MergeError::Join(e)
    }
}

/// Intents armed to fail after the candidate is persisted. Test-only: it
/// simulates a crash between writing `candidate_oid` and moving the ref, so a
/// test can prove the keep point protects the orphaned candidate. Production
/// never arms one.
fn injected_crashes() -> &'static Mutex<HashSet<Uuid>> {
    static CRASHES: OnceLock<Mutex<HashSet<Uuid>>> = OnceLock::new();
    CRASHES.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Arm `operation_id` to return [`MergeError::Injected`] immediately after it
/// persists `candidate_oid`.
pub fn fail_after_candidate(operation_id: Uuid) {
    injected_crashes()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(operation_id);
}

fn take_injected_crash(operation_id: Uuid) -> bool {
    injected_crashes()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&operation_id)
}

#[derive(sqlx::FromRow)]
struct Intent {
    pull_request_id: Uuid,
    source_ref: String,
    source_oid: String,
    target_ref: String,
    expected_target_oid: String,
    method: String,
    candidate_oid: Option<String>,
    candidate_id: Option<Uuid>,
    policy_generation: i64,
    checks_approvals_digest: String,
    actor_id: Uuid,
    state: String,
    in_queue: bool,
    result_oid: Option<String>,
}

const INTENT_FIELDS: &str = "pull_request_id, source_ref, source_oid, \
 target_ref, expected_target_oid, method, candidate_oid, candidate_id, policy_generation, \
 checks_approvals_digest, actor_id, state, in_queue, result_oid";

async fn load_intent(
    pool: &sqlx::PgPool,
    operation_id: Uuid,
) -> Result<Option<Intent>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {INTENT_FIELDS} FROM merge_intents WHERE operation_id = $1"
    ))
    .bind(operation_id)
    .fetch_optional(pool)
    .await
}

/// Resolves `rev` to a full commit id on the blocking pool.
async fn read_ref(repo: &Path, rev: &str, timeout: Duration) -> Result<Option<String>, MergeError> {
    let repo = repo.to_path_buf();
    let rev = rev.to_owned();
    tokio::task::spawn_blocking(move || {
        githearth_git::browse::resolve(&repo, &rev, timeout).map_err(MergeError::Storage)
    })
    .await?
}

/// Build the durable commit used by both candidate preparation and legacy intents.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_candidate(
    state: &AppState,
    repository_id: Uuid,
    pull: &pulls::PullJson,
    method: Method,
    target: &str,
    source: &str,
    actor_username: String,
    pr_author_username: String,
    keep_alive: impl Send + 'static,
) -> Result<Candidate, MergeError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let committer = Identity {
        name: "GitHearth".into(),
        email: "noreply@githearth.invalid".into(),
        time: now,
        offset: "+0000".into(),
    };
    let (message, author) = match method {
        Method::Squash => {
            let mut message = pull.title.clone();
            if !pull.body.trim().is_empty() {
                message.push_str("\n\n");
                message.push_str(pull.body.trim());
            }
            message.push_str("\n\nMerged-by: ");
            message.push_str(&actor_username);
            (
                message,
                Identity {
                    email: format!("{pr_author_username}@users.noreply.githearth.invalid"),
                    name: pr_author_username,
                    time: now,
                    offset: "+0000".into(),
                },
            )
        }
        _ => (
            format!(
                "Merge pull request #{} from {}",
                pull.number, pull.source_branch
            ),
            Identity {
                email: format!("{actor_username}@users.noreply.githearth.invalid"),
                name: actor_username,
                time: now,
                offset: "+0000".into(),
            },
        ),
    };

    let repo = state.storage.repository_path(repository_id);
    let timeout = Duration::from_secs(state.config.git_timeout_seconds);
    let target = target.to_owned();
    let source = source.to_owned();
    Ok(tokio::task::spawn_blocking(move || {
        let _keep_alive = keep_alive;
        let request = Request {
            method,
            target: &target,
            source: &source,
            message: &message,
            author: &author,
            committer: &committer,
        };
        githearth_git::merge::build_candidate(&repo, None, &request, timeout)
    })
    .await??)
}

pub(crate) async fn storage_quota_exceeded(
    state: &AppState,
    organization_id: Uuid,
    repository_id: Uuid,
) -> Result<Option<String>, MergeError> {
    let storage = crate::storage_quota::measure(state, organization_id, repository_id)
        .await
        .map_err(|error| match error.downcast::<sqlx::Error>() {
            Ok(error) => MergeError::Database(error),
            Err(error) => MergeError::Accounting(format!("{error:#}")),
        })?;
    if state.config.repository_quota_bytes > 0
        && storage.repository > state.config.repository_quota_bytes
    {
        return Ok(Some(format!(
            "repository storage quota exceeded: {} of {} bytes",
            storage.repository, state.config.repository_quota_bytes
        )));
    }
    if state.config.organization_quota_bytes > 0
        && storage.organization_total() > state.config.organization_quota_bytes
    {
        return Ok(Some(format!(
            "organization storage quota exceeded: {} of {} bytes",
            storage.organization_total(),
            state.config.organization_quota_bytes
        )));
    }
    Ok(None)
}

/// Transaction-scoped fence shared by merge publication and evidence writers.
/// Ref writers acquire their filesystem locks first. Mutations that need the
/// repository row take it before this fence, then acquire any other row locks.
pub(crate) async fn lock_publication(
    conn: &mut PgConnection,
    repository_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('merge-publication:' || $1::uuid::text, 0))",
    )
    .bind(repository_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Executes a merge intent whose state is `executing`, exactly per ADR 0004
/// "Execution" and "Duplicate delivery and concurrent workers".
pub async fn execute_intent(
    state: &AppState,
    operation_id: Uuid,
) -> Result<MergeOutcome, MergeError> {
    // 1. Read the repository id and the pull's source repository id before any
    // lock, so every lock below is acquired before a pool connection.
    let (repository_id, source_repository_id): (Uuid, Uuid) = {
        let mut conn = state.pool.acquire().await?;
        let row: Option<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT mi.repository_id, pr.source_repository_id \
             FROM merge_intents mi JOIN pull_requests pr ON pr.id = mi.pull_request_id \
             WHERE mi.operation_id = $1",
        )
        .bind(operation_id)
        .fetch_optional(&mut *conn)
        .await?;
        match row {
            Some(row) => row,
            None => {
                return Ok(MergeOutcome::Failed {
                    reason: "merge intent not found".into(),
                });
            }
        }
    };

    // 2. Serialize every ref writer on the source fork (if any) and then on
    // this repository. A cross-repository merge reads and fetches the fork's
    // head, so it must exclude a concurrent push to or deletion of the fork.
    // The lock order matches fork creation (fork before parent); the target
    // lock is held to the end.
    let cross_repo = source_repository_id != repository_id;
    let source_guard = if cross_repo {
        Some(state.storage.lock_repository(source_repository_id).await?)
    } else {
        None
    };
    let target_guard = state.storage.lock_repository(repository_id).await?;
    let guards = Arc::new((source_guard, target_guard));

    let repo_path = state.storage.repository_path(repository_id);
    let timeout = Duration::from_secs(state.config.git_timeout_seconds);

    // 3. Journal lookup: apply any committed-but-unapplied record first (a
    // crash, or an earlier worker), then re-read the intent.
    state.storage.remove_stale_locks(repository_id)?;
    crate::pushes::replay_with_deferred_auto_merge(state, repository_id).await?;
    let intent = match load_intent(&state.pool, operation_id).await? {
        Some(intent) => intent,
        None => {
            return Ok(MergeOutcome::Failed {
                reason: "merge intent not found".into(),
            });
        }
    };
    if intent.state == "merged" {
        return Ok(MergeOutcome::AlreadyMerged {
            oid: intent.result_oid.unwrap_or_default(),
        });
    }

    // 4. The worker must move the intent to `executing` before running it.
    if intent.state != "executing" {
        return Ok(MergeOutcome::Stale {
            reason: format!("intent is {}", intent.state),
        });
    }

    // A fork's journal supplies its source generation and applies any push
    // that retargeted auto-merge before a stale intent frees the queue slot.
    if cross_repo && state.storage.has_repository(source_repository_id) {
        crate::pushes::replay_with_deferred_auto_merge(state, source_repository_id).await?;
    }

    // 5. Revalidate every fact the intent recorded. The row is written here
    // only to persist the candidate (step 7); the outcome still comes from
    // `record_merge_result`.
    let (pull, rules, evidence) = {
        let mut conn = state.pool.acquire().await?;
        let Some(pull) = pulls::fetch_pull(&mut conn, intent.pull_request_id).await? else {
            return Ok(MergeOutcome::Stale {
                reason: "pull request not found".into(),
            });
        };
        if pull.state != "open" {
            return Ok(MergeOutcome::Stale {
                reason: "pull request not open".into(),
            });
        }
        if pull.draft {
            return Ok(MergeOutcome::Stale {
                reason: "pull request is a draft".into(),
            });
        }
        if pull.source_branch != intent.source_ref {
            return Ok(MergeOutcome::Stale {
                reason: "source branch changed".into(),
            });
        }
        if pull.target_branch != intent.target_ref {
            return Ok(MergeOutcome::Stale {
                reason: "target branch changed".into(),
            });
        }

        let (rules, generation) =
            crate::protection::load_rules_with_generation(&mut conn, repository_id).await?;
        if generation != intent.policy_generation {
            return Ok(MergeOutcome::Stale {
                reason: "branch protection changed".into(),
            });
        }

        let target_ref = format!("refs/heads/{}", intent.target_ref);
        let protection = crate::protection::matching(&rules, &target_ref);
        let dismiss = protection
            .as_ref()
            .is_none_or(|p| p.dismiss_stale_approvals);
        let binding = intent.candidate_id.zip(intent.candidate_oid.as_deref());
        if crate::merge_candidates::required(protection.as_ref()) || intent.candidate_id.is_some() {
            let candidates = crate::merge_candidates::for_tips(
                &mut conn,
                pull.id,
                &intent.source_oid,
                &intent.expected_target_oid,
            )
            .await?;
            if !candidates.iter().any(|c| {
                c.method == intent.method && Some((c.id, c.candidate_oid.as_str())) == binding
            }) {
                return Ok(MergeOutcome::Stale {
                    reason: "prepared candidate required or changed".into(),
                });
            }
        }
        let evidence = crate::merge_intents::evidence(
            &mut conn,
            repository_id,
            intent.pull_request_id,
            &intent.source_oid,
            dismiss,
            crate::protection::matching_rule(&rules, &target_ref),
            binding,
        )
        .await?;
        if evidence.digest != intent.checks_approvals_digest {
            return Ok(MergeOutcome::Stale {
                reason: "approvals or checks changed".into(),
            });
        }
        if evidence.outstanding {
            return Ok(MergeOutcome::Stale {
                reason: "an outstanding change request blocks the merge".into(),
            });
        }

        (pull, rules, evidence)
    };

    let target_ref = format!("refs/heads/{}", intent.target_ref);
    let source_ref = format!("refs/heads/{}", intent.source_ref);
    let current_target = read_ref(&repo_path, &target_ref, timeout).await?;
    if current_target.as_deref() != Some(intent.expected_target_oid.as_str()) {
        // Queue entries with prepared evidence go stale. Queue entries without
        // a candidate gate preserve the existing retarget-and-retry behavior.
        if intent.in_queue
            && intent.candidate_id.is_none()
            && let Some(new_target) = current_target
        {
            return Ok(MergeOutcome::Retarget { new_target });
        }
        return Ok(MergeOutcome::Stale {
            reason: "target moved".into(),
        });
    }

    // A cross-repository pull takes its head from a fork. Read the head from
    // the fork (which must still be active) and bring its objects into the
    // target so the candidate can be built there (ADR 0008). The target's
    // per-repository lock and the fork's lock are already held (step 2); the
    // fork is only read, never written.
    let source_repo_path = if cross_repo {
        let mut conn = state.pool.acquire().await?;
        let Some(source_repo) = crate::repositories::get(&mut conn, source_repository_id).await?
        else {
            return Ok(MergeOutcome::Stale {
                reason: "source repository not found".into(),
            });
        };
        if source_repo.status != githearth_core::RepositoryStatus::Active {
            return Ok(MergeOutcome::Stale {
                reason: "source repository not active".into(),
            });
        }
        state.storage.repository_path(source_repository_id)
    } else {
        repo_path.clone()
    };

    if read_ref(&source_repo_path, &source_ref, timeout)
        .await?
        .as_deref()
        != Some(intent.source_oid.as_str())
    {
        return Ok(MergeOutcome::Stale {
            reason: "source moved".into(),
        });
    }

    if cross_repo && intent.candidate_id.is_none() {
        let storage = state.storage.clone();
        let fetch_ref = source_ref.clone();
        tokio::task::spawn_blocking(move || {
            storage.fetch_ref(repository_id, source_repository_id, &fetch_ref)
        })
        .await
        .map_err(MergeError::Join)??;
    }

    // Actor authorization, re-evaluated under the lock. A merge is a routine
    // action, so session age does not apply.
    let (repo, facts, org_slug, actor_username, pr_author_username) = {
        let mut conn = state.pool.acquire().await?;
        let Some(repo) = crate::repositories::get(&mut conn, repository_id).await? else {
            return Ok(MergeOutcome::Stale {
                reason: "repository not found".into(),
            });
        };
        // A repository deleted (or still being created) after the intent was
        // queued must not have its ref moved; the API refuses it the same way.
        if repo.status != githearth_core::RepositoryStatus::Active {
            return Ok(MergeOutcome::Stale {
                reason: "repository not active".into(),
            });
        }
        let Some(facts) =
            crate::facts::load(&mut conn, intent.actor_id, repo.organization_id).await?
        else {
            return Ok(MergeOutcome::Stale {
                reason: "actor no longer authorized".into(),
            });
        };
        let org_slug: String = sqlx::query_scalar("SELECT slug FROM organizations WHERE id = $1")
            .bind(repo.organization_id)
            .fetch_one(&mut *conn)
            .await?;
        let actor_username: String =
            sqlx::query_scalar("SELECT username FROM accounts WHERE id = $1")
                .bind(intent.actor_id)
                .fetch_one(&mut *conn)
                .await?;
        let pr_author_username: String =
            sqlx::query_scalar("SELECT username FROM accounts WHERE id = $1")
                .bind(pull.author_id)
                .fetch_one(&mut *conn)
                .await?;
        (repo, facts, org_slug, actor_username, pr_author_username)
    };

    let protection = crate::protection::matching(&rules, &target_ref);
    let binding = intent.candidate_id.zip(intent.candidate_oid.as_deref());
    let code_owner_review_ok = crate::merge_intents::code_owner_ok(
        state,
        &repo,
        &org_slug,
        pull.id,
        &intent.expected_target_oid,
        protection.as_ref(),
        binding,
        evidence.candidate_approvers,
    )
    .await
    .unwrap_or(false);
    if !crate::merge_intents::merge_allowed(
        state,
        &facts,
        &repo,
        &pull,
        protection,
        evidence.approvals,
        evidence.checks_passed,
        code_owner_review_ok,
        None,
    ) {
        return Ok(MergeOutcome::Stale {
            reason: "actor no longer authorized".into(),
        });
    }

    // 6. Build (or reuse) the candidate.
    let Some(method) = crate::merge_candidates::method(&intent.method) else {
        return Ok(MergeOutcome::Failed {
            reason: "unknown merge method".into(),
        });
    };
    let reused = if let Some((_, oid)) = binding {
        if read_ref(&repo_path, oid, timeout).await?.as_deref() != Some(oid) {
            return Ok(MergeOutcome::Stale {
                reason: "prepared candidate is unavailable".into(),
            });
        }
        Some(oid.to_owned())
    } else if let Some(candidate) = intent.candidate_oid.as_deref() {
        let first_parent = read_ref(&repo_path, &format!("{candidate}^1"), timeout).await?;
        (first_parent.as_deref() == Some(intent.expected_target_oid.as_str()))
            .then(|| candidate.to_owned())
    } else {
        None
    };

    let new_oid = match reused {
        Some(oid) => oid,
        None => {
            match build_candidate(
                state,
                repository_id,
                &pull,
                method,
                &intent.expected_target_oid,
                &intent.source_oid,
                actor_username,
                pr_author_username,
                (),
            )
            .await?
            {
                Candidate::Ready { oid } => oid,
                Candidate::Conflicts(paths) => return Ok(MergeOutcome::Conflicted { paths }),
                Candidate::UpToDate => {
                    return Ok(MergeOutcome::Failed {
                        reason: "nothing to merge".into(),
                    });
                }
                Candidate::NotFastForward => {
                    return Ok(MergeOutcome::Stale {
                        reason: "target is not an ancestor of the source".into(),
                    });
                }
                Candidate::Unrelated => {
                    return Ok(MergeOutcome::Failed {
                        reason: "branches have no common history".into(),
                    });
                }
                Candidate::RebaseMergeCommit => {
                    return Ok(MergeOutcome::Failed {
                        reason: "cannot rebase merge commits".into(),
                    });
                }
            }
        }
    };

    // 6b. Persist the candidate while the repository lock still excludes
    // housekeeping. A crash before the ref moves then leaves a durable keep
    // point, so the candidate's objects survive a prune and a retry reuses the
    // same commit. The update is fenced on `executing`, so a cancelled intent
    // is not resurrected.
    //
    // First charge what the merge just wrote to the published quotas. The push
    // hook cannot see this path, so without this check a server-side merge
    // (and a cross-repository fork fetch, which copies objects in before the
    // candidate) could take a repository or an organization past its limit
    // with no refusal. Both figures are measured on disk after the candidate
    // exists and before the ref moves; the cost is one walk of the tenant's
    // `objects/` set per merge (see `storage_quota`).
    if let Some(reason) = storage_quota_exceeded(state, repo.organization_id, repository_id).await?
    {
        return Ok(MergeOutcome::Failed { reason });
    }

    let persisted = sqlx::query(
        "UPDATE merge_intents SET candidate_oid = $1, updated_at = now() \
         WHERE operation_id = $2 AND state = 'executing'",
    )
    .bind(&new_oid)
    .bind(operation_id)
    .execute(&state.pool)
    .await?;
    if persisted.rows_affected() == 0 {
        return Ok(MergeOutcome::Stale {
            reason: "intent is no longer executing".into(),
        });
    }
    if take_injected_crash(operation_id) {
        return Err(MergeError::Injected("after_candidate"));
    }

    // 7. Recheck mutable evidence under the publication fence. The filesystem
    // guards still fence ref movement, candidate replacement and push policy.
    // Keep the transaction alive in the blocking task through the Git CAS,
    // even if the worker awaiting it is cancelled.
    // Keep the fence on its own connection. The Git hook needs a pool slot
    // to commit the preparation even when the configured pool size is one.
    let mut publication = state.pool.acquire().await?.detach();
    // A status writer can wait for this fence while holding a pool slot.
    // Reserve the hook's slot before taking the fence.
    let checkpoint = crate::journal_auth::CheckpointConnection::reserve(&state.pool).await?;
    sqlx::query("BEGIN").execute(&mut publication).await?;
    // Git's deadline bounds the publication. An idle session timeout must
    // not release the evidence fence while the prepared hook waits on I/O.
    sqlx::query("SET LOCAL idle_in_transaction_session_timeout = 0")
        .execute(&mut publication)
        .await?;
    lock_publication(&mut publication, repository_id).await?;
    if crate::protection::current_generation(&mut publication, repository_id).await?
        != intent.policy_generation
    {
        return Ok(MergeOutcome::Stale {
            reason: "branch protection changed".into(),
        });
    }
    let evidence = crate::merge_intents::evidence(
        &mut publication,
        repository_id,
        intent.pull_request_id,
        &intent.source_oid,
        crate::protection::matching(&rules, &target_ref).is_none_or(|p| p.dismiss_stale_approvals),
        crate::protection::matching_rule(&rules, &target_ref),
        binding,
    )
    .await?;
    if evidence.digest != intent.checks_approvals_digest {
        return Ok(MergeOutcome::Stale {
            reason: "approvals or checks changed".into(),
        });
    }

    let target_ref_for_update = target_ref.clone();
    let expected_old = intent.expected_target_oid.clone();
    let new_oid_for_update = new_oid.clone();
    let actor_id = intent.actor_id;
    let publication_guards = Arc::new((guards.clone(), state.maintenance.track_write()));
    let state_for_update = state.clone();
    let update = tokio::task::spawn_blocking(move || {
        let _publication = publication;
        crate::journal_auth::update_ref_expected_reserved(
            &state_for_update,
            repository_id,
            &target_ref_for_update,
            &new_oid_for_update,
            &expected_old,
            operation_id,
            actor_id,
            githearth_git::journal::Origin::Merge,
            timeout,
            publication_guards,
            checkpoint,
        )
    })
    .await?;
    let replay = match update {
        Ok(replay) => replay,
        Err(ReplayError::Storage(githearth_git::StorageError::RefMoved(_))) => {
            return Ok(MergeOutcome::Stale {
                reason: "target moved".into(),
            });
        }
        Err(ReplayError::Storage(error)) => return Err(MergeError::Storage(error)),
        Err(ReplayError::Database(error)) => return Err(MergeError::Database(error)),
        Err(error) => return Err(MergeError::Replay(error)),
    };

    // 8. Apply the journaled merge to metadata. A replay failure after the ref
    // moved never turns a merge into a failure; the reconciler converges it.
    if replay == crate::journal_auth::ReplayDisposition::Inline
        && let Err(error) =
            crate::pushes::replay_with_deferred_auto_merge(state, repository_id).await
    {
        tracing::warn!(
            repository_id = %repository_id,
            operation_id = %operation_id,
            error = %error,
            "post-merge journal replay failed; reconciler will retry"
        );
    }

    Ok(MergeOutcome::Merged { oid: new_oid })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn merge_error_display_source_and_from() {
        let db = MergeError::Database(sqlx::Error::RowNotFound);
        assert!(db.to_string().contains("database error"));
        assert!(db.source().is_some());

        let storage = MergeError::Storage(githearth_git::StorageError::Invalid("boom".into()));
        assert!(storage.to_string().contains("storage error"));
        assert!(storage.source().is_some());

        let replay = MergeError::Replay(ReplayError::Invalid("m"));
        assert!(replay.to_string().contains("journal replay error"));
        assert!(replay.source().is_some());

        assert!(matches!(
            MergeError::from(sqlx::Error::RowNotFound),
            MergeError::Database(_)
        ));
        assert!(matches!(
            MergeError::from(githearth_git::StorageError::Timeout),
            MergeError::Storage(_)
        ));
        assert!(matches!(
            MergeError::from(ReplayError::Invalid("m")),
            MergeError::Replay(_)
        ));
    }

    #[tokio::test]
    async fn merge_error_join_display_source_and_from() {
        let join = tokio::spawn(async { panic!("boom") }).await.unwrap_err();
        let merged = MergeError::from(join);
        assert!(matches!(merged, MergeError::Join(_)));
        assert!(merged.to_string().contains("blocking task failed"));
        assert!(merged.source().is_some());
    }
}
