#[path = "support/database.rs"]
mod database;

use database::DisposableDatabase;
use githearth_git::journal::{Kind, Record, Update};
use githearth_server::{
    MIGRATOR, jobs, pushes,
    workflows::{self as ci, Claim, Dispatch, Error, Event, ExecutionOutcome, Executor, Step},
};
use sqlx::PgPool;
use std::{future, time::Duration};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const EVENTS_DAG: &str = include_str!("fixtures/workflows/events-and-dag.yaml");
const MANUAL: &str = include_str!("fixtures/workflows/manual.yaml");
const EXTERNAL: &str = include_str!("fixtures/workflows/external-action.yaml");
const SUCCEEDED: ExecutionOutcome = ExecutionOutcome::Succeeded;

#[test]
fn compatibility_matrix() {
    let workflow = ci::parse(EVENTS_DAG, &[]).unwrap();
    for (event, branch, expected) in [
        (Event::Push, "main", true),
        (Event::Push, "other", false),
        (Event::PullRequest, "main", true),
        (Event::PullRequest, "other", false),
        (Event::WorkflowDispatch, "main", true),
        (Event::Schedule, "", true),
    ] {
        assert_eq!(workflow.matches(event, branch), expected);
    }

    assert!(
        ci::parse(MANUAL, &[])
            .unwrap()
            .matches(Event::WorkflowDispatch, "")
    );
    assert!(ci::parse(EXTERNAL, &["https://github.com/tools/verify".into()]).is_ok());
    assert_eq!(
        ci::parse(EXTERNAL, &[]).unwrap_err().reason,
        "external_action_denied"
    );
    for (event, fixture) in [
        (
            "pull_request_target",
            include_str!("fixtures/workflows/pull-request-target.yaml"),
        ),
        (
            "workflow_run",
            include_str!("fixtures/workflows/workflow-run.yaml"),
        ),
    ] {
        let refusal = ci::parse(fixture, &[]).unwrap_err();
        assert_eq!(refusal, Event::parse(event).unwrap_err());
        assert_eq!(refusal.reason, "unsupported_event");
        assert_eq!(refusal.detail, event);
    }

    macro_rules! refused {
        ($file:literal, $reason:literal) => {
            assert_eq!(
                ci::parse(
                    include_str!(concat!("fixtures/workflows/", $file, ".yaml")),
                    &[]
                )
                .unwrap_err()
                .reason,
                $reason,
                $file,
            );
        };
    }
    refused!("version", "unsupported_version");
    refused!("missing-version", "unsupported_version");
    refused!("matrix", "unsupported_syntax");
    refused!("expression", "unsupported_syntax");
    refused!("reusable-workflow", "unsupported_syntax");
    refused!("cron", "unsupported_syntax");
    refused!("floating-action", "action_pin_required");
    refused!("invalid-action-path", "unsupported_action_source");
    refused!("branch-glob", "unsupported_event_filter");
    refused!("cycle", "invalid_workflow");
    refused!("invalid-yaml", "invalid_yaml");
    refused!("unknown-runner", "unsupported_runner");
}

#[test]
fn rejects_alias_expansion_before_workflow_validation() {
    let bomb = format!(
        "a: &a [once]\nb: &b [{}]\nc: &c [{}]\nd: &d [{}]\ne: [{}]\n",
        ["*a"; 100].join(", "),
        ["*b"; 100].join(", "),
        ["*c"; 100].join(", "),
        ["*d"; 100].join(", "),
    );
    let repeated_scalar = format!(
        "{MANUAL}      - run: &command {}\n{}",
        "a".repeat(32 * 1024),
        "      - run: *command\n".repeat(62),
    );
    for yaml in [&bomb, &repeated_scalar] {
        assert!(yaml.len() < ci::MAX_WORKFLOW_BYTES);
        let refusal = ci::parse(yaml, &[]).unwrap_err();
        assert_eq!(refusal.reason, "invalid_yaml");
        assert!(refusal.detail.contains("anchor"), "{refusal}");
    }
    assert!(
        ci::parse(
            &MANUAL.replace("echo fixture", "echo '*literal &text'"),
            &[]
        )
        .is_ok()
    );
}

struct Tenant {
    organization: Uuid,
    owner: Uuid,
    repo: Uuid,
}

impl Tenant {
    async fn new(pool: &PgPool) -> Self {
        let (organization, owner, repo) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        sqlx::query("INSERT INTO accounts (id, username, password_hash) VALUES ($1, $2, 'hash')")
            .bind(owner)
            .bind(format!("owner-{}", owner.simple()))
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO organizations (id, slug, name) VALUES ($1, $2, 'Fixture')")
            .bind(organization)
            .bind(organization.simple().to_string())
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO memberships (organization_id, account_id, role) VALUES ($1, $2, 'owner')",
        )
        .bind(organization)
        .bind(owner)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO repositories (id, organization_id, name, created_by, operation_id, status)
             VALUES ($1, $2, 'fixture', $3, $4, 'active')",
        )
        .bind(repo)
        .bind(organization)
        .bind(owner)
        .bind(Uuid::new_v4())
        .execute(pool)
        .await
        .unwrap();
        Self {
            organization,
            owner,
            repo,
        }
    }

    async fn enroll(&self, pool: &PgPool) -> (Uuid, String) {
        ci::enroll(pool, self.organization, self.owner, Duration::from_secs(60))
            .await
            .unwrap()
    }

    fn dispatch(&self, event: Event) -> Dispatch<'static> {
        Dispatch {
            id: Uuid::new_v4(),
            repository_id: self.repo,
            triggered_by: self.owner,
            event,
            commit: HEAD,
            branch: "main",
            pull_request_id: None,
            delay: Duration::ZERO,
        }
    }
}

async fn setup() -> (DisposableDatabase, PgPool, Tenant) {
    let db = DisposableDatabase::fresh("githearth_workflow").await;
    let pool = PgPool::connect_with(db.options().clone()).await.unwrap();
    MIGRATOR.run(&pool).await.unwrap();
    let tenant = Tenant::new(&pool).await;
    (db, pool, tenant)
}

async fn status(pool: &PgPool, run: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM ci_runs WHERE id = $1")
        .bind(run)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn job_state(pool: &PgPool, job: Uuid) -> (String, Option<String>, i32) {
    sqlx::query_as("SELECT state, last_error, attempt FROM jobs WHERE id = $1")
        .bind(job)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn reason(error: Error) -> &'static str {
    match error {
        Error::Refused(refusal) => refusal.reason,
        Error::Database(error) => panic!("{error}"),
    }
}

#[tokio::test]
#[ignore = "requires GITHEARTH_TEST_DATABASE_URL"]
async fn restored_runner_cannot_claim_renew_or_finish_before_recovery() {
    let (_db, pool, tenant) = setup().await;
    let (runner, credential) = tenant.enroll(&pool).await;
    let workflow = ci::parse(MANUAL, &[]).unwrap();
    let active = tenant.dispatch(Event::WorkflowDispatch);
    assert!(ci::dispatch(&pool, active, &workflow).await.unwrap());
    let claim = ci::claim(&pool, &credential).await.unwrap().unwrap();
    assert!(ci::renew(&pool, &credential, &claim).await.unwrap());
    let queued = tenant.dispatch(Event::WorkflowDispatch);
    assert!(ci::dispatch(&pool, queued, &workflow).await.unwrap());
    sqlx::query("INSERT INTO restore_access_pending VALUES (true)")
        .execute(&pool)
        .await
        .unwrap();

    assert!(ci::claim(&pool, &credential).await.unwrap().is_none());
    assert!(!ci::renew(&pool, &credential, &claim).await.unwrap());
    assert!(
        !ci::finish(&pool, &credential, &claim, SUCCEEDED)
            .await
            .unwrap()
    );
    assert_eq!(job_state(&pool, claim.job_id).await.0, "running");

    githearth_server::backup::recover_restored_access(&pool)
        .await
        .unwrap();
    let revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM ci_runners WHERE id = $1")
            .bind(runner)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(revoked);
    assert!(ci::claim(&pool, &credential).await.unwrap().is_none());
    assert!(!ci::renew(&pool, &credential, &claim).await.unwrap());
    assert!(
        !ci::finish(&pool, &credential, &claim, SUCCEEDED)
            .await
            .unwrap()
    );
}

#[tokio::test]
#[ignore = "requires GITHEARTH_TEST_DATABASE_URL"]
async fn dispatch_schedule_and_reusable_action_run_through_executor_seam() {
    let (_db, pool, tenant) = setup().await;
    let (_runner, credential) = tenant.enroll(&pool).await;
    let workflow = ci::parse(EVENTS_DAG, &[]).unwrap();

    let mut filtered = tenant.dispatch(Event::Push);
    filtered.branch = "release";
    assert!(!ci::dispatch(&pool, filtered, &workflow).await.unwrap());

    let mut scheduled = tenant.dispatch(Event::Schedule);
    scheduled.delay = Duration::from_secs(3600);
    let run = scheduled.id;
    assert!(ci::dispatch(&pool, scheduled, &workflow).await.unwrap());
    let mut duplicate = tenant.dispatch(Event::Schedule);
    duplicate.id = run;
    assert!(!ci::dispatch(&pool, duplicate, &workflow).await.unwrap());
    assert!(ci::claim(&pool, &credential).await.unwrap().is_none());
    sqlx::query("UPDATE jobs SET not_before = clock_timestamp() WHERE payload->>'run_id' = $1")
        .bind(run.to_string())
        .execute(&pool)
        .await
        .unwrap();

    struct FixtureExecutor;
    impl Executor for FixtureExecutor {
        fn execute<'a>(
            &'a self,
            c: &'a Claim,
            _: CancellationToken,
        ) -> jobs::BoxFuture<'a, ExecutionOutcome> {
            Box::pin(async move {
                assert!(!c.untrusted);
                assert_eq!(c.commit_oid, HEAD);
                match (c.name.as_str(), c.plan.steps.as_slice()) {
                    ("build", [Step::Run(script)]) => assert_eq!(script, "echo fixture"),
                    ("verify", [Step::Uses(action)]) => {
                        assert_eq!(action.repository, "tools/verify");
                        assert_eq!(action.path, "check");
                        assert_eq!(action.commit, HEAD);
                        assert!(!action.external);
                    }
                    _ => panic!("unexpected fixture plan"),
                }
                SUCCEEDED
            })
        }
    }
    assert!(
        ci::work_once(&pool, &credential, &FixtureExecutor)
            .await
            .unwrap()
    );
    assert_eq!(status(&pool, run).await, "running");
    assert!(
        ci::work_once(&pool, &credential, &FixtureExecutor)
            .await
            .unwrap()
    );
    assert_eq!(status(&pool, run).await, "succeeded");
    assert!(
        !ci::work_once(&pool, &credential, &FixtureExecutor)
            .await
            .unwrap()
    );

    let manual = tenant.dispatch(Event::WorkflowDispatch);
    let run = manual.id;
    assert!(
        ci::dispatch(&pool, manual, &ci::parse(MANUAL, &[]).unwrap())
            .await
            .unwrap()
    );
    assert!(
        ci::work_once(&pool, &credential, &ci::UnavailableExecutor)
            .await
            .unwrap()
    );
    let failure: String =
        sqlx::query_scalar("SELECT j.last_error FROM jobs j JOIN ci_workflow_jobs w ON w.job_id = j.id WHERE w.run_id = $1")
            .bind(run).fetch_one(&pool).await.unwrap();
    assert_eq!(failure, "isolation_unavailable");
    assert_eq!(status(&pool, run).await, "failed");
}

#[tokio::test]
#[ignore = "requires GITHEARTH_TEST_DATABASE_URL"]
async fn runner_revocation_expiry_and_attempt_fencing() {
    let (_db, pool, tenant) = setup().await;
    let outsider = Tenant::new(&pool).await;
    let (_, cross_tenant) = outsider.enroll(&pool).await;
    assert_eq!(
        reason(
            ci::enroll(
                &pool,
                tenant.organization,
                outsider.owner,
                Duration::from_secs(60)
            )
            .await
            .unwrap_err()
        ),
        "enrollment_denied",
    );

    let scheduled = tenant.dispatch(Event::WorkflowDispatch);
    let run = scheduled.id;
    assert!(
        ci::dispatch(&pool, scheduled, &ci::parse(MANUAL, &[]).unwrap())
            .await
            .unwrap()
    );
    assert!(ci::claim(&pool, &cross_tenant).await.unwrap().is_none());

    let (revoked, revoking) = tenant.enroll(&pool).await;
    let (expiring, expired) = tenant.enroll(&pool).await;
    let first = ci::claim(&pool, &revoking).await.unwrap().unwrap();
    assert!(
        !ci::finish(&pool, &cross_tenant, &first, SUCCEEDED)
            .await
            .unwrap()
    );
    assert!(ci::renew(&pool, &revoking, &first).await.unwrap());
    assert!(
        ci::revoke(&pool, tenant.organization, tenant.owner, revoked)
            .await
            .unwrap()
    );
    assert!(
        !ci::finish(&pool, &revoking, &first, SUCCEEDED)
            .await
            .unwrap()
    );
    assert!(!ci::renew(&pool, &revoking, &first).await.unwrap());
    expire_lease(&pool, first.job_id).await;
    ci::sweep(&pool).await.unwrap();
    assert!(ci::claim(&pool, &revoking).await.unwrap().is_none());

    let second = ci::claim(&pool, &expired).await.unwrap().unwrap();
    assert_eq!(first.job_id, second.job_id);
    assert_eq!(second.attempt, 2);
    sqlx::query("UPDATE ci_runners SET expires_at = clock_timestamp() WHERE id = $1")
        .bind(expiring)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!ci::renew(&pool, &expired, &second).await.unwrap());
    assert!(
        !ci::finish(&pool, &expired, &second, SUCCEEDED)
            .await
            .unwrap()
    );
    assert_eq!(job_state(&pool, first.job_id).await.0, "running");
    expire_lease(&pool, second.job_id).await;
    ci::sweep(&pool).await.unwrap();
    assert!(ci::claim(&pool, &expired).await.unwrap().is_none());

    let (_, fresh) = tenant.enroll(&pool).await;
    let (one, two) = tokio::join!(ci::claim(&pool, &fresh), ci::claim(&pool, &fresh));
    let mut claims = [one.unwrap(), two.unwrap()].into_iter().flatten();
    let winner = claims.next().unwrap();
    assert!(claims.next().is_none());
    assert_eq!(winner.attempt, 3);
    assert!(!ci::finish(&pool, &fresh, &second, SUCCEEDED).await.unwrap());
    let (one, two) = tokio::join!(
        ci::finish(&pool, &fresh, &winner, SUCCEEDED),
        ci::finish(&pool, &fresh, &winner, ExecutionOutcome::Failed)
    );
    assert_ne!(one.unwrap(), two.unwrap());
    assert_ne!(status(&pool, run).await, "running");
    assert_eq!(job_state(&pool, winner.job_id).await.2, 3);
}

async fn expire_lease(pool: &PgPool, job: Uuid) {
    sqlx::query("UPDATE jobs SET lease_expires_at = clock_timestamp() WHERE id = $1")
        .bind(job)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires GITHEARTH_TEST_DATABASE_URL"]
async fn deadline_and_retry_keep_successful_jobs_and_fence_stale_leases() {
    let (_db, pool, tenant) = setup().await;
    let (_, credential) = tenant.enroll(&pool).await;
    let input = tenant.dispatch(Event::Push);
    let run = input.id;
    assert!(
        ci::dispatch(&pool, input, &ci::parse(EVENTS_DAG, &[]).unwrap())
            .await
            .unwrap()
    );

    let build = ci::claim(&pool, &credential).await.unwrap().unwrap();
    assert_eq!(build.name, "build");
    assert!(ci::claim(&pool, &credential).await.unwrap().is_none());
    assert!(
        ci::finish(&pool, &credential, &build, SUCCEEDED)
            .await
            .unwrap()
    );

    let stale = ci::claim(&pool, &credential).await.unwrap().unwrap();
    assert_eq!(stale.name, "verify");
    expire_lease(&pool, stale.job_id).await;
    assert!(
        !ci::finish(&pool, &credential, &stale, SUCCEEDED)
            .await
            .unwrap()
    );
    ci::sweep(&pool).await.unwrap();
    let before_deadline = ci::claim(&pool, &credential).await.unwrap().unwrap();
    assert_eq!(before_deadline.job_id, stale.job_id);
    assert!(
        !ci::finish(&pool, &credential, &stale, SUCCEEDED)
            .await
            .unwrap()
    );

    sqlx::query("UPDATE ci_workflow_jobs SET deadline_at = clock_timestamp() WHERE job_id = $1")
        .bind(stale.job_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !ci::finish(&pool, &credential, &before_deadline, SUCCEEDED)
            .await
            .unwrap()
    );
    ci::sweep(&pool).await.unwrap();
    assert_eq!(
        job_state(&pool, stale.job_id).await,
        ("dead".into(), Some("deadline_exceeded".into()), 2)
    );
    assert_eq!(status(&pool, run).await, "failed");
    assert!(
        !ci::retry_failed(&pool, tenant.organization, run, "build")
            .await
            .unwrap()
    );
    assert!(
        ci::retry_failed(&pool, tenant.organization, run, "verify")
            .await
            .unwrap()
    );
    let retry = ci::claim(&pool, &credential).await.unwrap().unwrap();
    assert_eq!(retry.job_id, stale.job_id);
    assert_eq!(retry.attempt, 3);
    assert!(
        ci::finish(&pool, &credential, &retry, SUCCEEDED)
            .await
            .unwrap()
    );
    assert_eq!(
        job_state(&pool, build.job_id).await,
        ("done".into(), None, 1)
    );
    assert_eq!(status(&pool, run).await, "succeeded");
}

#[tokio::test]
#[ignore = "requires GITHEARTH_TEST_DATABASE_URL"]
async fn cancellation_signals_backend_and_fences_active_and_queued_jobs() {
    let (_db, pool, tenant) = setup().await;
    let (_, credential) = tenant.enroll(&pool).await;
    let event = tenant.dispatch(Event::Push);
    let run = event.id;
    assert!(
        ci::dispatch(&pool, event, &ci::parse(EVENTS_DAG, &[]).unwrap())
            .await
            .unwrap()
    );

    struct BlockingExecutor(tokio::sync::mpsc::UnboundedSender<CancellationToken>);
    impl Executor for BlockingExecutor {
        fn execute<'a>(
            &'a self,
            _: &'a Claim,
            stop: CancellationToken,
        ) -> jobs::BoxFuture<'a, ExecutionOutcome> {
            self.0.send(stop).unwrap();
            Box::pin(future::pending())
        }
    }
    let (started, mut wait) = tokio::sync::mpsc::unbounded_channel();
    let executor = BlockingExecutor(started);
    let worker = ci::work_once(&pool, &credential, &executor);
    let cancel = async {
        let stop = wait.recv().await.unwrap();
        assert!(ci::cancel(&pool, tenant.organization, run).await.unwrap());
        stop.cancelled().await;
    };
    let (worked, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(worker, cancel)
    })
    .await
    .unwrap();
    assert!(worked.unwrap());
    assert_eq!(status(&pool, run).await, "cancelled");
    let counts: (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE state = 'dead' AND last_error = 'cancelled')
         FROM jobs j JOIN ci_workflow_jobs w ON w.job_id = j.id WHERE w.run_id = $1",
    )
    .bind(run)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(counts, (2, 2));
    assert!(ci::claim(&pool, &credential).await.unwrap().is_none());
    assert!(
        !ci::retry_failed(&pool, tenant.organization, run, "build")
            .await
            .unwrap()
    );
}

#[tokio::test]
#[ignore = "requires GITHEARTH_TEST_DATABASE_URL"]
async fn fork_approval_is_owned_and_revoked_by_real_push_including_aba() {
    let (_db, pool, target) = setup().await;
    let fork = Tenant::new(&pool).await;
    let (_, credential) = target.enroll(&pool).await;
    let pull_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO pull_requests (id, repository_id, number, title, author_id,
             source_repository_id, source_branch, target_branch)
         VALUES ($1, $2, 1, 'Fixture pull', $3, $4, 'feature', 'main')",
    )
    .bind(pull_id)
    .bind(target.repo)
    .bind(fork.owner)
    .bind(fork.repo)
    .execute(&pool)
    .await
    .unwrap();

    let input = |commit| Dispatch {
        commit,
        pull_request_id: Some(pull_id),
        branch: "ignored-for-pull-requests",
        ..target.dispatch(Event::PullRequest)
    };
    let workflow = ci::parse(EVENTS_DAG, &[]).unwrap();
    assert_eq!(
        reason(
            ci::dispatch(&pool, input(HEAD), &workflow)
                .await
                .unwrap_err()
        ),
        "fork_approval_required"
    );
    assert_eq!(
        reason(
            ci::approve_fork(&pool, target.repo, pull_id, fork.owner, HEAD)
                .await
                .unwrap_err()
        ),
        "approval_denied",
    );
    ci::approve_fork(&pool, target.repo, pull_id, target.owner, HEAD)
        .await
        .unwrap();
    assert_eq!(
        reason(
            ci::dispatch(&pool, input(OTHER), &workflow)
                .await
                .unwrap_err()
        ),
        "fork_approval_required"
    );

    let approved = input(HEAD);
    let run = approved.id;
    assert!(ci::dispatch(&pool, approved, &workflow).await.unwrap());
    let claim = ci::claim(&pool, &credential).await.unwrap().unwrap();
    assert!(claim.untrusted);
    assert_eq!(claim.organization_id, target.organization);
    assert_eq!(claim.repository_id, target.repo);
    assert_eq!(claim.source_repository_id, fork.repo);
    assert!(
        ci::finish(&pool, &credential, &claim, ExecutionOutcome::Failed)
            .await
            .unwrap()
    );
    // Even with a matching PR, head and generation, neither entry point
    // accepts an approval with a different target repository or organization.
    for (repository, organization) in [
        (fork.repo, target.organization),
        (target.repo, fork.organization),
    ] {
        sqlx::query(
            "UPDATE ci_fork_approvals SET target_repository_id = $2, target_organization_id = $3
             WHERE pull_request_id = $1",
        )
        .bind(pull_id)
        .bind(repository)
        .bind(organization)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            reason(
                ci::dispatch(&pool, input(HEAD), &workflow)
                    .await
                    .unwrap_err()
            ),
            "fork_approval_required"
        );
        assert!(
            !ci::retry_failed(&pool, target.organization, run, &claim.name)
                .await
                .unwrap()
        );
    }
    ci::approve_fork(&pool, target.repo, pull_id, target.owner, HEAD)
        .await
        .unwrap();
    assert!(
        ci::retry_failed(&pool, target.organization, run, &claim.name)
            .await
            .unwrap()
    );
    let claim = ci::claim(&pool, &credential).await.unwrap().unwrap();

    for (sequence, old, new) in [(1, HEAD, OTHER), (2, OTHER, HEAD)] {
        let record = Record {
            sequence,
            operation: Uuid::new_v4(),
            kind: Kind::Prepared,
            prepared_sequence: None,
            actor: Some(fork.owner),
            principal: None,
            origin: None,
            updates: vec![Update {
                old: old.into(),
                new: new.into(),
                reference: "refs/heads/feature".into(),
            }],
        };
        let mut conn = pool.acquire().await.unwrap();
        assert!(
            pushes::apply_committed(&mut conn, fork.repo, &record)
                .await
                .unwrap()
                .0
        );
        assert!(
            !pushes::apply_committed(&mut conn, fork.repo, &record)
                .await
                .unwrap()
                .0
        );
        assert_eq!(
            reason(
                ci::dispatch(&pool, input(new), &workflow)
                    .await
                    .unwrap_err()
            ),
            "fork_approval_required"
        );
    }
    assert_eq!(status(&pool, run).await, "cancelled");
    assert!(
        !ci::finish(&pool, &credential, &claim, SUCCEEDED)
            .await
            .unwrap()
    );
    ci::approve_fork(&pool, target.repo, pull_id, target.owner, HEAD)
        .await
        .unwrap();
    assert!(ci::dispatch(&pool, input(HEAD), &workflow).await.unwrap());
}

#[tokio::test]
#[ignore = "requires GITHEARTH_TEST_DATABASE_URL"]
async fn runner_skips_locked_runs_without_consuming_an_attempt() {
    let (_db, pool, tenant) = setup().await;
    let (_, credential) = tenant.enroll(&pool).await;
    let (_, other_credential) = Tenant::new(&pool).await.enroll(&pool).await;
    let workflow = ci::parse(MANUAL, &[]).unwrap();
    let first = tenant.dispatch(Event::WorkflowDispatch);
    let second = tenant.dispatch(Event::WorkflowDispatch);
    let (first_id, second_id) = (first.id, second.id);
    for run in [first, second] {
        assert!(ci::dispatch(&pool, run, &workflow).await.unwrap());
    }
    sqlx::query(
        "UPDATE jobs j SET not_before = clock_timestamp() - interval '1 minute'
         FROM ci_workflow_jobs w WHERE w.job_id = j.id AND w.run_id = $1",
    )
    .bind(first_id)
    .execute(&pool)
    .await
    .unwrap();

    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM ci_runs WHERE id = $1 FOR NO KEY UPDATE")
        .bind(first_id)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let claim = tokio::time::timeout(Duration::from_secs(5), ci::claim(&pool, &credential))
        .await
        .expect("runner should skip the locked run")
        .unwrap()
        .unwrap();
    assert_eq!(claim.run_id, second_id);
    assert_eq!(claim.attempt, 1);
    assert!(!ci::renew(&pool, &other_credential, &claim).await.unwrap());
    assert_eq!(
        job_state(&pool, claim.job_id).await,
        ("running".into(), None, 1)
    );

    blocker.rollback().await.unwrap();
    let claim = ci::claim(&pool, &credential).await.unwrap().unwrap();
    assert_eq!(claim.run_id, first_id);
    assert_eq!(claim.attempt, 1);
}

#[tokio::test]
#[ignore = "requires GITHEARTH_TEST_DATABASE_URL"]
async fn workflow_admission_refuses_unavailable_repository_and_erased_approver() {
    let (_db, pool, tenant) = setup().await;
    let workflow = ci::parse(MANUAL, &[]).unwrap();
    let mut dispatch = tenant.dispatch(Event::WorkflowDispatch);
    let missing = Uuid::new_v4();
    dispatch.repository_id = missing;
    assert_eq!(
        reason(ci::dispatch(&pool, dispatch, &workflow).await.unwrap_err()),
        "repository_unavailable"
    );
    assert_eq!(
        reason(
            ci::approve_fork(&pool, missing, Uuid::new_v4(), tenant.owner, HEAD)
                .await
                .unwrap_err()
        ),
        "repository_unavailable"
    );

    sqlx::query(
        "UPDATE accounts SET username = NULL, password_hash = NULL,
         suspended = true, deleted_at = clock_timestamp() WHERE id = $1",
    )
    .bind(tenant.owner)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        reason(
            ci::approve_fork(&pool, tenant.repo, Uuid::new_v4(), tenant.owner, HEAD)
                .await
                .unwrap_err()
        ),
        "approval_denied"
    );
    let refused_without_writes: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM ci_runs)
             AND NOT EXISTS (SELECT 1 FROM ci_fork_approvals)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(refused_without_writes);
}
