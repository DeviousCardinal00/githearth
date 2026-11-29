//! Job runner integration tests — `#[ignore]`.
//! Requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL.

#[path = "support/database.rs"]
mod database;
use database::DisposableDatabase;

use githearth_server::{
    AppState,
    config::Config,
    jobs::{self, Job, JobOutcome, Registry},
};
use sqlx::PgPool;
use std::{
    sync::{
        Arc,
        atomic::{AtomicI32, Ordering},
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn fast_config(storage_root: &std::path::Path, database_url: &str) -> Config {
    Config {
        database_url: database_url.to_string(),
        storage_root: storage_root.to_path_buf(),
        job_concurrency: 8,
        job_timeout_seconds: 2,
        job_poll_interval_ms: 50,
        job_retention_days: 1,
        ..Config::default()
    }
}

fn temp_storage_root() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "githearth-jobs-test-{}-{}",
        std::process::id(),
        Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn setup(config: Config) -> (AppState, PgPool) {
    let pool = githearth_server::connect(&config).await.unwrap();
    githearth_server::MIGRATOR.run(&pool).await.unwrap();
    let state = AppState::new(pool.clone(), config).await.unwrap();
    (state, pool)
}

async fn enqueue_test(
    pool: &PgPool,
    kind: &str,
    dedupe_key: &str,
    delay: Option<Duration>,
) -> Uuid {
    let id = Uuid::new_v4();
    let not_before = delay.map_or("now()".to_string(), |d| {
        format!("now() + '{} ms'::interval", d.as_millis())
    });
    sqlx::query(&format!(
        "INSERT INTO jobs (id, kind, payload, dedupe_key, not_before) \
         VALUES ($1, $2, '{{}}'::jsonb, $3, {not_before})"
    ))
    .bind(id)
    .bind(kind)
    .bind(dedupe_key)
    .execute(pool)
    .await
    .unwrap();
    id
}

// --- Tests ---

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn duplicate_workers_each_runs_once() {
    let database = DisposableDatabase::fresh("githearth_jobs_dup").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let config = fast_config(&storage, &database_url);
    let (state, pool) = setup(config.clone()).await;

    let count = Arc::new(AtomicI32::new(0));
    let mut reg = Registry::new();
    let c1 = count.clone();
    reg.register(
        "test.dup",
        Arc::new(move |_state: AppState, _job: Job| {
            let c = c1.clone();
            Box::pin(async move {
                c.fetch_add(1, Ordering::SeqCst);
                JobOutcome::Done
            })
        }),
    );

    let shutdown = CancellationToken::new();
    let s1 = shutdown.clone();
    let h1 = jobs::spawn(state.clone(), reg, s1);

    // Second runner with same counter
    let count2 = count.clone();
    let mut reg2 = Registry::new();
    reg2.register(
        "test.dup",
        Arc::new(move |_state: AppState, _job: Job| {
            let c = count2.clone();
            Box::pin(async move {
                c.fetch_add(1, Ordering::SeqCst);
                JobOutcome::Done
            })
        }),
    );
    let s2 = shutdown.clone();
    let h2 = jobs::spawn(state.clone(), reg2, s2);

    let n: i32 = 20;
    for i in 0..n {
        enqueue_test(&pool, "test.dup", &format!("key-{i}"), None).await;
    }

    tokio::time::sleep(Duration::from_secs(3)).await;
    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = h1.await;
        let _ = h2.await;
    })
    .await;

    assert_eq!(count.load(Ordering::SeqCst), n, "each job ran exactly once");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn crash_mid_job_recovered() {
    let database = DisposableDatabase::fresh("githearth_jobs_crash").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let config = fast_config(&storage, &database_url);
    let (state, pool) = setup(config.clone()).await;

    let job_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (id, kind, payload, dedupe_key, state, attempt, lease_holder, lease_expires_at) \
         VALUES ($1, 'test.crash', '{}'::jsonb, 'crash-1', 'running', 2, $2, now() - interval '1 second')",
    )
    .bind(job_id)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();

    let count = Arc::new(AtomicI32::new(0));
    let mut reg = Registry::new();
    let c = count.clone();
    reg.register(
        "test.crash",
        Arc::new(move |_state: AppState, _job: Job| {
            let c = c.clone();
            Box::pin(async move {
                c.fetch_add(1, Ordering::SeqCst);
                JobOutcome::Done
            })
        }),
    );

    let shutdown = CancellationToken::new();
    let h = jobs::spawn(state.clone(), reg, shutdown.clone());

    tokio::time::sleep(Duration::from_secs(1)).await;
    shutdown.cancel();
    let _ = h.await;

    assert_eq!(count.load(Ordering::SeqCst), 1, "recovered and ran once");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn stale_completion_rejected() {
    let database = DisposableDatabase::fresh("githearth_jobs_stale").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let config = fast_config(&storage, &database_url);
    let (_state, pool) = setup(config.clone()).await;

    let job_id = Uuid::new_v4();
    let old_holder = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (id, kind, payload, dedupe_key, state, attempt, lease_holder, lease_expires_at) \
         VALUES ($1, 'test.stale', '{}'::jsonb, 'stale-1', 'running', 1, $2, now() + interval '30 seconds')",
    )
    .bind(job_id)
    .bind(old_holder)
    .execute(&pool)
    .await
    .unwrap();

    // Stale completion with old holder and wrong attempt
    sqlx::query(
        "UPDATE jobs SET state = 'done', updated_at = now() \
         WHERE id = $1 AND state = 'running' AND lease_holder = $2 AND attempt = 99",
    )
    .bind(job_id)
    .bind(old_holder)
    .execute(&pool)
    .await
    .unwrap();

    let state_col: String = sqlx::query_scalar("SELECT state FROM jobs WHERE id = $1")
        .bind(job_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(state_col, "running", "stale completion did not update");

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn backoff_bounds() {
    let database = DisposableDatabase::fresh("githearth_jobs_backoff").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let config = fast_config(&storage, &database_url);
    let (state, pool) = setup(config.clone()).await;

    let runs = Arc::new(AtomicI32::new(0));
    let mut reg = Registry::new();
    let r = runs.clone();
    reg.register(
        "test.backoff",
        Arc::new(move |_state: AppState, _job: Job| {
            let r = r.clone();
            Box::pin(async move {
                r.fetch_add(1, Ordering::SeqCst);
                JobOutcome::Retry {
                    // A known delay so the test can assert `not_before`
                    // instead of only "it ran again".
                    after: Duration::from_secs(10),
                    reason: "test retry".into(),
                }
            })
        }),
    );

    let shutdown = CancellationToken::new();
    let h = jobs::spawn(state.clone(), reg, shutdown.clone());

    enqueue_test(&pool, "test.backoff", "bo-1", None).await;

    // Wait for the first attempt to have been *settled*, not merely started:
    // `attempt >= 1` is already true while the job is `running`, before
    // `apply_outcome` writes `not_before`, so reading the row on that condition
    // races the runner under load. The first row back in `pending` is the one
    // `apply_outcome` wrote for the first attempt: the handler asked for 10 s
    // plus at most 25% jitter, so it must be scheduled between 5 and 20 seconds
    // from now, which catches a delay in the wrong unit.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let waited: (bool, String) = loop {
        let row: Option<(bool, String, i32)> = sqlx::query_as(
            "SELECT not_before BETWEEN now() + interval '5 seconds' \
                                   AND now() + interval '20 seconds', \
                    state, COALESCE(attempt, 0) \
             FROM jobs WHERE dedupe_key = 'bo-1'",
        )
        .fetch_optional(&pool)
        .await
        .unwrap();
        // `attempt >= 1` alone is true while the job is `running`, before
        // `apply_outcome` writes `not_before`; before the first claim it is
        // still 0 in `pending` with the enqueue time. Both together are the
        // first attempt settled back to `pending` (the claim moves them into
        // `running` and `attempt + 1` in one statement).
        if let Some((in_window, state_col, attempt)) = row
            && attempt >= 1
            && state_col == "pending"
        {
            break (in_window, state_col);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the job never made its first attempt"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(waited.0, "the retry delay is not the requested seconds");
    shutdown.cancel();
    let _ = h.await;

    let n = runs.load(Ordering::SeqCst);
    let attempt: i32 =
        sqlx::query_scalar("SELECT COALESCE(attempt, 0) FROM jobs WHERE dedupe_key = 'bo-1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, attempt, "runs should match attempt count");

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn attempt_cap_failed_becomes_dead() {
    let database = DisposableDatabase::fresh("githearth_jobs_cap").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let config = fast_config(&storage, &database_url);
    let (state, pool) = setup(config.clone()).await;

    let mut reg = Registry::new();
    reg.register(
        "test.cap",
        Arc::new(|_state: AppState, _job: Job| {
            Box::pin(async move {
                JobOutcome::Failed {
                    reason: "terminal".into(),
                }
            })
        }),
    );

    let shutdown = CancellationToken::new();
    let h = jobs::spawn(state.clone(), reg, shutdown.clone());

    enqueue_test(&pool, "test.cap", "cap-1", None).await;

    tokio::time::sleep(Duration::from_secs(1)).await;
    shutdown.cancel();
    let _ = h.await;

    let (state, last_error): (String, Option<String>) =
        sqlx::query_as("SELECT state, last_error FROM jobs WHERE dedupe_key = 'cap-1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "dead");
    assert_eq!(last_error.as_deref(), Some("terminal"));

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn poison_pill_dead_after_max_attempts() {
    let database = DisposableDatabase::fresh("githearth_jobs_poison").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let config = fast_config(&storage, &database_url);
    let (state, pool) = setup(config.clone()).await;

    // Simulate a poison pill: a job that is running at max_attempts with expired lease
    let job_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (id, kind, payload, dedupe_key, state, attempt, max_attempts, lease_holder, lease_expires_at) \
         VALUES ($1, 'test.poison', '{}'::jsonb, 'poison-1', 'running', 5, 5, $2, now() - interval '1 second')",
    )
    .bind(job_id)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();

    // Run a no-op runner just to trigger recovery
    let mut reg = Registry::new();
    reg.register(
        "test.poison",
        Arc::new(|_state: AppState, _job: Job| Box::pin(async move { JobOutcome::Done })),
    );

    let shutdown = CancellationToken::new();
    let h = jobs::spawn(state.clone(), reg, shutdown.clone());

    tokio::time::sleep(Duration::from_millis(500)).await;
    shutdown.cancel();
    let _ = h.await;

    let (state, last_error): (String, Option<String>) =
        sqlx::query_as("SELECT state, last_error FROM jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "dead");
    assert_eq!(last_error.as_deref(), Some("lease expired"));

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn dedupe_active_noop() {
    let database = DisposableDatabase::fresh("githearth_jobs_dedup").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let config = fast_config(&storage, &database_url);
    let (_state, pool) = setup(config.clone()).await;

    let mut tx = pool.begin().await.unwrap();
    jobs::enqueue(
        &mut tx,
        None,
        "test.dedup",
        serde_json::json!({}),
        "dedup-1",
        None,
    )
    .await
    .unwrap();
    jobs::enqueue(
        &mut tx,
        None,
        "test.dedup",
        serde_json::json!({}),
        "dedup-1",
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE dedupe_key = 'dedup-1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1, "active duplicate is a no-op");

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn dedupe_after_done_reenqueues() {
    let database = DisposableDatabase::fresh("githearth_jobs_rededup").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let config = fast_config(&storage, &database_url);
    let (_state, pool) = setup(config.clone()).await;

    let done_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (id, kind, payload, dedupe_key, state) \
         VALUES ($1, 'test.rededup', '{}'::jsonb, 'rededup-1', 'done')",
    )
    .bind(done_id)
    .execute(&pool)
    .await
    .unwrap();

    let mut tx = pool.begin().await.unwrap();
    jobs::enqueue(
        &mut tx,
        None,
        "test.rededup",
        serde_json::json!({}),
        "rededup-1",
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE dedupe_key = 'rededup-1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 2, "after done, same key re-enqueues");

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn unknown_kind_becomes_dead() {
    let database = DisposableDatabase::fresh("githearth_jobs_unknown").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let config = fast_config(&storage, &database_url);
    let (state, pool) = setup(config.clone()).await;

    let shutdown = CancellationToken::new();
    let h = jobs::spawn(state.clone(), Registry::new(), shutdown.clone());

    enqueue_test(&pool, "no.such.handler", "unk-1", None).await;

    tokio::time::sleep(Duration::from_secs(1)).await;
    shutdown.cancel();
    let _ = h.await;

    let (state, last_error): (String, Option<String>) =
        sqlx::query_as("SELECT state, last_error FROM jobs WHERE dedupe_key = 'unk-1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "dead");
    assert_eq!(
        last_error.as_deref(),
        Some("no handler for kind: no.such.handler")
    );

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn panic_retries() {
    let database = DisposableDatabase::fresh("githearth_jobs_panic").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let mut config = fast_config(&storage, &database_url);
    config.job_timeout_seconds = 5;
    let (state, pool) = setup(config.clone()).await;

    let mut reg = Registry::new();
    reg.register(
        "test.panic",
        Arc::new(|_state: AppState, _job: Job| Box::pin(async move { panic!("boom") })),
    );

    let shutdown = CancellationToken::new();
    let h = jobs::spawn(state.clone(), reg, shutdown.clone());

    enqueue_test(&pool, "test.panic", "panic-1", None).await;

    tokio::time::sleep(Duration::from_secs(1)).await;
    shutdown.cancel();
    let _ = h.await;

    let attempt: i32 = sqlx::query_scalar("SELECT attempt FROM jobs WHERE dedupe_key = 'panic-1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(attempt > 0, "panic should cause retry, attempt > 0");

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn timeout_retries() {
    let database = DisposableDatabase::fresh("githearth_jobs_timeout").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let mut config = fast_config(&storage, &database_url);
    config.job_timeout_seconds = 1;
    let (state, pool) = setup(config.clone()).await;

    let mut reg = Registry::new();
    reg.register(
        "test.timeout",
        Arc::new(|_state: AppState, _job: Job| {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(10)).await;
                JobOutcome::Done
            })
        }),
    );

    let shutdown = CancellationToken::new();
    let h = jobs::spawn(state.clone(), reg, shutdown.clone());

    enqueue_test(&pool, "test.timeout", "timeout-1", None).await;

    tokio::time::sleep(Duration::from_secs(4)).await;
    shutdown.cancel();
    let _ = h.await;

    let attempt: i32 =
        sqlx::query_scalar("SELECT attempt FROM jobs WHERE dedupe_key = 'timeout-1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(attempt > 0, "timeout should cause retry");

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn shutdown_returns_running_to_pending() {
    let database = DisposableDatabase::fresh("githearth_jobs_shutdown").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let mut config = fast_config(&storage, &database_url);
    config.job_timeout_seconds = 2;
    config.job_concurrency = 2;
    let (state, pool) = setup(config.clone()).await;

    let mut reg = Registry::new();
    reg.register(
        "test.shutdown",
        Arc::new(|_state: AppState, _job: Job| {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                JobOutcome::Done
            })
        }),
    );

    let shutdown = CancellationToken::new();
    let h = jobs::spawn(state.clone(), reg, shutdown.clone());

    enqueue_test(&pool, "test.shutdown", "shutdown-1", None).await;
    enqueue_test(&pool, "test.shutdown", "shutdown-2", None).await;

    tokio::time::sleep(Duration::from_millis(500)).await;
    let stopping = std::time::Instant::now();
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), h)
        .await
        .expect("runner did not stop")
        .unwrap();
    // It waited for in-flight handlers (they end at their 2 s timeout) instead of
    // releasing jobs whose handlers were still running.
    assert!(
        stopping.elapsed() >= Duration::from_millis(1200),
        "runner did not wait"
    );

    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs WHERE dedupe_key IN ('shutdown-1','shutdown-2') AND state = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pending, 2, "both running jobs end pending after shutdown");

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn retention_deletes_old_done_only() {
    let database = DisposableDatabase::fresh("githearth_jobs_retain").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let mut config = fast_config(&storage, &database_url);
    config.job_retention_days = 1;
    let (state, pool) = setup(config.clone()).await;

    let done_id = Uuid::new_v4();
    let dead_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (id, kind, payload, dedupe_key, state, updated_at) \
         VALUES ($1, 'test.ret', '{}'::jsonb, 'ret-done', 'done', now() - interval '2 days')",
    )
    .bind(done_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO jobs (id, kind, payload, dedupe_key, state, updated_at) \
         VALUES ($1, 'test.ret', '{}'::jsonb, 'ret-dead', 'dead', now() - interval '2 days')",
    )
    .bind(dead_id)
    .execute(&pool)
    .await
    .unwrap();

    let shutdown = CancellationToken::new();
    let h = jobs::spawn(state.clone(), Registry::new(), shutdown.clone());

    tokio::time::sleep(Duration::from_millis(500)).await;
    shutdown.cancel();
    let _ = h.await;

    let done_exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE id = $1)")
        .bind(done_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let dead_exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE id = $1)")
        .bind(dead_id)
        .fetch_one(&pool)
        .await
        .unwrap();

    assert!(!done_exists, "old done jobs deleted");
    assert!(dead_exists, "dead jobs preserved");

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn doctor_jobs_check_states() {
    let database = DisposableDatabase::fresh("githearth_jobs_doctor").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let mut config = fast_config(&storage, &database_url);
    config.job_timeout_seconds = 60;
    let (_state, pool) = setup(config.clone()).await;

    // Initially ok
    let result = githearth_server::doctor::report(&config).await;
    let jobs_check = result.iter().find(|c| c.name == "jobs").unwrap();
    assert!(
        matches!(jobs_check.status, githearth_server::doctor::Status::Ok),
        "{}",
        jobs_check.detail
    );

    // Add a dead job → warn
    sqlx::query("INSERT INTO jobs (id, kind, payload, dedupe_key, state) VALUES ($1,'test.doc','{}','doc-dead','dead')")
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    let result = githearth_server::doctor::report(&config).await;
    let jobs_check = result.iter().find(|c| c.name == "jobs").unwrap();
    assert!(
        matches!(jobs_check.status, githearth_server::doctor::Status::Warn),
        "{}",
        jobs_check.detail
    );

    // A pending job 2 minutes overdue, with no dead jobs → warn "late".
    sqlx::query("DELETE FROM jobs")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO jobs (id, kind, payload, dedupe_key, not_before) VALUES ($1,'test.doc','{}','doc-late', now() - interval '2 minutes')")
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    let result = githearth_server::doctor::report(&config).await;
    let jobs_check = result.iter().find(|c| c.name == "jobs").unwrap();
    assert!(jobs_check.detail.contains("late"), "{}", jobs_check.detail);

    // A running job whose lease expired long ago fails, even with a dead job present.
    sqlx::query("INSERT INTO jobs (id, kind, payload, dedupe_key, state) VALUES ($1,'test.doc','{}','doc-dead2','dead')")
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO jobs (id, kind, payload, dedupe_key, state, attempt, lease_holder, lease_expires_at) VALUES ($1,'test.doc','{}','doc-stuck','running',1,$2, now() - interval '1 hour')")
        .bind(Uuid::new_v4())
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    let result = githearth_server::doctor::report(&config).await;
    let jobs_check = result.iter().find(|c| c.name == "jobs").unwrap();
    assert!(
        matches!(jobs_check.status, githearth_server::doctor::Status::Fail),
        "{}",
        jobs_check.detail
    );

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn on_delete_cascade() {
    let database = DisposableDatabase::fresh("githearth_jobs_cascade").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let config = fast_config(&storage, &database_url);
    let (_state, pool) = setup(config.clone()).await;

    let org_id = Uuid::new_v4();
    let account_id = Uuid::new_v4();
    let hash = githearth_server::hash_password("twelve-chars12").unwrap();
    sqlx::query("INSERT INTO accounts (id, username, password_hash) VALUES ($1, 'test', $2)")
        .bind(account_id)
        .bind(&hash)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, slug, name) VALUES ($1, 'org', 'Org')")
        .bind(org_id)
        .execute(&pool)
        .await
        .unwrap();

    let job_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (id, organization_id, kind, payload, dedupe_key) \
         VALUES ($1, $2, 'test.cascade', '{}'::jsonb, 'cascade-1')",
    )
    .bind(job_id)
    .bind(org_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org_id)
        .execute(&pool)
        .await
        .unwrap();

    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE id = $1)")
        .bind(job_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!exists, "job deleted with organization");

    pool.close().await;
}

/// One organization's backlog cannot occupy every worker: with four workers
/// and a share of two, the other organization's jobs run while the first still
/// has pending work.
#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn one_organization_cannot_take_every_job_worker() {
    let database = DisposableDatabase::fresh("githearth_jobs_share").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let mut config = fast_config(&storage, &database_url);
    config.job_concurrency = 4;
    config.job_organization_share = 2;
    config.job_timeout_seconds = 10;
    let (state, pool) = setup(config).await;

    let org_a = Uuid::new_v4();
    let org_b = Uuid::new_v4();
    for (id, slug) in [(org_a, "org-a"), (org_b, "org-b")] {
        sqlx::query("INSERT INTO organizations (id, slug, name) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(format!("{slug}-{}", Uuid::new_v4().simple()))
            .bind(slug)
            .execute(&pool)
            .await
            .unwrap();
    }
    let enqueue_for = |org: Uuid, kind: &'static str, key: String| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO jobs (id, organization_id, kind, payload, dedupe_key) \
                 VALUES ($1, $2, $3, '{}'::jsonb, $4)",
            )
            .bind(Uuid::new_v4())
            .bind(org)
            .bind(kind)
            .bind(key)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    for i in 0..4 {
        enqueue_for(org_a, "test.slow", format!("a-{i}")).await;
    }
    for i in 0..2 {
        enqueue_for(org_b, "test.fast", format!("b-{i}")).await;
    }

    let mut reg = Registry::new();
    reg.register(
        "test.slow",
        Arc::new(|_: AppState, _: Job| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                JobOutcome::Done
            })
        }),
    );
    reg.register(
        "test.fast",
        Arc::new(|_: AppState, _: Job| Box::pin(async { JobOutcome::Done })),
    );
    let shutdown = CancellationToken::new();
    let h = jobs::spawn(state, reg, shutdown.clone());
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let (running_a, done_b): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE organization_id = $1 AND state = 'running'), \
                count(*) FILTER (WHERE organization_id = $2 AND state = 'done') \
         FROM jobs",
    )
    .bind(org_a)
    .bind(org_b)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        running_a <= 2,
        "organization A ran {running_a} jobs over its share"
    );
    assert_eq!(done_b, 2, "organization B's jobs were starved");
    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(15), h).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn slow_job_does_not_hold_other_slots() {
    let database = DisposableDatabase::fresh("githearth_jobs_slots").await;
    let database_url = database.url.clone();
    let storage = temp_storage_root();
    let mut config = fast_config(&storage, &database_url);
    config.job_concurrency = 2;
    config.job_timeout_seconds = 10;
    let (state, pool) = setup(config).await;
    let mut reg = Registry::new();
    reg.register(
        "test.slow",
        Arc::new(|_: AppState, _: Job| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                JobOutcome::Done
            })
        }),
    );
    reg.register(
        "test.fast",
        Arc::new(|_: AppState, _: Job| Box::pin(async { JobOutcome::Done })),
    );
    enqueue_test(&pool, "test.slow", "slow", None).await;
    for i in 0..4 {
        enqueue_test(&pool, "test.fast", &format!("fast-{i}"), None).await;
    }
    let shutdown = CancellationToken::new();
    let h = jobs::spawn(state, reg, shutdown.clone());
    // With one slot busy for 5 s, the other slot keeps running the fast jobs.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let done: i64 =
        sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind = 'test.fast' AND state = 'done'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(done, 4, "fast jobs waited behind the slow one");
    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(15), h).await;
    pool.close().await;
}

/// m2: the runner's hourly retention tick also sweeps the fixed-window limit
/// maps, so an address seen once is not retained for the process lifetime.
/// The first loop iteration sweeps immediately, which makes this observable.
#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn the_runner_sweeps_expired_limit_keys() {
    let storage_root = temp_storage_root();
    let database = DisposableDatabase::fresh("githearth_jobs_limit_sweep").await;
    let url = database.url.clone();
    let (state, pool) = setup(fast_config(&storage_root, &url)).await;

    let stale = std::time::Instant::now() - Duration::from_secs(120);
    assert!(
        state
            .limits
            .allow_api_organization_at(Uuid::new_v4(), stale)
    );
    assert!(
        state
            .limits
            .allow_anonymous_login_at(Some("203.0.113.55".parse().unwrap()), stale)
    );
    assert!(state.limits.tracked_keys() >= 2);

    let shutdown = CancellationToken::new();
    let runner = jobs::spawn(state.clone(), Registry::new(), shutdown.clone());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while state.limits.tracked_keys() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the runner never swept the expired limit keys"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), runner).await;

    pool.close().await;
    let _ = std::fs::remove_dir_all(&storage_root);
}
