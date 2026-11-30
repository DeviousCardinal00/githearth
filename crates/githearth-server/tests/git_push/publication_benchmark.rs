use super::*;
use sqlx::postgres::PgPoolOptions;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::Barrier;
use tracing::{Event, Subscriber, field};
use tracing_subscriber::{Layer, layer::Context, prelude::*};

#[path = "../support/database.rs"]
mod database;

#[derive(Clone, Default)]
struct PoolWait(Arc<Mutex<Vec<f64>>>);

impl<S: Subscriber> Layer<S> for PoolWait {
    fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
        if event.metadata().target() == "sqlx::pool::acquire" {
            event.record(&mut WaitSample(&mut self.0.lock().unwrap()));
        }
    }
}

struct WaitSample<'a>(&'a mut Vec<f64>);

impl field::Visit for WaitSample<'_> {
    fn record_f64(&mut self, field: &field::Field, seconds: f64) {
        if field.name() == "aquired_after_secs" {
            self.0.push(seconds * 1_000.0);
        }
    }

    fn record_debug(&mut self, _: &field::Field, _: &dyn std::fmt::Debug) {}
}

fn percentiles(mut samples: Vec<f64>) -> (f64, f64) {
    assert!(!samples.is_empty(), "benchmark collected no samples");
    samples.sort_by(f64::total_cmp);
    let percentile = |percent: usize| samples[(samples.len() * percent).div_ceil(100) - 1];
    (percentile(50), percentile(99))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "HTTP push benchmark; requires disposable PostgreSQL; see ADR 0017"]
async fn http_push_publication_benchmark() {
    // The full integration suite also runs ignored tests in parallel.
    if std::env::var_os("GITHEARTH_RUN_PUSH_BENCHMARK").is_none() {
        return;
    }
    const WARMUP: usize = 8;
    const SAMPLES: usize = 100;
    const POOL_SIZE: u32 = 2;
    let waits = PoolWait::default();
    tracing_subscriber::registry()
        .with(waits.clone())
        .with(
            tracing_subscriber::fmt::layer()
                .with_test_writer()
                .with_filter(tracing::level_filters::LevelFilter::WARN),
        )
        .init();
    let db = database::DisposableDatabase::fresh("push_benchmark").await;
    let pool = PgPoolOptions::new()
        .max_connections(POOL_SIZE)
        .min_connections(POOL_SIZE)
        .acquire_timeout(Duration::from_secs(3))
        .acquire_time_level("info".parse().unwrap())
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET statement_timeout = '5s'")
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("SET lock_timeout = '3s'")
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("SET idle_in_transaction_session_timeout = '10s'")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect_with(db.options().clone())
        .await
        .unwrap();
    MIGRATOR.run(&pool).await.unwrap();
    eprintln!(
        "Latest embedded migration {}",
        MIGRATOR.iter().next_back().unwrap().version
    );
    let temp = tempfile::tempdir().unwrap();
    let config = Config {
        database_url: db.url.clone(),
        database_max_connections: POOL_SIZE,
        storage_root: temp.path().join("storage"),
        hook_program: PathBuf::from(env!("CARGO_BIN_EXE_githearth-server")),
        git_requests_per_organization: 10_000,
        git_requests_per_account: 10_000,
        ..Config::default()
    };
    let state = AppState::new(pool.clone(), config).await.unwrap();
    let app = router(state.clone());
    let port = find_port_and_serve(&app).await;
    let owner = fixture_account(&pool, "benchmark").await;
    let session = Uuid::new_v4().simple().to_string().repeat(2);
    sqlx::query("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (sha256($1::bytea), $2, now() + interval '1 hour')")
        .bind(&session)
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = request(
        &app,
        "POST",
        "/api/v1/user/tokens",
        Some(&session),
        serde_json::json!({"name":"benchmark", "scopes":["repo:write"]}),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::CREATED, "{body}");
    let auth = format!(
        "http.extraHeader=Authorization: {}",
        basic_auth("benchmark", body["token"].as_str().unwrap())
    );

    let work = temp.path().join("work").to_str().unwrap().to_owned();
    git_ok(git_cmd(&["init", "-b", "main", &work])).await;
    let mut commits = Vec::new();
    for i in 0..=WARMUP + SAMPLES {
        git_ok(git_cmd(&[
            "-C",
            &work,
            "-c",
            "user.name=Benchmark",
            "-c",
            "user.email=bench@example.test",
            "commit",
            "--allow-empty",
            "-m",
            &format!("commit {i}"),
        ]))
        .await;
        commits.push(git_output(git_cmd(&["-C", &work, "rev-parse", "HEAD"])).await);
    }

    for writers in [1, 4] {
        let mut repos = Vec::new();
        for writer in 0..writers {
            let name = format!("push-{writers}-{writer}");
            let (org, slug) = fixture_organization(&pool, owner).await;
            let repo = create_active_repo(&pool, org, &name, owner).await;
            let bare = state
                .storage
                .create(repo, Uuid::new_v4(), ObjectFormat::Sha1)
                .unwrap();
            seed_bare(
                bare.to_str().unwrap(),
                &work,
                &format!("{}:refs/heads/main", commits[0]),
            )
            .await;
            let url = format!("http://127.0.0.1:{port}/{slug}/{name}.git");
            for oid in &commits[1..=WARMUP] {
                git_ok(push(&work, &auth, &url, oid)).await;
            }
            wait_for_journal_applied(&pool, repo, (WARMUP * 2) as i64).await;
            repos.push((repo, url));
        }
        let start = Arc::new(Barrier::new(writers + 1));
        let mut tasks = tokio::task::JoinSet::new();
        for (_, url) in &repos {
            let (work, auth, url) = (work.clone(), auth.clone(), url.clone());
            let commits = commits[WARMUP + 1..].to_vec();
            let start = start.clone();
            tasks.spawn(async move {
                start.wait().await;
                let mut samples = Vec::with_capacity(SAMPLES);
                for oid in commits {
                    let command = push(&work, &auth, &url, &oid);
                    let begin = Instant::now();
                    git_ok(command).await;
                    samples.push(begin.elapsed().as_secs_f64() * 1_000.0);
                }
                samples
            });
        }
        waits.0.lock().unwrap().clear();
        let begin = Instant::now();
        start.wait().await;
        let mut samples = Vec::new();
        while let Some(task) = tasks.join_next().await {
            samples.extend(task.unwrap());
        }
        let elapsed = begin.elapsed().as_secs_f64();
        let pool_samples = std::mem::take(&mut *waits.0.lock().unwrap());
        let (push_p50, push_p99) = percentiles(samples);
        let pool_count = pool_samples.len();
        let (pool_p50, pool_p99) = percentiles(pool_samples);
        eprintln!(
            "{writers} writers, {} pushes: push p50/p99 {push_p50:.2}/{push_p99:.2} ms, {:.2} pushes/s, pool p50/p99 {pool_p50:.3}/{pool_p99:.3} ms ({pool_count} acquisitions)",
            writers * SAMPLES,
            (writers * SAMPLES) as f64 / elapsed
        );
        for (repo, _) in repos {
            wait_for_journal_applied(&pool, repo, ((WARMUP + SAMPLES) * 2) as i64).await;
        }
    }
    pool.close().await;
}

fn push(work: &str, auth: &str, url: &str, oid: &str) -> Command {
    git_cmd(&[
        "-C",
        work,
        "-c",
        auth,
        "push",
        "--quiet",
        url,
        &format!("{oid}:refs/heads/main"),
    ])
}
