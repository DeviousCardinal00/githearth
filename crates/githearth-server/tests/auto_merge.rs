//! Auto-merge contract tests (PostgreSQL-backed).
//!
//! Auto-merge lets a user with merge permission pre-authorize a merge method on
//! an open pull request. The server raises a merge intent automatically once
//! the pull request becomes mergeable, and cancels the auto-merge when the head
//! changes, the pull request closes, or the enabler loses permission.

#[path = "support/journal.rs"]
mod journal_support;
use journal_support::checkpoint_fixture;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use githearth_git::journal::{Journal, Kind, Record, Update};
use githearth_server::{AppState, MIGRATOR, config::Config, connect, merge_worker, pushes, router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::Command;
use tower::ServiceExt;
use uuid::Uuid;

fn tag(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn git_cmd(args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .args(args);
    cmd
}

async fn git_run(mut cmd: Command) -> std::process::Output {
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        tokio::task::spawn_blocking(move || cmd.output()),
    )
    .await
    .expect("git command timed out")
    .expect("spawn_blocking join error")
    .expect("git command failed to launch")
}

async fn git_ok(cmd: Command) {
    let out = git_run(cmd).await;
    assert!(
        out.status.success(),
        "git failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

async fn git_output(cmd: Command) -> String {
    let out = git_run(cmd).await;
    assert!(
        out.status.success(),
        "git failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

async fn request(
    app: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    header_key: Option<(&str, &str)>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some((k, v)) = header_key {
        builder = builder.header(k, v);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn fixture_account(pool: &PgPool, username: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO accounts (id,username,password_hash) VALUES ($1,$2,'unused') RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(username)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn fixture_session(pool: &PgPool, account: Uuid) -> String {
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    sqlx::query("INSERT INTO sessions (token_hash,account_id,expires_at) VALUES (sha256($1::bytea),$2,clock_timestamp() + interval '1 hour')")
        .bind(&token)
        .bind(account)
        .execute(pool)
        .await
        .unwrap();
    token
}

async fn fixture_organization(pool: &PgPool, owner: Uuid) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let slug = tag("org");
    sqlx::query("INSERT INTO organizations (id,slug,name) VALUES ($1,$2,'Fixture Organization')")
        .bind(id)
        .bind(&slug)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memberships (organization_id,account_id,role) VALUES ($1,$2,'owner')")
        .bind(id)
        .bind(owner)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO grants (id,role,subject_kind,subject_id,scope_kind,scope_id,granted_by) VALUES ($1,'owner','account',$2,'organization',$3,$2)")
        .bind(Uuid::new_v4())
        .bind(owner)
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    (id, slug)
}

async fn add_member(pool: &PgPool, org_id: Uuid, role: &str) -> Uuid {
    let account = fixture_account(pool, &tag("member")).await;
    sqlx::query(
        "INSERT INTO memberships (organization_id,account_id,role) VALUES ($1,$2,'member')",
    )
    .bind(org_id)
    .bind(account)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO grants (id,role,subject_kind,subject_id,scope_kind,scope_id,granted_by) VALUES ($1,$2,'account',$3,'organization',$4,$3)")
        .bind(Uuid::new_v4())
        .bind(role)
        .bind(account)
        .bind(org_id)
        .execute(pool)
        .await
        .unwrap();
    account
}

fn state_repo_path(storage_root: &Path, repo_id: Uuid) -> PathBuf {
    let id_simple = repo_id.simple().to_string();
    storage_root
        .join("repositories")
        .join(&id_simple[..2])
        .join(format!("{id_simple}.git"))
}

struct Fixture {
    app: Router,
    state: AppState,
    pool: PgPool,
    storage_root: PathBuf,
    org_slug: String,
    org_id: Uuid,
    token: String,
    owner_id: Uuid,
    repo_name: String,
    repo_id: Uuid,
    feature_head: String,
    work: PathBuf,
    number: i64,
}

fn repo_href(org: &str, repo: &str) -> String {
    format!("/api/v1/organizations/{org}/repositories/{repo}/pulls")
}

fn auto_merge_href(org: &str, repo: &str, number: i64) -> String {
    format!("/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}/auto_merge")
}

async fn build_fixture() -> Fixture {
    build_fixture_with_quota(Config::default().repository_quota_bytes).await
}

async fn build_fixture_with_quota(repository_quota_bytes: u64) -> Fixture {
    let storage_root = std::env::temp_dir().join(format!("githearth-am-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&storage_root).unwrap();
    let config = Config {
        database_url: std::env::var("GITHEARTH_TEST_DATABASE_URL")
            .expect("set GITHEARTH_TEST_DATABASE_URL"),
        database_max_connections: 4,
        database_timeout_seconds: 3,
        storage_root: storage_root.clone(),
        repository_quota_bytes,
        // The journaling hook execs the server binary; without it the merge
        // ref update is not journaled, so the worker can never complete one.
        hook_program: PathBuf::from(env!("CARGO_BIN_EXE_githearth-server")),
        ..Config::default()
    };
    let pool = connect(&config).await.unwrap();
    MIGRATOR.run(&pool).await.unwrap();

    let owner = fixture_account(&pool, &tag("owner")).await;
    let token = fixture_session(&pool, owner).await;
    let (org_id, org_slug) = fixture_organization(&pool, owner).await;

    let state = AppState::new(pool.clone(), config).await.unwrap();
    let app = router(state.clone());

    let repo_name = tag("repo");
    let (status, body) = request(
        &app,
        "POST",
        &format!("/api/v1/organizations/{org_slug}/repositories"),
        Some(&token),
        None,
        json!({"name": repo_name}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let repo_id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let repo_path = state_repo_path(&storage_root, repo_id);
    // The fixture pushes refs straight to the bare repo, bypassing the server's
    // admission socket; disable the journaling hook for those direct pushes so
    // only the worker's compare-and-swap goes through it.
    git_ok(git_cmd(&[
        "--git-dir",
        repo_path.to_str().unwrap(),
        "config",
        "core.hooksPath",
        "/dev/null",
    ]))
    .await;

    let work = std::env::temp_dir().join(format!("git-am-work-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&work).unwrap();
    let tw = work.to_str().unwrap();
    git_ok(git_cmd(&["-C", tw, "init", "-b", "main"])).await;
    std::fs::write(work.join("README.md"), "hello\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "README.md"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-m",
        "root",
    ]))
    .await;
    git_ok(git_cmd(&["-C", tw, "checkout", "-q", "-b", "feature"])).await;
    std::fs::write(work.join("feat.txt"), "feature\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "feat.txt"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-m",
        "feature",
    ]))
    .await;
    let feature_head = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;

    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "core.hooksPath=/dev/null",
        "push",
        "--",
        repo_path.to_str().unwrap(),
        "main",
        "feature",
    ]))
    .await;

    let (status, pull) = request(
        &app,
        "POST",
        &repo_href(&org_slug, &repo_name),
        Some(&token),
        None,
        json!({"title": "pull", "source_branch": "feature", "target_branch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pull}");
    let number = pull["number"].as_i64().unwrap();

    Fixture {
        app,
        state,
        pool,
        storage_root,
        org_slug,
        org_id,
        token,
        owner_id: owner,
        repo_name,
        repo_id,
        feature_head,
        work,
        number,
    }
}

async fn finish(f: Fixture) {
    let _ = std::fs::remove_dir_all(&f.storage_root);
    let _ = std::fs::remove_dir_all(&f.work);
    f.pool.close().await;
}

async fn approve(f: &Fixture, verdict: &str, commit: &str, token: &str) -> (StatusCode, Value) {
    request(
        &f.app,
        "POST",
        &format!(
            "{}/{}/reviews",
            repo_href(&f.org_slug, &f.repo_name),
            f.number
        ),
        Some(token),
        None,
        json!({"verdict": verdict, "commit_id": commit}),
    )
    .await
}

async fn auto_merge_count(f: &Fixture) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM auto_merges WHERE pull_request_id IN \
        (SELECT id FROM pull_requests WHERE repository_id = $1 AND number = $2)",
    )
    .bind(f.repo_id)
    .bind(f.number as i32)
    .fetch_one(&f.pool)
    .await
    .unwrap()
}

async fn intent_count(f: &Fixture) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM merge_intents WHERE repository_id = $1")
        .bind(f.repo_id)
        .fetch_one(&f.pool)
        .await
        .unwrap()
}

async fn set_required_approvals(f: &Fixture, approvals: i32) {
    let (status, body) = request(
        &f.app,
        "POST",
        &format!(
            "/api/v1/organizations/{}/repositories/{}/protection",
            f.org_slug, f.repo_name
        ),
        Some(&f.token),
        None,
        json!({"pattern": "main", "required_approvals": approvals}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

/// Adds a non-conflicting commit on a branch and pushes it straight to storage,
/// bypassing the hooks.
async fn advance_branch(f: &Fixture, branch: &str) -> String {
    let tw = f.work.to_str().unwrap();
    git_ok(git_cmd(&["-C", tw, "checkout", "-q", branch])).await;
    std::fs::write(f.work.join("feat2.txt"), "feat2\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "feat2.txt"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-m",
        "advance branch",
    ]))
    .await;
    let oid = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;
    let repo_path = state_repo_path(&f.storage_root, f.repo_id);
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "core.hooksPath=/dev/null",
        "push",
        "--",
        repo_path.to_str().unwrap(),
        branch,
    ]))
    .await;
    oid
}

/// Moves `main` (the target) to conflict with the unchanged `feature` head: both
/// now add `feat.txt` with different content. The source head is untouched, so
/// this conflicts without tripping the "head changed" auto-merge cancellation.
async fn conflict_by_moving_main(f: &Fixture) {
    let tw = f.work.to_str().unwrap();
    let repo_path = state_repo_path(&f.storage_root, f.repo_id);
    git_ok(git_cmd(&["-C", tw, "checkout", "-q", "main"])).await;
    std::fs::write(f.work.join("feat.txt"), "main\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "feat.txt"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-m",
        "main adds feat",
    ]))
    .await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "core.hooksPath=/dev/null",
        "push",
        "--",
        repo_path.to_str().unwrap(),
        "main",
    ]))
    .await;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

async fn prepare_test_candidate(f: &Fixture, head: &str) -> Value {
    let base = git_output(git_cmd(&[
        "-C",
        f.work.to_str().unwrap(),
        "rev-parse",
        "main",
    ]))
    .await;
    let (status, body) = request(
        &f.app,
        "POST",
        &format!(
            "{}/{}/merge_candidate",
            repo_href(&f.org_slug, &f.repo_name),
            f.number
        ),
        Some(&f.token),
        None,
        json!({"method": "merge", "expected_head_oid": head, "expected_target_oid": base}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn enable_records_auto_merge_and_reads_it_back() {
    let f = build_fixture().await;
    let href = auto_merge_href(&f.org_slug, &f.repo_name, f.number);

    let (status, body) = request(
        &f.app,
        "POST",
        &href,
        Some(&f.token),
        None,
        json!({"method": "squash"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["method"], "squash");
    assert_eq!(body["source_oid"], f.feature_head.as_str());
    assert_eq!(body["enabled_by"], f.owner_id.to_string());

    let (status, read) = request(&f.app, "GET", &href, Some(&f.token), None, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read["method"], "squash");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn enable_requires_merge_permission() {
    let f = build_fixture().await;
    let reader = add_member(&f.pool, f.org_id, "read").await;
    let reader_token = fixture_session(&f.pool, reader).await;

    let (status, _) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&reader_token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(auto_merge_count(&f).await, 0);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn enable_immediately_raises_a_merge_intent_when_mergeable() {
    let f = build_fixture().await;
    let (status, _) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(auto_merge_count(&f).await, 1);
    assert_eq!(
        intent_count(&f).await,
        1,
        "auto-merge raises the intent immediately"
    );

    let in_queue: bool =
        sqlx::query_scalar("SELECT in_queue FROM merge_intents WHERE repository_id = $1")
            .bind(f.repo_id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert!(!in_queue, "no queue required by default");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn repository_quota_failure_does_not_requeue_auto_merge() {
    const QUOTA: u64 = 1024 * 1024;
    let f = build_fixture_with_quota(QUOTA).await;
    let objects = state_repo_path(&f.storage_root, f.repo_id).join("objects");
    // Leave eight bytes free so building the merge commit exceeds the quota.
    let used = githearth_git::layout::dir_size(&objects, None).unwrap();
    std::fs::write(
        objects.join("pack/ballast.pack"),
        vec![0; usize::try_from(QUOTA - used - 8).unwrap()],
    )
    .unwrap();

    let (status, body) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        merge_worker::run_once(&f.state, Some(f.repo_id))
            .await
            .unwrap(),
        1
    );

    for _ in 0..3 {
        // Make any retained trigger due without waiting out its backoff.
        sqlx::query(
            "UPDATE auto_merge_triggers SET run_after = now()
             WHERE pull_request_id IN (SELECT id FROM pull_requests WHERE repository_id = $1)",
        )
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .unwrap();
        merge_worker::run_once(&f.state, Some(f.repo_id))
            .await
            .unwrap();
    }

    let intents: Vec<(String, String)> =
        sqlx::query_as("SELECT state, failure_reason FROM merge_intents WHERE repository_id = $1")
            .bind(f.repo_id)
            .fetch_all(&f.pool)
            .await
            .unwrap();
    assert_eq!(intents.len(), 1, "{intents:?}");
    assert_eq!(intents[0].0, "failed");
    assert!(
        intents[0]
            .1
            .starts_with("repository storage quota exceeded")
    );
    assert_eq!(auto_merge_count(&f).await, 1);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn approval_satisfying_requirements_raises_the_intent() {
    let f = build_fixture().await;
    set_required_approvals(&f, 1).await;

    let (status, _) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(intent_count(&f).await, 0, "not mergeable before approval");

    let reviewer = add_member(&f.pool, f.org_id, "write").await;
    let reviewer_token = fixture_session(&f.pool, reviewer).await;
    let (status, _) = approve(&f, "approved", &f.feature_head, &reviewer_token).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(intent_count(&f).await, 0, "head approval is informational");
    let candidate = prepare_test_candidate(&f, &f.feature_head).await;
    let (status, body) = request(
        &f.app, "POST", &format!("{}/{}/reviews", repo_href(&f.org_slug, &f.repo_name), f.number),
        Some(&reviewer_token), None,
        json!({"verdict": "approved", "commit_id": candidate["candidate_oid"], "candidate_id": candidate["id"]}),
    ).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(intent_count(&f).await, 1, "approval satisfies auto-merge");
    assert_eq!(auto_merge_count(&f).await, 1, "auto-merge stays enabled");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn final_check_commits_a_durable_trigger_after_request_cancellation() {
    use std::time::Duration;
    use tokio::time::{sleep, timeout};
    let f = build_fixture().await;

    // Require "ci" on main, but no approvals.
    let (status, body) = request(
        &f.app,
        "POST",
        &format!(
            "/api/v1/organizations/{}/repositories/{}/protection",
            f.org_slug, f.repo_name
        ),
        Some(&f.token),
        None,
        json!({"pattern": "main", "required_status_checks": ["ci"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Enabling auto-merge is allowed even though the required check is still
    // unsatisfied, and it must not raise the intent prematurely.
    let (status, _) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(intent_count(&f).await, 0, "not mergeable before the check");

    let candidate = prepare_test_candidate(&f, &f.feature_head).await;
    let path = format!(
        "/api/v1/organizations/{}/repositories/{}/commits/{}/statuses",
        f.org_slug,
        f.repo_name,
        candidate["candidate_oid"].as_str().unwrap()
    );
    let body = json!({"context": "ci", "state": "success", "candidate_id": candidate["id"]});
    let key = tag("ci");
    let lock_key = f.repo_id.as_u128() as i64;

    // A deferred trigger blocks this fixture's COMMIT after the handler has
    // handed the transaction off. Other status writers are unaffected.
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION test_pause_status_commit() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN PERFORM pg_advisory_xact_lock({lock_key}::bigint); RETURN NEW; END $$;
         CREATE CONSTRAINT TRIGGER test_pause_status_commit AFTER INSERT ON commit_statuses
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.repository_id = '{}')
         EXECUTE FUNCTION test_pause_status_commit();",
        f.repo_id
    ))
    .execute(&f.pool)
    .await
    .unwrap();

    let mut gate = f.pool.begin().await.unwrap();
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock_key)
        .execute(&mut *gate)
        .await
        .unwrap();
    let app = f.app.clone();
    let token = f.token.clone();
    let (first_path, first_key, first_body) = (path.clone(), key.clone(), body.clone());
    let first = tokio::spawn(async move {
        request(
            &app,
            "POST",
            &first_path,
            Some(&token),
            Some(("idempotency-key", &first_key)),
            first_body,
        )
        .await
    });
    timeout(Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                  WHERE query = 'COMMIT' AND $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(blocker)
            .fetch_one(&f.pool)
            .await
            .unwrap();
            if waiting {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("status COMMIT reached the gate");
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    gate.commit().await.unwrap();

    let receipt: Value = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(receipt) = sqlx::query_scalar(
                "SELECT response_body FROM operations WHERE actor_id = $1 AND key = $2 AND status = 'done'",
            )
            .bind(f.owner_id)
            .bind(&key)
            .fetch_optional(&f.pool)
            .await
            .unwrap()
            {
                break receipt;
            }
            sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("cancelled request committed its receipt");
    let replay = request(
        &f.app,
        "POST",
        &path,
        Some(&f.token),
        Some(("idempotency-key", &key)),
        body,
    )
    .await;
    assert_eq!(replay, (StatusCode::CREATED, receipt));
    assert_eq!(
        intent_count(&f).await,
        0,
        "receipt replay does not trigger a merge"
    );

    assert_eq!(
        merge_worker::run_once(&f.state, Some(f.repo_id))
            .await
            .unwrap(),
        1
    );
    let merged: String = sqlx::query_scalar(
        "SELECT result_oid FROM merge_intents WHERE repository_id = $1 AND state = 'merged'",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(merged, candidate["candidate_oid"]);
    assert_eq!(auto_merge_count(&f).await, 0);

    sqlx::raw_sql(
        "DROP TRIGGER test_pause_status_commit ON commit_statuses;
                   DROP FUNCTION test_pause_status_commit();",
    )
    .execute(&f.pool)
    .await
    .unwrap();
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn cancel_removes_the_auto_merge_and_audits() {
    let f = build_fixture().await;
    let href = auto_merge_href(&f.org_slug, &f.repo_name, f.number);

    let (status, _) = request(
        &f.app,
        "POST",
        &href,
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = request(&f.app, "DELETE", &href, Some(&f.token), None, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(auto_merge_count(&f).await, 0);

    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE kind = 'pull_request.auto_merge_cancelled' \
         AND organization_id = $1",
    )
    .bind(f.org_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(events, 1);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn closing_the_pull_request_cancels_auto_merge() {
    let f = build_fixture().await;
    let (status, _) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    request(
        &f.app,
        "PATCH",
        &format!("{}/{}", repo_href(&f.org_slug, &f.repo_name), f.number),
        Some(&f.token),
        None,
        json!({"state": "closed"}),
    )
    .await;
    assert_eq!(auto_merge_count(&f).await, 0);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn a_head_change_by_the_reviewer_cancels_auto_merge() {
    let f = build_fixture().await;
    set_required_approvals(&f, 1).await;

    let (status, _) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Someone other than the enabler pushes a new commit to the source branch.
    let new_head = advance_branch(&f, "feature").await;
    assert_ne!(new_head, f.feature_head);

    let reviewer = add_member(&f.pool, f.org_id, "write").await;
    journal_source_push(&f, reviewer, &new_head).await;
    replay_source_push(&f).await;

    assert_eq!(
        auto_merge_count(&f).await,
        0,
        "moved head cancels auto-merge"
    );
    assert_eq!(intent_count(&f).await, 0, "no stale intent was raised");

    // Journal replay records the pusher as the cancellation actor.
    let payload: serde_json::Value = sqlx::query_scalar(
        "SELECT payload FROM outbox_events WHERE kind = 'pull_request.auto_merge_cancelled' \
         AND organization_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(f.org_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(payload["reason"], "head changed");
    assert_eq!(payload["actor_id"], reviewer.to_string());

    finish(f).await;
}

async fn journal_source_push(f: &Fixture, actor: Uuid, new_head: &str) {
    let repo_path = state_repo_path(&f.storage_root, f.repo_id);
    let mut journal = Journal::open(&repo_path).unwrap();
    journal
        .append_prepared(
            Uuid::new_v4(),
            Some(actor),
            vec![Update {
                old: f.feature_head.clone(),
                new: new_head.to_owned(),
                reference: "refs/heads/feature".into(),
            }],
            None,
        )
        .unwrap();
    checkpoint_fixture(&f.pool, f.repo_id, &repo_path).await;
}

async fn replay_source_push(f: &Fixture) {
    let _guard = f.state.storage.lock_repository(f.repo_id).await.unwrap();
    let summary = pushes::replay(&f.state, f.repo_id).await.unwrap();
    assert_eq!(summary.committed, 1);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn status_trigger_leaves_an_enablers_published_but_unreplayed_push_to_the_journal() {
    let f = build_fixture().await;
    set_required_approvals(&f, 1).await;
    let uri = auto_merge_href(&f.org_slug, &f.repo_name, f.number);
    let (status, am) = request(
        &f.app,
        "POST",
        &uri,
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = request(
        &f.app,
        "POST",
        &format!(
            "/api/v1/organizations/{}/repositories/{}/commits/{}/statuses",
            f.org_slug, f.repo_name, f.feature_head
        ),
        Some(&f.token),
        None,
        json!({"context": "ci", "state": "success"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Reproduce the window after ref publication and before journal replay.
    let new_head = advance_branch(&f, "feature").await;
    journal_source_push(&f, f.owner_id, &new_head).await;
    let push_guard = f.state.storage.lock_repository(f.repo_id).await.unwrap();
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            merge_worker::run_once(&f.state, Some(f.repo_id)),
        )
        .await
        .expect("status processing before replay")
        .unwrap(),
        0
    );
    let (status, pending) = request(&f.app, "GET", &uri, Some(&f.token), None, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{pending}");
    assert_eq!(pending["source_oid"], am["source_oid"]);

    drop(push_guard);
    replay_source_push(&f).await;
    let (status, revised) = request(&f.app, "GET", &uri, Some(&f.token), None, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{revised}");
    assert_eq!(revised["source_oid"], new_head);
    let reviewer = add_member(&f.pool, f.org_id, "write").await;
    let token = fixture_session(&f.pool, reviewer).await;
    let candidate = prepare_test_candidate(&f, &new_head).await;
    let (status, body) = request(
        &f.app, "POST", &format!("{}/{}/reviews", repo_href(&f.org_slug, &f.repo_name), f.number),
        Some(&token), None,
        json!({"verdict": "approved", "commit_id": candidate["candidate_oid"], "candidate_id": candidate["id"]}),
    ).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        merge_worker::run_once(&f.state, Some(f.repo_id))
            .await
            .unwrap(),
        1
    );
    assert_eq!(auto_merge_count(&f).await, 0);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn a_push_by_someone_else_cancels_auto_merge() {
    let f = build_fixture().await;

    let (status, _) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(auto_merge_count(&f).await, 1);

    // A different account pushes a new commit to the source branch through the
    // committed-push path, which must cancel the auto-merge.
    let other = add_member(&f.pool, f.org_id, "write").await;
    let mut conn = f.pool.acquire().await.unwrap();
    let new_oid = "1".repeat(40);
    let record = Record {
        sequence: 1,
        operation: Uuid::new_v4(),
        kind: Kind::Prepared,
        prepared_sequence: None,
        actor: Some(other),
        principal: None,
        origin: None,
        updates: vec![Update {
            old: f.feature_head.clone(),
            new: new_oid,
            reference: "refs/heads/feature".into(),
        }],
    };
    assert!(
        pushes::apply_committed(&mut conn, f.repo_id, &record)
            .await
            .unwrap()
            .0,
        "push applied"
    );

    assert_eq!(
        auto_merge_count(&f).await,
        0,
        "a push by someone else cancels auto-merge"
    );
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE kind = 'pull_request.auto_merge_cancelled' \
         AND organization_id = $1",
    )
    .bind(f.org_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(events, 1);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn losing_merge_permission_cancels_auto_merge() {
    let f = build_fixture().await;
    set_required_approvals(&f, 1).await;

    let (status, _) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Revoke the enabler's grant, then trigger re-validation with a review.
    sqlx::query(
        "UPDATE grants SET revoked_at = now(), revoked_by = $1 \
         WHERE subject_id = $1 AND revoked_at IS NULL",
    )
    .bind(f.owner_id)
    .execute(&f.pool)
    .await
    .unwrap();

    let reviewer = add_member(&f.pool, f.org_id, "write").await;
    let reviewer_token = fixture_session(&f.pool, reviewer).await;
    let (status, _) = approve(&f, "approved", &f.feature_head, &reviewer_token).await;
    assert_eq!(status, StatusCode::CREATED);

    assert_eq!(
        auto_merge_count(&f).await,
        0,
        "lost permission cancels auto-merge"
    );

    let payload: serde_json::Value = sqlx::query_scalar(
        "SELECT payload FROM outbox_events WHERE kind = 'pull_request.auto_merge_cancelled' \
         AND organization_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(f.org_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(payload["reason"], "permission lost");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn enablers_own_push_is_redriven_after_the_executing_intent_goes_stale() {
    let f = build_fixture().await;

    // Enable auto-merge (no approvals required): the intent is raised at once.
    let (status, _) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(intent_count(&f).await, 1, "intent raised on enable");

    // The executing intent still occupies the slot when the push triggers
    // auto-merge. Expire its lease so run_once can reclaim it.
    sqlx::query(
        "UPDATE merge_intents SET state = 'executing', lease_expires_at = now()
                 WHERE repository_id = $1",
    )
    .bind(f.repo_id)
    .execute(&f.pool)
    .await
    .unwrap();

    // The enabler pushes a fresh commit to the source branch.
    let new_head = advance_branch(&f, "feature").await;
    assert_ne!(new_head, f.feature_head);

    journal_source_push(&f, f.owner_id, &new_head).await;
    replay_source_push(&f).await;

    // The enabler's own push re-targeted the recorded head...
    let source_oid: String = sqlx::query_scalar(
        "SELECT source_oid FROM auto_merges WHERE pull_request_id = \
         (SELECT id FROM pull_requests WHERE repository_id = $1 AND number = $2)",
    )
    .bind(f.repo_id)
    .bind(f.number as i32)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        source_oid, new_head,
        "auto-merge re-targeted to the new head"
    );

    assert_eq!(
        intent_count(&f).await,
        1,
        "the executing intent occupied the slot"
    );
    assert_eq!(
        merge_worker::run_once(&f.state, Some(f.repo_id))
            .await
            .unwrap(),
        2
    );
    let reason: String = sqlx::query_scalar(
        "SELECT failure_reason FROM merge_intents WHERE repository_id = $1 AND state = 'stale'",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(reason, "source moved");

    // The stale outcome re-raises the intent without another push.
    let merged_head: String = sqlx::query_scalar(
        "SELECT source_oid FROM merge_intents WHERE repository_id = $1 \
         AND state = 'merged'",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        merged_head, new_head,
        "enabler's own push re-raises the merge intent"
    );

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn merging_via_auto_merge_records_its_completion() {
    let f = build_fixture().await;

    // Enable auto-merge on a mergeable pull request (no approvals required):
    // the intent is raised immediately.
    let (status, _) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(auto_merge_count(&f).await, 1);

    // The worker merges the raised intent, consuming the auto-merge.
    let ran = merge_worker::run_once(&f.state, Some(f.repo_id))
        .await
        .unwrap();
    assert_eq!(ran, 1);
    assert_eq!(auto_merge_count(&f).await, 0, "merged auto-merge is gone");

    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE kind = 'pull_request.auto_merge_completed' \
         AND organization_id = $1",
    )
    .bind(f.org_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(events, 1, "the merge records the auto-merge completion");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn a_permanently_conflicting_pull_keeps_auto_merge_without_accumulating_intents() {
    let f = build_fixture().await;

    // Move the target so the (unchanged) head now conflicts permanently.
    conflict_by_moving_main(&f).await;

    // Enabling auto-merge records the row; the immediate re-check raises one
    // conflicted intent. The row stays enabled so a later push that resolves
    // the conflict can raise a fresh intent.
    let (status, _) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        auto_merge_count(&f).await,
        1,
        "auto-merge stays enabled after a conflict"
    );
    assert_eq!(intent_count(&f).await, 1, "exactly one conflicted intent");

    let conflicted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM merge_intents WHERE repository_id = $1 AND state = 'conflicted'",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(conflicted, 1);

    // Later triggers (a status, a review) must not raise fresh conflicted
    // intents: they reuse the recorded conflict.
    let (status, _) = request(
        &f.app,
        "POST",
        &format!(
            "/api/v1/organizations/{}/repositories/{}/commits/{}/statuses",
            f.org_slug, f.repo_name, f.feature_head
        ),
        Some(&f.token),
        None,
        json!({"context": "ci", "state": "success"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let reviewer = add_member(&f.pool, f.org_id, "write").await;
    let reviewer_token = fixture_session(&f.pool, reviewer).await;
    let (status, _) = approve(&f, "approved", &f.feature_head, &reviewer_token).await;
    assert_eq!(status, StatusCode::CREATED);

    assert_eq!(
        intent_count(&f).await,
        1,
        "no additional intents accumulate"
    );
    assert_eq!(
        auto_merge_count(&f).await,
        1,
        "auto-merge stays enabled for a conflict-resolving push"
    );

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn fresh_checks_are_redriven_after_a_legacy_intent_goes_stale() {
    let (f, candidate, operation, pull_id) = legacy_intent_with_fresh_checks().await;
    assert_occupied_trigger_is_retained(&f, pull_id).await;
    expire_intent(&f, operation).await;
    assert_candidate_redriven(f, candidate, 2).await;
}

async fn legacy_intent_with_fresh_checks() -> (Fixture, Value, Uuid, Uuid) {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (operation, pull_id): (Uuid, Uuid) = sqlx::query_as(
        "UPDATE merge_intents SET state = 'executing', lease_expires_at = now() + interval '1 hour'
         WHERE repository_id = $1 AND candidate_id IS NULL RETURNING operation_id, pull_request_id",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let (status, rule) = request(
        &f.app,
        "POST",
        &format!(
            "/api/v1/organizations/{}/repositories/{}/protection",
            f.org_slug, f.repo_name
        ),
        Some(&f.token),
        None,
        json!({"pattern": "main", "required_status_checks": ["ci"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rule}");
    // Model an intent queued under this policy by a pre-candidate server.
    sqlx::query(
        "UPDATE merge_intents SET policy_generation =
           (SELECT generation FROM protection_generations WHERE repository_id = $1)
         WHERE repository_id = $1",
    )
    .bind(f.repo_id)
    .execute(&f.pool)
    .await
    .unwrap();

    let candidate = prepare_test_candidate(&f, &f.feature_head).await;
    let oid = candidate["candidate_oid"].as_str().unwrap();
    let (status, body) = request(
        &f.app,
        "POST",
        &format!(
            "/api/v1/organizations/{}/repositories/{}/commits/{oid}/statuses",
            f.org_slug, f.repo_name
        ),
        Some(&f.token),
        None,
        json!({"context": "ci", "state": "success", "candidate_id": candidate["id"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    (f, candidate, operation, pull_id)
}

async fn assert_occupied_trigger_is_retained(f: &Fixture, pull_id: Uuid) {
    assert_eq!(
        merge_worker::run_once(&f.state, Some(f.repo_id))
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        intent_count(f).await,
        1,
        "the executing intent occupied the slot"
    );
    let retained: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM auto_merge_triggers WHERE pull_request_id = $1 AND run_after > now())",
    )
    .bind(pull_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(retained, "an occupied slot leaves a durable recheck");
}

async fn expire_intent(f: &Fixture, operation: Uuid) {
    sqlx::query("UPDATE merge_intents SET lease_expires_at = now() WHERE operation_id = $1")
        .bind(operation)
        .execute(&f.pool)
        .await
        .unwrap();
}

async fn assert_candidate_redriven(f: Fixture, candidate: Value, expected_intents: usize) {
    assert_eq!(
        merge_worker::run_once(&f.state, Some(f.repo_id))
            .await
            .unwrap(),
        expected_intents
    );
    let reason: String = sqlx::query_scalar(
        "SELECT failure_reason FROM merge_intents WHERE repository_id = $1 AND state = 'stale'",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(reason, "prepared candidate required or changed");
    let merged: String = sqlx::query_scalar(
        "SELECT candidate_id::text FROM merge_intents WHERE repository_id = $1 AND state = 'merged'",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(merged, candidate["id"]);
    assert_eq!(auto_merge_count(&f).await, 0);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn crash_between_stale_transition_and_recheck_preserves_auto_merge() {
    let (f, candidate, operation, pull_id) = legacy_intent_with_fresh_checks().await;
    assert_occupied_trigger_is_retained(&f, pull_id).await;

    // Fail the recheck insert after the worker's stale write in the same
    // transaction. The stale transition must roll back with the insert.
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION test_interrupt_auto_merge_recheck() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN
           IF EXISTS (SELECT 1 FROM merge_intents WHERE operation_id = '{operation}' AND state = 'stale')
           THEN RAISE EXCEPTION 'injected crash before recheck enqueue'; END IF;
           RETURN NEW;
         END $$;
         CREATE TRIGGER test_interrupt_auto_merge_recheck BEFORE INSERT ON auto_merge_triggers
         FOR EACH ROW WHEN (NEW.pull_request_id = '{pull_id}')
         EXECUTE FUNCTION test_interrupt_auto_merge_recheck();"
    ))
    .execute(&f.pool)
    .await
    .unwrap();
    expire_intent(&f, operation).await;
    assert_eq!(
        merge_worker::run_once(&f.state, Some(f.repo_id))
            .await
            .unwrap(),
        0
    );
    let state: String =
        sqlx::query_scalar("SELECT state FROM merge_intents WHERE operation_id = $1")
            .bind(operation)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(state, "executing", "stale transition rolled back");

    // Now let the transition commit, but interrupt the next trigger claim.
    // Restarting the worker must see the persisted recheck as immediately due.
    sqlx::raw_sql(&format!(
        "DROP TRIGGER test_interrupt_auto_merge_recheck ON auto_merge_triggers;
         CREATE TRIGGER test_interrupt_auto_merge_recheck BEFORE UPDATE ON auto_merge_triggers
         FOR EACH ROW WHEN (NEW.pull_request_id = '{pull_id}' AND NEW.run_after > now() + interval '20 seconds')
         EXECUTE FUNCTION test_interrupt_auto_merge_recheck();"
    ))
    .execute(&f.pool)
    .await
    .unwrap();
    expire_intent(&f, operation).await;
    let error = merge_worker::run_once(&f.state, Some(f.repo_id))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("injected crash"), "{error}");
    let due: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM auto_merge_triggers WHERE pull_request_id = $1 AND run_after <= now())",
    )
    .bind(pull_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(due, "the stale commit durably scheduled its recheck");

    sqlx::raw_sql(
        "DROP TRIGGER test_interrupt_auto_merge_recheck ON auto_merge_triggers;
         DROP FUNCTION test_interrupt_auto_merge_recheck();",
    )
    .execute(&f.pool)
    .await
    .unwrap();
    assert_candidate_redriven(f, candidate, 1).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn pending_auto_merge_is_redriven_when_the_executing_target_moves() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "POST",
        &auto_merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    sqlx::query(
        "UPDATE merge_intents SET state = 'executing', lease_expires_at = now()
         WHERE repository_id = $1",
    )
    .bind(f.repo_id)
    .execute(&f.pool)
    .await
    .unwrap();
    let target = advance_branch(&f, "main").await;
    let (status, body) = request(
        &f.app,
        "POST",
        &format!(
            "/api/v1/organizations/{}/repositories/{}/commits/{}/statuses",
            f.org_slug, f.repo_name, f.feature_head
        ),
        Some(&f.token),
        None,
        json!({"context": "ci", "state": "success"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        intent_count(&f).await,
        1,
        "the executing intent occupied the slot"
    );

    assert_eq!(
        merge_worker::run_once(&f.state, Some(f.repo_id))
            .await
            .unwrap(),
        2
    );
    let reason: String = sqlx::query_scalar(
        "SELECT failure_reason FROM merge_intents WHERE repository_id = $1 AND state = 'stale'",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(reason, "target moved");
    let merged: String = sqlx::query_scalar(
        "SELECT expected_target_oid FROM merge_intents WHERE repository_id = $1 AND state = 'merged'",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(merged, target);
    finish(f).await;
}
