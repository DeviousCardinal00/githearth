//! Merge execution contract tests (PostgreSQL-backed).
//!
//! Each fixture is a real repository on disk with `main` and a feature branch,
//! an owner, and a merge intent created through the API. The intent is moved
//! to `executing` with SQL to model the worker claim before `execute_intent`
//! performs the journaled ref update in ADR 0004.

#[path = "support/journal.rs"]
mod journal_support;
use journal_support::checkpoint_fixture;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use githearth_server::merge::{MergeOutcome, execute_intent};
use githearth_server::{AppState, MIGRATOR, config::Config, connect, router};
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
    head: String,
    feature_head: String,
    work: PathBuf,
    repo_path: PathBuf,
    number: i64,
}

impl Fixture {
    fn repo_path_str(&self) -> &str {
        self.repo_path.to_str().unwrap()
    }
}

fn repo_href(org: &str, repo: &str) -> String {
    format!("/api/v1/organizations/{org}/repositories/{repo}/pulls")
}

fn merge_href(org: &str, repo: &str, number: i64) -> String {
    format!("/api/v1/organizations/{org}/repositories/{repo}/pulls/{number}/merge")
}

/// One repository with `main` (target) and `feature` (source), plus an open
/// pull request `feature -> main`. With `conflict`, the two branches edit the
/// same file so a merge candidate conflicts.
async fn build_fixture(conflict: bool) -> Fixture {
    build_fixture_with(conflict, 0, 0).await
}

/// The same fixture with the two storage quotas set explicitly (`0` disables
/// one). The seeded pushes bypass the hooks, so the fixture itself never trips
/// a quota; a test fills the headroom deliberately.
async fn build_fixture_with(
    conflict: bool,
    repository_quota_bytes: u64,
    organization_quota_bytes: u64,
) -> Fixture {
    let storage_root = std::env::temp_dir().join(format!("githearth-merge-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&storage_root).unwrap();
    let config = Config {
        database_url: std::env::var("GITHEARTH_TEST_DATABASE_URL")
            .expect("set GITHEARTH_TEST_DATABASE_URL"),
        database_max_connections: 4,
        database_timeout_seconds: 3,
        storage_root: storage_root.clone(),
        hook_program: PathBuf::from(env!("CARGO_BIN_EXE_githearth-server")),
        repository_quota_bytes,
        organization_quota_bytes,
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
    // Seed branches by pushing straight into storage, bypassing the receive
    // hooks (the fixture's server-side hooks are the real ones and refuse a
    // plain filesystem push; `update_ref_expected` restores them explicitly).
    git_ok(git_cmd(&[
        "--git-dir",
        repo_path.to_str().unwrap(),
        "config",
        "core.hooksPath",
        "/dev/null",
    ]))
    .await;

    let work = std::env::temp_dir().join(format!("git-merge-work-{}", Uuid::new_v4()));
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
    let root = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;

    let (head, feature_head) = if conflict {
        std::fs::write(work.join("README.md"), "main\n").unwrap();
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
            "main change",
        ]))
        .await;
        let head = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;
        git_ok(git_cmd(&[
            "-C", tw, "checkout", "-q", "-b", "feature", &root,
        ]))
        .await;
        std::fs::write(work.join("README.md"), "feature\n").unwrap();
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
            "feature change",
        ]))
        .await;
        let feature_head = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;
        (head, feature_head)
    } else {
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
        (root, feature_head)
    };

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
        head,
        feature_head,
        work,
        repo_path,
        number,
    }
}

async fn finish(f: Fixture) {
    let _ = std::fs::remove_dir_all(&f.storage_root);
    let _ = std::fs::remove_dir_all(&f.work);
    f.pool.close().await;
}

async fn create_merge_intent_for(
    f: &Fixture,
    number: i64,
    method: &str,
    head: &str,
) -> (StatusCode, Value) {
    request(
        &f.app,
        "POST",
        &merge_href(&f.org_slug, &f.repo_name, number),
        Some(&f.token),
        None,
        json!({"method": method, "expected_head_oid": head}),
    )
    .await
}

async fn create_merge_intent(f: &Fixture, method: &str, head: &str) -> (StatusCode, Value) {
    create_merge_intent_for(f, f.number, method, head).await
}

async fn approve(f: &Fixture, number: i64, verdict: &str, commit: &str, token: &str) {
    let (status, body) = request(
        &f.app,
        "POST",
        &format!("{}/{number}/reviews", repo_href(&f.org_slug, &f.repo_name)),
        Some(token),
        None,
        json!({"verdict": verdict, "commit_id": commit}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

async fn set_intent_executing(pool: &PgPool, operation_id: Uuid) {
    sqlx::query("UPDATE merge_intents SET state = 'executing' WHERE operation_id = $1")
        .bind(operation_id)
        .execute(pool)
        .await
        .unwrap();
}

async fn main_tip(f: &Fixture) -> String {
    git_output(git_cmd(&[
        "--git-dir",
        f.repo_path_str(),
        "rev-parse",
        "main",
    ]))
    .await
}

async fn commit_parents(f: &Fixture, oid: &str) -> Vec<String> {
    let line = git_output(git_cmd(&[
        "--git-dir",
        f.repo_path_str(),
        "rev-list",
        "--parents",
        "-n",
        "1",
        oid,
    ]))
    .await;
    line.split_whitespace().map(str::to_owned).collect()
}

/// Adds a new commit on `branch` in the fixture's work tree and pushes it
/// directly to storage, bypassing the hooks.
async fn advance_branch(f: &Fixture, branch: &str, file: &str, content: &str) -> String {
    let tw = f.work.to_str().unwrap();
    git_ok(git_cmd(&["-C", tw, "checkout", "-q", branch])).await;
    std::fs::write(f.work.join(file), content).unwrap();
    git_ok(git_cmd(&["-C", tw, "add", file])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-m",
        &format!("advance {branch}"),
    ]))
    .await;
    let oid = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "core.hooksPath=/dev/null",
        "push",
        "--",
        f.repo_path_str(),
        branch,
    ]))
    .await;
    oid
}

fn expect_merged(outcome: MergeOutcome) -> String {
    match outcome {
        MergeOutcome::Merged { oid } => oid,
        other => panic!("expected Merged, got {other:?}"),
    }
}

async fn prepare_candidate(
    f: &Fixture,
    method: &str,
    head: &str,
    target: &str,
    key: Option<&str>,
) -> Value {
    let (status, candidate) = request(
        &f.app,
        "POST",
        &format!(
            "{}/{}/merge_candidate",
            repo_href(&f.org_slug, &f.repo_name),
            f.number
        ),
        Some(&f.token),
        key.map(|key| ("idempotency-key", key)),
        json!({"method": method, "expected_head_oid": head, "expected_target_oid": target}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{candidate}");
    candidate
}

async fn candidate_status(f: &Fixture, candidate: &Value, state: &str) {
    let (status, body) = post_candidate_status(f, candidate, state).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

async fn post_candidate_status(f: &Fixture, candidate: &Value, state: &str) -> (StatusCode, Value) {
    let oid = candidate["candidate_oid"].as_str().unwrap();
    request(
        &f.app,
        "POST",
        &format!(
            "/api/v1/organizations/{}/repositories/{}/commits/{oid}/statuses",
            f.org_slug, f.repo_name
        ),
        Some(&f.token),
        None,
        json!({"context": "ci", "state": state, "candidate_id": candidate["id"]}),
    )
    .await
}

async fn review_candidate(f: &Fixture, candidate: &Value, reviewer: &str) -> StatusCode {
    request(
        &f.app, "POST",
        &format!("{}/{}/reviews", repo_href(&f.org_slug, &f.repo_name), f.number),
        Some(reviewer), None,
        json!({"verdict": "approved", "commit_id": candidate["candidate_oid"], "candidate_id": candidate["id"]}),
    ).await.0
}

async fn combined_tree_check(f: &Fixture, oid: &str) -> &'static str {
    let files = git_output(git_cmd(&[
        "--git-dir",
        f.repo_path_str(),
        "ls-tree",
        "--name-only",
        oid,
    ]))
    .await;
    if files.lines().any(|file| file == "feat.txt")
        && files.lines().any(|file| file == "target-flag")
    {
        let flag = format!("{oid}:target-flag");
        if git_output(git_cmd(&["--git-dir", f.repo_path_str(), "show", &flag])).await == "on" {
            return "failure";
        }
    }
    "success"
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn merge_method_merges_with_two_parents() {
    let f = build_fixture(false).await;
    let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
    assert_eq!(status, StatusCode::CREATED);
    let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
    set_intent_executing(&f.pool, op).await;

    let oid = expect_merged(execute_intent(&f.state, op).await.unwrap());
    assert_eq!(main_tip(&f).await, oid);

    // The merge commit has the target and source as its two parents.
    let parents = commit_parents(&f, &oid).await;
    assert_eq!(
        parents.len(),
        3,
        "merge commit has two parents: {parents:?}"
    );
    assert_eq!(parents[1], f.head);
    assert_eq!(parents[2], f.feature_head);

    let intent_state: String =
        sqlx::query_scalar("SELECT state FROM merge_intents WHERE operation_id = $1")
            .bind(op)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(intent_state, "merged");
    let result_oid: String =
        sqlx::query_scalar("SELECT result_oid FROM merge_intents WHERE operation_id = $1")
            .bind(op)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(result_oid, oid);
    let pull_id: Uuid =
        sqlx::query_scalar("SELECT pull_request_id FROM merge_intents WHERE operation_id = $1")
            .bind(op)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    let pull_state: String = sqlx::query_scalar("SELECT state FROM pull_requests WHERE id = $1")
        .bind(pull_id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert_eq!(pull_state, "merged");

    let sequence: i64 =
        sqlx::query_scalar("SELECT journal_sequence FROM merge_intents WHERE operation_id = $1")
            .bind(op)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    let refs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ref_updates WHERE repository_id = $1 AND journal_sequence = $2",
    )
    .bind(f.repo_id)
    .bind(sequence)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(refs, 1);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn squash_and_ff_only_merge() {
    // Squash: one parent, and the PR title appears in the commit message.
    {
        let f = build_fixture(false).await;
        let (status, intent) = create_merge_intent(&f, "squash", &f.feature_head).await;
        assert_eq!(status, StatusCode::CREATED);
        let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
        set_intent_executing(&f.pool, op).await;

        let oid = expect_merged(execute_intent(&f.state, op).await.unwrap());
        assert_eq!(main_tip(&f).await, oid);
        let parents = commit_parents(&f, &oid).await;
        assert_eq!(
            parents.len(),
            2,
            "squash commit has one parent: {parents:?}"
        );
        let subject = git_output(git_cmd(&[
            "--git-dir",
            f.repo_path_str(),
            "log",
            "-1",
            "--format=%s",
            &oid,
        ]))
        .await;
        assert!(
            subject.contains("pull"),
            "squash message carries the title: {subject}"
        );
        finish(f).await;
    }

    // Fast-forward only: the target advances to the source head.
    {
        let f = build_fixture(false).await;
        let (status, intent) = create_merge_intent(&f, "ff_only", &f.feature_head).await;
        assert_eq!(status, StatusCode::CREATED);
        let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
        set_intent_executing(&f.pool, op).await;

        let oid = expect_merged(execute_intent(&f.state, op).await.unwrap());
        assert_eq!(oid, f.feature_head);
        assert_eq!(main_tip(&f).await, f.feature_head);
        finish(f).await;
    }
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn second_call_returns_already_merged_without_a_second_ref_update() {
    let f = build_fixture(false).await;
    let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
    assert_eq!(status, StatusCode::CREATED);
    let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
    set_intent_executing(&f.pool, op).await;

    let oid = expect_merged(execute_intent(&f.state, op).await.unwrap());
    let second = execute_intent(&f.state, op).await.unwrap();
    assert_eq!(second, MergeOutcome::AlreadyMerged { oid: oid.clone() });

    let sequence: i64 =
        sqlx::query_scalar("SELECT journal_sequence FROM merge_intents WHERE operation_id = $1")
            .bind(op)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    let refs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ref_updates WHERE repository_id = $1 AND journal_sequence = $2",
    )
    .bind(f.repo_id)
    .bind(sequence)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        refs, 1,
        "the second call must not journal a second ref update"
    );

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn execute_intent_conflicts_and_leaves_the_ref() {
    let f = build_fixture(true).await;
    let before = main_tip(&f).await;

    // The API refuses a conflicting merge up front and records a `conflicted`
    // intent. Drive that row to `executing` so the worker's own safety-net path
    // (`execute_intent` -> `MergeOutcome::Conflicted`) stays covered.
    let (status, body) = create_merge_intent(&f, "merge", &f.feature_head).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["state"], "conflicted");
    let op: Uuid = body["operation_id"].as_str().unwrap().parse().unwrap();
    set_intent_executing(&f.pool, op).await;

    let outcome = execute_intent(&f.state, op).await.unwrap();
    assert_eq!(
        outcome,
        MergeOutcome::Conflicted {
            paths: vec!["README.md".to_owned()]
        }
    );
    assert_eq!(main_tip(&f).await, before, "the ref must not move");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn stale_cases_return_stale_and_leave_the_ref() {
    // Target moved: a new commit lands on main after the intent is created.
    {
        let f = build_fixture(false).await;
        let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
        assert_eq!(status, StatusCode::CREATED);
        let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
        set_intent_executing(&f.pool, op).await;
        advance_branch(&f, "main", "main2.txt", "main2\n").await;
        let before = main_tip(&f).await;
        let outcome = execute_intent(&f.state, op).await.unwrap();
        assert_eq!(
            outcome,
            MergeOutcome::Stale {
                reason: "target moved".into()
            }
        );
        assert_eq!(main_tip(&f).await, before);
        finish(f).await;
    }

    // Source moved: a new commit lands on the feature branch.
    {
        let f = build_fixture(false).await;
        let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
        assert_eq!(status, StatusCode::CREATED);
        let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
        set_intent_executing(&f.pool, op).await;
        advance_branch(&f, "feature", "feat2.txt", "feat2\n").await;
        let before = main_tip(&f).await;
        let outcome = execute_intent(&f.state, op).await.unwrap();
        assert_eq!(
            outcome,
            MergeOutcome::Stale {
                reason: "source moved".into()
            }
        );
        assert_eq!(main_tip(&f).await, before);
        finish(f).await;
    }

    // Not executing: the intent is still queued.
    {
        let f = build_fixture(false).await;
        let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
        assert_eq!(status, StatusCode::CREATED);
        let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
        let before = main_tip(&f).await;
        let outcome = execute_intent(&f.state, op).await.unwrap();
        assert_eq!(
            outcome,
            MergeOutcome::Stale {
                reason: "intent is queued".into()
            }
        );
        assert_eq!(main_tip(&f).await, before);
        finish(f).await;
    }

    // The pull request was closed after the intent moved to executing.
    {
        let f = build_fixture(false).await;
        let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
        assert_eq!(status, StatusCode::CREATED);
        let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
        set_intent_executing(&f.pool, op).await;
        request(
            &f.app,
            "PATCH",
            &format!("{}/{}", repo_href(&f.org_slug, &f.repo_name), f.number),
            Some(&f.token),
            None,
            json!({"state": "closed"}),
        )
        .await;
        let before = main_tip(&f).await;
        let outcome = execute_intent(&f.state, op).await.unwrap();
        assert_eq!(
            outcome,
            MergeOutcome::Stale {
                reason: "pull request not open".into()
            }
        );
        assert_eq!(main_tip(&f).await, before);
        finish(f).await;
    }

    // The repository was deleted after the intent was queued.
    {
        let f = build_fixture(false).await;
        let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
        assert_eq!(status, StatusCode::CREATED);
        let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
        set_intent_executing(&f.pool, op).await;
        sqlx::query("UPDATE repositories SET status = 'deleting' WHERE id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .unwrap();
        let before = main_tip(&f).await;
        let outcome = execute_intent(&f.state, op).await.unwrap();
        assert_eq!(
            outcome,
            MergeOutcome::Stale {
                reason: "repository not active".into()
            }
        );
        assert_eq!(main_tip(&f).await, before);
        finish(f).await;
    }

    // The actor's grant was revoked.
    {
        let f = build_fixture(false).await;
        let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
        assert_eq!(status, StatusCode::CREATED);
        let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
        set_intent_executing(&f.pool, op).await;
        sqlx::query(
            "UPDATE grants SET revoked_at = now(), revoked_by = $1 \
             WHERE subject_id = $2 AND revoked_at IS NULL",
        )
        .bind(f.owner_id)
        .bind(f.owner_id)
        .execute(&f.pool)
        .await
        .unwrap();
        let before = main_tip(&f).await;
        let outcome = execute_intent(&f.state, op).await.unwrap();
        assert_eq!(
            outcome,
            MergeOutcome::Stale {
                reason: "actor no longer authorized".into()
            }
        );
        assert_eq!(main_tip(&f).await, before);
        finish(f).await;
    }

    // Branch protection changed: adding a rule bumps the policy generation.
    {
        let f = build_fixture(false).await;
        let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
        assert_eq!(status, StatusCode::CREATED);
        let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
        set_intent_executing(&f.pool, op).await;
        let (status, _) = request(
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
        assert_eq!(status, StatusCode::CREATED);
        let before = main_tip(&f).await;
        let outcome = execute_intent(&f.state, op).await.unwrap();
        assert_eq!(
            outcome,
            MergeOutcome::Stale {
                reason: "branch protection changed".into()
            }
        );
        assert_eq!(main_tip(&f).await, before);
        finish(f).await;
    }

    // A new approval changes the checks/approvals digest the intent recorded.
    {
        let f = build_fixture(false).await;
        let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
        assert_eq!(status, StatusCode::CREATED);
        let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
        set_intent_executing(&f.pool, op).await;
        let reviewer = add_member(&f.pool, f.org_id, "write").await;
        let reviewer_token = fixture_session(&f.pool, reviewer).await;
        approve(&f, f.number, "approved", &f.feature_head, &reviewer_token).await;
        let before = main_tip(&f).await;
        let outcome = execute_intent(&f.state, op).await.unwrap();
        assert_eq!(
            outcome,
            MergeOutcome::Stale {
                reason: "approvals or checks changed".into()
            }
        );
        assert_eq!(main_tip(&f).await, before);
        finish(f).await;
    }
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn two_concurrent_calls_for_one_intent_merge_exactly_once() {
    let f = build_fixture(false).await;
    let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
    assert_eq!(status, StatusCode::CREATED);
    let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
    set_intent_executing(&f.pool, op).await;

    let (a, b) = tokio::join!(execute_intent(&f.state, op), execute_intent(&f.state, op),);
    let outcomes = [a.unwrap(), b.unwrap()];
    let merged = outcomes
        .iter()
        .filter(|o| matches!(o, MergeOutcome::Merged { .. }))
        .count();
    let already = outcomes
        .iter()
        .filter(|o| matches!(o, MergeOutcome::AlreadyMerged { .. }))
        .count();
    assert_eq!((merged, already), (1, 1), "outcomes: {outcomes:?}");

    let sequence: i64 =
        sqlx::query_scalar("SELECT journal_sequence FROM merge_intents WHERE operation_id = $1")
            .bind(op)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    let refs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ref_updates WHERE repository_id = $1 AND journal_sequence = $2",
    )
    .bind(f.repo_id)
    .bind(sequence)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(refs, 1, "the target moved exactly once");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn two_different_intents_on_one_target_serialize() {
    let f = build_fixture(false).await;

    // A second feature branch and pull request, both targeting main.
    let tw = f.work.to_str().unwrap();
    git_ok(git_cmd(&["-C", tw, "checkout", "-q", "main"])).await;
    git_ok(git_cmd(&["-C", tw, "checkout", "-q", "-b", "feature2"])).await;
    std::fs::write(f.work.join("feat2.txt"), "feature2\n").unwrap();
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
        "feature2",
    ]))
    .await;
    let feature2_head = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "core.hooksPath=/dev/null",
        "push",
        "--",
        f.repo_path_str(),
        "feature2",
    ]))
    .await;
    let (status, pull2) = request(
        &f.app,
        "POST",
        &repo_href(&f.org_slug, &f.repo_name),
        Some(&f.token),
        None,
        json!({"title": "pull2", "source_branch": "feature2", "target_branch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pull2}");
    let number2 = pull2["number"].as_i64().unwrap();

    let (s1, intent1) = create_merge_intent(&f, "merge", &f.feature_head).await;
    assert_eq!(s1, StatusCode::CREATED);
    let (s2, intent2) = create_merge_intent_for(&f, number2, "merge", &feature2_head).await;
    assert_eq!(s2, StatusCode::CREATED);
    let op1: Uuid = intent1["operation_id"].as_str().unwrap().parse().unwrap();
    let op2: Uuid = intent2["operation_id"].as_str().unwrap().parse().unwrap();
    set_intent_executing(&f.pool, op1).await;
    set_intent_executing(&f.pool, op2).await;

    let (a, b) = tokio::join!(execute_intent(&f.state, op1), execute_intent(&f.state, op2),);
    let outcomes = [a.unwrap(), b.unwrap()];
    let merged = outcomes
        .iter()
        .filter(|o| matches!(o, MergeOutcome::Merged { .. }))
        .count();
    let stale = outcomes
        .iter()
        .filter(|o| {
            matches!(
                o,
                MergeOutcome::Stale { reason } if reason == "target moved"
            )
        })
        .count();
    assert_eq!((merged, stale), (1, 1), "outcomes: {outcomes:?}");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn unknown_intent_returns_failed() {
    let f = build_fixture(false).await;
    let outcome = execute_intent(&f.state, Uuid::new_v4()).await.unwrap();
    assert_eq!(
        outcome,
        MergeOutcome::Failed {
            reason: "merge intent not found".into()
        }
    );
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn ff_only_on_diverged_branches_is_refused_up_front() {
    // The conflict fixture diverges main and feature, so a fast-forward-only
    // merge cannot advance main. The intent is refused synchronously instead
    // of being queued and later going stale.
    let f = build_fixture(true).await;
    let (status, body) = create_merge_intent(&f, "ff_only", &f.feature_head).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "target is not an ancestor of the source");

    let before = main_tip(&f).await;
    let (status, _) = request(
        &f.app,
        "GET",
        &merge_href(&f.org_slug, &f.repo_name, f.number),
        Some(&f.token),
        None,
        serde_json::json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(main_tip(&f).await, before);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn a_merge_that_crosses_the_tenant_total_is_refused_and_the_ref_stays() {
    assert_merge_quota_refusal(0, MERGE_TEST_QUOTA, "organization").await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn a_merge_that_crosses_the_repository_limit_is_refused_and_the_ref_stays() {
    assert_merge_quota_refusal(MERGE_TEST_QUOTA, 0, "repository").await;
}

const MERGE_TEST_QUOTA: u64 = 8 * 1024 * 1024;

async fn assert_merge_quota_refusal(repository_limit: u64, organization_limit: u64, scope: &str) {
    let f = build_fixture_with(false, repository_limit, organization_limit).await;
    // Leave eight bytes free. Creating the merge commit must exceed the
    // active quota even though both source and target already fit.
    let objects = f.repo_path.join("objects");
    let used = githearth_git::layout::dir_size(&objects, None).unwrap();
    std::fs::create_dir_all(objects.join("pack")).unwrap();
    std::fs::write(
        objects.join("pack/ballast.pack"),
        vec![0u8; (MERGE_TEST_QUOTA - used - 8) as usize],
    )
    .unwrap();

    let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
    assert_eq!(status, StatusCode::CREATED, "{intent}");
    let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
    set_intent_executing(&f.pool, op).await;
    let before = main_tip(&f).await;
    match execute_intent(&f.state, op).await.unwrap() {
        MergeOutcome::Failed { reason } => assert!(
            reason.contains(&format!("{scope} storage quota exceeded")),
            "{reason}"
        ),
        other => panic!("expected {scope} storage quota refusal, got {other:?}"),
    }
    assert_eq!(main_tip(&f).await, before);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn a_required_check_flipping_after_the_intent_is_stale() {
    let f = build_fixture(false).await;

    // Require a passing status on the prepared candidate.
    request(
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
    let candidate =
        prepare_candidate(&f, "merge", &f.feature_head, &main_tip(&f).await, None).await;
    candidate_status(&f, &candidate, "success").await;

    let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
    assert_eq!(status, StatusCode::CREATED);
    let op: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
    set_intent_executing(&f.pool, op).await;

    // The check flips to failure before the worker revalidates the intent.
    candidate_status(&f, &candidate, "failure").await;

    let before = main_tip(&f).await;
    let outcome = execute_intent(&f.state, op).await.unwrap();
    assert_eq!(
        outcome,
        MergeOutcome::Stale {
            reason: "approvals or checks changed".into()
        }
    );
    assert_eq!(main_tip(&f).await, before);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn u39_queue_requires_fresh_evidence_and_publishes_the_tested_commit() {
    let f = build_fixture(false).await;
    let (status, rule) = request(
        &f.app, "POST",
        &format!("/api/v1/organizations/{}/repositories/{}/protection", f.org_slug, f.repo_name),
        Some(&f.token), None,
        json!({"pattern": "main", "require_pull_request": true, "require_merge_queue": true,
               "required_approvals": 1, "required_status_checks": ["ci"], "dismiss_stale_approvals": false}),
    ).await;
    assert_eq!(status, StatusCode::CREATED, "{rule}");
    let reviewer = add_member(&f.pool, f.org_id, "write").await;
    let reviewer_token = fixture_session(&f.pool, reviewer).await;
    let target = main_tip(&f).await;
    let first = prepare_candidate(&f, "merge", &f.feature_head, &target, Some("initial-u39")).await;
    assert_eq!(
        review_candidate(&f, &first, &reviewer_token).await,
        StatusCode::CREATED
    );
    candidate_status(&f, &first, "success").await;
    let (status, earlier_intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
    assert_eq!(status, StatusCode::CREATED, "{earlier_intent}");
    assert_eq!(earlier_intent["candidate_oid"], first["candidate_oid"]);

    let moved_target = advance_branch(&f, "main", "target-flag", "on\n").await;
    let reissued =
        prepare_candidate(&f, "merge", &f.feature_head, &target, Some("initial-u39")).await;
    assert_eq!(
        reissued, first,
        "lost replies replay the original candidate"
    );
    assert_eq!(
        review_candidate(&f, &first, &reviewer_token).await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        githearth_server::merge_worker::run_once(&f.state, Some(f.repo_id))
            .await
            .unwrap(),
        1
    );
    let earlier_state: (String, String) =
        sqlx::query_as("SELECT state, failure_reason FROM merge_intents WHERE operation_id = $1")
            .bind(
                earlier_intent["operation_id"]
                    .as_str()
                    .unwrap()
                    .parse::<Uuid>()
                    .unwrap(),
            )
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(earlier_state, ("stale".into(), "target moved".into()));
    assert_eq!(main_tip(&f).await, moved_target);
    assert_eq!(
        create_merge_intent(&f, "merge", &f.feature_head).await.0,
        StatusCode::FORBIDDEN
    );

    let current = prepare_candidate(&f, "merge", &f.feature_head, &moved_target, None).await;
    assert_ne!(first["id"], current["id"]);
    assert_ne!(first["candidate_oid"], current["candidate_oid"]);
    let exact = current["candidate_oid"].as_str().unwrap();
    assert_eq!(
        commit_parents(&f, exact).await,
        [exact, &moved_target, &f.feature_head]
    );
    let (status, _) = request(
        &f.app,
        "GET",
        &format!(
            "/api/v1/organizations/{}/repositories/{}/tree/{exact}",
            f.org_slug, f.repo_name
        ),
        Some(&f.token),
        None,
        Value::Null,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "authorized clients can inspect the prepared tree"
    );

    // This fixture check fails when the merged tree contains both the
    // source's feature and the target's flag. Each tip alone passes.
    for (commit, expected) in [
        (&f.feature_head[..], "success"),
        (&moved_target, "success"),
        (exact, "failure"),
    ] {
        let state = combined_tree_check(&f, commit).await;
        assert_eq!(state, expected, "{commit}");
        if commit == exact {
            candidate_status(&f, &current, state).await;
        } else {
            assert_eq!(
                request(
                    &f.app,
                    "POST",
                    &format!(
                        "/api/v1/organizations/{}/repositories/{}/commits/{commit}/statuses",
                        f.org_slug, f.repo_name
                    ),
                    Some(&f.token),
                    None,
                    json!({"context": "ci", "state": state}),
                )
                .await
                .0,
                StatusCode::CREATED
            );
        }
    }
    assert_eq!(
        review_candidate(&f, &current, &reviewer_token).await,
        StatusCode::CREATED
    );
    assert_eq!(
        create_merge_intent(&f, "merge", &f.feature_head).await.0,
        StatusCode::FORBIDDEN
    );

    // Fix the target-side incompatibility. The passing check now comes from
    // the final merged tree, and the previous approval still cannot count.
    let repaired_target = advance_branch(&f, "main", "target-flag", "off\n").await;
    let final_candidate =
        prepare_candidate(&f, "merge", &f.feature_head, &repaired_target, None).await;
    let exact = final_candidate["candidate_oid"].as_str().unwrap();
    let result = combined_tree_check(&f, exact).await;
    assert_eq!(result, "success");
    candidate_status(&f, &final_candidate, result).await;
    assert_eq!(
        create_merge_intent(&f, "merge", &f.feature_head).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        review_candidate(&f, &final_candidate, &reviewer_token).await,
        StatusCode::CREATED
    );
    let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
    assert_eq!(status, StatusCode::CREATED, "{intent}");
    assert_eq!(intent["candidate_oid"], exact);
    assert_eq!(
        githearth_server::merge_worker::run_once(&f.state, Some(f.repo_id))
            .await
            .unwrap(),
        1
    );
    assert_eq!(main_tip(&f).await, exact);
    let recorded: String =
        sqlx::query_scalar("SELECT result_oid FROM merge_intents WHERE operation_id = $1")
            .bind(
                intent["operation_id"]
                    .as_str()
                    .unwrap()
                    .parse::<Uuid>()
                    .unwrap(),
            )
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(recorded, exact);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn u39_fast_forward_requires_fresh_checks_even_when_the_commit_oid_is_the_same() {
    let f = build_fixture(false).await;
    let target = main_tip(&f).await;
    let head = advance_branch(&f, "feature", "more", "more\n").await;
    let (status, response) = request(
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
    assert_eq!(status, StatusCode::CREATED, "{response}");
    let first = prepare_candidate(&f, "ff_only", &head, &target, None).await;
    candidate_status(&f, &first, "success").await;
    let update = format!("{}:refs/heads/main", f.feature_head);
    git_ok(git_cmd(&[
        "-C",
        f.work.to_str().unwrap(),
        "-c",
        "core.hooksPath=/dev/null",
        "push",
        f.repo_path_str(),
        &update,
    ]))
    .await;
    let second = prepare_candidate(&f, "ff_only", &head, &f.feature_head, None).await;
    assert_ne!(first["id"], second["id"]);
    assert_eq!(first["candidate_oid"], second["candidate_oid"]);
    assert_eq!(
        create_merge_intent(&f, "ff_only", &head).await.0,
        StatusCode::FORBIDDEN
    );
    candidate_status(&f, &second, "success").await;
    let (status, intent) = create_merge_intent(&f, "ff_only", &head).await;
    assert_eq!(status, StatusCode::CREATED, "{intent}");
    assert_eq!(
        githearth_server::merge_worker::run_once(&f.state, Some(f.repo_id))
            .await
            .unwrap(),
        1
    );
    assert_eq!(main_tip(&f).await, head);
    finish(f).await;
}

async fn pause_merge_before_publication(
    f: &Fixture,
    op: Uuid,
) -> (
    sqlx::Transaction<'static, sqlx::Postgres>,
    tokio::task::JoinHandle<MergeOutcome>,
) {
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    // Pause the worker at candidate persistence, after validation and before
    // publication, by holding the intent row it needs to update.
    let mut pause = f.pool.begin().await.unwrap();
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *pause)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM merge_intents WHERE operation_id = $1 FOR UPDATE")
        .bind(op)
        .execute(&mut *pause)
        .await
        .unwrap();
    let state = f.state.clone();
    let merge = tokio::spawn(async move { execute_intent(&state, op).await.unwrap() });
    timeout(Duration::from_secs(10), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE query LIKE 'UPDATE merge_intents SET candidate_oid = %'
                   AND $1 = ANY(pg_blocking_pids(pid)))",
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
    .expect("merge reached candidate persistence");

    (pause, merge)
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn enabling_required_checks_waits_for_validated_merge_publication() {
    use std::time::Duration;
    use tokio::time::timeout;

    let f = build_fixture(false).await;
    let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
    assert_eq!(status, StatusCode::CREATED, "{intent}");
    let op = intent["operation_id"].as_str().unwrap().parse().unwrap();
    set_intent_executing(&f.pool, op).await;
    let target = main_tip(&f).await;

    let (pause, merge) = pause_merge_before_publication(&f, op).await;

    let protection = format!(
        "/api/v1/organizations/{}/repositories/{}/protection",
        f.org_slug, f.repo_name
    );
    let (status, rule) = {
        let enable_checks = request(
            &f.app,
            "POST",
            &protection,
            Some(&f.token),
            None,
            json!({"pattern": "main", "required_status_checks": ["ci"]}),
        );
        tokio::pin!(enable_checks);
        assert!(
            timeout(Duration::from_millis(300), &mut enable_checks)
                .await
                .is_err(),
            "the policy must wait while the validated merge is publishing"
        );
        assert_eq!(main_tip(&f).await, target);
        pause.commit().await.unwrap();

        timeout(Duration::from_secs(10), &mut enable_checks)
            .await
            .unwrap()
    };
    assert_eq!(status, StatusCode::CREATED, "{rule}");
    let oid = expect_merged(merge.await.unwrap());
    assert_eq!(main_tip(&f).await, oid);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn required_status_change_before_publication_invalidates_the_merge() {
    let f = build_fixture(false).await;
    let target = main_tip(&f).await;
    let protection = format!(
        "/api/v1/organizations/{}/repositories/{}/protection",
        f.org_slug, f.repo_name
    );
    let (status, rule) = request(
        &f.app,
        "POST",
        &protection,
        Some(&f.token),
        None,
        json!({"pattern": "main", "required_status_checks": ["ci"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rule}");
    let candidate = prepare_candidate(&f, "merge", &f.feature_head, &target, None).await;
    // A scoped status with an optional context bypasses the publication lock.
    let mut publication = f.pool.begin().await.unwrap();
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('merge-publication:' || $1::uuid::text, 0))",
    )
    .bind(f.repo_id)
    .execute(&mut *publication)
    .await
    .unwrap();
    let oid = candidate["candidate_oid"].as_str().unwrap();
    let (status, body) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        request(
            &f.app,
            "POST",
            &format!(
                "/api/v1/organizations/{}/repositories/{}/commits/{oid}/statuses",
                f.org_slug, f.repo_name
            ),
            Some(&f.token),
            None,
            json!({"context": "optional", "state": "failure", "candidate_id": candidate["id"]}),
        ),
    )
    .await
    .expect("optional context bypasses the publication lock");
    assert_eq!(status, StatusCode::CREATED, "{body}");
    publication.commit().await.unwrap();
    candidate_status(&f, &candidate, "success").await;
    let (status, intent) = create_merge_intent(&f, "merge", &f.feature_head).await;
    assert_eq!(status, StatusCode::CREATED, "{intent}");
    let op = intent["operation_id"].as_str().unwrap().parse().unwrap();
    set_intent_executing(&f.pool, op).await;

    let (pause, merge) = pause_merge_before_publication(&f, op).await;
    candidate_status(&f, &candidate, "failure").await;
    pause.commit().await.unwrap();
    assert_eq!(
        merge.await.unwrap(),
        MergeOutcome::Stale {
            reason: "approvals or checks changed".into()
        }
    );
    assert_eq!(main_tip(&f).await, target);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn branch_round_trips_invalidate_candidate_checks_and_code_owner_reviews() {
    use githearth_git::journal::{Journal, Kind, Update};

    let f = build_fixture(false).await;
    let owner = add_member(&f.pool, f.org_id, "write").await;
    let owner_name: String = sqlx::query_scalar("SELECT username FROM accounts WHERE id = $1")
        .bind(owner)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    let owner_token = fixture_session(&f.pool, owner).await;
    let reviewer = add_member(&f.pool, f.org_id, "write").await;
    let reviewer_token = fixture_session(&f.pool, reviewer).await;
    let target = advance_branch(&f, "main", "CODEOWNERS", &format!("* @{owner_name}\n")).await;
    let head = &f.feature_head;
    let (status, rule) = request(
        &f.app,
        "POST",
        &format!(
            "/api/v1/organizations/{}/repositories/{}/protection",
            f.org_slug, f.repo_name
        ),
        Some(&f.token),
        None,
        json!({"pattern": "main", "required_approvals": 1,
               "require_code_owner_review": true, "required_status_checks": ["ci"],
               "dismiss_stale_approvals": false}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rule}");

    let mut candidate = prepare_candidate(&f, "merge", head, &target, None).await;
    assert_eq!(
        review_candidate(&f, &candidate, &owner_token).await,
        StatusCode::CREATED
    );
    candidate_status(&f, &candidate, "success").await;

    for (branch, original, alternate) in [
        ("feature", head.as_str(), target.as_str()),
        ("main", target.as_str(), head.as_str()),
    ] {
        let (status, intent) = create_merge_intent(&f, "merge", head).await;
        assert_eq!(status, StatusCode::CREATED, "{intent}");
        let operation_id: Uuid = intent["operation_id"].as_str().unwrap().parse().unwrap();
        let reference = format!("refs/heads/{branch}");

        // Record two committed ref transactions without replaying between
        // them, so intent execution sees the same pair of OIDs as before.
        let mut journal = Journal::open(&f.repo_path).unwrap();
        for (old, new) in [(original, alternate), (alternate, original)] {
            let operation = Uuid::new_v4();
            journal
                .append_prepared(
                    operation,
                    Some(f.owner_id),
                    vec![Update {
                        old: old.into(),
                        new: new.into(),
                        reference: reference.clone(),
                    }],
                    None,
                )
                .unwrap();
            git_ok(git_cmd(&[
                "--git-dir",
                f.repo_path_str(),
                "-c",
                "core.hooksPath=/dev/null",
                "update-ref",
                &reference,
                new,
                old,
            ]))
            .await;
            journal.append_marker(operation, Kind::Committed).unwrap();
        }
        drop(journal);
        checkpoint_fixture(&f.pool, f.repo_id, &f.repo_path).await;

        assert_eq!(
            githearth_server::merge_worker::run_once(&f.state, Some(f.repo_id))
                .await
                .unwrap(),
            1
        );
        let reason: String =
            sqlx::query_scalar("SELECT failure_reason FROM merge_intents WHERE operation_id = $1")
                .bind(operation_id)
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(reason, "prepared candidate required or changed", "{branch}");
        assert_eq!(main_tip(&f).await, target);
        assert_eq!(
            review_candidate(&f, &candidate, &owner_token).await,
            StatusCode::CONFLICT,
            "{branch}"
        );
        assert_eq!(
            create_merge_intent(&f, "merge", head).await.0,
            StatusCode::FORBIDDEN,
            "{branch}"
        );

        assert_eq!(
            post_candidate_status(&f, &candidate, "success").await.0,
            StatusCode::CONFLICT,
            "{branch}"
        );

        let fresh = prepare_candidate(&f, "merge", head, &target, None).await;
        assert_ne!(fresh["id"], candidate["id"], "{branch}");
        assert_eq!(
            review_candidate(&f, &fresh, &reviewer_token).await,
            StatusCode::CREATED
        );
        candidate_status(&f, &fresh, "success").await;
        assert_eq!(
            create_merge_intent(&f, "merge", head).await.0,
            StatusCode::FORBIDDEN,
            "a fresh check and non-owner approval cannot revive the old owner vote after the {branch} round-trip"
        );
        assert_eq!(
            review_candidate(&f, &fresh, &owner_token).await,
            StatusCode::CREATED
        );
        candidate = fresh;
    }
    let (status, intent) = create_merge_intent(&f, "merge", head).await;
    assert_eq!(status, StatusCode::CREATED, "{intent}");
    finish(f).await;
}
