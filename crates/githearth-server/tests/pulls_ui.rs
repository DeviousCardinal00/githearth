//! Pull request, review and comment page contract tests (PostgreSQL-backed).

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use githearth_server::{AppState, MIGRATOR, config::Config, connect, hash_password, router};
use http_body_util::BodyExt;
use serde_json::json;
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
    match tokio::time::timeout(
        std::time::Duration::from_secs(60),
        tokio::task::spawn_blocking(move || cmd.output()),
    )
    .await
    {
        Ok(Ok(Ok(out))) => out,
        Ok(Ok(Err(e))) => panic!("git command failed to launch: {e}"),
        Ok(Err(_)) => panic!("spawn_blocking join error"),
        Err(_) => panic!("git command timed out after 60 s"),
    }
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

fn state_repo_path(storage_root: &Path, repo_id: Uuid) -> PathBuf {
    let id_simple = repo_id.simple().to_string();
    storage_root
        .join("repositories")
        .join(&id_simple[..2])
        .join(format!("{id_simple}.git"))
}

struct Fixture {
    app: Router,
    pool: PgPool,
    storage_root: PathBuf,
    base: String,
    api_base: String,
    token: String,
    cookie: String,
    org_id: Uuid,
    org_slug: String,
    repo_name: String,
    repo_id: Uuid,
    work: PathBuf,
    feature_head: String,
    head: String,
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Option<String>, String) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        location,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

async fn get(app: &Router, path: &str, cookie: Option<&str>) -> (StatusCode, String) {
    let mut builder = Request::builder().uri(path);
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    let (status, _, body) = send(app, builder.body(Body::empty()).unwrap()).await;
    (status, body)
}

async fn post_form(
    app: &Router,
    path: &str,
    cookie: &str,
    form: &[(&str, &str)],
) -> (StatusCode, Option<String>, String) {
    let body = form
        .iter()
        .map(|(k, v)| format!("{k}={}", urlencode(v)))
        .collect::<Vec<_>>()
        .join("&");
    send(
        app,
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("cookie", cookie)
            .body(Body::from(body))
            .unwrap(),
    )
    .await
}

fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

async fn api(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let (status, _, text) = send(
        app,
        Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    (status, serde_json::from_str(&text).unwrap_or_default())
}

fn hidden(html: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let rest = &html[html.find(&marker).unwrap() + marker.len()..];
    rest[..rest.find('"').unwrap()].to_owned()
}

fn csrf(html: &str) -> String {
    hidden(html, "csrf_token")
}

fn key(html: &str) -> String {
    hidden(html, "idempotency_key")
}

async fn account(pool: &PgPool) -> (Uuid, String, String) {
    let id = Uuid::new_v4();
    let username = tag("user");
    sqlx::query("INSERT INTO accounts (id,username,password_hash) VALUES ($1,$2,$3)")
        .bind(id)
        .bind(&username)
        .bind(hash_password("password123456").unwrap())
        .execute(pool)
        .await
        .unwrap();
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    sqlx::query("INSERT INTO sessions (token_hash,account_id,expires_at) VALUES (sha256($1::bytea),$2,clock_timestamp() + interval '1 hour')")
        .bind(&token)
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    (id, username, token)
}

async fn fixture() -> Fixture {
    let storage_root = std::env::temp_dir().join(format!("githearth-pulls-ui-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&storage_root).unwrap();
    let config = Config {
        // The pagination fixture creates 31 entries and 31 comments in one minute.
        api_requests_per_account: 100,
        database_url: std::env::var("GITHEARTH_TEST_DATABASE_URL")
            .expect("set GITHEARTH_TEST_DATABASE_URL"),
        database_max_connections: 4,
        database_timeout_seconds: 3,
        storage_root: storage_root.clone(),
        ..Config::default()
    };
    let pool = connect(&config).await.unwrap();
    MIGRATOR.run(&pool).await.unwrap();
    let (owner, _, token) = account(&pool).await;
    let org_id = Uuid::new_v4();
    let org = tag("org");
    sqlx::query("INSERT INTO organizations (id,slug,name) VALUES ($1,$2,'Org')")
        .bind(org_id)
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memberships (organization_id,account_id,role) VALUES ($1,$2,'owner')")
        .bind(org_id)
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO grants (id,role,subject_kind,subject_id,scope_kind,scope_id,granted_by) VALUES ($1,'owner','account',$2,'organization',$3,$2)")
        .bind(Uuid::new_v4())
        .bind(owner)
        .bind(org_id)
        .execute(&pool)
        .await
        .unwrap();
    let app = router(AppState::new(pool.clone(), config).await.unwrap());
    let repo = tag("repo");
    let (status, body) = api(
        &app,
        "POST",
        &format!("/api/v1/organizations/{org}/repositories"),
        &token,
        json!({"name": repo}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let repo_id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let repo_path = state_repo_path(&storage_root, repo_id);

    // Build main + feature branches directly in storage.
    let work = std::env::temp_dir().join(format!("git-pulls-ui-work-{}", Uuid::new_v4()));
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
    let head = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;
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

    Fixture {
        app,
        pool,
        storage_root,
        base: format!("/organizations/{org}/repositories/{repo}"),
        api_base: format!("/api/v1/organizations/{org}/repositories/{repo}"),
        cookie: format!("githearth_session={token}"),
        token,
        org_id,
        org_slug: org,
        repo_name: repo,
        repo_id,
        work,
        feature_head,
        head,
    }
}

async fn finish(f: Fixture) {
    let _ = std::fs::remove_dir_all(&f.storage_root);
    let _ = std::fs::remove_dir_all(&f.work);
    f.pool.close().await;
}

/// Adds a browser-session account with the given organization role.
async fn member_with_username(f: &Fixture, role: &str) -> (String, String) {
    let (id, username, token) = account(&f.pool).await;
    sqlx::query(
        "INSERT INTO memberships (organization_id,account_id,role) VALUES ($1,$2,'member')",
    )
    .bind(f.org_id)
    .bind(id)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO grants (id,role,subject_kind,subject_id,scope_kind,scope_id,granted_by) VALUES ($1,$2,'account',$3,'organization',$4,$3)")
        .bind(Uuid::new_v4())
        .bind(role)
        .bind(id)
        .bind(f.org_id)
        .execute(&f.pool)
        .await
        .unwrap();
    (username, format!("githearth_session={token}"))
}

/// Adds a browser-session account with the given organization role, returning its cookie.
async fn member_cookie(f: &Fixture, role: &str) -> String {
    let (id, _, token) = account(&f.pool).await;
    sqlx::query(
        "INSERT INTO memberships (organization_id,account_id,role) VALUES ($1,$2,'member')",
    )
    .bind(f.org_id)
    .bind(id)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO grants (id,role,subject_kind,subject_id,scope_kind,scope_id,granted_by) VALUES ($1,$2,'account',$3,'organization',$4,$3)")
        .bind(Uuid::new_v4())
        .bind(role)
        .bind(id)
        .bind(f.org_id)
        .execute(&f.pool)
        .await
        .unwrap();
    format!("githearth_session={token}")
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn create_view_comment_and_review_through_forms() {
    let f = fixture().await;
    let (status, repo_page) = get(&f.app, &f.base, Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(repo_page.contains(&format!("{}/pulls\"", f.base)));

    let (status, form) = get(&f.app, &format!("{}/pulls/new", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(form.contains("<label for=\"source_repository\">"));
    assert!(form.contains("<label for=\"source_branch\">"));
    assert!(form.contains("<label for=\"target_branch\">"));
    assert!(
        form.contains(&format!("This repository ({})", f.repo_name)),
        "{form}"
    );
    let token = csrf(&form);
    let (status, location, _) = post_form(
        &f.app,
        &format!("{}/pulls", f.base),
        &f.cookie,
        &[
            ("csrf_token", &token),
            ("idempotency_key", &key(&form)),
            ("source_branch", "feature"),
            ("target_branch", "main"),
            ("title", "<script>x</script> broken"),
            ("body", "Steps & details"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = location.unwrap();
    assert_eq!(location, format!("{}/pulls/1", f.base));

    let (status, page) = get(&f.app, &location, Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("&lt;script&gt;x&lt;/script&gt; broken"));
    assert!(!page.contains("<script>x"));
    assert!(page.contains("Steps &amp; details"));
    assert!(page.contains("No comments yet."));
    assert!(page.contains("No reviews yet."));
    assert!(page.contains(&f.feature_head));
    assert!(page.contains(&f.head));
    assert!(page.contains("<dt>Approvals</dt>"));
    // The inline and general comment fields have distinct ids and labels.
    assert_eq!(page.matches("id=\"comment\"").count(), 1, "{page}");
    assert_eq!(page.matches("id=\"inline-comment\"").count(), 1, "{page}");
    assert_eq!(page.matches("for=\"comment\"").count(), 1, "{page}");
    assert_eq!(page.matches("for=\"inline-comment\"").count(), 1, "{page}");

    // Request and remove a reviewer through the page.
    let (reviewer_name, _reviewer_cookie) = member_with_username(&f, "write").await;
    assert!(page.contains("Request a review from"), "{page}");
    let (status, location, body) = post_form(
        &f.app,
        &format!("{}/pulls/1/reviewers", f.base),
        &f.cookie,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", &key(&page)),
            ("reviewer", &reviewer_name),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(location.unwrap(), format!("{}/pulls/1", f.base));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pull_request_review_requests WHERE pull_request_id = \
         (SELECT id FROM pull_requests WHERE repository_id = $1 AND number = 1)",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert!(page.contains(&reviewer_name), "{page}");
    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/reviewers/{}/delete", f.base, reviewer_name),
        &f.cookie,
        &[("csrf_token", &csrf(&page))],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pull_request_review_requests WHERE pull_request_id = \
         (SELECT id FROM pull_requests WHERE repository_id = $1 AND number = 1)",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(count, 0);

    // Unknown reviewer and unknown removal render their 404 pages; a bad CSRF
    // token is refused before any lookup.
    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    let (status, _, body) = post_form(
        &f.app,
        &format!("{}/pulls/1/reviewers", f.base),
        &f.cookie,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", &key(&page)),
            ("reviewer", "no-such-reviewer"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (status, _, body) = post_form(
        &f.app,
        &format!("{}/pulls/1/reviewers/no-such-reviewer/delete", f.base),
        &f.cookie,
        &[("csrf_token", &csrf(&page))],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/reviewers", f.base),
        &f.cookie,
        &[
            ("csrf_token", "wrong"),
            ("idempotency_key", &key(&page)),
            ("reviewer", &reviewer_name),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A protection rule that the pull request does not satisfy explains why
    // the merge control is unavailable instead of hiding it silently.
    sqlx::query(
        "INSERT INTO branch_protection_rules (id, repository_id, pattern, required_approvals, created_by) \
         VALUES ($1, $2, 'main', 1, (SELECT author_id FROM pull_requests WHERE repository_id = $2 AND number = 1))",
    )
    .bind(Uuid::new_v4())
    .bind(f.repo_id)
    .execute(&f.pool)
    .await
    .unwrap();
    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert!(page.contains("Merging is blocked"), "{page}");

    // Add a comment.
    let (status, location, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/comments", f.base),
        &f.cookie,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", &key(&page)),
            ("body", "first <b>comment</b>"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (_, page) = get(&f.app, &location.unwrap(), Some(&f.cookie)).await;
    assert!(page.contains("first &lt;b&gt;comment&lt;/b&gt;"));

    // Submit a review at the head (commit_id is a hidden field on the page).
    // The author cannot approve their own PR, so a write member reviews.
    let commit_id = hidden(&page, "commit_id");
    assert_eq!(commit_id, f.feature_head);
    let reviewer = member_cookie(&f, "write").await;
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&reviewer)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, location, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/reviews", f.base),
        &reviewer,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", &key(&page)),
            ("verdict", "approved"),
            ("body", "looks good"),
            ("commit_id", &commit_id),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (_, page) = get(&f.app, &location.unwrap(), Some(&f.cookie)).await;
    assert!(page.contains("approved"));

    // The API sees exactly what the forms created, with the same audit events.
    let (_, detail) = api(
        &f.app,
        "GET",
        &format!("{}/pulls/1", f.api_base),
        &f.token,
        json!(null),
    )
    .await;
    assert_eq!(detail["approvals"], 1);

    assert!(page.contains(">Prepare merge candidate</button>"));
    assert!(
        !page.contains(">Merge pull request</button>"),
        "head review is informational"
    );
    let (status, location, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/merge_candidate", f.base),
        &f.cookie,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", "prepare-browser-candidate"),
            ("method", "merge"),
            ("expected_head_oid", detail["head_id"].as_str().unwrap()),
            ("expected_target_oid", detail["base_id"].as_str().unwrap()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (_, page) = get(&f.app, &location.unwrap(), Some(&reviewer)).await;
    assert!(page.contains(">Submit candidate review</button>"), "{page}");
    let form = &page[page
        .find("name=\"candidate_id\"")
        .expect("candidate review form")..];
    let candidate = hidden(&page, "candidate_id");
    let commit = hidden(form, "commit_id");
    assert_ne!(commit, f.feature_head);
    let (status, location, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/reviews", f.base),
        &reviewer,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", "review-browser-candidate"),
            ("verdict", "approved"),
            ("commit_id", &commit),
            ("candidate_id", &candidate),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (_, page) = get(&f.app, &location.unwrap(), Some(&f.cookie)).await;
    assert!(page.contains(">Merge pull request</button>"), "{page}");

    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE organization_id = $1 AND kind IN ('pull_request.created','pull_request.commented')",
    )
    .bind(f.org_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(events, 2);

    let (_, list) = get(&f.app, &format!("{}/pulls", f.base), Some(&f.cookie)).await;
    assert!(list.contains(&format!("{}/pulls/1\"", f.base)));
    assert!(list.contains("<th scope=\"col\">Title</th>"));

    // A merged pull request shows who merged it and when.
    sqlx::query(
        "UPDATE pull_requests SET state = 'merged', merged_at = now(), \
         merged_by = (SELECT author_id FROM pull_requests WHERE repository_id = $1 AND number = 1) \
         WHERE repository_id = $1 AND number = 1",
    )
    .bind(f.repo_id)
    .execute(&f.pool)
    .await
    .unwrap();
    // A merged pull request can still list a reviewer, but offers no form.
    sqlx::query(
        "INSERT INTO pull_request_review_requests (id, pull_request_id, reviewer_id, requested_by) \
         SELECT $1, pr.id, a.id, pr.author_id FROM pull_requests pr \
         JOIN accounts a ON a.username = $2 WHERE pr.repository_id = $3 AND pr.number = 1",
    )
    .bind(Uuid::new_v4())
    .bind(&reviewer_name)
    .bind(f.repo_id)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Merged by"), "{page}");
    assert!(page.contains(&reviewer_name), "{page}");
    assert!(!page.contains("Request a review from"), "{page}");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn pull_and_comment_lists_paginate() {
    let f = fixture().await;
    // Create 31 pull requests each on its own branch, and 31 comments on the first.
    for n in 1..=31 {
        let branch = format!("b{n}");
        git_ok(git_cmd(&[
            "-C",
            f.work.to_str().unwrap(),
            "checkout",
            "-q",
            "-b",
            &branch,
        ]))
        .await;
        git_ok(git_cmd(&[
            "-C",
            f.work.to_str().unwrap(),
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "--allow-empty",
            "-m",
            &format!("commit {n}"),
        ]))
        .await;
        let repo_path = state_repo_path(&f.storage_root, f.repo_id);
        git_ok(git_cmd(&[
            "-C",
            f.work.to_str().unwrap(),
            "-c",
            "core.hooksPath=/dev/null",
            "push",
            "--",
            repo_path.to_str().unwrap(),
            &branch,
        ]))
        .await;
        let (status, _) = api(
            &f.app,
            "POST",
            &format!("{}/pulls", f.api_base),
            &f.token,
            json!({"title": format!("pull {n}"), "source_branch": branch, "target_branch": "main"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    for i in 1..=31 {
        let (status, _) = api(
            &f.app,
            "POST",
            &format!("{}/pulls/1/comments", f.api_base),
            &f.token,
            json!({"body": format!("comment {i}")}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }

    let (_, first) = get(&f.app, &format!("{}/pulls", f.base), Some(&f.cookie)).await;
    assert!(first.contains("pull 31<"));
    assert!(!first.contains("pull 1<"));
    let next_url = format!("{}/pulls?state=open&amp;after=2", f.base);
    assert!(first.contains(&next_url), "{first}");
    let (_, second) = get(&f.app, &next_url.replace("&amp;", "&"), Some(&f.cookie)).await;
    assert!(second.contains("pull 1<"));
    assert!(second.contains("First page"));
    assert!(!second.contains("rel=\"next\""));

    let (_, closed) = get(
        &f.app,
        &format!("{}/pulls?state=closed", f.base),
        Some(&f.cookie),
    )
    .await;
    assert!(closed.contains("No pull requests."));

    let (_, pull) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert!(pull.contains("comment 30<"));
    assert!(!pull.contains("comment 31<"));
    let (_, more) = get(
        &f.app,
        &format!("{}/pulls/1?after=30", f.base),
        Some(&f.cookie),
    )
    .await;
    assert!(more.contains("comment 31<"));
    assert!(more.contains("First comments"));
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn forms_require_session_csrf_and_valid_input() {
    let f = fixture().await;
    let (status, _) = get(&f.app, &format!("{}/pulls", f.base), None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls", f.base),
        &f.cookie,
        &[("csrf_token", "wrong"), ("title", "t")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls", f.base),
        &f.cookie,
        &[("title", "t")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (_, form) = get(&f.app, &format!("{}/pulls/new", f.base), Some(&f.cookie)).await;
    let token = csrf(&form);
    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls", f.base),
        &f.cookie,
        &[
            ("csrf_token", &token),
            ("source_branch", "feature"),
            ("target_branch", "main"),
            ("title", "no key"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let k = key(&form);
    let (status, _, page) = post_form(
        &f.app,
        &format!("{}/pulls", f.base),
        &f.cookie,
        &[
            ("csrf_token", &token),
            ("idempotency_key", &k),
            ("source_branch", "feature"),
            ("target_branch", "main"),
            ("title", "   "),
            ("body", "kept text"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(page.contains("role=\"alert\""));
    assert!(page.contains("kept text"));
    assert_eq!(
        key(&page),
        k,
        "the re-rendered form keeps its idempotency key"
    );

    // A missing branch (valid names, but source does not exist) re-renders too
    // via the API conflict-to-page mapping, not a 500.
    let (_, form) = get(&f.app, &format!("{}/pulls/new", f.base), Some(&f.cookie)).await;
    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls", f.base),
        &f.cookie,
        &[
            ("csrf_token", &csrf(&form)),
            ("idempotency_key", &key(&form)),
            ("source_branch", "nope"),
            ("target_branch", "main"),
            ("title", "x"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (status, _) = get(&f.app, &format!("{}/pulls/abc", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn resubmitted_forms_do_not_duplicate() {
    let f = fixture().await;
    let (_, form) = get(&f.app, &format!("{}/pulls/new", f.base), Some(&f.cookie)).await;
    let (token, k) = (csrf(&form), key(&form));
    let fields = [
        ("csrf_token", token.as_str()),
        ("idempotency_key", k.as_str()),
        ("source_branch", "feature"),
        ("target_branch", "main"),
        ("title", "double click"),
    ];
    let (first, first_location, _) =
        post_form(&f.app, &format!("{}/pulls", f.base), &f.cookie, &fields).await;
    let (second, second_location, _) =
        post_form(&f.app, &format!("{}/pulls", f.base), &f.cookie, &fields).await;
    assert_eq!(
        (first, second),
        (StatusCode::SEE_OTHER, StatusCode::SEE_OTHER)
    );
    assert_eq!(first_location, second_location);

    let (_, page) = get(&f.app, &first_location.unwrap(), Some(&f.cookie)).await;
    let (token, k) = (csrf(&page), key(&page));
    let fields = [
        ("csrf_token", token.as_str()),
        ("idempotency_key", k.as_str()),
        ("body", "once"),
    ];
    for _ in 0..2 {
        let (status, _, _) = post_form(
            &f.app,
            &format!("{}/pulls/1/comments", f.base),
            &f.cookie,
            &fields,
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    let counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM pull_requests p JOIN repositories r ON r.id = p.repository_id WHERE r.organization_id = $1), \
                (SELECT count(*) FROM pull_request_comments c JOIN pull_requests p ON p.id = c.pull_request_id JOIN repositories r ON r.id = p.repository_id WHERE r.organization_id = $1), \
                (SELECT count(*) FROM audit_events WHERE organization_id = $1 AND kind IN ('pull_request.created','pull_request.commented'))",
    )
    .bind(f.org_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(counts, (1, 1, 2));
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn edited_resubmit_with_the_same_key_shows_the_422_notice_and_keeps_the_text() {
    let f = fixture().await;
    let (_, form) = get(&f.app, &format!("{}/pulls/new", f.base), Some(&f.cookie)).await;
    let (token, k) = (csrf(&form), key(&form));

    // The first submit succeeds.
    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls", f.base),
        &f.cookie,
        &[
            ("csrf_token", &token),
            ("idempotency_key", &k),
            ("source_branch", "feature"),
            ("target_branch", "main"),
            ("title", "first title"),
            ("body", "kept text"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // Resubmitting the same key with an edited title re-renders the form with
    // the friendly notice and the user's text.
    let (status, _, page) = post_form(
        &f.app,
        &format!("{}/pulls", f.base),
        &f.cookie,
        &[
            ("csrf_token", &token),
            ("idempotency_key", &k),
            ("source_branch", "feature"),
            ("target_branch", "main"),
            ("title", "second title"),
            ("body", "kept text"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        page.contains("This form was already submitted. Reload the page to start a new one."),
        "{page}"
    );
    assert!(page.contains("kept text"), "{page}");
    assert_eq!(key(&page), k, "the re-rendered form keeps its key");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn comment_resubmit_with_the_same_key_shows_the_422_notice() {
    let f = fixture().await;
    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/pulls", f.api_base),
        &f.token,
        json!({"title": "p", "source_branch": "feature", "target_branch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    let (token, k) = (csrf(&page), key(&page));

    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/comments", f.base),
        &f.cookie,
        &[
            ("csrf_token", &token),
            ("idempotency_key", &k),
            ("body", "first comment"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, _, page) = post_form(
        &f.app,
        &format!("{}/pulls/1/comments", f.base),
        &f.cookie,
        &[
            ("csrf_token", &token),
            ("idempotency_key", &k),
            ("body", "edited comment"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        page.contains("This form was already submitted. Reload the page to start a new one."),
        "{page}"
    );
    assert!(page.contains("edited comment"), "{page}");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn review_resubmit_with_the_same_key_shows_the_422_notice() {
    let f = fixture().await;
    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/pulls", f.api_base),
        &f.token,
        json!({"title": "p", "source_branch": "feature", "target_branch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // The author cannot approve their own pull request, so a write member reviews.
    let reviewer = member_cookie(&f, "write").await;
    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&reviewer)).await;
    let (token, k, commit_id) = (csrf(&page), key(&page), hidden(&page, "commit_id"));

    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/reviews", f.base),
        &reviewer,
        &[
            ("csrf_token", &token),
            ("idempotency_key", &k),
            ("verdict", "approved"),
            ("body", ""),
            ("commit_id", &commit_id),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, _, page) = post_form(
        &f.app,
        &format!("{}/pulls/1/reviews", f.base),
        &reviewer,
        &[
            ("csrf_token", &token),
            ("idempotency_key", &k),
            ("verdict", "approved"),
            ("body", "changed"),
            ("commit_id", &commit_id),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        page.contains("This form was already submitted. Reload the page to start a new one."),
        "{page}"
    );

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn merged_pull_header_shows_the_badge_once_and_not_the_raw_state() {
    let f = fixture().await;
    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/pulls", f.api_base),
        &f.token,
        json!({"title": "merged pull", "source_branch": "feature", "target_branch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    // Scoped to this fixture's repository: tests share one database.
    sqlx::query(
        "UPDATE pull_requests SET state = 'merged' WHERE repository_id = $1 AND number = 1",
    )
    .bind(f.repo_id)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        page.contains("<span class=\"badge\">Merged</span>"),
        "{page}"
    );
    assert!(!page.contains("Merged merged"), "{page}");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn unrelated_users_get_404() {
    let f = fixture().await;
    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/pulls", f.api_base),
        &f.token,
        json!({"title": "private", "source_branch": "feature", "target_branch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (_, _, stranger) = account(&f.pool).await;
    let cookie = format!("githearth_session={stranger}");
    for path in ["/pulls", "/pulls/new", "/pulls/1"] {
        let (status, _) = get(&f.app, &format!("{}{path}", f.base), Some(&cookie)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    finish(f).await;
}

async fn open_pull(f: &Fixture) {
    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/pulls", f.api_base),
        &f.token,
        json!({"title": "mergeable", "source_branch": "feature", "target_branch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

fn form_with_field<'a>(page: &'a str, field: &str) -> &'a str {
    let field_at = page.find(&format!("id=\"{field}\"")).unwrap();
    let start = page[..field_at].rfind("<form ").unwrap();
    page[start..].split_once("</form>").unwrap().0
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn pull_checks_show_the_latest_result_per_context_on_the_current_head() {
    let f = fixture().await;
    open_pull(&f).await;
    let checks = format!("{}/commits/{}/statuses", f.api_base, f.feature_head);
    for result in [
        json!({"context":"build","state":"pending","description":"superseded build"}),
        json!({"context":"build","state":"success","description":"compiled & linked","target_url":"https://ci.example.test/build?r=1&view=full"}),
        json!({"context":"review","state":"pending"}),
    ] {
        assert_eq!(
            api(&f.app, "POST", &checks, &f.token, result).await.0,
            StatusCode::CREATED
        );
    }
    let path = format!("{}/pulls/1", f.base);
    let (status, page) = get(&f.app, &path, Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    let section = page
        .split_once("<h2>Checks</h2>")
        .unwrap()
        .1
        .split_once("</ul>")
        .unwrap()
        .0;
    assert!(section.contains(">success</span> build"));
    assert!(section.contains("compiled &amp; linked"));
    assert!(section.contains("href=\"https://ci.example.test/build?r=1&amp;view=full\""));
    assert!(section.contains(">pending</span> review"));
    assert!(!section.contains("superseded build"));
    advance_feature(&f).await;
    let (status, updated) = get(&f.app, &path, Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!updated.contains("<h2>Checks</h2>"));
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn reviewer_can_correct_an_empty_comment_or_review_in_its_original_form() {
    let f = fixture().await;
    open_pull(&f).await;
    let reviewer = member_cookie(&f, "write").await;
    let path = format!("{}/pulls/1", f.base);
    for (field, endpoint, text, error) in [
        (
            "comment",
            "comments",
            "Corrected general comment",
            "A comment must be",
        ),
        (
            "review",
            "reviews",
            "Corrected review feedback",
            "A reviewer verdict is required",
        ),
    ] {
        let action = format!("{path}/{endpoint}");
        let (status, page) = get(&f.app, &path, Some(&reviewer)).await;
        assert_eq!(status, StatusCode::OK);
        let form = form_with_field(&page, field);
        let original_key = key(form);
        let token = csrf(form);
        let head = f.feature_head.as_str();
        let mut fields = vec![
            ("csrf_token", token.as_str()),
            ("idempotency_key", original_key.as_str()),
        ];
        if endpoint == "reviews" {
            assert_eq!(hidden(form, "commit_id"), head);
            fields.extend([("verdict", "commented"), ("commit_id", head)]);
        }
        fields.push(("body", "   "));
        let (status, _, refused) = post_form(&f.app, &action, &reviewer, &fields).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(refused.contains(error));
        let corrected = form_with_field(&refused, field);
        assert_eq!(key(corrected), original_key);
        if endpoint == "reviews" {
            assert!(corrected.contains("value=\"commented\" selected"));
        }
        fields.pop();
        fields.push(("body", text));
        let (status, location, _) = post_form(&f.app, &action, &reviewer, &fields).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(location.as_deref(), Some(path.as_str()));
        let (_, page) = get(&f.app, &path, Some(&reviewer)).await;
        assert_eq!(page.matches(text).count(), 1);
    }
    finish(f).await;
}

/// Adds a commit to the feature branch (bypassing the hooks), moving the pull
/// request's head.
async fn advance_feature(f: &Fixture) {
    let repo_path = state_repo_path(&f.storage_root, f.repo_id);
    std::fs::write(f.work.join("more.txt"), "more\n").unwrap();
    git_ok(git_cmd(&[
        "-C",
        f.work.to_str().unwrap(),
        "add",
        "more.txt",
    ]))
    .await;
    git_ok(git_cmd(&[
        "-C",
        f.work.to_str().unwrap(),
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-m",
        "more",
    ]))
    .await;
    git_ok(git_cmd(&[
        "-C",
        f.work.to_str().unwrap(),
        "-c",
        "core.hooksPath=/dev/null",
        "push",
        "--",
        repo_path.to_str().unwrap(),
        "feature",
    ]))
    .await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn approving_an_older_commit_is_marked_on_the_page() {
    let f = fixture().await;
    open_pull(&f).await;

    // A write member approves at the current head.
    let reviewer = member_cookie(&f, "write").await;
    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&reviewer)).await;
    let commit_id = hidden(&page, "commit_id");
    assert_eq!(commit_id, f.feature_head);
    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/reviews", f.base),
        &reviewer,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", &key(&page)),
            ("verdict", "approved"),
            ("body", ""),
            ("commit_id", &commit_id),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // Before the head moves, the approval is not marked stale.
    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&reviewer)).await;
    assert!(!page.contains("approved an older commit"), "{page}");

    // After the head moves, the earlier approval is on an older commit.
    advance_feature(&f).await;
    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&reviewer)).await;
    assert!(page.contains("approved an older commit"), "{page}");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn merge_form_shows_only_for_permitted_viewers_on_an_open_pull_request() {
    let f = fixture().await;
    open_pull(&f).await;

    // The owner (write) sees the merge form on the open pull request.
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("name=\"method\""), "{page}");
    assert!(page.contains("Merge pull request"), "{page}");
    assert!(page.contains("Fast-forward only"), "{page}");

    // A read-only member sees no merge form.
    let reader = member_cookie(&f, "read").await;
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&reader)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!page.contains("name=\"method\""), "{page}");
    assert!(!page.contains("Merge pull request"), "{page}");

    // A closed pull request shows no merge form, even to the owner.
    sqlx::query(
        "UPDATE pull_requests SET state = 'closed', closed_at = now() WHERE repository_id = $1 AND number = 1",
    )
    .bind(f.repo_id)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!page.contains("name=\"method\""), "{page}");
    assert!(!page.contains("Merge pull request"), "{page}");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn merge_form_hidden_when_the_source_branch_is_deleted() {
    let f = fixture().await;
    open_pull(&f).await;

    // The owner sees the merge form while the source branch exists.
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Merge pull request"), "{page}");

    // Delete the source branch; the merge would fail with 422 branch_missing,
    // so the page must no longer offer it.
    let repo_path = state_repo_path(&f.storage_root, f.repo_id);
    git_ok(git_cmd(&[
        "-C",
        f.work.to_str().unwrap(),
        "-c",
        "core.hooksPath=/dev/null",
        "push",
        "--",
        repo_path.to_str().unwrap(),
        ":feature",
    ]))
    .await;
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!page.contains("name=\"method\""), "{page}");
    assert!(!page.contains("Merge pull request"), "{page}");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn submitting_the_merge_form_queues_an_intent_and_redirects() {
    let f = fixture().await;
    open_pull(&f).await;

    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    let token = csrf(&page);
    let expected_head_oid = hidden(&page, "expected_head_oid");
    assert_eq!(expected_head_oid, f.feature_head);

    let (status, location, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/merge", f.base),
        &f.cookie,
        &[
            ("csrf_token", &token),
            ("idempotency_key", &key(&page)),
            ("method", "squash"),
            ("expected_head_oid", &expected_head_oid),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some(format!("{}/pulls/1", f.base).as_str())
    );

    // The page now shows the queued state and no merge form.
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Merge: Queued"), "{page}");
    assert!(!page.contains("name=\"method\""), "{page}");

    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM merge_intents WHERE repository_id = $1")
            .bind(f.repo_id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(count, 1);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn a_wrong_merge_csrf_is_refused_and_queues_nothing() {
    let f = fixture().await;
    open_pull(&f).await;

    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/merge", f.base),
        &f.cookie,
        &[
            ("csrf_token", "wrong"),
            ("idempotency_key", &format!("{}", Uuid::new_v4().simple())),
            ("method", "merge"),
            ("expected_head_oid", &f.feature_head),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM merge_intents WHERE repository_id = $1")
            .bind(f.repo_id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(count, 0);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn a_failed_intent_reason_is_shown_escaped_and_the_form_returns() {
    let f = fixture().await;
    open_pull(&f).await;

    // Queue an intent, then mark it failed with a reason carrying markup.
    let (status, intent) = api(
        &f.app,
        "POST",
        &format!("{}/pulls/1/merge", f.api_base),
        &f.token,
        json!({"method": "merge", "expected_head_oid": f.feature_head}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let operation_id = intent["operation_id"].as_str().unwrap().to_string();
    sqlx::query(
        "UPDATE merge_intents SET state = 'failed', failure_reason = $1 WHERE operation_id = $2",
    )
    .bind("<b>boom</b> & <script>x</script>")
    .bind(Uuid::parse_str(&operation_id).unwrap())
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Merge: Failed"), "{page}");
    assert!(
        page.contains("&lt;b&gt;boom&lt;/b&gt; &amp; &lt;script&gt;x&lt;/script&gt;"),
        "{page}"
    );
    assert!(!page.contains("<b>boom</b>"), "{page}");
    // A failed intent is terminal, so the form returns.
    assert!(page.contains("name=\"method\""), "{page}");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn a_read_only_member_cannot_merge_through_the_form() {
    let f = fixture().await;
    open_pull(&f).await;

    let reader = member_cookie(&f, "read").await;
    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&reader)).await;
    let (status, _, body) = post_form(
        &f.app,
        &format!("{}/pulls/1/merge", f.base),
        &reader,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", &format!("{}", Uuid::new_v4().simple())),
            ("method", "merge"),
            ("expected_head_oid", &f.feature_head),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        body.contains("You may not merge this pull request."),
        "{body}"
    );

    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM merge_intents WHERE repository_id = $1")
            .bind(f.repo_id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(count, 0);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn an_invalid_merge_method_re_renders_the_form_and_queues_nothing() {
    let f = fixture().await;
    open_pull(&f).await;

    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    let (status, _, body) = post_form(
        &f.app,
        &format!("{}/pulls/1/merge", f.base),
        &f.cookie,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", &key(&page)),
            ("method", "not_a_method"),
            ("expected_head_oid", &f.feature_head),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("Choose a merge method"), "{body}");

    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM merge_intents WHERE repository_id = $1")
            .bind(f.repo_id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(count, 0);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn merging_a_pull_with_an_open_intent_shows_a_conflict_notice() {
    let f = fixture().await;
    open_pull(&f).await;

    // Queue an intent through the API, so a second merge attempt sees it.
    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/pulls/1/merge", f.api_base),
        &f.token,
        json!({"method": "merge", "expected_head_oid": f.feature_head}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    let (status, _, body) = post_form(
        &f.app,
        &format!("{}/pulls/1/merge", f.base),
        &f.cookie,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", &key(&page)),
            ("method", "rebase"),
            ("expected_head_oid", &f.feature_head),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        body.contains("This pull request cannot be merged right now."),
        "{body}"
    );

    finish(f).await;
}

/// Returns the id of the first comment in the pull request's comment list.
async fn first_comment_id(f: &Fixture) -> String {
    let (status, list) = api(
        &f.app,
        "GET",
        &format!("{}/pulls/1/comments", f.api_base),
        &f.token,
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    list["items"][0]["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn inline_comment_renders_and_applies_a_suggestion() {
    let f = fixture().await;
    open_pull(&f).await;

    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Files changed"), "{page}");
    assert!(page.contains("name=\"path\""), "{page}");
    assert!(page.contains("name=\"side\""), "{page}");

    // Add an anchored comment carrying a suggestion.
    let (status, location, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/comments", f.base),
        &f.cookie,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", &key(&page)),
            ("commit_id", &f.feature_head),
            ("path", "feat.txt"),
            ("line", "1"),
            ("side", "new"),
            ("body", "```suggestion\nFEATURE\n```"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (_, page) = get(&f.app, &location.unwrap(), Some(&f.cookie)).await;
    assert!(
        page.contains("on <code>feat.txt</code> line 1 (new)"),
        "{page}"
    );
    assert!(page.contains("<pre class=\"card\">FEATURE"), "{page}");
    assert!(page.contains(">Apply suggestion</button>"), "{page}");
    assert!(page.contains(">Resolve</button>"), "{page}");

    let comment_id = first_comment_id(&f).await;

    // Apply the suggestion: the head moves and the comment turns outdated.
    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/comments/{comment_id}/apply", f.base),
        &f.cookie,
        &[("csrf_token", &csrf(&page))],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let repo_path = state_repo_path(&f.storage_root, f.repo_id);
    let new_head = git_output(git_cmd(&[
        "--git-dir",
        repo_path.to_str().unwrap(),
        "rev-parse",
        "feature",
    ]))
    .await;
    assert_ne!(new_head, f.feature_head);
    let content = git_output(git_cmd(&[
        "--git-dir",
        repo_path.to_str().unwrap(),
        "cat-file",
        "blob",
        &format!("{new_head}:feat.txt"),
    ]))
    .await;
    assert_eq!(content, "FEATURE");

    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert!(page.contains("outdated"), "{page}");
    assert!(!page.contains(">Apply suggestion</button>"), "{page}");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn replies_to_earlier_comments_are_rendered_with_a_marker() {
    let f = fixture().await;
    open_pull(&f).await;

    let root_body = format!("root-{}", Uuid::new_v4().simple());
    let reply_body = format!("reply-{}", Uuid::new_v4().simple());

    // Enough filler that the root lands on the second page while a reply to it
    // lands on the third, so the reply's page no longer holds its root.
    for i in 0..30 {
        let (status, _) = api(
            &f.app,
            "POST",
            &format!("{}/pulls/1/comments", f.api_base),
            &f.token,
            json!({"body": format!("filler-{i}")}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }

    let (status, root) = api(
        &f.app,
        "POST",
        &format!("{}/pulls/1/comments", f.api_base),
        &f.token,
        json!({"body": root_body}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let root_id = root["id"].as_str().unwrap().to_owned();

    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/pulls/1/comments", f.api_base),
        &f.token,
        json!({"body": reply_body, "in_reply_to": root_id}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // The reply sits on the page after its root: the root is the first item of
    // `?after=30`, so the marker must point there rather than at the first page.
    let (status, page) = get(
        &f.app,
        &format!("{}/pulls/1?after=31", f.base),
        Some(&f.cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains(&reply_body), "{page}");
    assert!(
        page.contains(&format!(
            "reply to <a href=\"{}/pulls/1?after=30#comment-{root_id}\">an earlier comment</a>",
            f.base
        )),
        "{page}"
    );
    assert!(!page.contains(&root_body), "root stays on its own page");

    // Follow the marker back to the full thread, where the reply appears once beneath its root.
    let (status, thread) = get(
        &f.app,
        &format!("{}/pulls/1?after=30", f.base),
        Some(&f.cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (before, after) = thread
        .split_once(&root_body)
        .expect("the linked page shows the root");
    assert!(!before.contains(&reply_body));
    assert_eq!(after.matches(&reply_body).count(), 1);
    assert!(!after.contains("an earlier comment</a>"));

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn resolve_and_unresolve_through_forms() {
    let f = fixture().await;
    open_pull(&f).await;

    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/comments", f.base),
        &f.cookie,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", &key(&page)),
            ("body", "a thread"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let comment_id = first_comment_id(&f).await;

    // Resolve the thread through the form.
    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/comments/{comment_id}/resolve", f.base),
        &f.cookie,
        &[("csrf_token", &csrf(&page))],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert!(page.contains("(resolved)"), "{page}");
    assert!(page.contains(">Unresolve</button>"), "{page}");
    assert!(!page.contains(">Resolve</button>"), "{page}");

    // Unresolve it again.
    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/comments/{comment_id}/unresolve", f.base),
        &f.cookie,
        &[("csrf_token", &csrf(&page))],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (_, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert!(!page.contains("(resolved)"), "{page}");
    assert!(page.contains(">Resolve</button>"), "{page}");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn resolve_apply_and_inline_controls_require_permission() {
    let f = fixture().await;
    open_pull(&f).await;

    // An anchored comment carrying a suggestion gives the page resolve and
    // apply controls to render (or hide) for each viewer.
    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/pulls/1/comments", f.api_base),
        &f.token,
        json!({
            "body": "```suggestion\nFEATURE\n```",
            "commit_id": f.feature_head,
            "path": "feat.txt",
            "line": 1,
            "side": "new",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // The owner can resolve, apply and comment inline.
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains(">Resolve</button>"), "{page}");
    assert!(page.contains(">Apply suggestion</button>"), "{page}");
    assert!(page.contains("name=\"path\""), "{page}");

    // A read-only member may comment inline, but may not resolve or apply.
    let reader = member_cookie(&f, "read").await;
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&reader)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!page.contains(">Resolve</button>"), "{page}");
    assert!(!page.contains(">Unresolve</button>"), "{page}");
    assert!(!page.contains(">Apply suggestion</button>"), "{page}");
    assert!(
        page.contains("name=\"path\""),
        "read members can comment inline"
    );

    // A closed pull request still accepts comments, but resolve and apply are
    // refused (409), so their controls must not render either.
    sqlx::query(
        "UPDATE pull_requests SET state = 'closed', closed_at = now() \
         WHERE repository_id = $1 AND number = 1",
    )
    .bind(f.repo_id)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!page.contains(">Resolve</button>"), "{page}");
    assert!(!page.contains(">Unresolve</button>"), "{page}");
    assert!(!page.contains(">Apply suggestion</button>"), "{page}");
    assert!(
        page.contains("name=\"path\""),
        "closed pull requests still accept inline comments"
    );

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn auto_merge_button_enables_and_cancels_through_the_form() {
    let f = fixture().await;
    open_pull(&f).await;
    // Require an approval so enabling auto-merge does not immediately raise a
    // merge intent (which would otherwise keep the enable form hidden).
    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/protection", f.api_base),
        &f.token,
        json!({"pattern": "main", "required_approvals": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Enable auto-merge"), "{page}");

    // Enable auto-merge through the form (its own CSRF token and a fresh key).
    let (status, location, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/auto_merge", f.base),
        &f.cookie,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", "auto-merge-key-1"),
            ("method", "squash"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some(format!("{}/pulls/1", f.base).as_str())
    );

    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Auto-merge enabled"), "{page}");

    // Cancel auto-merge through the form.
    let (status, _, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/auto_merge/cancel", f.base),
        &f.cookie,
        &[
            ("csrf_token", &csrf(&page)),
            ("idempotency_key", "auto-merge-cancel-key-1"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Enable auto-merge"), "{page}");

    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auto_merges WHERE pull_request_id IN \
            (SELECT id FROM pull_requests WHERE repository_id = $1 AND number = 1)",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(count, 0);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn disable_auto_merge_form_is_only_shown_to_closers() {
    let f = fixture().await;
    open_pull(&f).await;
    // Require an approval so enabling auto-merge does not immediately raise a
    // merge intent, keeping the auto-merge pending for the page.
    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/protection", f.api_base),
        &f.token,
        json!({"pattern": "main", "required_approvals": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // The owner enables auto-merge.
    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/pulls/1/auto_merge", f.api_base),
        &f.token,
        json!({"method": "merge"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // The owner (who may close) sees the disable form.
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Auto-merge enabled"), "{page}");
    assert!(page.contains("Disable auto-merge"), "{page}");

    // A read-only member sees auto-merge is on, but no disable form.
    let reader = member_cookie(&f, "read").await;
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&reader)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Auto-merge enabled"), "{page}");
    assert!(!page.contains("Disable auto-merge"), "{page}");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn queue_position_is_shown_on_the_pull_request_page() {
    let f = fixture().await;
    open_pull(&f).await;

    // Require a merge queue on main, then enqueue the pull request.
    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/protection", f.api_base),
        &f.token,
        json!({"pattern": "main", "require_merge_queue": true}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, intent) = api(
        &f.app,
        "POST",
        &format!("{}/pulls/1/merge", f.api_base),
        &f.token,
        json!({"method": "merge", "expected_head_oid": f.feature_head}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{intent}");
    assert_eq!(intent["in_queue"], true);

    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Merge queue position: 1"), "{page}");
    assert!(page.contains("Cancel queued merge"), "{page}");

    // The queued intent can be cancelled through the page.
    let (status, location, _) = post_form(
        &f.app,
        &format!("{}/pulls/1/merge/cancel", f.base),
        &f.cookie,
        &[("csrf_token", &csrf(&page))],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{location:?}");
    assert_eq!(location.unwrap(), format!("{}/pulls/1", f.base));
    let (status, intent) = api(
        &f.app,
        "GET",
        &format!("{}/pulls/1/merge", f.api_base),
        &f.token,
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(intent["state"], "cancelled");

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn ff_only_on_a_non_fast_forwardable_pull_is_refused_up_front() {
    let f = fixture().await;
    open_pull(&f).await;

    // Move main past the feature branch so it is no longer an ancestor of the
    // pull request head.
    let repo_path = state_repo_path(&f.storage_root, f.repo_id);
    let tw = f.work.to_str().unwrap();
    git_ok(git_cmd(&["-C", tw, "checkout", "-q", "main"])).await;
    std::fs::write(f.work.join("main-only.txt"), "main\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "main-only.txt"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-m",
        "advance main",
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

    let (status, body) = api(
        &f.app,
        "POST",
        &format!("{}/pulls/1/merge", f.api_base),
        &f.token,
        json!({"method": "ff_only", "expected_head_oid": f.feature_head}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "target is not an ancestor of the source");

    // No intent was queued.
    let (status, _) = api(
        &f.app,
        "GET",
        &format!("{}/pulls/1/merge", f.api_base),
        &f.token,
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn a_fork_pull_request_can_be_created_from_the_browser_form() {
    let f = fixture().await;
    let fork_name = tag("fork");
    let (status, fork) = api(
        &f.app,
        "POST",
        &format!("{}/forks", f.api_base),
        &f.token,
        json!({"organization": f.org_slug, "name": fork_name}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{fork}");
    let fork_id = fork["id"].as_str().unwrap();

    let (status, form) = get(&f.app, &format!("{}/pulls/new", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    let spec = format!("{}/{}", f.org_slug, fork_name);
    assert!(form.contains("name=\"source_repository\""), "{form}");
    assert!(
        form.contains(&format!("value=\"{spec}\""))
            || form.contains(&format!("value=\"{spec}\" selected")),
        "{form}"
    );

    let (status, location, _) = post_form(
        &f.app,
        &format!("{}/pulls", f.base),
        &f.cookie,
        &[
            ("csrf_token", &csrf(&form)),
            ("idempotency_key", &key(&form)),
            ("source_repository", &spec),
            ("source_branch", "feature"),
            ("target_branch", "main"),
            ("title", "from a fork"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location.unwrap(), format!("{}/pulls/1", f.base));

    let (status, detail) = api(
        &f.app,
        "GET",
        &format!("{}/pulls/1", f.api_base),
        &f.token,
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["source_repository_id"], fork_id);
    assert_ne!(detail["source_repository_id"], f.repo_id.to_string());

    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn draft_and_read_only_pages_do_not_claim_a_protection_failure() {
    let f = fixture().await;
    let (status, _) = api(
        &f.app,
        "POST",
        &format!("{}/pulls", f.api_base),
        &f.token,
        json!({"title": "draft", "source_branch": "feature", "target_branch": "main", "draft": true}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&f.cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!page.contains("Merging is blocked"), "{page}");
    assert!(!page.contains("Request a review from"), "{page}");

    // A read-only member may view but not merge; the page must not tell them
    // the protection requirements failed.
    let reader = member_cookie(&f, "read").await;
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&reader)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!page.contains("Merging is blocked"), "{page}");

    // A reader cannot request reviewers, so the controls are not offered.
    sqlx::query("UPDATE pull_requests SET draft = false WHERE repository_id = $1 AND number = 1")
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .unwrap();
    let (status, page) = get(&f.app, &format!("{}/pulls/1", f.base), Some(&reader)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!page.contains("Request a review from"), "{page}");

    finish(f).await;
}
