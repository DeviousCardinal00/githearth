//! Repository browsing API contract tests (PostgreSQL-backed).
//!
//! Fixture repositories are created through the repository API, then filled by
//! a plain `git` CLI in a temporary work tree pushing directly to the storage
//! path — never through HTTP.

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use githearth_server::{AppState, MIGRATOR, config::Config, connect, router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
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

async fn request(
    app: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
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
    repo_path: PathBuf,
    owner: Uuid,
    org_id: Uuid,
    org_slug: String,
    token: String,
    repo_name: String,
    root_commit: String,
    rename_commit: String,
    head: String,
}

/// One repository with a rich history: nested dirs, a binary file, a >1 MiB
/// file, a symlink, a rename, a branch, a tag, a merge commit and unicode,
/// space and `<script>` file names.
async fn build_fixture() -> Fixture {
    build_fixture_with_config(Config::default()).await
}

async fn build_fixture_with_config(config: Config) -> Fixture {
    let storage_root = std::env::temp_dir().join(format!("githearth-browse-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&storage_root).unwrap();
    let config = Config {
        database_url: std::env::var("GITHEARTH_TEST_DATABASE_URL")
            .expect("set GITHEARTH_TEST_DATABASE_URL"),
        database_max_connections: 4,
        database_timeout_seconds: 3,
        storage_root: storage_root.clone(),
        ..config
    };
    let pool = connect(&config).await.unwrap();
    MIGRATOR.run(&pool).await.unwrap();

    let owner = fixture_account(&pool, &tag("owner")).await;
    let token = fixture_session(&pool, owner).await;
    let (org_id, org_slug) = fixture_organization(&pool, owner).await;

    let state = AppState::new(pool.clone(), config).await.unwrap();
    let app = router(state);

    let repo_name = tag("repo");
    let (status, body) = request(
        &app,
        "POST",
        &format!("/api/v1/organizations/{org_slug}/repositories"),
        Some(&token),
        json!({"name": repo_name, "visibility": "private"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let repo_id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let repo_path = state_repo_path(&storage_root, repo_id);

    // Build history in a temporary work tree and push directly to storage.
    let work = std::env::temp_dir().join(format!("git-browse-work-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&work).unwrap();
    let tw = work.to_str().unwrap();
    git_ok(git_cmd(&["-C", tw, "init", "-b", "main"])).await;

    std::fs::write(work.join("README.md"), "hello\n").unwrap();
    std::fs::create_dir_all(work.join("docs")).unwrap();
    std::fs::write(work.join("docs/guide.md"), "guide\n").unwrap();
    std::fs::write(work.join("bin.dat"), [0u8, 1, 2, 3, 0, 255]).unwrap();
    std::fs::write(work.join("big.bin"), vec![b'x'; 1_100_000]).unwrap();
    std::fs::write(work.join("sp ace.txt"), "space\n").unwrap();
    std::fs::write(work.join("файл.txt"), "unicode\n").unwrap();
    std::fs::write(work.join("<script>alert(1).txt"), "xss\n").unwrap();
    std::fs::write(work.join("latin1.txt"), [0xFF, 0xFE]).unwrap();
    std::fs::write(work.join("utf8.txt"), "é").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("README.md", work.join("link")).unwrap();

    git_ok(git_cmd(&["-C", tw, "add", "-A"])).await;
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
    let root_commit = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;
    git_ok(git_cmd(&["-C", tw, "tag", "v1.0", &root_commit])).await;

    // A gitlink (submodule) entry pointing at the just-created commit, and one
    // pointing at a commit that does not exist in this repository.
    git_ok(git_cmd(&[
        "-C",
        tw,
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("160000,{root_commit},submod"),
    ]))
    .await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "update-index",
        "--add",
        "--cacheinfo",
        "160000,1111111111111111111111111111111111111111,submod-missing",
    ]))
    .await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-m",
        "add submodule",
    ]))
    .await;

    git_ok(git_cmd(&["-C", tw, "mv", "README.md", "renamed.md"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-m",
        "rename",
    ]))
    .await;
    let rename_commit = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;

    git_ok(git_cmd(&[
        "-C",
        tw,
        "checkout",
        "-q",
        "-b",
        "feature",
        &root_commit,
    ]))
    .await;
    std::fs::write(work.join("feature.txt"), "feature\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "feature.txt"])).await;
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

    git_ok(git_cmd(&["-C", tw, "checkout", "-q", "main"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "merge",
        "--no-ff",
        "feature",
        "-m",
        "merge feature",
    ]))
    .await;
    let head = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;

    // Direct storage pushes bypass GitHearth, so skip its ref-transaction hooks.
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
        "v1.0",
    ]))
    .await;

    std::fs::remove_dir_all(&work).unwrap();

    Fixture {
        app,
        pool,
        storage_root,
        repo_path,
        owner,
        org_id,
        org_slug,
        token,
        repo_name,
        root_commit,
        rename_commit,
        head,
    }
}

impl Fixture {
    fn base(&self) -> String {
        format!(
            "/api/v1/organizations/{}/repositories/{}",
            self.org_slug, self.repo_name
        )
    }
}

async fn finish(fixture: Fixture) {
    let _ = std::fs::remove_dir_all(&fixture.storage_root);
    fixture.pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn refs_lists_branches_tags_and_default_branch() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/refs", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["default_branch"], "main");
    let branches: Vec<String> = body["branches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["name"].as_str().unwrap().to_owned())
        .collect();
    assert!(branches.contains(&"main".to_owned()));
    assert!(branches.contains(&"feature".to_owned()));
    let tags: Vec<String> = body["tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(tags, vec!["v1.0".to_owned()]);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn tree_lists_directories_first_with_kind_and_size() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/tree/main", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let entries = body["entries"].as_array().unwrap();
    assert_eq!(entries[0]["name"], "docs");
    assert_eq!(entries[0]["kind"], "tree");
    let bin = entries.iter().find(|e| e["name"] == "bin.dat").unwrap();
    assert_eq!(bin["kind"], "blob");
    assert_eq!(bin["size"], 6);
    let link = entries.iter().find(|e| e["name"] == "link").unwrap();
    assert_eq!(link["kind"], "symlink");
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn oversized_tree_listing_returns_413_loose_and_packed() {
    let f = build_fixture().await;
    let repo = f.repo_path.to_str().unwrap();
    let blob = git_output(git_cmd(&[
        "--git-dir",
        repo,
        "rev-parse",
        &format!("{}:README.md", f.root_commit),
    ]))
    .await;
    let raw_id = hex::decode(blob).unwrap();
    let input = f.storage_root.join("large-tree");
    {
        let mut data = std::io::BufWriter::new(std::fs::File::create(&input).unwrap());
        let padding = "x".repeat(94);
        // The rendered listing exceeds 1 MiB with these names even though
        // the raw tree fits under the scoped tree reader's metadata cap.
        for index in 0..7_000 {
            write!(data, "100644 {index:06}{padding}\0").unwrap();
            data.write_all(&raw_id).unwrap();
        }
        data.flush().unwrap();
    }
    let mut hash = git_cmd(&[
        "--git-dir",
        repo,
        "hash-object",
        "-t",
        "tree",
        "-w",
        "--stdin",
    ]);
    hash.stdin(std::fs::File::open(input).unwrap());
    let tree = git_output(hash).await;
    let commit = git_output(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit-tree",
        &tree,
        "-m",
        "wide tree",
    ]))
    .await;
    git_ok(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "core.hooksPath=/dev/null",
        "update-ref",
        "refs/heads/wide",
        &commit,
    ]))
    .await;
    let (fanout, name) = tree.split_at(2);
    let loose_tree = f.repo_path.join("objects").join(fanout).join(name);
    let (_, legacy) = issue_token(&f, &["repo:read"], None, &[]).await;
    let repo_id = repository_id(&f, &f.repo_name).await;
    let (_, scoped) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;
    for packed in [false, true] {
        if packed {
            git_ok(git_cmd(&["--git-dir", repo, "repack", "-ad", "--window=0"])).await;
        }
        assert_eq!(loose_tree.exists(), !packed);
        for (credential, token) in [
            ("session", &f.token),
            ("legacy", &legacy),
            ("scoped", &scoped),
        ] {
            let (status, body) = tokio::time::timeout(
                Duration::from_secs(5),
                request(
                    &f.app,
                    "GET",
                    &format!("{}/tree/wide", f.base()),
                    Some(token),
                    Value::Null,
                ),
            )
            .await
            .unwrap_or_else(|_| panic!("{credential}, packed={packed}: exceeded 5 seconds"));
            assert_eq!(
                status,
                StatusCode::PAYLOAD_TOO_LARGE,
                "{credential}, packed={packed}: {body}"
            );
            assert_eq!(body, json!({"error": "response too large"}));
        }
    }
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn nested_tree_and_text_blob() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/tree/main?path=docs", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["entries"][0]["name"], "guide.md");

    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/blob/main?path=docs/guide.md", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["text"], "guide\n");
    assert!(body["base64"].is_null());
    assert_eq!(body["id"].as_str().unwrap().len(), 40);
    let (status, by_commit) = request(
        &f.app,
        "GET",
        &format!("{}/blob/{}?path=docs/guide.md", f.base(), f.head),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(by_commit, body);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn legacy_tree_and_blob_honor_replacements_and_tagged_blob_uses_original_commit() {
    let f = build_fixture().await;
    let repo = f.repo_path.to_str().unwrap();
    let original_blob = git_output(git_cmd(&[
        "--git-dir",
        repo,
        "rev-parse",
        &format!("{}:renamed.md", f.head),
    ]))
    .await;
    let replacement_blob = git_output(git_cmd(&[
        "--git-dir",
        repo,
        "rev-parse",
        "main:docs/guide.md",
    ]))
    .await;
    // Simulate replacement refs present in an imported repository.
    for (original, replacement) in [
        (&f.head, &f.root_commit),
        (&original_blob, &replacement_blob),
    ] {
        git_ok(git_cmd(&[
            "--git-dir",
            repo,
            "-c",
            "core.hooksPath=/dev/null",
            "replace",
            original,
            replacement,
        ]))
        .await;
    }

    for rev in ["main", f.head.as_str()] {
        let (status, tree) = request(
            &f.app,
            "GET",
            &format!("{}/tree/{rev}", f.base()),
            Some(&f.token),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let entries = tree["entries"].as_array().unwrap();
        let readme = entries
            .iter()
            .find(|entry| entry["name"] == "README.md")
            .unwrap();
        assert!(entries.iter().all(|entry| entry["name"] != "renamed.md"));

        let (status, blob) = request(
            &f.app,
            "GET",
            &format!("{}/blob/{rev}?path=README.md", f.base()),
            Some(&f.token),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(blob["id"], readme["id"]);
        assert_eq!(blob["text"], "guide\n");
    }

    let tagged_url = format!("{}/blob/git%3Asha1%3A{}?path=renamed.md", f.base(), f.head);
    let (status, blob) = request(&f.app, "GET", &tagged_url, Some(&f.token), Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(blob["id"], original_blob);
    assert_eq!(blob["text"], "hello\n");

    let stranger = fixture_account(&f.pool, &tag("stranger")).await;
    let stranger_token = fixture_session(&f.pool, stranger).await;
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(stranger_token.as_str()), StatusCode::NOT_FOUND),
    ] {
        let (status, _) = request(&f.app, "GET", &tagged_url, token, Value::Null).await;
        assert_eq!(status, expected);
    }
    for (revision, expected) in [
        ("git:sha1:main".to_owned(), StatusCode::BAD_REQUEST),
        (
            format!("git:sha1:{}", "b".repeat(40)),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, _) = request(
            &f.app,
            "GET",
            &format!("{}/blob/{revision}?path=renamed.md", f.base()),
            Some(&f.token),
            Value::Null,
        )
        .await;
        assert_eq!(status, expected);
    }
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn legacy_revision_suffix_follows_replacement_parent() {
    let f = build_fixture().await;
    let repo = f.repo_path.to_str().unwrap();
    assert_eq!(
        git_output(git_cmd(&["--git-dir", repo, "rev-parse", "main^"])).await,
        f.rename_commit
    );
    git_ok(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "core.hooksPath=/dev/null",
        "update-ref",
        "refs/heads/original-parent",
        &f.rename_commit,
    ]))
    .await;
    let replacement = git_output(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit-tree",
        "main^{tree}",
        "-p",
        &f.root_commit,
        "-m",
        "replacement head",
    ]))
    .await;
    git_ok(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "core.hooksPath=/dev/null",
        "replace",
        &f.head,
        &replacement,
    ]))
    .await;

    let (_, legacy) = issue_token(&f, &["repo:read"], None, &[]).await;
    let repo_id = repository_id(&f, &f.repo_name).await;
    let (_, scoped) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;
    let url = format!("{}/tree/main%5E", f.base());
    for token in [&f.token, &legacy, &scoped] {
        let expected = if token == &scoped {
            &f.rename_commit
        } else {
            &f.root_commit
        };
        let direct = request(
            &f.app,
            "GET",
            &format!("{}/tree/{expected}", f.base()),
            Some(token),
            Value::Null,
        )
        .await;
        assert_eq!(direct.0, StatusCode::OK, "{}", direct.1);
        assert_eq!(direct.1["id"], expected.as_str());
        assert_eq!(
            request(&f.app, "GET", &url, Some(token), Value::Null).await,
            direct
        );
    }
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn legacy_commit_and_compare_diff_large_delta_packed_rename() {
    let f = build_fixture().await;
    let repo = f.repo_path.to_str().unwrap();
    let work = f.storage_root.join("large-rename");
    let tw = work.to_str().unwrap();
    git_ok(git_cmd(&["clone", "-q", "-b", "main", repo, tw])).await;

    // Matching, varied blocks make the two 33 MiB versions delta-packable.
    let mut content = vec![b'x'; 33 << 20];
    for (index, chunk) in content.chunks_mut(4096).enumerate() {
        chunk[..8].copy_from_slice(&(index as u64).to_le_bytes());
    }
    let mut versions = Vec::new();
    for (path, marker) in [("large.dat", b'1'), ("moved.dat", b'2')] {
        if marker == b'2' {
            git_ok(git_cmd(&["-C", tw, "rm", "large.dat"])).await;
        }
        content[1234] = marker;
        std::fs::write(work.join(path), &content).unwrap();
        git_ok(git_cmd(&["-C", tw, "add", path])).await;
        git_ok(git_cmd(&[
            "-C",
            tw,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-qm",
            path,
        ]))
        .await;
        versions.push(git_output(git_cmd(&["-C", tw, "rev-parse", &format!("HEAD:{path}")])).await);
    }
    drop(content);
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "core.hooksPath=/dev/null",
        "push",
        repo,
        "main:refs/heads/large-rename",
    ]))
    .await;
    git_ok(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "pack.threads=1",
        "repack",
        "-adf",
    ]))
    .await;
    let index = std::fs::read_dir(f.repo_path.join("objects/pack"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "idx"))
        .unwrap();
    let listing = git_output(git_cmd(&[
        "--git-dir",
        repo,
        "verify-pack",
        "-v",
        index.to_str().unwrap(),
    ]))
    .await;
    assert!(
        listing.lines().any(|line| {
            versions.iter().any(|id| line.starts_with(id)) && line.split_whitespace().count() == 7
        }),
        "the fixture must contain a delta-packed version"
    );
    let head = git_output(git_cmd(&["--git-dir", repo, "rev-parse", "large-rename"])).await;

    let (_, legacy) = issue_token(&f, &["repo:read"], None, &[]).await;
    let repo_id = repository_id(&f, &f.repo_name).await;
    let (_, scoped) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;
    for suffix in [
        format!("commit/{head}"),
        "compare/large-rename%5E...large-rename".into(),
    ] {
        let url = format!("{}/{suffix}", f.base());
        for token in [&f.token, &legacy] {
            let (status, body) = request(&f.app, "GET", &url, Some(token), Value::Null).await;
            assert_eq!(status, StatusCode::OK, "{suffix}: {body}");
            let files = body["files"].as_array().unwrap();
            assert_eq!(files.len(), 1, "{suffix}: {body}");
            assert!(files[0]["status"].as_str().unwrap().starts_with('R'));
            assert_eq!(files[0]["old_path"], "large.dat");
            assert_eq!(files[0]["new_path"], "moved.dat");
            assert!(
                files[0]["patch"].as_str().unwrap().len() <= githearth_git::browse::MAX_PATCH_BYTES
            );
        }
        let (status, body) = request(&f.app, "GET", &url, Some(&scoped), Value::Null).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{suffix}: {body}");
        assert_eq!(body["error"], "git memory limit exceeded");
    }
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn binary_blob_is_base64_and_large_blob_is_truncated() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/blob/main?path=bin.dat", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["binary"], true);
    assert!(body["base64"].is_string());

    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/blob/main?path=big.bin", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["truncated"], true);
    assert_eq!(body["size"], 1_100_000);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn unicode_space_and_script_file_names_survive_round_trip() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/blob/main?path=sp%20ace.txt", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["text"], "space\n");

    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/blob/main?path=%D1%84%D0%B0%D0%B9%D0%BB.txt", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["text"], "unicode\n");
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn commits_paginate_by_cursor() {
    let f = build_fixture().await;
    let mut cursor = None;
    let mut seen = Vec::new();
    loop {
        let url = match cursor {
            Some(c) => format!("{}/commits/main?limit=2&cursor={c}", f.base()),
            None => format!("{}/commits/main?limit=2", f.base()),
        };
        let (status, body) = request(&f.app, "GET", &url, Some(&f.token), Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        let items = body["items"].as_array().unwrap();
        assert!(items.len() <= 2);
        for item in items {
            seen.push(item["id"].as_str().unwrap().to_owned());
        }
        match body["next"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    // root + submodule + rename + feature + merge = 5 commits reachable from main.
    assert_eq!(seen.len(), 5);
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 5);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn root_commit_diff_is_against_the_empty_tree() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/commit/{}", f.base(), f.root_commit),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["parents"].as_array().unwrap().len(), 0);
    let files = body["files"].as_array().unwrap();
    let readme = files.iter().find(|f| f["new_path"] == "README.md").unwrap();
    assert_eq!(readme["status"], "A");
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn rename_is_detected_with_both_paths() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/commit/{}", f.base(), f.rename_commit),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let files = body["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert!(files[0]["status"].as_str().unwrap().starts_with('R'));
    assert_eq!(files[0]["old_path"], "README.md");
    assert_eq!(files[0]["new_path"], "renamed.md");
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn merge_commit_diffs_against_first_parent_only() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/commit/{}", f.base(), f.head),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["parents"].as_array().unwrap().len(), 2);
    let files = body["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["new_path"], "feature.txt");
    assert_eq!(files[0]["status"], "A");
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn bad_rev_and_path_syntax_400() {
    let f = build_fixture().await;
    for path in [
        format!("{}/tree/a..b", f.base()),
        format!("{}/tree/-foo", f.base()),
        format!("{}/tree/main?path=..", f.base()),
        format!("{}/tree/main?path=a/../b", f.base()),
        format!("{}/tree/main?path=a%00b", f.base()),
        format!("{}/commit/xyz", f.base()),
    ] {
        let (status, _) = request(&f.app, "GET", &path, Some(&f.token), Value::Null).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn unknown_rev_404_and_unknown_path_404() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/tree/nope", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "revision not found");

    let (status, _) = request(
        &f.app,
        "GET",
        &format!("{}/tree/main?path=nope", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn unrelated_user_and_unauthenticated_are_denied() {
    let f = build_fixture().await;
    let stranger = fixture_account(&f.pool, &tag("stranger")).await;
    let stranger_token = fixture_session(&f.pool, stranger).await;
    let (status, _) = request(
        &f.app,
        "GET",
        &format!("{}/refs", f.base()),
        Some(&stranger_token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = request(
        &f.app,
        "GET",
        &format!("{}/refs", f.base()),
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn empty_repository_returns_empty_refs_and_unknown_rev() {
    let f = build_fixture().await;
    let empty_name = tag("empty");
    let (status, _) = request(
        &f.app,
        "POST",
        &format!("/api/v1/organizations/{}/repositories", f.org_slug),
        Some(&f.token),
        json!({"name": empty_name}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let base = format!(
        "/api/v1/organizations/{}/repositories/{}",
        f.org_slug, empty_name
    );
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{base}/refs"),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["branches"].as_array().unwrap().len(), 0);
    assert_eq!(body["tags"].as_array().unwrap().len(), 0);
    assert_eq!(body["default_branch"], "main");

    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{base}/tree/main"),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "revision not found");
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn sha256_repository_browses() {
    // The create API hard-codes SHA-1, so build the SHA-256 repository on disk
    // directly against an `active` row.
    let storage_root =
        std::env::temp_dir().join(format!("githearth-browse-256-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&storage_root).unwrap();
    let config = Config {
        database_url: std::env::var("GITHEARTH_TEST_DATABASE_URL")
            .expect("set GITHEARTH_TEST_DATABASE_URL"),
        database_max_connections: 4,
        database_timeout_seconds: 3,
        storage_root: storage_root.clone(),
        ..Config::default()
    };
    let pool = connect(&config).await.unwrap();
    MIGRATOR.run(&pool).await.unwrap();
    let owner = fixture_account(&pool, &tag("sha-owner")).await;
    let token = fixture_session(&pool, owner).await;
    let (org_id, org_slug) = fixture_organization(&pool, owner).await;
    let repo_name = tag("sha256");
    let repo_id = Uuid::new_v4();
    sqlx::query("INSERT INTO repositories (id,organization_id,name,created_by,operation_id,status,visibility) VALUES ($1,$2,$3,$4,$5,'active','private')")
        .bind(repo_id)
        .bind(org_id)
        .bind(&repo_name)
        .bind(owner)
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    let state = AppState::new(pool.clone(), config).await.unwrap();
    let repo_path = state
        .storage
        .create(
            repo_id,
            Uuid::new_v4(),
            githearth_git::layout::ObjectFormat::Sha256,
        )
        .unwrap();

    let work = std::env::temp_dir().join(format!("git-browse-256-work-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&work).unwrap();
    let tw = work.to_str().unwrap();
    git_ok(git_cmd(&[
        "-C",
        tw,
        "init",
        "--object-format=sha256",
        "-b",
        "main",
    ]))
    .await;
    std::fs::write(work.join("f.txt"), "sha256\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "f.txt"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-m",
        "sha256",
    ]))
    .await;
    // Direct storage pushes bypass GitHearth, so skip its ref-transaction hooks.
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
    let head = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;
    let blob_id = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD:f.txt"])).await;
    assert_eq!(head.len(), 64);
    std::fs::remove_dir_all(&work).unwrap();

    let app = router(state);
    let base = format!("/api/v1/organizations/{org_slug}/repositories/{repo_name}");
    let (status, body) = request(
        &app,
        "GET",
        &format!("{base}/blob/main?path=f.txt"),
        Some(&token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["text"], "sha256\n");
    assert_eq!(body["id"], blob_id);
    let (status, by_commit) = request(
        &app,
        "GET",
        &format!("{base}/blob/{head}?path=f.txt"),
        Some(&token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(by_commit, body);
    let (status, tagged) = request(
        &app,
        "GET",
        &format!("{base}/blob/git:sha256:{head}?path=f.txt"),
        Some(&token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(tagged, body);
    let (status, _) = request(
        &app,
        "GET",
        &format!("{base}/blob/git:sha1:{}?path=f.txt", &head[..40]),
        Some(&token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let _ = std::fs::remove_dir_all(&storage_root);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn submodule_entry_reports_kind_commit() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/tree/main", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let submod = body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "submod")
        .unwrap();
    assert_eq!(submod["kind"], "commit");
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn invalid_utf8_blob_is_base64_not_binary() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/blob/main?path=latin1.txt", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["binary"], false);
    assert!(body["text"].is_null());
    assert!(body["base64"].is_string());
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn blob_of_directory_or_missing_path_is_404() {
    let f = build_fixture().await;
    for path in ["docs", "nope"] {
        let (status, _) = request(
            &f.app,
            "GET",
            &format!("{}/blob/main?path={path}", f.base()),
            Some(&f.token),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "path={path}");
    }
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn blob_of_submodule_path_is_404() {
    let f = build_fixture().await;
    // A gitlink whose target exists, and one whose target is absent: both are
    // "not found", never a 500.
    for path in ["submod", "submod-missing"] {
        let (status, _) = request(
            &f.app,
            "GET",
            &format!("{}/blob/main?path={path}", f.base()),
            Some(&f.token),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "path={path}");
    }
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn blob_and_log_bad_syntax_400() {
    let f = build_fixture().await;
    for path in [
        format!("{}/blob/a..b?path=x", f.base()),
        format!("{}/blob/main?path=..", f.base()),
        format!("{}/blob/main?path=a/../b", f.base()),
        format!("{}/commits/a..b", f.base()),
        format!("{}/commits/main?path=..", f.base()),
        format!("{}/commits/main?limit=0", f.base()),
        format!("{}/commits/main?limit=101", f.base()),
        // Git's `--skip` takes an int; a larger cursor must not become a 500.
        format!("{}/commits/main?cursor=2147483648", f.base()),
    ] {
        let (status, _) = request(&f.app, "GET", &path, Some(&f.token), Value::Null).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
    // The largest int cursor is a valid, empty page.
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/commits/main?cursor=2147483647", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["items"].as_array().unwrap().is_empty());
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn log_filters_by_path() {
    let f = build_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/commits/main?path=docs", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], f.root_commit);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn unknown_commit_id_is_404() {
    let f = build_fixture().await;
    let missing = "0".repeat(40);
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/commit/{missing}", f.base()),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "revision not found");
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn non_active_repository_is_404() {
    let f = build_fixture().await;
    let org_id: Uuid = sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
        .bind(&f.org_slug)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    let owner: Uuid =
        sqlx::query_scalar("SELECT account_id FROM memberships WHERE organization_id = $1 LIMIT 1")
            .bind(org_id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    let name = tag("creating");
    sqlx::query("INSERT INTO repositories (id,organization_id,name,created_by,operation_id,status,visibility) VALUES ($1,$2,$3,$4,$5,'creating','private')")
        .bind(Uuid::new_v4())
        .bind(org_id)
        .bind(&name)
        .bind(owner)
        .bind(Uuid::new_v4())
        .execute(&f.pool)
        .await
        .unwrap();
    let (status, _) = request(
        &f.app,
        "GET",
        &format!(
            "/api/v1/organizations/{}/repositories/{name}/refs",
            f.org_slug
        ),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    finish(f).await;
}

// ---- comparisons -----------------------------------------------------------

struct CompareFixture {
    app: Router,
    pool: PgPool,
    storage_root: PathBuf,
    org_slug: String,
    token: String,
    repo_name: String,
    repo_path: PathBuf,
    root: String,
}

/// A repository with diverged, conflicting, clean, unrelated, rename and
/// 260-commit histories, plus an XSS-named branch.
async fn build_compare_fixture() -> CompareFixture {
    let storage_root = std::env::temp_dir().join(format!("githearth-cmp-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&storage_root).unwrap();
    let config = Config {
        database_url: std::env::var("GITHEARTH_TEST_DATABASE_URL")
            .expect("set GITHEARTH_TEST_DATABASE_URL"),
        database_max_connections: 4,
        database_timeout_seconds: 3,
        storage_root: storage_root.clone(),
        ..Config::default()
    };
    let pool = connect(&config).await.unwrap();
    MIGRATOR.run(&pool).await.unwrap();

    let owner = fixture_account(&pool, &tag("cmp-owner")).await;
    let token = fixture_session(&pool, owner).await;
    let (_org_id, org_slug) = fixture_organization(&pool, owner).await;

    let state = AppState::new(pool.clone(), config).await.unwrap();
    let app = router(state);

    let repo_name = tag("cmp-repo");
    let (status, body) = request(
        &app,
        "POST",
        &format!("/api/v1/organizations/{org_slug}/repositories"),
        Some(&token),
        json!({"name": repo_name}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let repo_id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let repo_path = state_repo_path(&storage_root, repo_id);

    let work = std::env::temp_dir().join(format!("git-cmp-work-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&work).unwrap();
    let tw = work.to_str().unwrap();
    git_ok(git_cmd(&["-C", tw, "init", "-b", "main"])).await;

    std::fs::write(work.join("shared.txt"), "v1\n").unwrap();
    std::fs::write(work.join("base.txt"), "base\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "-A"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-q",
        "-m",
        "root",
    ]))
    .await;
    let root = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;

    git_ok(git_cmd(&["-C", tw, "mv", "base.txt", "renamed.txt"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-q",
        "-m",
        "rename",
    ]))
    .await;

    git_ok(git_cmd(&[
        "-C", tw, "checkout", "-q", "-b", "feature", &root,
    ]))
    .await;
    std::fs::write(work.join("shared.txt"), "v2f\n").unwrap();
    std::fs::write(work.join("feature.txt"), "feature\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "-A"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-q",
        "-m",
        "F1",
    ]))
    .await;

    git_ok(git_cmd(&["-C", tw, "checkout", "-q", "main"])).await;
    std::fs::write(work.join("shared.txt"), "v2m\n").unwrap();
    std::fs::write(work.join("main-only.txt"), "main\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "-A"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-q",
        "-m",
        "M2",
    ]))
    .await;

    git_ok(git_cmd(&["-C", tw, "checkout", "-q", "-b", "clean", &root])).await;
    std::fs::write(work.join("clean.txt"), "clean\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "-A"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-q",
        "-m",
        "C1",
    ]))
    .await;

    git_ok(git_cmd(&["-C", tw, "checkout", "-q", "-b", "many", &root])).await;
    for _ in 0..260 {
        git_ok(git_cmd(&[
            "-C",
            tw,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "n",
        ]))
        .await;
    }

    git_ok(git_cmd(&[
        "-C",
        tw,
        "checkout",
        "-q",
        "--orphan",
        "unrelated",
    ]))
    .await;
    git_ok(git_cmd(&["-C", tw, "rm", "-qrf", "."])).await;
    std::fs::write(work.join("u.txt"), "u\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "-A"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-q",
        "-m",
        "U1",
    ]))
    .await;

    let xss_branch = "<script>alert(1)</script>";
    git_ok(git_cmd(&[
        "-C", tw, "checkout", "-q", "-b", xss_branch, &root,
    ]))
    .await;
    std::fs::write(work.join("<script>alert(1).txt"), "x\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "-A"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-q",
        "-m",
        "X1",
    ]))
    .await;

    git_ok(git_cmd(&["-C", tw, "checkout", "-q", "main"])).await;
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
        "clean",
        "many",
        "unrelated",
        xss_branch,
    ]))
    .await;
    std::fs::remove_dir_all(&work).unwrap();

    CompareFixture {
        app,
        pool,
        storage_root,
        org_slug,
        token,
        repo_name,
        repo_path,
        root,
    }
}

impl CompareFixture {
    fn cmp(&self, spec: &str) -> String {
        format!(
            "/api/v1/organizations/{}/repositories/{}/compare/{spec}",
            self.org_slug, self.repo_name
        )
    }
}

// ---- Batch read (roadmap 9.1.a, 9.1.c) ----

async fn repository_id(f: &Fixture, name: &str) -> Uuid {
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("/api/v1/organizations/{}/repositories/{name}", f.org_slug),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["id"].as_str().unwrap().parse().unwrap()
}

/// Issue an access token from the fixture owner's session. `resource` absent
/// issues a legacy two-scope token.
async fn issue_token(
    f: &Fixture,
    scopes: &[&str],
    resource: Option<Uuid>,
    audience: &[&str],
) -> (Uuid, String) {
    let mut body = json!({"name": tag("token"), "scopes": scopes});
    if let Some(resource) = resource {
        body["resource_set"] = json!([{"type": "repository", "id": resource}]);
        body["audience"] = json!(audience);
        body["expires_in_seconds"] = json!(600);
    }
    create_token(f, body).await
}

async fn create_token(f: &Fixture, body: Value) -> (Uuid, String) {
    let (status, value) =
        request(&f.app, "POST", "/api/v1/user/tokens", Some(&f.token), body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    (
        value["id"].as_str().unwrap().parse().unwrap(),
        value["token"].as_str().unwrap().to_owned(),
    )
}

async fn batch(f: &Fixture, repo: &str, token: &str, body: Value) -> (StatusCode, Value) {
    request(
        &f.app,
        "POST",
        &format!(
            "/api/v1/organizations/{}/repositories/{repo}/batch-read",
            f.org_slug
        ),
        Some(token),
        body,
    )
    .await
}

/// A repository whose only commit holds `secret.txt`; returns its name and commit ID.
async fn secret_repository(f: &Fixture, org: &str) -> (String, String) {
    let name = tag("other");
    let (status, body) = request(
        &f.app,
        "POST",
        &format!("/api/v1/organizations/{org}/repositories"),
        Some(&f.token),
        json!({"name": name}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let work = std::env::temp_dir().join(format!("git-browse-other-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&work).unwrap();
    let tw = work.to_str().unwrap();
    git_ok(git_cmd(&["-C", tw, "init", "-b", "main"])).await;
    std::fs::write(work.join("secret.txt"), "only in the other repository\n").unwrap();
    std::fs::write(work.join("README.md"), "other readme\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "-A"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-m",
        "secret",
    ]))
    .await;
    let commit = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "core.hooksPath=/dev/null",
        "push",
        "--",
        state_repo_path(&f.storage_root, id).to_str().unwrap(),
        "main",
    ]))
    .await;
    std::fs::remove_dir_all(&work).unwrap();
    (name, commit)
}

fn assert_no_secret(body: &Value) {
    let text = body.to_string();
    assert!(!text.contains("only in the other repository"), "{text}");
    assert!(!text.contains("other readme"), "{text}");
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn scoped_browse_ignores_replacements_with_private_fork_content() {
    let f = build_fixture().await;
    let target_id = repository_id(&f, &f.repo_name).await;
    let (_, scoped) = issue_token(&f, &["repo:read"], Some(target_id), &["api"]).await;
    let (status, fork) = request(
        &f.app,
        "POST",
        &format!("{}/forks", f.base()),
        Some(&f.token),
        json!({"organization": f.org_slug, "name": tag("fork")}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{fork}");
    assert_eq!(fork["visibility"], "private");
    let fork_path = state_repo_path(
        &f.storage_root,
        fork["id"].as_str().unwrap().parse().unwrap(),
    );
    let fork_path = fork_path.to_str().unwrap();
    let work = std::env::temp_dir().join(tag("git-browse-fork"));
    let work_path = work.to_str().unwrap();
    git_ok(git_cmd(&["clone", "--", fork_path, work_path])).await;
    git_ok(git_cmd(&[
        "-C",
        work_path,
        "reset",
        "--hard",
        &f.root_commit,
    ]))
    .await;
    std::fs::write(work.join("README.md"), "other readme\n").unwrap();
    std::fs::write(work.join("secret.txt"), "only in the other repository\n").unwrap();
    git_ok(git_cmd(&["-C", work_path, "add", "-A"])).await;
    git_ok(git_cmd(&[
        "-C",
        work_path,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-m",
        "private fork change",
    ]))
    .await;
    let private_commit = git_output(git_cmd(&["-C", work_path, "rev-parse", "HEAD"])).await;
    git_ok(git_cmd(&[
        "-C",
        work_path,
        "-c",
        "core.hooksPath=/dev/null",
        "push",
        "--",
        fork_path,
        "HEAD:refs/heads/private-change",
    ]))
    .await;
    std::fs::remove_dir_all(work).unwrap();

    let repo = f.repo_path.to_str().unwrap();
    // Mirror the fork commit under an internal ref, as for pull requests.
    git_ok(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "core.hooksPath=/dev/null",
        "fetch",
        "--no-tags",
        "--no-write-fetch-head",
        "--",
        fork_path,
        "refs/heads/private-change:refs/pulls/1/head",
    ]))
    .await;

    let urls = [
        format!("{}/tree/{}", f.base(), f.head),
        format!("{}/blob/{}?path=renamed.md", f.base(), f.head),
        format!("{}/blob/{}?path=secret.txt", f.base(), f.head),
        format!("{}/commits/{}", f.base(), f.head),
        format!("{}/commit/{}", f.base(), f.head),
        format!("{}/compare/{}...{}", f.base(), f.root_commit, f.head),
    ];
    let mut before = Vec::new();
    for url in &urls {
        before.push(request(&f.app, "GET", url, Some(&scoped), Value::Null).await);
    }
    assert_eq!(before[2].0, StatusCode::NOT_FOUND);
    assert_eq!(before[1].1["text"], "hello\n");
    assert!(
        before
            .iter()
            .enumerate()
            .all(|(index, (status, _))| index == 2 || *status == StatusCode::OK)
    );

    git_ok(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "core.hooksPath=/dev/null",
        "replace",
        &f.head,
        &private_commit,
    ]))
    .await;
    for (url, expected) in urls.iter().zip(before) {
        let actual = request(&f.app, "GET", url, Some(&scoped), Value::Null).await;
        assert_eq!(actual, expected, "{url}");
    }
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/blob/{private_commit}?path=secret.txt", f.base()),
        Some(&scoped),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_no_secret(&body);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn scoped_refs_lists_raw_targets_without_an_object_view() {
    let f = build_fixture().await;
    let repo_id = repository_id(&f, &f.repo_name).await;
    let (_, scoped) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;

    // Git can list these refs with an empty object directory. The content
    // view would refuse the symlinked object store before running any Git.
    let objects = f.repo_path.join("objects");
    let moved = f.repo_path.join("objects-original");
    std::fs::rename(&objects, &moved).unwrap();
    let empty = f.repo_path.join("objects-empty");
    std::fs::create_dir(&empty).unwrap();
    std::os::unix::fs::symlink(&empty, &objects).unwrap();
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/refs", f.base()),
        Some(&scoped),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["default_branch"], "main");
    assert!(
        body["branches"]
            .as_array()
            .unwrap()
            .contains(&json!({"name": "main", "target": f.head}))
    );
    assert_eq!(
        std::fs::read_dir(f.storage_root.join("tmp"))
            .unwrap()
            .count(),
        0
    );
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn scoped_token_reads_paths_at_a_full_commit_id() {
    let f = build_fixture().await;
    let repo_id = repository_id(&f, &f.repo_name).await;
    let (_, scoped) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;

    // The existing tree, blob and compare reads accept the scoped token.
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/blob/{}?path=README.md", f.base(), f.root_commit),
        Some(&scoped),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["text"], "hello\n");
    let (status, _) = request(
        &f.app,
        "GET",
        &format!("{}/tree/{}", f.base(), f.root_commit),
        Some(&scoped),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = request(
        &f.app,
        "GET",
        &format!("{}/compare/{}...{}", f.base(), f.root_commit, f.head),
        Some(&scoped),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = batch(
        &f,
        &f.repo_name,
        &scoped,
        json!({
            "commit": f.root_commit.to_uppercase(),
            "paths": ["README.md", "docs/guide.md", "bin.dat", "big.bin", "nope.txt",
                      "docs", "latin1.txt", "sp ace.txt", "README.md"],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["commit"], f.root_commit);
    assert_eq!(body["revision"], format!("git:sha1:{}", f.root_commit));
    let files = body["files"].as_array().unwrap();
    assert_eq!(files.len(), 9);
    assert_eq!(files[0]["path"], "README.md");
    assert_eq!(files[0]["status"], "ok");
    assert_eq!(files[0]["encoding"], "utf-8");
    assert_eq!(files[0]["content"], "hello\n");
    assert_eq!(files[0]["binary"], false);
    assert_eq!(files[1]["content"], "guide\n");
    assert_eq!(files[2]["binary"], true);
    assert_eq!(files[2]["encoding"], "base64");
    assert_eq!(files[2]["content"], "AAECAwD/");
    assert_eq!(files[3]["truncated"], true);
    assert_eq!(files[3]["size"], 1_100_000);
    assert_eq!(files[3]["content"].as_str().unwrap().len(), 1 << 20);
    assert_eq!(files[4], json!({"path": "nope.txt", "status": "missing"}));
    assert_eq!(files[5]["status"], "missing");
    assert_eq!(files[6]["binary"], false);
    assert_eq!(files[6]["encoding"], "base64");
    assert_eq!(files[6]["content"], "//4=");
    assert_eq!(files[7]["content"], "space\n");
    assert_eq!(files[8], files[0]);
    assert_eq!(body["total_bytes"], 6 + 6 + 6 + (1 << 20) + 2 + 6 + 6);
    // The blob IDs are Git's own.
    let readme = git_output(git_cmd(&[
        "--git-dir",
        f.repo_path.to_str().unwrap(),
        "rev-parse",
        &format!("{}:README.md", f.root_commit),
    ]))
    .await;
    assert_eq!(files[0]["id"], readme);

    // A smaller per-file cap truncates text.
    let (status, body) = batch(
        &f,
        &f.repo_name,
        &scoped,
        json!({"commit": f.root_commit, "paths": ["docs/guide.md"], "max_bytes_per_file": 3}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["files"][0]["content"], "gui");
    assert_eq!(body["files"][0]["truncated"], true);
    assert_eq!(body["files"][0]["size"], 6);

    let (status, body) = batch(
        &f,
        &f.repo_name,
        &scoped,
        json!({"commit": f.root_commit, "paths": ["utf8.txt"], "max_bytes_per_file": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["files"][0]["encoding"], "base64");
    assert_eq!(body["files"][0]["content"], "ww==");
    assert_eq!(body["files"][0]["binary"], false);
    assert_eq!(body["files"][0]["truncated"], true);
    assert_eq!(body["total_bytes"], 1);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn batch_read_rejects_bad_and_over_budget_requests() {
    let f = build_fixture().await;
    let base = json!({"commit": f.root_commit, "paths": ["README.md"]});
    let (status, _) = batch(&f, &f.repo_name, &f.token, base).await;
    assert_eq!(status, StatusCode::OK);

    for body in [
        json!([f.root_commit, ["README.md"], 1]),
        json!({"commit": f.root_commit, "paths": ["README.md"], "max_bytes_per_file": null}),
        json!({"commit": "main", "paths": ["README.md"]}),
        json!({"commit": &f.root_commit[..12], "paths": ["README.md"]}),
        json!({"commit": f.root_commit, "paths": []}),
        json!({"commit": f.root_commit, "paths": ["../etc/passwd"]}),
        json!({"commit": f.root_commit, "paths": ["/README.md"]}),
        json!({"commit": f.root_commit, "paths": ["README.md"], "max_bytes_per_file": 0}),
        json!({"commit": f.root_commit, "paths": ["README.md"], "max_bytes_per_file": -1}),
        json!({"commit": f.root_commit, "paths": ["README.md"], "max_bytes_per_file": (1 << 20) + 1}),
        json!({"commit": f.root_commit, "paths": ["README.md"], "extra": true}),
    ] {
        let (status, value) = batch(&f, &f.repo_name, &f.token, body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body} -> {value}");
        assert_eq!(value, json!({"error": "invalid input"}));
    }

    let many: Vec<String> = (0..101).map(|i| format!("f{i}.txt")).collect();
    let (status, body) = batch(
        &f,
        &f.repo_name,
        &f.token,
        json!({"commit": f.root_commit, "paths": many}),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"], "too many paths");

    // Nine truncated 1 MiB reads exceed the 8 MiB budget: refused whole.
    let (status, body) = batch(
        &f,
        &f.repo_name,
        &f.token,
        json!({"commit": f.root_commit, "paths": vec!["big.bin"; 9]}),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body, json!({"error": "batch over budget"}));
    // Eight fit exactly.
    let (status, body) = batch(
        &f,
        &f.repo_name,
        &f.token,
        json!({"commit": f.root_commit, "paths": vec!["big.bin"; 8]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total_bytes"], 8 << 20);

    let (status, body) = batch(
        &f,
        &f.repo_name,
        &f.token,
        json!({"commit": "0".repeat(40), "paths": ["README.md"]}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "revision not found");
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn batch_read_never_returns_bytes_from_another_repository() {
    let f = build_fixture().await;
    let (other, other_commit) = secret_repository(&f, &f.org_slug).await;
    let repo_id = repository_id(&f, &f.repo_name).await;
    let (_, scoped) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;
    let paths = json!(["secret.txt", "README.md"]);
    let other_id = repository_id(&f, &other).await;
    let other_path = state_repo_path(&f.storage_root, other_id);
    std::fs::write(
        f.repo_path.join("objects/info/alternates"),
        format!("{}\n", other_path.join("objects").display()),
    )
    .unwrap();

    // The other repository's commit is not resolved through this repository,
    // for the scoped token and for the owner who may read both.
    for token in [&scoped, &f.token] {
        let (status, body) = batch(
            &f,
            &f.repo_name,
            token,
            json!({"commit": other_commit, "paths": paths}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"], "revision not found");
        assert_no_secret(&body);
    }
    // All revision-based browse endpoints share the local object boundary.
    for suffix in [
        format!("tree/{other_commit}"),
        format!("blob/{other_commit}?path=secret.txt"),
        format!("blob/git:sha1:{other_commit}?path=secret.txt"),
        format!("commits/{other_commit}"),
        format!("commit/{other_commit}"),
        format!("compare/{}...{other_commit}", f.root_commit),
    ] {
        let (status, body) = request(
            &f.app,
            "GET",
            &format!("{}/{suffix}", f.base()),
            Some(&scoped),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{suffix}: {body}");
        assert_no_secret(&body);
    }
    let (status, body) = batch(
        &f,
        &f.repo_name,
        &scoped,
        json!({"commit": f.root_commit, "paths": ["README.md"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["files"][0]["content"], "hello\n");

    // A token for this repository cannot name the other one.
    let (status, body) = batch(
        &f,
        &other,
        &scoped,
        json!({"commit": other_commit, "paths": paths}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_no_secret(&body);
    // The owner reads the other repository itself.
    let (status, body) = batch(
        &f,
        &other,
        &f.token,
        json!({"commit": other_commit, "paths": paths}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["files"][0]["content"],
        "only in the other repository\n"
    );
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn batch_read_rejects_published_snapshots_with_alternate_only_objects() {
    let f = build_fixture().await;
    let alternate = f.storage_root.join("alternate");
    let work = alternate.to_str().unwrap();
    git_ok(git_cmd(&["init", "-q", "-b", "main", work])).await;
    std::fs::create_dir(alternate.join("nested")).unwrap();
    std::fs::write(alternate.join("outside.txt"), "alternate-only blob\n").unwrap();
    std::fs::write(
        alternate.join("nested/child.txt"),
        "alternate-only subtree\n",
    )
    .unwrap();
    git_ok(git_cmd(&["-C", work, "add", "."])).await;
    git_ok(git_cmd(&[
        "-C",
        work,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-qm",
        "incomplete local snapshot",
    ]))
    .await;
    let commit = git_output(git_cmd(&["-C", work, "rev-parse", "HEAD"])).await;
    let tree = git_output(git_cmd(&["-C", work, "rev-parse", "HEAD^{tree}"])).await;
    let objects = alternate.join(".git/objects");
    for id in [&commit, &tree] {
        let (fanout, name) = id.split_at(2);
        let dest = f.repo_path.join("objects").join(fanout);
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::copy(objects.join(fanout).join(name), dest.join(name)).unwrap();
    }
    std::fs::write(
        f.repo_path.join("objects/info/alternates"),
        format!("{}\n", objects.display()),
    )
    .unwrap();
    let repo = f.repo_path.to_str().unwrap();
    git_ok(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "core.hooksPath=/dev/null",
        "update-ref",
        "refs/heads/incomplete",
        &commit,
    ]))
    .await;

    for path in ["outside.txt", "nested/child.txt"] {
        let object = format!("{commit}:{path}");
        git_ok(git_cmd(&["--git-dir", repo, "cat-file", "-e", &object])).await;
        let (status, body) = batch(
            &f,
            &f.repo_name,
            &f.token,
            json!({"commit": commit, "paths": ["absent.txt", path]}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
        assert_eq!(body, json!({"error": "revision not found"}));
    }
    let (status, body) = batch(
        &f,
        &f.repo_name,
        &f.token,
        json!({"commit": commit, "paths": ["absent.txt", ":(glob)*.txt"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["files"],
        json!([
            {"path": "absent.txt", "status": "missing"},
            {"path": ":(glob)*.txt", "status": "missing"},
        ])
    );
    // The branch now relies on the alternate even for its commit. Legacy
    // GETs support that published snapshot, including abbreviated IDs.
    let (fanout, name) = commit.split_at(2);
    std::fs::remove_file(f.repo_path.join("objects").join(fanout).join(name)).unwrap();
    let (_, legacy) = issue_token(&f, &["repo:read"], None, &[]).await;
    let repo_id = repository_id(&f, &f.repo_name).await;
    let (_, scoped) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;
    for (suffix, field, value) in [
        ("tree/incomplete".into(), "id", commit.as_str()),
        (
            format!("blob/{}?path=outside.txt", &commit[..12]),
            "text",
            "alternate-only blob\n",
        ),
        (
            format!("blob/git:sha1:{commit}?path=nested/child.txt"),
            "text",
            "alternate-only subtree\n",
        ),
        ("commits/incomplete".into(), "id", commit.as_str()),
        (format!("commit/{commit}"), "id", commit.as_str()),
        (
            "compare/main...incomplete".into(),
            "head_id",
            commit.as_str(),
        ),
    ] {
        let url = format!("{}/{suffix}", f.base());
        for token in [&f.token, &legacy] {
            let (status, body) = request(&f.app, "GET", &url, Some(token), Value::Null).await;
            assert_eq!(status, StatusCode::OK, "{suffix}: {body}");
            assert_eq!(body[field], value, "{suffix}");
        }
        let (status, body) = request(&f.app, "GET", &url, Some(&scoped), Value::Null).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{suffix}: {body}");
    }
    for token in [&f.token, &legacy, &scoped] {
        let (status, body) = batch(
            &f,
            &f.repo_name,
            token,
            json!({"commit": commit, "paths": ["outside.txt"]}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body, json!({"error": "revision not found"}));
    }
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn batch_read_enforces_the_credential_boundary() {
    let f = build_fixture().await;
    let repo_id = repository_id(&f, &f.repo_name).await;
    let body = json!({"commit": f.root_commit, "paths": ["README.md"]});

    // A legacy read-only token is not refused as a write: the POST only reads.
    let (legacy_id, legacy) = issue_token(&f, &["repo:read"], None, &[]).await;
    let (status, value) = batch(&f, &f.repo_name, &legacy, body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, value) = request(
        &f.app,
        "POST",
        &format!("/api/v1/organizations/{}/repositories", f.org_slug),
        Some(&legacy),
        json!({"name": tag("denied")}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value, json!({"error": "read-only token"}));

    let (expired_id, expired) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;
    sqlx::query(
        "UPDATE access_tokens SET expires_at = clock_timestamp() - interval '1 second' \
         WHERE id IN ($1, $2)",
    )
    .bind(legacy_id)
    .bind(expired_id)
    .execute(&f.pool)
    .await
    .unwrap();
    for token in [&legacy, &expired] {
        let (status, value) = batch(&f, &f.repo_name, token, body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(value.get("files").is_none());
    }

    // A Git-only audience is not an API credential.
    let (_, git_only) = issue_token(&f, &["repo:read"], Some(repo_id), &["git"]).await;
    let (status, value) = batch(&f, &f.repo_name, &git_only, body.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(value.get("files").is_none());

    let (id, scoped) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;
    let (status, _) = batch(&f, &f.repo_name, &scoped, body.clone()).await;
    assert_eq!(status, StatusCode::OK);

    // The owner can read in both organizations, but the token is confined.
    let (_, other_org) = fixture_organization(&f.pool, f.owner).await;
    let (other_repo, other_commit) = secret_repository(&f, &other_org).await;
    let endpoint =
        format!("/api/v1/organizations/{other_org}/repositories/{other_repo}/batch-read");
    let payload = json!({"commit": other_commit, "paths": ["secret.txt"]});
    let (status, value) = request(&f.app, "POST", &endpoint, Some(&f.token), payload.clone()).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, value) = request(&f.app, "POST", &endpoint, Some(&scoped), payload).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(value.get("files").is_none());

    // A revoked token reads nothing.
    let (status, _) = request(
        &f.app,
        "DELETE",
        &format!("/api/v1/user/tokens/{id}"),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert!(status.is_success(), "{status}");
    let (status, value) = batch(&f, &f.repo_name, &scoped, body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(value.get("files").is_none());
    finish(f).await;
}

// ---- Scoped reads after credential changes (roadmap 9.2.a) ----

fn assert_uncacheable(headers: &header::HeaderMap, context: &str) {
    assert_eq!(headers[header::CACHE_CONTROL], "no-store", "{context}");
    for name in [header::ETAG, header::LAST_MODIFIED, header::EXPIRES] {
        assert!(!headers.contains_key(&name), "{context}: {name}");
    }
}

struct AccessRead {
    suffix: String,
    payload: Option<Value>,
    expected: &'static str,
}

impl AccessRead {
    async fn check(
        &self,
        f: &Fixture,
        scenario: &str,
        token: &str,
        status: StatusCode,
        validator: Option<(header::HeaderName, &str)>,
    ) {
        let uri = format!("{}/{}", f.base(), self.suffix);
        let mut builder = Request::builder()
            .uri(&uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        let body = match &self.payload {
            Some(payload) => {
                builder = builder
                    .method(Method::POST)
                    .header(header::CONTENT_TYPE, "application/json");
                Body::from(payload.to_string())
            }
            None => Body::empty(),
        };
        let context = format!("{scenario}: {uri} (validator: {validator:?})");
        if let Some((name, value)) = validator {
            builder = builder.header(name, value);
        }
        let response = f
            .app
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{context}");
        assert_uncacheable(response.headers(), &context);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        match status {
            StatusCode::OK => assert!(
                body.to_string().contains(self.expected),
                "{context}: {body}"
            ),
            StatusCode::NOT_FOUND => assert_eq!(body, json!({"error": "not found"}), "{context}"),
            StatusCode::UNAUTHORIZED => {
                assert_eq!(
                    body,
                    json!({"error": "invalid or expired credentials"}),
                    "{context}"
                );
            }
            _ => unreachable!(),
        }
    }
}

struct RemoteCli {
    binary: PathBuf,
    url: String,
    cwd: tempfile::TempDir,
    server: tokio::task::JoinHandle<()>,
}

fn remote_cli_binary() -> Option<PathBuf> {
    let Some(binary) = std::env::var_os("GITHEARTH_TEST_CLI") else {
        assert_ne!(
            std::env::var_os("GITHEARTH_REQUIRE_TEST_CLI").as_deref(),
            Some(std::ffi::OsStr::new("1")),
            "GITHEARTH_TEST_CLI must point to the branch CLI binary in CI"
        );
        return None;
    };
    Some(
        std::fs::canonicalize(&binary)
            .unwrap_or_else(|error| panic!("invalid GITHEARTH_TEST_CLI path {binary:?}: {error}")),
    )
}

impl RemoteCli {
    async fn start(app: &Router, binary: PathBuf) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = app.clone();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            binary,
            url,
            cwd: tempfile::tempdir().unwrap(),
            server,
        }
    }

    async fn check(&self, f: &Fixture, scenario: &str, token: &str, status: StatusCode) {
        let repository = format!("{}/{}", f.org_slug, f.repo_name);
        for (command, last_arg, marker) in [
            ("read", "README.md", "hello\n"),
            ("diff", f.head.as_str(), "+feature\n"),
        ] {
            let mut cmd = tokio::process::Command::new(&self.binary);
            let output = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                cmd.kill_on_drop(true)
                    .current_dir(self.cwd.path())
                    .env("HOME", self.cwd.path())
                    .env("XDG_CACHE_HOME", self.cwd.path())
                    .env("GITHEARTH_ALLOW_LOOPBACK_HTTP", "1")
                    .env("GITHEARTH_TOKEN", token)
                    .args([
                        "remote",
                        command,
                        &self.url,
                        &repository,
                        &f.root_commit,
                        last_arg,
                    ])
                    .output(),
            )
            .await
            .unwrap()
            .unwrap();
            let context = format!("{scenario}: remote {command}");
            let stderr = String::from_utf8(output.stderr).unwrap();
            if status.is_success() {
                assert!(output.status.success(), "{context}: {stderr}");
                assert!(
                    String::from_utf8(output.stdout).unwrap().contains(marker),
                    "{context}"
                );
            } else {
                assert_eq!(output.status.code(), Some(1), "{context}");
                assert!(output.stdout.is_empty(), "{context}");
                assert_eq!(
                    stderr,
                    format!("githearth: server answered HTTP {}\n", status.as_u16()),
                    "{context}"
                );
            }
        }
        assert!(self.cwd.path().read_dir().unwrap().next().is_none());
    }
}

impl Drop for RemoteCli {
    fn drop(&mut self) {
        self.server.abort();
    }
}

struct ReadMatrix<'a> {
    fixture: &'a Fixture,
    reads: Vec<AccessRead>,
    cli: Option<RemoteCli>,
}

impl ReadMatrix<'_> {
    async fn check(&self, scenario: &str, token: &str, status: StatusCode) {
        let f = self.fixture;
        for read in &self.reads {
            // Each validator must be exercised independently. If-None-Match
            // takes precedence when both validators are present.
            for validator in [
                None,
                Some((header::IF_NONE_MATCH, "*")),
                Some((header::IF_MODIFIED_SINCE, "Fri, 01 Jan 2100 00:00:00 GMT")),
            ] {
                read.check(f, scenario, token, status, validator).await;
                assert!(
                    f.storage_root
                        .join("tmp")
                        .read_dir()
                        .unwrap()
                        .next()
                        .is_none(),
                    "{scenario}: {} left a scratch view behind",
                    read.suffix,
                );
            }
        }
        if let Some(cli) = &self.cli {
            cli.check(f, scenario, token, status).await;
        }
    }
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn scoped_reads_enforce_credential_changes_after_warming_packed_objects() {
    check_read_access_after_credential_changes(true).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn scoped_reads_enforce_credential_changes_after_warming_loose_objects() {
    check_read_access_after_credential_changes(false).await;
}

async fn check_read_access_after_credential_changes(packed: bool) {
    let cli_binary = remote_cli_binary();
    let f = build_fixture_with_config(Config {
        // Keep the credential replays below the account and organization budgets.
        api_requests_per_account: 600,
        api_requests_per_organization: 600,
        ..Config::default()
    })
    .await;
    let repo_id = repository_id(&f, &f.repo_name).await;
    let repo = f.repo_path.to_str().unwrap();
    if packed {
        git_ok(git_cmd(&["--git-dir", repo, "repack", "-ad"])).await;
    }
    let objects = git_output(git_cmd(&["--git-dir", repo, "count-objects", "-v"])).await;
    let object_stat = |name| {
        objects
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap()
            .parse::<u64>()
            .unwrap()
    };
    assert_eq!(object_stat("packs: "), u64::from(packed), "{objects}");
    assert_eq!(object_stat("count: ") == 0, packed, "{objects}");

    let mut reads: Vec<_> = [
        ("refs".to_owned(), "v1.0"),
        (format!("tree/{}", f.root_commit), "README.md"),
        (format!("blob/{}?path=README.md", f.root_commit), r"hello\n"),
        (
            format!("blob/git:sha1:{}?path=README.md", f.root_commit),
            r"hello\n",
        ),
        (format!("commit/{}", f.root_commit), r"+hello\n"),
        (
            format!("compare/{}...{}", f.root_commit, f.head),
            r"+feature\n",
        ),
        (format!("commits/{}", f.root_commit), r#""summary":"root""#),
    ]
    .into_iter()
    .map(|(suffix, expected)| AccessRead {
        suffix,
        payload: None,
        expected,
    })
    .collect();
    reads.push(AccessRead {
        suffix: "batch-read".into(),
        payload: Some(json!({
            "commit": f.root_commit,
            "paths": ["README.md", "bin.dat", "README.md", "big.bin"],
            "max_bytes_per_file": 64,
        })),
        expected: r"hello\n",
    });
    let matrix = ReadMatrix {
        fixture: &f,
        reads,
        cli: match cli_binary {
            Some(binary) => Some(RemoteCli::start(&f.app, binary).await),
            None => None,
        },
    };

    let (id, expired) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;
    matrix
        .check("before expiry", &expired, StatusCode::OK)
        .await;
    sqlx::query("UPDATE access_tokens SET expires_at = clock_timestamp() WHERE id = $1")
        .bind(id)
        .execute(&f.pool)
        .await
        .unwrap();
    matrix
        .check("expired", &expired, StatusCode::UNAUTHORIZED)
        .await;

    let (id, revoked) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;
    matrix
        .check("before revocation", &revoked, StatusCode::OK)
        .await;
    revoke_read_token(&f, id).await;
    matrix
        .check("revoked", &revoked, StatusCode::UNAUTHORIZED)
        .await;

    let session = fixture_session(&f.pool, f.owner).await;
    matrix
        .check("session before logout", &session, StatusCode::OK)
        .await;
    let (status, body) = request(
        &f.app,
        "POST",
        "/api/v1/logout",
        Some(&session),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    matrix
        .check("logged-out session", &session, StatusCode::UNAUTHORIZED)
        .await;

    let (id, legacy) = issue_token(&f, &["repo:read"], None, &[]).await;
    matrix
        .check("legacy token before revocation", &legacy, StatusCode::OK)
        .await;
    revoke_read_token(&f, id).await;
    matrix
        .check("revoked legacy token", &legacy, StatusCode::UNAUTHORIZED)
        .await;

    let sibling = tag("sibling");
    let (status, body) = request(
        &f.app,
        "POST",
        &format!("/api/v1/organizations/{}/repositories", f.org_slug),
        Some(&f.token),
        json!({"name": sibling}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let sibling_id = body["id"].as_str().unwrap().parse().unwrap();
    let (_, wrong_repo) = issue_token(&f, &["repo:read"], Some(sibling_id), &["api"]).await;
    let (other_org, _) = fixture_organization(&f.pool, f.owner).await;
    let (_, wrong_org) = create_token(
        &f,
        json!({
            "name": tag("token"),
            "scopes": ["repo:read"],
            "resource_set": [{"type": "organization", "id": other_org}],
            "audience": ["api"],
            "expires_in_seconds": 600,
        }),
    )
    .await;
    let (_, git_only) = issue_token(&f, &["repo:read"], Some(repo_id), &["git"]).await;
    matrix
        .check("wrong repository", &wrong_repo, StatusCode::NOT_FOUND)
        .await;
    matrix
        .check("wrong organization", &wrong_org, StatusCode::NOT_FOUND)
        .await;
    matrix
        .check("wrong audience", &git_only, StatusCode::UNAUTHORIZED)
        .await;

    let service = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO service_accounts (id, organization_id, name, created_by) VALUES ($1,$2,$3,$4)",
    )
    .bind(service)
    .bind(f.org_id)
    .bind(tag("reader"))
    .bind(f.owner)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO grants (id, role, subject_kind, subject_id, scope_kind, scope_id, repository_id, granted_by) \
         VALUES ($1,'read','service_account',$2,'repository',$3,$4,$5)",
    )
    .bind(Uuid::new_v4())
    .bind(service)
    .bind(f.org_id)
    .bind(repo_id)
    .bind(f.owner)
    .execute(&f.pool)
    .await
    .unwrap();
    let run = Uuid::new_v4();
    sqlx::query("INSERT INTO ci_runs (id, organization_id, triggered_by) VALUES ($1,$2,$3)")
        .bind(run)
        .bind(f.org_id)
        .bind(f.owner)
        .execute(&f.pool)
        .await
        .unwrap();
    for (kind, subject) in [("service_account", service), ("run", run)] {
        let (id, token) = create_token(
            &f,
            json!({
                "name": tag("token"),
                "subject": {"kind": kind, "id": subject},
                "scopes": ["repo:read"],
                "resource_set": [{"type": "repository", "id": repo_id}],
                "audience": ["api"],
                "expires_in_seconds": 600,
            }),
        )
        .await;
        matrix
            .check(&format!("{kind} before revocation"), &token, StatusCode::OK)
            .await;
        revoke_read_token(&f, id).await;
        matrix
            .check(&format!("{kind} revoked"), &token, StatusCode::UNAUTHORIZED)
            .await;
    }

    // The same immutable requests still work with another authorized token.
    let (_, valid) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;
    matrix
        .check("authorized control", &valid, StatusCode::OK)
        .await;
    drop(matrix);
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn browse_extractor_errors_and_request_timeouts_are_uncacheable() {
    let f = build_fixture_with_config(Config {
        request_timeout_seconds: 1,
        ..Config::default()
    })
    .await;
    let batch_url = format!("{}/batch-read", f.base());
    let stalled_body = Body::from_stream(futures_util::stream::pending::<
        Result<&'static str, std::io::Error>,
    >());
    for (method, uri, body, status) in [
        (
            Method::GET,
            format!("{}/commits/{}?limit=invalid", f.base(), f.root_commit),
            Body::empty(),
            StatusCode::BAD_REQUEST,
        ),
        (
            Method::POST,
            batch_url.clone(),
            Body::from("{"),
            StatusCode::BAD_REQUEST,
        ),
        // The stalled upload reaches the HTTP deadline without invoking Git.
        (
            Method::POST,
            batch_url,
            stalled_body,
            StatusCode::REQUEST_TIMEOUT,
        ),
    ] {
        let context = format!("{method} {uri} ({status})");
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {}", f.token))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .unwrap();
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            f.app.clone().oneshot(request),
        )
        .await
        .unwrap_or_else(|_| panic!("{context}: no HTTP response"))
        .unwrap();
        assert_eq!(response.status(), status, "{context}");
        assert_uncacheable(response.headers(), &context);
    }
    finish(f).await;
}

async fn revoke_read_token(f: &Fixture, id: Uuid) {
    let (status, _) = request(
        &f.app,
        "DELETE",
        &format!("/api/v1/user/tokens/{id}"),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

async fn finish_cmp(f: CompareFixture) {
    let _ = std::fs::remove_dir_all(&f.storage_root);
    f.pool.close().await;
}

async fn object_count(repo_path: &Path) -> u64 {
    let out = git_run(git_cmd(&[
        "--git-dir",
        repo_path.to_str().unwrap(),
        "count-objects",
        "-v",
    ]))
    .await;
    let text = String::from_utf8(out.stdout).unwrap();
    text.lines().fold(0, |total, line| {
        if let Some(v) = line
            .strip_prefix("count: ")
            .or_else(|| line.strip_prefix("in-pack: "))
        {
            total + v.trim().parse::<u64>().unwrap()
        } else {
            total
        }
    })
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn compare_clean_and_conflicting_merges() {
    let f = build_compare_fixture().await;

    let (status, body) = request(
        &f.app,
        "GET",
        &f.cmp("main...clean"),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mergeable"]["status"], "clean");
    assert_eq!(body["ahead_by"], 1);
    assert_eq!(body["behind_by"], 2);
    let files = body["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["new_path"], "clean.txt");
    assert_eq!(files[0]["status"], "A");

    let (status, body) = request(
        &f.app,
        "GET",
        &f.cmp("main...feature"),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mergeable"]["status"], "conflicts");
    assert_eq!(body["mergeable"]["conflicts"], json!(["shared.txt"]));
    assert_eq!(body["ahead_by"], 1);
    assert_eq!(body["behind_by"], 2);
    let files = body["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert!(files.iter().any(|f| f["new_path"] == "feature.txt"));
    assert!(files.iter().any(|f| f["new_path"] == "shared.txt"));

    finish_cmp(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn compare_up_to_date_identical_and_fast_forward() {
    let f = build_compare_fixture().await;

    let (status, body) = request(
        &f.app,
        "GET",
        &f.cmp(&format!("main...{}", f.root)),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mergeable"]["status"], "up_to_date");
    assert_eq!(body["ahead_by"], 0);
    assert_eq!(body["behind_by"], 2);
    assert!(body["files"].as_array().unwrap().is_empty());

    let (status, body) = request(
        &f.app,
        "GET",
        &f.cmp(&format!("{}...{}", f.root, f.root)),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mergeable"]["status"], "up_to_date");
    assert_eq!(body["ahead_by"], 0);
    assert_eq!(body["behind_by"], 0);
    assert_eq!(body["commits"].as_array().unwrap().len(), 0);

    let (status, body) = request(
        &f.app,
        "GET",
        &f.cmp(&format!("{}...feature", f.root)),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mergeable"]["status"], "clean");
    assert_eq!(body["ahead_by"], 1);
    assert_eq!(body["behind_by"], 0);

    finish_cmp(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn compare_diverged_diff_excludes_base_only_changes_and_detects_rename() {
    let f = build_compare_fixture().await;

    // main...clean diverges (ahead 1, behind 2): the three-dot diff must show
    // only clean.txt, not main's rename/main-only changes.
    let (status, body) = request(
        &f.app,
        "GET",
        &f.cmp("main...clean"),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ahead_by"], 1);
    assert_eq!(body["behind_by"], 2);
    let paths: Vec<String> = body["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["new_path"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(paths, vec!["clean.txt".to_owned()]);

    // root...main carries the base.txt -> renamed.txt rename.
    let (status, body) = request(
        &f.app,
        "GET",
        &f.cmp(&format!("{}...main", f.root)),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mergeable"]["status"], "clean");
    let files = body["files"].as_array().unwrap();
    let rename = files
        .iter()
        .find(|f| f["old_path"] == "base.txt")
        .expect("rename detected");
    assert!(rename["status"].as_str().unwrap().starts_with('R'));
    assert_eq!(rename["new_path"], "renamed.txt");

    finish_cmp(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn compare_unrelated_histories() {
    let f = build_compare_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &f.cmp("main...unrelated"),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mergeable"]["status"], "unrelated");
    assert_eq!(body["mergeable"]["conflicts"], json!([]));
    assert!(body["merge_base"].is_null());
    assert_eq!(body["ahead_by"], 1);
    assert_eq!(body["behind_by"], 3);
    finish_cmp(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn compare_more_than_250_commits_truncated() {
    let f = build_compare_fixture().await;
    let (status, body) = request(
        &f.app,
        "GET",
        &f.cmp(&format!("{}...many", f.root)),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ahead_by"], 260);
    assert_eq!(body["commits_truncated"], true);
    assert_eq!(body["commits"].as_array().unwrap().len(), 250);
    finish_cmp(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn compare_bad_spec_and_rev_400_unknown_rev_404() {
    let f = build_compare_fixture().await;
    for spec in [
        "main",
        "main..feature",
        "main...a..b",
        "-foo...main",
        "main...-bar",
    ] {
        let (status, _) = request(&f.app, "GET", &f.cmp(spec), Some(&f.token), Value::Null).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "spec {spec}");
    }
    for spec in ["main...nope", "nope...main"] {
        let (status, body) =
            request(&f.app, "GET", &f.cmp(spec), Some(&f.token), Value::Null).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "spec {spec}");
        assert_eq!(body["error"], "revision not found");
    }
    finish_cmp(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn revision_reads_resolve_live_pins_after_branch_deletion() {
    let f = build_fixture().await;
    let repo = f.repo_path.to_str().unwrap();
    let pinned = git_output(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit-tree",
        "main^{tree}",
        "-p",
        "main",
        "-m",
        "pinned head",
    ]))
    .await;
    git_ok(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "core.hooksPath=/dev/null",
        "update-ref",
        "refs/heads/pinned",
        &pinned,
    ]))
    .await;
    let (status, body) = request(
        &f.app,
        "POST",
        &format!("{}/pulls", f.base()),
        Some(&f.token),
        json!({"title": "pin", "source_branch": "pinned", "target_branch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    git_ok(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "core.hooksPath=/dev/null",
        "update-ref",
        "-d",
        "refs/heads/pinned",
    ]))
    .await;

    let (_, legacy) = issue_token(&f, &["repo:read"], None, &[]).await;
    let repo_id = repository_id(&f, &f.repo_name).await;
    let (_, scoped) = issue_token(&f, &["repo:read"], Some(repo_id), &["api"]).await;
    let mut reads = vec![
        (format!("commit/{pinned}"), "id", pinned.as_str()),
        (
            format!("blob/git:sha1:{pinned}?path=renamed.md"),
            "text",
            "hello\n",
        ),
    ];
    for rev in [&pinned, &pinned[..12]] {
        reads.extend([
            (format!("tree/{rev}"), "id", pinned.as_str()),
            (format!("blob/{rev}?path=renamed.md"), "text", "hello\n"),
            (format!("commits/{rev}"), "id", pinned.as_str()),
            (format!("compare/main...{rev}"), "head_id", pinned.as_str()),
        ]);
    }
    for (suffix, field, value) in reads {
        let url = format!("{}/{suffix}", f.base());
        for token in [&f.token, &legacy] {
            let (status, body) = request(&f.app, "GET", &url, Some(token), Value::Null).await;
            assert_eq!(status, StatusCode::OK, "{suffix}: {body}");
            assert_eq!(body[field], value, "{suffix}");
        }
        let (status, body) = request(&f.app, "GET", &url, Some(&scoped), Value::Null).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{suffix}: {body}");
    }
    // Move just the new main tip into an alternate. Its parent and the pinned
    // head stay local, so compare must use both stores in one Git view.
    let base = git_output(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit-tree",
        "main^{tree}",
        "-p",
        "main",
        "-m",
        "alternate base",
    ]))
    .await;
    git_ok(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "core.hooksPath=/dev/null",
        "update-ref",
        "refs/heads/main",
        &base,
    ]))
    .await;
    let (fanout, name) = base.split_at(2);
    let alternate = f.storage_root.join("alternate-objects");
    std::fs::create_dir_all(alternate.join(fanout)).unwrap();
    let object = f.repo_path.join("objects").join(fanout).join(name);
    std::fs::rename(&object, alternate.join(fanout).join(name)).unwrap();
    std::fs::write(
        f.repo_path.join("objects/info/alternates"),
        format!("{}\n", alternate.display()),
    )
    .unwrap();
    assert!(!object.exists());
    let url = format!("{}/compare/main...{}", f.base(), &pinned[..12]);
    for token in [&f.token, &legacy] {
        let (status, body) = request(&f.app, "GET", &url, Some(token), Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["base_id"], base);
        assert_eq!(body["head_id"], pinned);
        assert_eq!(body["merge_base"], f.head);
        assert_eq!(body["mergeable"]["status"], "clean");
    }
    let (status, body) = request(&f.app, "GET", &url, Some(&scoped), Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    sqlx::query(
        "UPDATE pinned_commits SET retain_until = now() - interval '1 day' \
         WHERE repository_id = $1 AND commit_oid = $2",
    )
    .bind(repo_id)
    .bind(&pinned)
    .execute(&f.pool)
    .await
    .unwrap();
    // Expiration denies the unpublished pin even before pruning its objects.
    for token in [&f.token, &legacy] {
        let (status, body) = request(&f.app, "GET", &url, Some(token), Value::Null).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }
    finish(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn compare_denies_unrelated_user_and_unauthenticated() {
    let f = build_compare_fixture().await;
    let stranger = fixture_account(&f.pool, &tag("cmp-stranger")).await;
    let stranger_token = fixture_session(&f.pool, stranger).await;
    let root_main = format!("{}...main", f.root);
    let (status, _) = request(
        &f.app,
        "GET",
        &f.cmp(&root_main),
        Some(&stranger_token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = request(&f.app, "GET", &f.cmp(&root_main), None, Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    finish_cmp(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn compare_leaves_repository_untouched_and_removes_scratch() {
    let f = build_compare_fixture().await;
    let before = object_count(&f.repo_path).await;

    let (status, body) = request(
        &f.app,
        "GET",
        &f.cmp("main...feature"),
        Some(&f.token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mergeable"]["status"], "conflicts");

    assert_eq!(
        object_count(&f.repo_path).await,
        before,
        "a conflicting compare must not add objects to the repository"
    );
    let tmp = f.storage_root.join("tmp");
    let leftovers = std::fs::read_dir(&tmp)
        .unwrap()
        .filter(|entry| {
            Uuid::parse_str(&entry.as_ref().unwrap().file_name().to_string_lossy()).is_ok()
        })
        .count();
    assert_eq!(
        leftovers, 0,
        "the compare scratch directory must be removed"
    );

    finish_cmp(f).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn compare_works_in_a_sha256_repository() {
    let storage_root = std::env::temp_dir().join(format!("githearth-cmp-256-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&storage_root).unwrap();
    let config = Config {
        database_url: std::env::var("GITHEARTH_TEST_DATABASE_URL")
            .expect("set GITHEARTH_TEST_DATABASE_URL"),
        database_max_connections: 4,
        database_timeout_seconds: 3,
        storage_root: storage_root.clone(),
        ..Config::default()
    };
    let pool = connect(&config).await.unwrap();
    MIGRATOR.run(&pool).await.unwrap();
    let owner = fixture_account(&pool, &tag("cmp256-owner")).await;
    let token = fixture_session(&pool, owner).await;
    let (org_id, org_slug) = fixture_organization(&pool, owner).await;
    let repo_name = tag("cmp256");
    let repo_id = Uuid::new_v4();
    sqlx::query("INSERT INTO repositories (id,organization_id,name,created_by,operation_id,status,visibility) VALUES ($1,$2,$3,$4,$5,'active','private')")
        .bind(repo_id)
        .bind(org_id)
        .bind(&repo_name)
        .bind(owner)
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    let state = AppState::new(pool.clone(), config).await.unwrap();
    let repo_path = state
        .storage
        .create(
            repo_id,
            Uuid::new_v4(),
            githearth_git::layout::ObjectFormat::Sha256,
        )
        .unwrap();

    let work = std::env::temp_dir().join(format!("git-cmp-256-work-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&work).unwrap();
    let tw = work.to_str().unwrap();
    git_ok(git_cmd(&[
        "-C",
        tw,
        "init",
        "--object-format=sha256",
        "-b",
        "main",
    ]))
    .await;
    std::fs::write(work.join("f.txt"), "v1\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "-A"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-q",
        "-m",
        "root",
    ]))
    .await;
    let root = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;
    git_ok(git_cmd(&["-C", tw, "checkout", "-q", "-b", "feature"])).await;
    std::fs::write(work.join("g.txt"), "v2\n").unwrap();
    git_ok(git_cmd(&["-C", tw, "add", "-A"])).await;
    git_ok(git_cmd(&[
        "-C",
        tw,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@t",
        "commit",
        "-q",
        "-m",
        "F1",
    ]))
    .await;
    let feature = git_output(git_cmd(&["-C", tw, "rev-parse", "HEAD"])).await;
    assert_eq!(root.len(), 64);
    assert_eq!(feature.len(), 64);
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
    std::fs::remove_dir_all(&work).unwrap();

    let app = router(state);
    let base = format!("/api/v1/organizations/{org_slug}/repositories/{repo_name}");
    let (status, body) = request(
        &app,
        "GET",
        &format!("{base}/compare/{root}...{feature}"),
        Some(&token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mergeable"]["status"], "clean");
    assert_eq!(body["ahead_by"], 1);
    assert_eq!(body["behind_by"], 0);

    let _ = std::fs::remove_dir_all(&storage_root);
    pool.close().await;
}
