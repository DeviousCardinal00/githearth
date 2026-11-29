use super::*;
use axum::{body::Body, http::StatusCode};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PUSH_LIMIT: usize = 4 * 1024 * 1024;

fn api_path(fx: &Fixture) -> String {
    format!(
        "/api/v1/organizations/{}/repositories/{}/edits",
        fx.org_slug, fx.repo_name
    )
}

async fn publish(
    fx: &Fixture,
    credential: &str,
    key: Option<&str>,
    input: &Value,
) -> (StatusCode, Value) {
    let mut builder = axum::http::Request::post(api_path(fx))
        .header("authorization", format!("Bearer {credential}"))
        .header("content-type", "application/json");
    if let Some(key) = key {
        builder = builder.header("idempotency-key", key);
    }
    let response = fx
        .app
        .clone()
        .oneshot(builder.body(Body::from(input.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn session(fx: &Fixture) -> String {
    let (status, body) = request(
        &fx.app,
        "POST",
        "/api/v1/login",
        None,
        json!({"username": fx.username, "password": "testpass"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["token"].as_str().unwrap().to_owned()
}

async fn owner(fx: &Fixture) -> Uuid {
    sqlx::query_scalar("SELECT id FROM accounts WHERE username=$1")
        .bind(&fx.username)
        .fetch_one(&fx.pool)
        .await
        .unwrap()
}

async fn org(fx: &Fixture) -> Uuid {
    sqlx::query_scalar("SELECT organization_id FROM repositories WHERE id=$1")
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .unwrap()
}

fn edit(base: &str, changes: Value) -> Value {
    json!({
        "base": base,
        "target_ref": "refs/heads/main",
        "expected_target": base,
        "message": "Publish repository edits",
        "edits": changes,
    })
}

fn modify_readme(base: &str) -> Value {
    edit(
        base,
        json!([{"op":"modify", "path":"README.md", "content":STANDARD.encode("Edited\n")}]),
    )
}

fn work_dir(fx: &Fixture) -> PathBuf {
    fx.storage_root
        .join(format!("work-{}", Uuid::new_v4().simple()))
}

async fn clone_work(fx: &Fixture) -> PathBuf {
    let work = work_dir(fx);
    git_ok(git_cmd(&["clone", &fx.url(), work.to_str().unwrap()])).await;
    work
}

async fn git_commit(work: &str, message: &str) {
    git_ok(git_cmd(&[
        "-C",
        work,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-m",
        message,
    ]))
    .await;
}

async fn tip(fx: &Fixture) -> String {
    git_output(git_cmd(&[
        "--git-dir",
        fx.repo_path_str(),
        "rev-parse",
        "refs/heads/main",
    ]))
    .await
}

async fn outbox_count(fx: &Fixture, operation: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM outbox_events WHERE kind='repository.pushed' AND payload->>'operation_id'=$1")
        .bind(operation.to_string()).fetch_one(&fx.pool).await.unwrap()
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn same_content_edit_publishes_unchanged_tree_and_replays_receipt() {
    let fx = setup(PUSH_LIMIT).await;
    let credential = session(&fx).await;
    let base = &fx.base_commit;
    let git_dir = fx.repo_path_str();
    let blob = git_run(git_cmd(&[
        "--git-dir",
        git_dir,
        "cat-file",
        "blob",
        &format!("{base}:README.md"),
    ]))
    .await;
    assert!(blob.status.success(), "{blob:?}");
    let input = edit(
        base,
        json!([{"op":"modify", "path":"README.md", "content":STANDARD.encode(blob.stdout)}]),
    );
    let key = Some("same-content");
    let (status, body) = publish(&fx, &credential, key, &input).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let commit = body["commit"].as_str().unwrap();
    assert_ne!(commit, base);
    assert_eq!(body["revision"], format!("git:sha1:{commit}"));
    assert_eq!(body["ref"], "refs/heads/main");
    let operation = Uuid::parse_str(body["operation_id"].as_str().unwrap()).unwrap();
    assert_eq!(tip(&fx).await, commit);

    let tree = git_output(git_cmd(&[
        "--git-dir",
        git_dir,
        "rev-parse",
        &format!("{base}^{{tree}}"),
    ]))
    .await;
    assert_eq!(
        git_output(git_cmd(&[
            "--git-dir",
            git_dir,
            "show",
            "-s",
            "--format=%T %P",
            commit,
        ]))
        .await,
        format!("{tree} {base}"),
    );

    assert_eq!(
        publish(&fx, &credential, key, &input).await,
        (status, body.clone()),
    );
    assert_eq!(tip(&fx).await, commit);
    wait_for_journal_applied(&fx.pool, fx.repo_id, 2).await;
    assert_eq!(outbox_count(&fx, operation).await, 1);
    cleanup(&fx.storage_root);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn edit_and_ordinary_push_hooks_inherit_the_same_resource_limits() {
    let fx = setup(PUSH_LIMIT).await;
    let hook = fx.storage_root.join("hooks/reference-transaction");
    let original = std::fs::read_to_string(&hook).unwrap();
    let body = original.strip_prefix("#!/bin/sh\n").unwrap();
    let limits =
        r#"ulimit -Sa && ulimit -Ha && printf 'GIT_ALLOC_LIMIT=%s\n' "${GIT_ALLOC_LIMIT-}""#;
    std::fs::write(
        &hook,
        format!(
            "#!/bin/sh\nif [ \"$1\" = prepared ]; then\n  ({limits}) > hook-limits || exit 1\nfi\n{body}"
        ),
    )
    .unwrap();

    let work = clone_work(&fx).await;
    let path = work.to_str().unwrap();
    std::fs::write(work.join("README.md"), "Ordinary push\n").unwrap();
    git_ok(git_cmd(&["-C", path, "add", "README.md"])).await;
    git_commit(path, "Ordinary push").await;
    git_ok(git_cmd(&["-C", path, "push", "origin", "main"])).await;
    let snapshot = fx.repo_path.join("hook-limits");
    let ordinary_limits = std::fs::read_to_string(&snapshot).unwrap();
    std::fs::remove_file(&snapshot).unwrap();

    let credential = session(&fx).await;
    let input = modify_readme(&tip(&fx).await);
    let (status, body) = publish(&fx, &credential, Some("hook-limits"), &input).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let edit_limits = std::fs::read_to_string(&snapshot).unwrap();

    let inherited = Command::new("/bin/sh")
        .env_remove("GIT_ALLOC_LIMIT")
        .args(["-c", limits])
        .output()
        .unwrap();
    assert!(inherited.status.success(), "{inherited:?}");
    assert_eq!(
        ordinary_limits,
        String::from_utf8(inherited.stdout).unwrap()
    );
    assert_eq!(edit_limits, ordinary_limits);
    cleanup(&fx.storage_root);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn publishes_one_commit_with_base_relative_contents_and_modes() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let fx = setup_with_format(PUSH_LIMIT, 8, format).await;
        let work = clone_work(&fx).await;
        let path = work.to_str().unwrap();
        for (name, content) in [("run", "old\n"), ("gone", "delete me"), ("keep", "keep me")] {
            std::fs::write(work.join(name), content).unwrap();
        }
        std::os::unix::fs::symlink("run", work.join("link")).unwrap();
        git_ok(git_cmd(&[
            "-C", path, "add", "--", "run", "gone", "keep", "link",
        ]))
        .await;
        git_ok(git_cmd(&["-C", path, "update-index", "--chmod=+x", "run"])).await;
        git_ok(git_cmd(&[
            "-C",
            path,
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{},module", fx.base_commit),
        ]))
        .await;
        git_commit(path, "Seed files with mixed modes").await;
        let empty = git_output(git_cmd(&["-C", path, "mktree"])).await;
        let root = git_run(git_cmd(&["-C", path, "ls-tree", "-z", "HEAD"])).await;
        assert!(root.status.success());
        let mut mktree = git_cmd(&["-C", path, "mktree", "-z"]);
        let mut child = mktree
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(&root.stdout).unwrap();
            stdin
                .write_all(format!("040000 tree {empty}\tempty\0").as_bytes())
                .unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let tree = std::str::from_utf8(&output.stdout).unwrap().trim();
        let base = git_output(git_cmd(&[
            "-C",
            path,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit-tree",
            tree,
            "-p",
            "HEAD",
            "-m",
            "Keep an empty tree",
        ]))
        .await;
        git_ok(git_cmd(&[
            "-C",
            path,
            "update-ref",
            "refs/heads/main",
            &base,
        ]))
        .await;
        git_ok(git_cmd(&["-C", path, "push", "origin", "main"])).await;
        let base = tip(&fx).await;
        wait_for_journal_applied(&fx.pool, fx.repo_id, 2).await;
        let credential = session(&fx).await;
        let input = edit(
            &base,
            json!([
                {"op":"add", "path":"nested/new\tfile\n[*]", "content":STANDARD.encode([0, 255, 1])},
                {"op":"add", "path":"nested/tool", "content":"", "executable":true},
                {"op":"modify", "path":"run", "content":STANDARD.encode("new\n")},
                {"op":"delete", "path":"gone"},
                {"op":"rename", "from":"link", "to":"nested/symlink"},
                {"op":"rename", "from":"module", "to":"nested/module"},
            ]),
        );
        let (status, body) = publish(&fx, &credential, Some("mixed-edits"), &input).await;
        assert_eq!(status, StatusCode::CREATED, "{format:?}: {body}");
        let commit = body["commit"].as_str().unwrap();
        assert_eq!(tip(&fx).await, commit);
        assert_eq!(body["ref"], "refs/heads/main");
        let algorithm = if format == ObjectFormat::Sha1 {
            "sha1"
        } else {
            "sha256"
        };
        assert_eq!(body["revision"], format!("git:{algorithm}:{commit}"));
        assert_eq!(
            git_output(git_cmd(&[
                "--git-dir",
                fx.repo_path_str(),
                "rev-list",
                "--parents",
                "-1",
                commit
            ]))
            .await,
            format!("{commit} {base}"),
        );

        // A real client fetches the server-generated commit and its bytes.
        git_ok(git_cmd(&["-C", path, "fetch", "origin", "main"])).await;
        assert_eq!(
            git_output(git_cmd(&["-C", path, "rev-parse", "FETCH_HEAD"])).await,
            commit
        );
        let tree = git_run(git_cmd(&["-C", path, "ls-tree", "-rz", commit])).await;
        assert!(tree.status.success());
        assert_eq!(
            git_output(git_cmd(&["-C", path, "ls-tree", commit, "--", "empty"])).await,
            format!("040000 tree {empty}\tempty"),
        );
        assert_eq!(
            tree.stdout
                .strip_suffix(&[0])
                .unwrap()
                .split(|byte| *byte == 0)
                .map(|entry| {
                    let tab = entry.iter().position(|&byte| byte == b'\t').unwrap();
                    [&entry[..6], b" ", &entry[tab + 1..]].concat()
                })
                .collect::<Vec<_>>(),
            [
                &b"100644 README.md"[..],
                b"100644 keep",
                b"160000 nested/module",
                b"100644 nested/new\tfile\n[*]",
                b"120000 nested/symlink",
                b"100755 nested/tool",
                b"100755 run",
            ]
        );
        for (file, bytes) in [
            ("nested/new\tfile\n[*]", &[0, 255, 1][..]),
            ("run", b"new\n"),
            ("nested/symlink", b"run"),
            ("nested/tool", b""),
            ("keep", b"keep me"),
        ] {
            let blob = git_run(git_cmd(&[
                "-C",
                path,
                "cat-file",
                "blob",
                &format!("{commit}:{file}"),
            ]))
            .await;
            assert!(blob.status.success(), "{file}");
            assert_eq!(blob.stdout, bytes, "{file}");
        }
        assert_eq!(
            git_output(git_cmd(&[
                "-C",
                path,
                "ls-tree",
                "--format=%(objectname)",
                commit,
                "--",
                "nested/module"
            ]))
            .await,
            fx.base_commit,
        );
        assert_eq!(
            publish(&fx, &credential, Some("mixed-edits"), &input).await,
            (status, body.clone())
        );
        wait_for_journal_applied(&fx.pool, fx.repo_id, 4).await;
        let records = journal_records(&fx.repo_path);
        let operation: Uuid = body["operation_id"].as_str().unwrap().parse().unwrap();
        assert_eq!(records[2].operation, operation);
        assert_eq!(records[2].updates.len(), 1);
        assert_eq!(records[2].updates[0].old, base);
        assert_eq!(records[2].updates[0].new, commit);
        assert_eq!(records[3].kind, Kind::Committed);
        assert_eq!(records[3].operation, operation);
        assert_eq!(outbox_count(&fx, operation).await, 1);
        cleanup(&fx.storage_root);
    }
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn edit_keys_follow_the_original_repository_when_its_name_is_reused() {
    let fx = setup(PUSH_LIMIT).await;
    let credential = session(&fx).await;
    let account = owner(&fx).await;
    let input = modify_readme(&fx.base_commit);
    let key = "completed-edit";
    let receipt = publish(&fx, &credential, Some(key), &input).await;
    assert_eq!(receipt.0, StatusCode::CREATED, "{}", receipt.1);

    let path = api_path(&fx);
    let repo_path = path.strip_suffix("/edits").unwrap();
    let (status, body) = request(
        &fx.app,
        "PATCH",
        repo_path,
        Some(&credential),
        json!({"name": tag("renamed")}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Simulate a lost receipt while the original name is still vacant.
    sqlx::query(
        "INSERT INTO operations (actor_id, key, request_hash, status, claim_id,
                                 operation_id, receipt_repository_id, created_at, expires_at)
         SELECT actor_id, 'renamed-edit', request_hash, 'running', $3,
                operation_id, receipt_repository_id, now() - interval '61 seconds', expires_at
         FROM operations WHERE actor_id = $1 AND key = $2",
    )
    .bind(account)
    .bind(key)
    .bind(Uuid::new_v4())
    .execute(&fx.pool)
    .await
    .unwrap();
    assert_eq!(
        publish(&fx, &credential, Some("renamed-edit"), &input).await,
        receipt
    );
    let (_, outside) = access_token(
        &fx,
        ("account", account),
        &["repo:write"],
        &["api"],
        Some(Uuid::new_v4()),
    )
    .await;

    // Completed-key mismatches and running-key conflicts come from the key
    // record, including for a token with no access to the path.
    let (status, _) = publish(&fx, &outside, Some(key), &Value::Null).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    sqlx::query(
        "INSERT INTO operations (actor_id, key, request_hash, status, claim_id,
                                 operation_id, receipt_repository_id, expires_at)
         SELECT actor_id, 'interrupted-edit', request_hash, 'running', $3,
                $4, receipt_repository_id, expires_at
         FROM operations WHERE actor_id = $1 AND key = $2",
    )
    .bind(account)
    .bind(key)
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, _) = publish(&fx, &outside, Some("interrupted-edit"), &input).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, replacement) = request(
        &fx.app,
        "POST",
        &format!("/api/v1/organizations/{}/repositories", fx.org_slug),
        Some(&credential),
        json!({"name": fx.repo_name}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{replacement}");
    let replacement_id = replacement["id"].as_str().unwrap().parse::<Uuid>().unwrap();
    let (_, replacement_token) = access_token(
        &fx,
        ("account", account),
        &["repo:write"],
        &["api"],
        Some(replacement_id),
    )
    .await;
    assert_eq!(publish(&fx, &credential, Some(key), &input).await, receipt);
    let (status, _) = publish(&fx, &replacement_token, Some(key), &input).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    sqlx::query(
        "UPDATE operations SET created_at = now() - interval '61 seconds'
         WHERE actor_id = $1 AND key = 'interrupted-edit'",
    )
    .bind(account)
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, _) = publish(&fx, &credential, Some("interrupted-edit"), &input).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    cleanup(&fx.storage_root);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn lost_acknowledgement_recovers_original_commit_after_branch_advance_and_name_reuse() {
    let fx = setup(PUSH_LIMIT).await;
    let credential = session(&fx).await;
    let key = tag("lost-ack");
    let input = modify_readme(&fx.base_commit);

    // Refuse both SQL side effects for this operation. The ref and journal
    // must survive, including when the next writer has applied the journal.
    let fault = format!("edit_fault_{}", Uuid::new_v4().simple());
    let fault_lock = (Uuid::new_v4().as_u128() & 0x7fff_ffff) as i64;
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION {fault}() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF TG_TABLE_NAME = 'operations' THEN
             PERFORM pg_advisory_xact_lock({fault_lock});
           END IF;
           RAISE EXCEPTION 'injected write failure';
         END $$;
         CREATE TRIGGER {fault} BEFORE UPDATE OF status ON operations FOR EACH ROW
           WHEN (NEW.key = '{key}' AND NEW.status = 'done') EXECUTE FUNCTION {fault}();
         CREATE TRIGGER {fault} BEFORE INSERT ON repository_pushes FOR EACH ROW
           WHEN (NEW.repository_id = '{}') EXECUTE FUNCTION {fault}();",
        fx.repo_id
    ))
    .execute(&fx.pool)
    .await
    .unwrap();

    let mut fault_transaction = fx.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(fault_lock)
        .execute(&mut *fault_transaction)
        .await
        .unwrap();
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", fx.port))
        .await
        .unwrap();
    let payload = input.to_string();
    use tokio::io::AsyncWriteExt;
    client.write_all(format!(
        "POST {} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {credential}\r\nIdempotency-Key: {key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
        api_path(&fx), payload.len()
    ).as_bytes()).await.unwrap();

    // Close the actual client connection after Git commits and while receipt
    // persistence is blocked. Let the SQL fault discard the receipt.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND objid::bigint=$1 AND NOT granted)",
            ).bind(fault_lock).fetch_one(&fx.pool).await.unwrap();
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.expect("Git committed and reached the receipt write");
    assert_eq!(
        client.try_read(&mut [0; 1]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(client);
    fault_transaction.rollback().await.unwrap();

    let guard = fx.state.storage.lock_repository(fx.repo_id).await.unwrap();
    let records = journal_records(&fx.repo_path);
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].kind, Kind::Prepared);
    assert_eq!(records[1].kind, Kind::Committed);
    let operation = records[0].operation;
    let commit = tip(&fx).await;
    assert_eq!(records[0].updates[0].new, commit);
    assert_eq!(outbox_count(&fx, operation).await, 0);
    assert_eq!(
        sqlx::query_scalar::<_, Uuid>(
            "SELECT operation_id FROM operations WHERE key=$1 AND status='running'"
        )
        .bind(&key)
        .fetch_one(&fx.pool)
        .await
        .unwrap(),
        operation,
    );
    drop(guard);
    assert_eq!(
        publish(&fx, &credential, Some(&key), &input).await.0,
        StatusCode::CONFLICT
    );
    sqlx::raw_sql(&format!(
        "DROP TRIGGER {fault} ON operations;
         DROP TRIGGER {fault} ON repository_pushes;
         DROP FUNCTION {fault}();"
    ))
    .execute(&fx.pool)
    .await
    .unwrap();

    let work = clone_work(&fx).await;
    let path = work.to_str().unwrap();
    std::fs::write(work.join("other"), "competing writer\n").unwrap();
    git_ok(git_cmd(&["-C", path, "add", "other"])).await;
    git_commit(path, "Competing Git writer").await;
    git_ok(git_cmd(&["-C", path, "push", "origin", "main"])).await;
    let advanced = tip(&fx).await;
    assert_ne!(advanced, commit);
    assert_eq!(
        git_output(git_cmd(&["-C", path, "rev-parse", "HEAD^"])).await,
        commit
    );
    assert_eq!(
        publish(&fx, &credential, Some("stale-edit"), &input)
            .await
            .0,
        StatusCode::CONFLICT
    );

    let path = api_path(&fx);
    let (status, body) = request(
        &fx.app,
        "PATCH",
        path.strip_suffix("/edits").unwrap(),
        Some(&credential),
        json!({"name": tag("renamed")}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, replacement) = request(
        &fx.app,
        "POST",
        &format!("/api/v1/organizations/{}/repositories", fx.org_slug),
        Some(&credential),
        json!({"name": fx.repo_name}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{replacement}");
    let replacement_id = replacement["id"].as_str().unwrap().parse().unwrap();
    let (_, replacement_token) = access_token(
        &fx,
        ("account", owner(&fx).await),
        &["repo:write"],
        &["api"],
        Some(replacement_id),
    )
    .await;

    // Expire the in-flight lease without sleeping for a minute.
    sqlx::query("UPDATE operations SET created_at=now()-interval '61 seconds' WHERE key=$1")
        .bind(&key)
        .execute(&fx.pool)
        .await
        .unwrap();
    assert_eq!(
        publish(&fx, &replacement_token, Some(&key), &input).await.0,
        StatusCode::NOT_FOUND
    );
    let (status, recovered) = publish(&fx, &credential, Some(&key), &input).await;
    assert_eq!(status, StatusCode::CREATED, "{recovered}");
    assert_eq!(recovered["operation_id"], operation.to_string());
    assert_eq!(recovered["commit"], commit);
    assert_eq!(
        publish(&fx, &credential, Some(&key), &input).await,
        (status, recovered)
    );
    let mut different = input.clone();
    different["message"] = json!("payload changed");
    assert_eq!(
        publish(&fx, &credential, Some(&key), &different).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(tip(&fx).await, advanced);
    wait_for_journal_applied(&fx.pool, fx.repo_id, 4).await;
    assert_eq!(outbox_count(&fx, operation).await, 1);
    assert_eq!(
        journal_records(&fx.repo_path)
            .iter()
            .filter(|r| r.operation == operation)
            .count(),
        2
    );
    cleanup(&fx.storage_root);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn validates_base_and_applies_branch_and_signature_policy() {
    let fx = setup(PUSH_LIMIT).await;
    let credential = session(&fx).await;
    let input = modify_readme(&fx.base_commit);
    assert_eq!(
        publish(&fx, &credential, None, &input).await.0,
        StatusCode::BAD_REQUEST
    );

    for changes in [
        json!([{"op":"add", "path":"README.md", "content":""}]),
        json!([{"op":"add", "path":"README.md/child", "content":""}]),
        json!([{"op":"add", "path":"new", "content":""}, {"op":"add", "path":"new/child", "content":""}]),
        json!([{"op":"delete", "path":"missing"}]),
        json!([{"op":"rename", "from":"README.md", "to":"README.md"}]),
        json!([{"op":"modify", "path":"README.md", "content":"invalid!"}]),
        json!([{"op":"add", "path":"../escape", "content":""}]),
        json!([{"op":"add", "path":".GiT/config", "content":""}]),
    ] {
        let input = edit(&fx.base_commit, changes);
        assert_eq!(
            publish(&fx, &credential, Some("invalid-edit"), &input)
                .await
                .0,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{input}"
        );
    }
    for invalid_ref in [
        "refs/tags/release",
        "refs/heads/bad\nref",
        "refs/heads/../bad",
    ] {
        let mut input = input.clone();
        input["target_ref"] = json!(invalid_ref);
        assert_eq!(
            publish(&fx, &credential, Some("invalid-ref"), &input)
                .await
                .0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    let owner = owner(&fx).await;
    add_protection_rule(&fx.pool, fx.repo_id, owner, "main", false, false, true).await;
    assert_eq!(
        publish(&fx, &credential, Some("protected"), &input).await.0,
        StatusCode::FORBIDDEN
    );
    let mut review_branch = input.clone();
    review_branch["target_ref"] = json!("refs/heads/review/work");
    review_branch["expected_target"] = json!("0".repeat(fx.base_commit.len()));
    let mut unpublished = review_branch.clone();
    unpublished["base"] = json!("a".repeat(fx.base_commit.len()));
    assert_eq!(
        publish(&fx, &credential, Some("unpublished"), &unpublished)
            .await
            .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    add_signed_commits_rule(&fx.pool, fx.repo_id, owner, "review/work").await;
    let mut signed = review_branch.clone();
    signed["target_ref"] = json!("refs/heads/review/work");
    assert_eq!(
        publish(&fx, &credential, Some("signed"), &signed).await.0,
        StatusCode::FORBIDDEN
    );

    assert_eq!(tip(&fx).await, fx.base_commit);
    assert!(journal_records(&fx.repo_path).is_empty());
    review_branch["target_ref"] = json!("refs/heads/review/unsigned");
    let (status, body) = publish(&fx, &credential, Some("review"), &review_branch).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(tip(&fx).await, fx.base_commit);
    assert_eq!(
        publish(&fx, &credential, Some("review-overwrite"), &review_branch)
            .await
            .0,
        StatusCode::CONFLICT
    );
    wait_for_journal_applied(&fx.pool, fx.repo_id, 2).await;
    cleanup(&fx.storage_root);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn definitive_fsck_rejection_releases_the_key_but_missing_status_keeps_it() {
    let fx = setup(PUSH_LIMIT).await;
    let credential = session(&fx).await;
    let invalid = edit(
        &fx.base_commit,
        json!([{"op":"add", "path":".gitmodules", "content":STANDARD.encode("[invalid\n")}]),
    );

    git_ok(git_cmd(&[
        "--git-dir",
        fx.repo_path_str(),
        "config",
        "receive.fsck.gitmodulesParse",
        "error",
    ]))
    .await;
    // Force both native unpack paths (unpack-objects and index-pack).
    for limit in ["100", "1"] {
        git_ok(git_cmd(&[
            "--git-dir",
            fx.repo_path_str(),
            "config",
            "receive.unpackLimit",
            limit,
        ]))
        .await;
        for _ in 0..2 {
            let (status, body) = publish(&fx, &credential, Some("fsck"), &invalid).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert_eq!(body["error"], "Git rejected the edit objects");
        }
    }

    let hook = fx.storage_root.join("hooks/pre-receive");
    let original = std::fs::read(&hook).unwrap();
    std::fs::write(&hook, "#!/bin/sh\nkill -KILL \"$PPID\"\n").unwrap();
    let input = modify_readme(&fx.base_commit);
    let (status, body) = publish(&fx, &credential, Some("missing-report"), &input).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        body["error"],
        "edit outcome unknown; retry with the same key"
    );
    assert_eq!(tip(&fx).await, fx.base_commit);
    assert!(journal_records(&fx.repo_path).is_empty());

    std::fs::write(hook, original).unwrap();
    assert_eq!(
        publish(&fx, &credential, Some("missing-report"), &input)
            .await
            .0,
        StatusCode::CONFLICT
    );
    sqlx::query("UPDATE operations SET created_at=now()-interval '61 seconds' WHERE key='missing-report' AND actor_id=$1")
        .bind(owner(&fx).await)
        .execute(&fx.pool)
        .await
        .unwrap();
    let (status, body) = publish(&fx, &credential, Some("missing-report"), &input).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    cleanup(&fx.storage_root);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn rejects_new_case_fold_collisions_and_preserves_existing_ones() {
    use std::io::Write;
    use std::process::Stdio;

    let fx = setup(PUSH_LIMIT).await;
    let repo = fx.repo_path_str();
    let credential = session(&fx).await;
    let blob = git_output(git_cmd(&["--git-dir", repo, "rev-parse", "main:README.md"])).await;
    let mut child = git_cmd(&["--git-dir", repo, "mktree"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for name in ["README.md", "Guide", "guide", "Straße"] {
        writeln!(stdin, "100644 blob {blob}\t{name}").unwrap();
    }
    drop(stdin);
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    let tree = std::str::from_utf8(&result.stdout).unwrap().trim();
    let base = git_output(git_cmd(&[
        "--git-dir",
        repo,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit-tree",
        tree,
        "-p",
        &fx.base_commit,
        "-m",
        "Seed case-sensitive names",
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

    for changes in [
        json!([{"op":"add", "path":"readme.md", "content":""}]),
        json!([{"op":"add", "path":"STRASSE", "content":""}]),
        json!([{"op":"add", "path":"readme.md/child", "content":""}]),
        json!([{"op":"add", "path":"New/a", "content":""}, {"op":"add", "path":"new/b", "content":""}]),
        json!([{"op":"add", "path":"new/A", "content":""}, {"op":"add", "path":"new/a", "content":""}]),
        json!([{"op":"rename", "from":"README.md", "to":"GUIDE"}]),
    ] {
        let input = edit(&base, changes);
        let (status, body) = publish(&fx, &credential, Some("case-fold"), &input).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{input}: {body}");
    }

    let input = edit(
        &base,
        json!([{"op":"rename", "from":"README.md", "to":"readme.md"}]),
    );
    let (status, body) = publish(&fx, &credential, Some("case-fold"), &input).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let names = git_output(git_cmd(&[
        "--git-dir",
        repo,
        "ls-tree",
        "--name-only",
        "main",
    ]))
    .await;
    assert!(names.lines().any(|name| name == "Guide"));
    assert!(names.lines().any(|name| name == "guide"));
    assert!(names.lines().any(|name| name == "readme.md"));
    assert!(!names.lines().any(|name| name == "README.md"));
    cleanup(&fx.storage_root);
}

async fn access_token(
    fx: &Fixture,
    subject: (&str, Uuid),
    scopes: &[&str],
    audience: &[&str],
    resource: Option<Uuid>,
) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let token = format!("gth_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let account = (subject.0 == "account").then_some(subject.1);
    let service = (subject.0 == "service_account").then_some(subject.1);
    let run = (subject.0 == "run").then_some(subject.1);
    let (legacy, resources) = match resource {
        Some(id) => (false, Some(json!([{"type":"repository","id":id}]))),
        None => (true, None),
    };
    sqlx::query(
        "INSERT INTO access_tokens
         (id, account_id, service_account_id, run_id, subject_kind, name, token_hash,
          scopes, resource_set, audience, legacy, expires_at, legacy_deadline)
         VALUES ($1,$2,$3,$4,$5,'edits test',$6,$7,$8,$9,$10,now()+interval '1 hour',
                 CASE WHEN $10 THEN now()+interval '1 hour' ELSE NULL END)",
    )
    .bind(id)
    .bind(account)
    .bind(service)
    .bind(run)
    .bind(subject.0)
    .bind(Sha256::digest(token.as_bytes()).to_vec())
    .bind(scopes)
    .bind(resources)
    .bind(audience)
    .bind(legacy)
    .execute(&fx.pool)
    .await
    .unwrap();
    (id, token)
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn enforces_token_scope_and_audience_for_writes_and_receipts() {
    let fx = setup(PUSH_LIMIT).await;
    let owner = owner(&fx).await;
    let account = ("account", owner);
    let input = modify_readme(&fx.base_commit);
    let (_, read_only) =
        access_token(&fx, account, &["repo:read"], &["api"], Some(fx.repo_id)).await;
    let (_, outside) = access_token(
        &fx,
        account,
        &["repo:write"],
        &["api"],
        Some(Uuid::new_v4()),
    )
    .await;
    let (_, git_only) =
        access_token(&fx, account, &["repo:write"], &["git"], Some(fx.repo_id)).await;
    let (token_id, writer) =
        access_token(&fx, account, &["repo:write"], &["api"], Some(fx.repo_id)).await;
    let (_, legacy) = access_token(&fx, account, &["repo:write"], &["api", "git"], None).await;
    let (status, body) = publish(&fx, &writer, Some("scoped-edit"), &input).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    for (token, wanted) in [
        (&read_only, StatusCode::FORBIDDEN),
        (&outside, StatusCode::NOT_FOUND),
        (&git_only, StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(
            publish(&fx, token, Some("scoped-edit"), &input).await.0,
            wanted
        );
        assert_eq!(
            publish(&fx, token, Some("other-edit"), &input).await.0,
            wanted
        );
    }
    sqlx::query("UPDATE access_tokens SET revoked_at=now() WHERE id=$1")
        .bind(token_id)
        .execute(&fx.pool)
        .await
        .unwrap();
    assert_eq!(
        publish(&fx, &writer, Some("scoped-edit"), &input).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        publish(&fx, &legacy, Some("scoped-edit"), &input).await,
        (status, body)
    );
    wait_for_journal_applied(&fx.pool, fx.repo_id, 2).await;
    let payload = pushed_payload(&fx.pool, org(&fx).await).await;
    assert_eq!(payload["credential_kind"], "token");
    assert_eq!(payload["credential_id"], token_id.to_string());
    cleanup(&fx.storage_root);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn journals_scoped_service_and_run_principals_and_replays_their_receipts() {
    let fx = setup(PUSH_LIMIT).await;
    let owner = owner(&fx).await;
    let org = org(&fx).await;
    let service = Uuid::new_v4();
    sqlx::query("INSERT INTO service_accounts (id,organization_id,name,created_by) VALUES ($1,$2,'edits',$3)")
        .bind(service).bind(org).bind(owner).execute(&fx.pool).await.unwrap();
    sqlx::query(
        "INSERT INTO grants (id,role,subject_kind,subject_id,scope_kind,scope_id,repository_id,granted_by)
         VALUES ($1,'write','service_account',$2,'repository',$3,$4,$5)",
    ).bind(Uuid::new_v4()).bind(service).bind(org).bind(fx.repo_id).bind(owner).execute(&fx.pool).await.unwrap();
    let run = Uuid::new_v4();
    sqlx::query("INSERT INTO ci_runs (id,organization_id,triggered_by) VALUES ($1,$2,$3)")
        .bind(run)
        .bind(org)
        .bind(owner)
        .execute(&fx.pool)
        .await
        .unwrap();

    let mut base = fx.base_commit.clone();
    for (index, (subject, account, principal)) in [
        (
            ("service_account", service),
            None,
            githearth_git::journal::Principal::ServiceAccount,
        ),
        (
            ("run", run),
            Some(owner),
            githearth_git::journal::Principal::Run { account: owner },
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (token_id, token) =
            access_token(&fx, subject, &["repo:write"], &["api"], Some(fx.repo_id)).await;
        let input = edit(
            &base,
            json!([{"op":"modify", "path":"README.md", "content":STANDARD.encode(subject.0)}]),
        );
        // Different subjects can independently use the same key.
        let (status, body) = publish(&fx, &token, Some("agent-edit"), &input).await;
        assert_eq!(status, StatusCode::CREATED, "{}: {body}", subject.0);
        assert_eq!(
            publish(&fx, &token, Some("agent-edit"), &input).await,
            (status, body.clone())
        );
        wait_for_journal_applied(&fx.pool, fx.repo_id, (index as i64 + 1) * 2).await;
        let records = journal_records(&fx.repo_path);
        assert_eq!(records[index * 2].actor, Some(subject.1));
        assert_eq!(records[index * 2].principal, Some(principal));
        let operation = body["operation_id"].as_str().unwrap();
        let (kind, actor_id, actor_account): (String, Uuid, Option<Uuid>) = sqlx::query_as(
            "SELECT a.actor_kind, a.actor_id, a.actor_account_id
             FROM audit_events a JOIN outbox_events o USING (id)
             WHERE o.kind='repository.pushed' AND o.payload->>'operation_id'=$1",
        )
        .bind(operation)
        .fetch_one(&fx.pool)
        .await
        .unwrap();
        assert_eq!(
            (kind.as_str(), actor_id, actor_account),
            (subject.0, subject.1, account)
        );
        let payload: Value = sqlx::query_scalar(
            "SELECT payload FROM outbox_events WHERE kind='repository.pushed' AND payload->>'operation_id'=$1",
        )
        .bind(operation)
        .fetch_one(&fx.pool)
        .await
        .unwrap();
        assert_eq!(payload["credential_id"], token_id.to_string());
        base = body["commit"].as_str().unwrap().to_owned();
    }
    cleanup(&fx.storage_root);
}
