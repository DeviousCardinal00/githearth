use super::*;

#[tokio::test]
#[ignore = "requires PostgreSQL and pg_dump"]
async fn fenced_backup_supports_both_installation_modes() {
    use githearth_git::layout::{ObjectFormat, Storage};
    use githearth_server::{backup, config::Config};

    let client = tempfile::tempdir().unwrap();
    // Each storage root and database belong to an installation with one mode.
    for mode in [InstallationMode::ScionOnly, InstallationMode::Hybrid] {
        let f = Fixture::new().await;
        f.mark(mode.as_str());
        match mode {
            InstallationMode::ScionOnly => {
                f.open()
                    .publish(
                        &f.actor,
                        f.repository,
                        change(Some(MAIN), None, &[], "file", b"Scion payload"),
                    )
                    .await
                    .unwrap();
                assert!(!f.root.path().join("repositories").exists());
            }
            InstallationMode::Hybrid => {
                Storage::open(f.root.path())
                    .unwrap()
                    .create(f.repository, f.organization, ObjectFormat::Sha1)
                    .unwrap();
            }
        }

        let config = Config {
            database_url: f.db.url.clone(),
            storage_root: f.root.path().into(),
            installation_mode: mode,
            ssh_enabled: false,
            installation_key_file: f.keys.path().join("key"),
            backup_snapshot_mode: "fence".into(),
            ..Config::default()
        };
        let archive = client.path().join(format!("{}.ghbackup", mode.as_str()));
        let report = backup::run_backup(&config, None, b"backup test key", &archive)
            .await
            .unwrap_or_else(|error| panic!("{} backup failed: {error:#}", mode.as_str()));
        assert_eq!(report.repositories, 1);
        assert!(archive.is_file());
    }
}

fn reserved_database(label: &str) -> database::DisposableDatabase {
    database::DisposableDatabase::reserve(
        &std::env::var("GITHEARTH_TEST_DATABASE_URL").unwrap(),
        database::DisposableDatabase::unique_name(label),
    )
}

pub(super) fn server_command(config: &std::path::Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_githearth-server"));
    command.kill_on_drop(true).arg("--config").arg(config);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GITHEARTH_") {
            command.env_remove(key);
        }
    }
    command
}

pub(super) async fn wait_for_marker(marker: &std::path::Path, child: &mut tokio::process::Child) {
    tokio::time::timeout(Duration::from_secs(25), async {
        while !marker.is_file() {
            if child.try_wait().unwrap().is_some() {
                let mut stderr = String::new();
                use tokio::io::AsyncReadExt;
                child
                    .stderr
                    .as_mut()
                    .unwrap()
                    .read_to_string(&mut stderr)
                    .await
                    .unwrap();
                panic!(
                    "server command exited before {}: {stderr}",
                    marker.display()
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("server command did not reach {}", marker.display()));
}

#[tokio::test]
#[ignore = "requires PostgreSQL, pg_dump/pg_restore and a copy-on-write test filesystem"]
async fn scion_online_backup_restores_the_exact_point_and_forge_links() {
    use githearth_server::{backup, config::Config};
    use serde_json::json;
    use std::process::Stdio;

    let f = Fixture::new().await;
    f.mark("scion_only");
    if !backup::copy_on_write_supported(f.root.path()).unwrap() {
        eprintln!("Scion online drill skipped: test storage has no copy-on-write support");
        return;
    }
    let client = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let mut config = Config {
        database_url: f.db.url.clone(),
        storage_root: f.root.path().into(),
        installation_mode: InstallationMode::ScionOnly,
        ssh_enabled: false,
        installation_key_file: f.keys.path().join("key"),
        ..Config::default()
    };
    let http = Http::start_with_config(config.clone(), &f).await;
    config.bind = http.addr;
    let config_path = client.path().join("source.toml");
    fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();
    let session = f.session().await;
    let store = f.open();
    let edit_path = format!("{SOURCE}/edits");
    let request = json!({
        "base": null, "expected_target": null, "target_ref": MAIN, "message": "baseline",
        "edits": [{"op": "add", "path": "file", "content": "AGFi/w==", "executable": true}],
    });
    let operation = Uuid::new_v4();
    let (status, baseline, _, _) = http
        .request(
            "POST",
            &edit_path,
            &session,
            Some(request.clone()),
            Some(operation),
        )
        .await;
    assert_eq!(status, 201, "{baseline}");
    let base: RevisionId = baseline["revision"].as_str().unwrap().parse().unwrap();
    let owner = f.actor.account_id().unwrap();
    let reader = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO accounts (id, username, password_hash) VALUES ($1, 'reader', 'unused')",
    )
    .bind(reader)
    .execute(&f.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO memberships (organization_id, account_id, role) VALUES ($1, $2, 'member')",
    )
    .bind(f.organization)
    .bind(reader)
    .execute(&f.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO grants (id, role, subject_kind, subject_id, scope_kind, scope_id, repository_id, granted_by)
         VALUES ($1, 'read', 'account', $2, 'repository', $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(reader)
    .bind(f.organization)
    .bind(f.repository)
    .bind(owner)
    .execute(&f.db.pool)
    .await
    .unwrap();
    let fork = create_repo(&f.db.pool, f.organization, owner, "fork").await;
    sqlx::query("UPDATE repositories SET parent_repository_id=$1 WHERE id=$2")
        .bind(f.repository)
        .bind(fork)
        .execute(&f.db.pool)
        .await
        .unwrap();
    let ancestor = store
        .publish(
            &f.actor,
            fork,
            change(None, None, &[], "fork-file", b"ancestor"),
        )
        .await
        .unwrap();
    let pinned = store
        .publish(
            &f.actor,
            fork,
            change(
                None,
                None,
                &[ancestor.revision],
                "fork-file",
                b"detached review head",
            ),
        )
        .await
        .unwrap();
    store
        .publish(
            &f.actor,
            fork,
            change(None, None, &[], "unrelated", b"unpinned snapshot bytes"),
        )
        .await
        .unwrap();
    let pin = pinned
        .revision
        .to_string()
        .rsplit(':')
        .next()
        .unwrap()
        .to_owned();
    let pull = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO pull_requests (id, repository_id, source_repository_id, number, title, author_id, source_branch, target_branch)
         VALUES ($1, $2, $3, 1, 'Fork review', $4, 'topic', 'main')",
    ).bind(pull).bind(f.repository).bind(fork).bind(owner).execute(&f.db.pool).await.unwrap();
    sqlx::query(
        "INSERT INTO pull_request_reviews (id, pull_request_id, reviewer_id, verdict, commit_id)
         VALUES ($1, $2, $3, 'commented', $4)",
    )
    .bind(Uuid::new_v4())
    .bind(pull)
    .bind(owner)
    .bind(&pin)
    .execute(&f.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO pinned_commits (repository_id, review_commit_oid, commit_oid, reason)
         VALUES ($1, $2, $2, 'review_commit')",
    )
    .bind(fork)
    .bind(&pin)
    .execute(&f.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO branch_protection_rules (id, repository_id, pattern, require_pull_request, created_by)
         VALUES ($1, $2, 'main', true, $3)",
    ).bind(Uuid::new_v4()).bind(f.repository).bind(owner).execute(&f.db.pool).await.unwrap();
    assert_eq!(
        store.sweep(fork, Duration::ZERO).await.unwrap(),
        Sweep::Removed(0)
    );

    let metadata = [
        "scion_changesets",
        "scion_changeset_parents",
        "scion_changeset_files",
        "scion_operations",
        "scion_edit_bindings",
        "scion_refs",
        "repositories",
        "grants",
        "memberships",
        "branch_protection_rules",
        "pull_requests",
        "pull_request_reviews",
        "pinned_commits",
    ];
    let snapshot = |table: &str| {
        format!(
            "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)), '[]')::text FROM {table} t"
        )
    };
    let mut expected = Vec::new();
    for table in metadata {
        expected.push(
            sqlx::query_scalar::<_, String>(&snapshot(table))
                .fetch_one(&f.db.pool)
                .await
                .unwrap(),
        );
    }

    let key = client.path().join("archive.key");
    fs::write(&key, "test Scion recovery passphrase").unwrap();
    let output_dir = client.path().join("backups");
    fs::create_dir(&output_dir).unwrap();
    let output_alias = client.path().join("backup-alias");
    std::os::unix::fs::symlink(&output_dir, &output_alias).unwrap();
    let archive = output_alias.join("point.ghbackup");
    let gate = client.path().join("gate.marker");
    let dump = client.path().join("dump.marker");
    let mut child = server_command(&config_path)
        .arg("backup")
        .arg("--output")
        .arg(&archive)
        .arg("--key-file")
        .arg(&key)
        .env("GITHEARTH_TEST_HOLD_BACKUP_ONLINE_GATE", &gate)
        .env("GITHEARTH_TEST_HOLD_BACKUP_BEFORE_DUMP", &dump)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_marker(&gate, &mut child).await;
    let mut late = request.clone();
    late["target_ref"] = json!("refs/heads/late");
    late["edits"][0]["content"] = json!("bGF0ZSBieXRlcw==");
    let late_op = Uuid::new_v4();
    assert_eq!(
        http.request(
            "POST",
            &edit_path,
            &session,
            Some(late.clone()),
            Some(late_op)
        )
        .await
        .0,
        503
    );
    fs::write(gate.with_extension("release"), "").unwrap();
    wait_for_marker(&dump, &mut child).await;
    let (status, late, _, _) = http
        .request("POST", &edit_path, &session, Some(late), Some(late_op))
        .await;
    assert_eq!(status, 201, "{late}");
    let late_revision: RevisionId = late["revision"].as_str().unwrap().parse().unwrap();
    let (status, body, _, _) = http
        .request(
            "DELETE",
            "/api/v1/organizations/preview/repositories/fork",
            &session,
            None,
            Some(Uuid::new_v4()),
        )
        .await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(
        store.sweep(fork, Duration::ZERO).await.unwrap(),
        Sweep::Removed(1)
    );
    let fork_dir = f.dir().with_file_name(fork.simple().to_string());
    assert!(fork_dir.join(digest(b"detached review head")).is_file());
    assert!(fork_dir.join(digest(b"ancestor")).is_file());
    assert!(!fork_dir.join(digest(b"unpinned snapshot bytes")).exists());
    fs::write(dump.with_extension("release"), "").unwrap();
    let output = child.wait_with_output().await.unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("fence used: online-snapshot"));
    let ciphertext = fs::read(&archive).unwrap();
    assert!(
        !ciphertext
            .windows(b"detached review head".len())
            .any(|window| window == b"detached review head")
    );

    let dest = reserved_database("scion_snapshot");
    let destination = client.path().join("destination");
    let restored_root = destination.join("storage");
    let restored_config = destination.join("restored.toml");
    let output = server_command(&restored_config)
        .arg("restore")
        .arg("--archive")
        .arg(&archive)
        .arg("--key-file")
        .arg(&key)
        .arg("--storage-root")
        .arg(&restored_root)
        .env("GITHEARTH_DATABASE_URL", &dest.url)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let restored = Config::load_scion_preview(Some(&restored_config)).unwrap();
    let pool = githearth_server::connect_scion_preview(&restored)
        .await
        .unwrap();
    for command in ["serve", "serve-scion-preview"] {
        let refused = tokio::time::timeout(
            Duration::from_secs(10),
            server_command(&restored_config).arg(command).output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("recover-restored-access"));
    }
    for (table, expected) in metadata.into_iter().zip(&expected) {
        let actual: String = sqlx::query_scalar(&snapshot(table))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(&actual, expected, "{table}");
    }
    let recovered =
        ChangesetStore::open(pool.clone(), restored.installation_mode, &restored_root).unwrap();
    assert_eq!(
        recovered.tip(&f.actor, f.repository, MAIN).await.unwrap(),
        Some(base.clone())
    );
    assert_eq!(
        recovered
            .read_file(&actor(reader, "reader"), f.repository, &base, "file")
            .await
            .unwrap(),
        b"\0ab\xff"
    );
    assert!(
        recovered
            .resolve(&f.actor, f.repository, &base)
            .await
            .unwrap()
            .files["file"]
            .executable
    );
    assert_eq!(
        recovered
            .read_file(&f.actor, fork, &pinned.revision, "fork-file")
            .await
            .unwrap(),
        b"detached review head"
    );
    assert!(
        recovered
            .resolve(&f.actor, f.repository, &late_revision)
            .await
            .is_err()
    );
    assert!(
        !restored_root
            .join("scion-v1")
            .join(f.repository.simple().to_string())
            .join(digest(b"late bytes"))
            .exists()
    );
    assert!(
        recovered
            .resolve(&actor(Uuid::new_v4(), "outsider"), f.repository, &base)
            .await
            .is_err()
    );
    let denied = recovered
        .publish(
            &f.actor,
            f.repository,
            change(
                Some(MAIN),
                Some(&base),
                std::slice::from_ref(&base),
                "file",
                b"protected",
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(denied.status_code(), StatusCode::FORBIDDEN);
    // Reproject the canonical manifests and compare every restored index row.
    for repository in [f.repository, fork] {
        recovered.rebuild_index(repository).await.unwrap();
    }
    for (table, expected) in metadata
        .into_iter()
        .zip(&expected)
        .filter(|(table, _)| matches!(*table, "scion_changeset_files" | "scion_changeset_parents"))
    {
        let rebuilt: String = sqlx::query_scalar(&snapshot(table))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            &rebuilt, expected,
            "{table} differs from canonical manifests"
        );
    }
    let recovery = server_command(&restored_config)
        .args(["recover-restored-access", "--confirm-access-reviewed"])
        .output()
        .await
        .unwrap();
    assert!(
        recovery.status.success(),
        "{}",
        String::from_utf8_lossy(&recovery.stderr)
    );
    backup::require_restored_access_clear(&pool).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM sessions")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn scion_admin_restores_an_ordinary_users_access() {
    use githearth_server::{backup, bootstrap_admin, config::Config, reset_admin};
    use serde_json::json;

    let f = Fixture::new().await;
    f.mark("scion_only");
    let pool = &f.db.pool;
    let user = f.actor.account_id().unwrap();
    let password = "fixture administrator password";
    let admin = bootstrap_admin(pool, "local-admin", password.to_owned())
        .await
        .unwrap();
    // Restore installs this marker in the destination database.
    sqlx::query("INSERT INTO restore_access_pending VALUES (true)")
        .execute(pool)
        .await
        .unwrap();
    backup::recover_restored_access(pool).await.unwrap();
    let reset = reset_admin(pool, "local-admin").await.unwrap();
    let http = Http::start_with_config(
        Config {
            database_url: f.db.url.clone(),
            storage_root: f.root.path().into(),
            installation_mode: InstallationMode::ScionOnly,
            ssh_enabled: false,
            ..Config::default()
        },
        &f,
    )
    .await;
    let (status, body, _, _) = http
        .request(
            "POST",
            "/api/v1/password-reset/redeem",
            "",
            Some(json!({"username":"local-admin","code":reset.code,"new_password":password})),
            None,
        )
        .await;
    assert_eq!(status, 204, "{body}");
    let (status, body, _, _) = http
        .request(
            "POST",
            "/api/v1/login",
            "",
            Some(json!({"username":"local-admin","password":password})),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let token = body["token"].as_str().unwrap();
    let (status, accounts, _, _) = http
        .request("GET", "/api/v1/admin/accounts", token, None, None)
        .await;
    assert_eq!(status, 200, "{accounts}");
    let restored_user = accounts
        .as_array()
        .unwrap()
        .iter()
        .find(|account| account["username"] == "owner")
        .unwrap();
    assert_eq!(restored_user["suspended"], true);
    let account = format!(
        "/api/v1/admin/accounts/{}",
        restored_user["id"].as_str().unwrap()
    );
    let (status, enabled, _, _) = http
        .request("POST", &format!("{account}/enable"), token, None, None)
        .await;
    assert_eq!(status, 200, "{enabled}");
    assert_eq!(enabled["suspended"], false);
    assert_eq!(enabled["must_change_password"], true);
    let (status, code, _, _) = http
        .request(
            "POST",
            &format!("{account}/password-reset"),
            token,
            Some(json!({})),
            None,
        )
        .await;
    assert_eq!(status, 200, "{code}");
    let new_password = "fixture recovered user password";
    let (status, body, _, _) = http
        .request(
            "POST",
            "/api/v1/password-reset/redeem",
            "",
            Some(json!({"username":"owner","code":code["code"],"new_password":new_password})),
            None,
        )
        .await;
    assert_eq!(status, 204, "{body}");
    let (status, body, _, _) = http
        .request(
            "POST",
            "/api/v1/login",
            "",
            Some(json!({"username":"owner","password":new_password})),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, identity, _, _) = http
        .request(
            "GET",
            "/api/v1/me",
            body["token"].as_str().unwrap(),
            None,
            None,
        )
        .await;
    assert_eq!(status, 200, "{identity}");
    assert_eq!(identity["is_admin"], false);
    assert_eq!(identity["id"], user.to_string());
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT a.kind FROM audit_events a JOIN outbox_events o ON o.id = a.id
         WHERE a.actor_id = $1 AND o.payload->>'account_id' = $2
           AND a.kind IN ('account.enabled', 'account.password_reset') ORDER BY a.kind",
    )
    .bind(admin)
    .bind(user.to_string())
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(events, ["account.enabled", "account.password_reset"]);
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn scion_deleted_fork_keeps_pinned_history_until_expiry_or_release() {
    let f = Fixture::new().await;
    f.mark("scion_only");
    let store = f.open();
    let fork = create_repo(
        &f.db.pool,
        f.organization,
        f.actor.account_id().unwrap(),
        "fork",
    )
    .await;
    sqlx::query("UPDATE repositories SET parent_repository_id = $1 WHERE id = $2")
        .bind(f.repository)
        .bind(fork)
        .execute(&f.db.pool)
        .await
        .unwrap();
    let mut revisions = Vec::new();
    for (parents, bytes) in [
        (vec![], b"first".as_slice()),
        (vec![], b"second"),
        (vec![0, 1], b"pinned"),
        (vec![], b"expiring"),
        (vec![], b"unpinned"),
    ] {
        let parents: Vec<_> = parents
            .into_iter()
            .map(|i| &revisions[i])
            .cloned()
            .collect();
        let receipt = store
            .publish(&f.actor, fork, change(None, None, &parents, "file", bytes))
            .await
            .unwrap();
        revisions.push(receipt.revision);
    }
    let ids: Vec<_> = revisions
        .iter()
        .map(|id| match id {
            RevisionId::Scion(id) => id.as_str(),
            RevisionId::Git(_) => unreachable!(),
        })
        .collect();
    let pins = [Uuid::new_v4(), Uuid::new_v4()];
    for (i, pin) in pins.into_iter().enumerate() {
        sqlx::query(
            "INSERT INTO pinned_commits (id, repository_id, review_commit_oid, commit_oid, reason, retain_until)
             VALUES ($1, $2, $3, $3, 'review_commit', CASE WHEN $4 THEN now() + interval '1 hour' END)",
        )
        .bind(pin)
        .bind(fork)
        .bind(ids[i + 2])
        .bind(i == 1)
        .execute(&f.db.pool)
        .await
        .unwrap();
    }
    let mut conn = f.db.pool.acquire().await.unwrap();
    for (from, to) in [
        (RepositoryStatus::Active, RepositoryStatus::Deleting),
        (RepositoryStatus::Deleting, RepositoryStatus::Deleted),
    ] {
        assert!(
            repositories::set_status(&mut conn, fork, from, to)
                .await
                .unwrap()
        );
    }
    drop(conn);

    let fork_dir = f.dir().with_file_name(fork.simple().to_string());
    let check = |i: usize, bytes: &'static [u8], kept: bool| {
        let dir = &fork_dir;
        let pool = &f.db.pool;
        let id = ids[i];
        async move {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM scion_changesets WHERE repository_id = $1 AND revision = $2)",
            )
            .bind(fork)
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap();
            assert_eq!(exists, kept, "manifest {id}");
            assert_eq!(dir.join(digest(bytes)).is_file(), kept, "payload {id}");
        }
    };
    assert_eq!(
        store.sweep(fork, Duration::ZERO).await.unwrap(),
        Sweep::Removed(1)
    );
    check(0, b"first", true).await;
    check(1, b"second", true).await;
    check(2, b"pinned", true).await;
    check(3, b"expiring", true).await;
    check(4, b"unpinned", false).await;

    sqlx::query(
        "UPDATE pinned_commits SET retain_until = now() - interval '1 second' WHERE id = $1",
    )
    .bind(pins[1])
    .execute(&f.db.pool)
    .await
    .unwrap();
    assert_eq!(
        store.sweep(fork, Duration::ZERO).await.unwrap(),
        Sweep::Removed(1)
    );
    check(3, b"expiring", false).await;
    check(2, b"pinned", true).await;

    sqlx::query("DELETE FROM pinned_commits WHERE id = $1")
        .bind(pins[0])
        .execute(&f.db.pool)
        .await
        .unwrap();
    assert_eq!(
        store.sweep(fork, Duration::ZERO).await.unwrap(),
        Sweep::Removed(3)
    );
    check(0, b"first", false).await;
    check(1, b"second", false).await;
    check(2, b"pinned", false).await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn scion_quota_lock_survives_a_slow_write_and_transaction_timeout() {
    use githearth_server::config::Config;
    use serde_json::json;
    use std::process::Stdio;

    const QUOTA: usize = 1_048_576;
    let f = Fixture::new().await;
    f.mark("scion_only");
    let peer = create_repo(
        &f.db.pool,
        f.organization,
        f.actor.account_id().unwrap(),
        "peer",
    )
    .await;
    let client = tempfile::tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut url = url::Url::parse(&f.db.url).unwrap();
    url.query_pairs_mut()
        .append_pair("application_name", "slow_scion_writer");
    let config = Config {
        database_url: url.into(),
        bind: addr,
        storage_root: f.root.path().into(),
        installation_mode: InstallationMode::ScionOnly,
        ssh_enabled: false,
        installation_key_file: f.keys.path().join("key"),
        repository_quota_bytes: 0,
        organization_quota_bytes: QUOTA as u64,
        ..Config::default()
    };
    f.bind_installation().await;
    let config_path = client.path().join("slow_writer.toml");
    fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();
    let marker = client.path().join("slow_write.marker");
    drop(listener);
    let mut child = server_command(&config_path)
        .arg("serve-scion-preview")
        .env("GITHEARTH_TEST_HOLD_SCION_QUOTA_BEFORE_WRITE", &marker)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while tokio::net::TcpStream::connect(addr).await.is_err() {
            assert!(child.try_wait().unwrap().is_none(), "Scion preview exited");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let session = f.session().await;
    let first =
        tokio::spawn(async move {
            Http::request_at(
            addr, "POST", &format!("{SOURCE}/edits"), &session,
            Some(json!({
                "base": null, "expected_target": null, "target_ref": MAIN, "message": "slow write",
                "edits": [{"op": "add", "path": "file", "content": "MTIzNA=="}],
            })),
            Some(Uuid::new_v4()),
        ).await
        });
    wait_for_marker(&marker, &mut child).await;
    let pid: i32 = sqlx::query_scalar(
        "SELECT pid FROM pg_stat_activity WHERE datname = current_database()
           AND application_name = 'slow_scion_writer' AND state = 'idle in transaction'
           AND query LIKE 'SELECT id FROM repositories WHERE organization_id%'",
    )
    .fetch_one(&f.db.pool)
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let running: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)")
                    .bind(pid)
                    .fetch_one(&f.db.pool)
                    .await
                    .unwrap();
            if !running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("PostgreSQL should terminate the idle publication transaction");

    let store = f.open().with_quotas(0, QUOTA as u64);
    let peer_bytes = vec![b'x'; QUOTA];
    let second = store.publish(&f.actor, peer, change(None, None, &[], "file", &peer_bytes));
    let mut second = std::pin::pin!(second);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut second)
            .await
            .is_err()
    );
    assert!(!f.dir().join(digest(b"1234")).exists());
    fs::write(marker.with_extension("release"), "").unwrap();
    assert_eq!(
        second.await.unwrap_err().status_code(),
        StatusCode::INSUFFICIENT_STORAGE
    );
    assert!(first.await.unwrap().0 >= 500);
    assert!(f.dir().join(digest(b"1234")).is_file());
    let peer_dir = f.dir().with_file_name(peer.simple().to_string());
    assert!(!peer_dir.join(digest(&peer_bytes)).exists());
    child.kill().await.unwrap();
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn scion_quotas_count_unique_objects_and_serialize_tenant_writes() {
    let f = Fixture::new().await;
    f.mark("scion_only");
    let store = f.open().with_quotas(8, 12);
    let owner = f.actor.account_id().unwrap();
    let second = create_repo(&f.db.pool, f.organization, owner, "second").await;
    let third = create_repo(&f.db.pool, f.organization, owner, "third").await;
    let root = store
        .publish(
            &f.actor,
            f.repository,
            change(Some(MAIN), None, &[], "root", b"12345678"),
        )
        .await
        .unwrap();
    assert!(
        store
            .publish(
                &f.actor,
                f.repository,
                change(None, None, &[], "duplicate", b"12345678")
            )
            .await
            .is_ok()
    );
    let error = store
        .publish(&f.actor, f.repository, change(None, None, &[], "new", b"9"))
        .await
        .unwrap_err();
    assert_eq!(error.status_code(), StatusCode::INSUFFICIENT_STORAGE);
    assert!(!f.dir().join(digest(b"9")).exists());
    let (a, b) = tokio::join!(
        store.publish(&f.actor, second, change(None, None, &[], "new", b"1234")),
        store.publish(&f.actor, third, change(None, None, &[], "new", b"1234")),
    );
    let failed = match (a, b) {
        (Ok(_), Err(error)) => {
            assert_eq!(error.status_code(), StatusCode::INSUFFICIENT_STORAGE);
            third
        }
        (Err(error), Ok(_)) => {
            assert_eq!(error.status_code(), StatusCode::INSUFFICIENT_STORAGE);
            second
        }
        results => panic!("exactly one concurrent writer should fit: {results:?}"),
    };
    let client = tempfile::tempdir().unwrap();
    let config = f.write_preview_config(client.path());
    let http = Http::start(&config, &f).await;
    let session = f.session().await;
    assert_eq!(
        http.request("DELETE", SOURCE, &session, None, Some(Uuid::new_v4()))
            .await
            .0,
        204
    );
    assert!(
        store
            .resolve(&f.actor, f.repository, &root.revision)
            .await
            .is_err()
    );
    assert_eq!(
        store
            .sweep(f.repository, Duration::from_secs(60))
            .await
            .unwrap(),
        Sweep::Removed(0)
    );
    f.bind_installation().await;
    let mut cli = server_command(&config);
    let output = cli
        .arg("housekeeping")
        .arg("--repository")
        .arg(f.repository.to_string())
        .env("GITHEARTH_HOUSEKEEPING_GRACE_SECONDS", "0")
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 expired object(s) removed"));
    assert!(!f.dir().join(digest(b"12345678")).exists());
    assert!(
        store
            .publish(&f.actor, failed, change(None, None, &[], "new", b"1234"))
            .await
            .is_ok()
    );
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn scion_native_portable_export_preserves_history_and_refuses_git_conversion() {
    use githearth_server::{config::Config, export};
    use serde_json::json;
    use std::process::Stdio;

    let f = Fixture::new().await;
    f.mark("scion_only");
    let client = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let config = f.write_preview_config(client.path());
    let _http = Http::start(&config, &f).await;
    let owner = f.actor.account_id().unwrap();
    let service = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO reserved_usernames (fingerprint, account_id)
         VALUES (username_fingerprint('former-owner'), $1)",
    )
    .bind(owner)
    .execute(&f.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO service_accounts (id, organization_id, name, created_by)
         VALUES ($1, $2, 'portable-service', $3)",
    )
    .bind(service)
    .bind(f.organization)
    .bind(owner)
    .execute(&f.db.pool)
    .await
    .unwrap();
    let store = f.open();
    let first = store
        .publish(
            &f.actor,
            f.repository,
            change(Some(MAIN), None, &[], "binary", b"\0\xff"),
        )
        .await
        .unwrap();
    let side = store
        .publish(
            &f.actor,
            f.repository,
            change(None, None, &[], "detached", b"review bytes"),
        )
        .await
        .unwrap();
    let merge = change(
        Some(MAIN),
        Some(&first.revision),
        &[first.revision.clone(), side.revision.clone()],
        "feature",
        b"second-parent merge",
    );
    let tip = store
        .publish(&f.actor, f.repository, merge.clone())
        .await
        .unwrap();
    // The existing GC protocol preserves both historical and detached bytes.
    let expired = f.dir().join(digest(b"abandoned upload"));
    fs::write(&expired, b"abandoned upload").unwrap();
    let grace = Duration::from_millis(10);
    assert_eq!(
        store.sweep(f.repository, grace).await.unwrap(),
        Sweep::Removed(0)
    );
    tokio::time::sleep(grace).await;
    assert_eq!(
        store.sweep(f.repository, grace).await.unwrap(),
        Sweep::Removed(1)
    );
    assert!(!expired.exists());
    assert_eq!(
        store
            .read_file(&f.actor, f.repository, &side.revision, "detached")
            .await
            .unwrap(),
        b"review bytes"
    );

    let archive = client.path().join("portable");
    let refused = server_command(&config)
        .arg("export")
        .arg("--git")
        .arg("--archive")
        .arg(&archive)
        .output()
        .await
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("native Scion revision IDs"));
    assert!(!archive.exists());
    let reservation_key = client.path().join("reservation.key");
    let output = server_command(&config)
        .arg("export")
        .arg("--archive")
        .arg(&archive)
        .arg("--reservation-key-file")
        .arg(&reservation_key)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest = export::read_manifest(&archive).unwrap();
    assert_eq!(
        manifest.installation_mode,
        Some(InstallationMode::ScionOnly)
    );
    assert_eq!(manifest.format_version, 3);
    assert!(manifest.git.is_empty());
    assert!(manifest.scion.is_some());
    assert!(
        !archive
            .join("scion-v1")
            .join(f.repository.simple().to_string())
            .join(expired.file_name().unwrap())
            .exists()
    );

    let dest = reserved_database("scion_portable");
    let restored_root = client.path().join("portable-storage");
    let options = export::ImportOptions {
        archive,
        reservation_key_file: Some(reservation_key.clone()),
        database_url: dest.url.clone(),
        storage_root: restored_root.clone(),
    };
    let error = export::run_import_for_mode(&options, Some(InstallationMode::Hybrid))
        .await
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("Scion-to-Git conversion is unsupported")
    );
    assert!(!dest.exists().await);
    assert!(!restored_root.exists());

    let payload = options
        .archive
        .join("scion-v1")
        .join(f.repository.simple().to_string())
        .join(digest(b"review bytes"));
    fs::write(&payload, b"corrupt").unwrap();
    let error = export::run_import(&options).await.err().unwrap();
    assert!(format!("{error:#}").contains("Scion file digest mismatch"));
    assert!(!dest.exists().await);
    fs::write(&payload, b"review bytes").unwrap();

    let output = server_command(&config)
        .arg("import")
        .arg("--archive")
        .arg(&options.archive)
        .arg("--storage-root")
        .arg(&restored_root)
        .arg("--reservation-key-file")
        .arg(&reservation_key)
        .args(["--installation-mode", "scion_only"])
        .env("GITHEARTH_DATABASE_URL", &dest.url)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let restored_config = Config {
        bind: addr,
        database_url: dest.url.clone(),
        storage_root: restored_root.clone(),
        installation_mode: InstallationMode::ScionOnly,
        installation_key_file: f.keys.path().join("key"),
        ..Config::default()
    };
    let restored_config_path = client.path().join("restored.toml");
    fs::write(
        &restored_config_path,
        toml::to_string(&restored_config).unwrap(),
    )
    .unwrap();
    let reset = server_command(&restored_config_path)
        .args(["reset-admin", "--username", "owner"])
        .output()
        .await
        .unwrap();
    assert!(
        reset.status.success(),
        "{}",
        String::from_utf8_lossy(&reset.stderr)
    );
    let stdout = String::from_utf8(reset.stdout).unwrap();
    let code = stdout
        .lines()
        .find_map(|line| line.strip_prefix("single-use credential (shown once): "))
        .expect("reset-admin should print a recovery code");

    drop(listener);
    let mut preview = server_command(&restored_config_path)
        .arg("serve-scion-preview")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while tokio::net::TcpStream::connect(addr).await.is_err() {
            assert!(
                preview.try_wait().unwrap().is_none(),
                "Scion preview exited"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    let path = format!("{SOURCE}/blob/{}?path=binary", tip.revision);
    let (status, _, _, _) = Http::request_at(addr, "GET", &path, "", None, None).await;
    assert_eq!(status, 401);
    let password = "recovered owner password";
    let redeem_path = "/api/v1/password-reset/redeem";
    let redemption = json!({"username": "owner", "code": code, "new_password": password});
    let (status, body, _, _) = Http::request_at(
        addr,
        "POST",
        redeem_path,
        "",
        Some(redemption.clone()),
        None,
    )
    .await;
    assert_eq!(status, 204, "{body}");
    let (status, body, _, _) =
        Http::request_at(addr, "POST", redeem_path, "", Some(redemption), None).await;
    assert_eq!(status, 401, "{body}");
    let (status, login, _, _) = Http::request_at(
        addr,
        "POST",
        "/api/v1/login",
        "",
        Some(json!({"username": "owner", "password": password})),
        None,
    )
    .await;
    assert_eq!(status, 200, "{login}");
    let session = login["token"].as_str().unwrap();
    let (status, body, _, _) = Http::request_at(addr, "GET", &path, session, None, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["base64"], "AP8=");
    preview.kill().await.unwrap();

    let pool = sqlx::PgPool::connect(&dest.url).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, Uuid>(
            "SELECT account_id FROM reserved_usernames
             WHERE fingerprint = username_fingerprint('former-owner')",
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        owner
    );
    assert_eq!(
        sqlx::query_scalar::<_, Uuid>("SELECT organization_id FROM service_accounts WHERE id = $1")
            .bind(service)
            .fetch_one(&pool)
            .await
            .unwrap(),
        f.organization
    );
    let audit: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM audit_events
         WHERE actor_id = $1 AND kind IN ('administrator.reset', 'account.password_reset_redeemed')
         ORDER BY kind",
    )
    .bind(f.actor.account_id().unwrap())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        audit,
        ["account.password_reset_redeemed", "administrator.reset"]
    );
    let recovered =
        ChangesetStore::open(pool.clone(), InstallationMode::ScionOnly, &restored_root).unwrap();
    let restored_tip = recovered
        .tip(&f.actor, f.repository, MAIN)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(restored_tip, tip.revision);
    assert_eq!(
        recovered
            .resolve(&f.actor, f.repository, &restored_tip)
            .await
            .unwrap(),
        store
            .resolve(&f.actor, f.repository, &tip.revision)
            .await
            .unwrap()
    );
    assert_eq!(
        recovered
            .read_file(&f.actor, f.repository, &restored_tip, "binary")
            .await
            .unwrap(),
        b"\0\xff"
    );
    assert_eq!(
        recovered
            .read_file(&f.actor, f.repository, &side.revision, "detached")
            .await
            .unwrap(),
        b"review bytes"
    );
    assert_eq!(
        recovered
            .publish(&f.actor, f.repository, merge)
            .await
            .unwrap(),
        tip
    );
    pool.close().await;
}
