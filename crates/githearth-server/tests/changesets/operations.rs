use super::*;

fn reserved_database(label: &str) -> database::DisposableDatabase {
    database::DisposableDatabase::reserve(
        &std::env::var("GITHEARTH_TEST_DATABASE_URL").unwrap(),
        database::DisposableDatabase::unique_name(label),
    )
}

fn server_command(config: &std::path::Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_githearth-server"));
    command.kill_on_drop(true).arg("--config").arg(config);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GITHEARTH_") {
            command.env_remove(key);
        }
    }
    command
}

async fn wait_for_backup_marker(marker: &std::path::Path, child: &mut tokio::process::Child) {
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
                panic!("backup exited before {}: {stderr}", marker.display());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("backup did not reach {}", marker.display()));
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
    let fork = create_repo(&f.db.pool, f.organization, owner, "fork").await;
    sqlx::query("UPDATE repositories SET parent_repository_id=$1 WHERE id=$2")
        .bind(f.repository)
        .bind(fork)
        .execute(&f.db.pool)
        .await
        .unwrap();
    let pinned = store
        .publish(
            &f.actor,
            fork,
            change(None, None, &[], "fork-file", b"detached review head"),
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
    let archive = client.path().join("point.ghbackup");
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
    wait_for_backup_marker(&gate, &mut child).await;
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
    wait_for_backup_marker(&dump, &mut child).await;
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
    for (table, expected) in metadata.into_iter().zip(expected) {
        let actual: String = sqlx::query_scalar(&snapshot(table))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(actual, expected, "{table}");
    }
    let recovered =
        ChangesetStore::open(pool.clone(), restored.installation_mode, &restored_root).unwrap();
    assert_eq!(
        recovered.tip(&f.actor, f.repository, MAIN).await.unwrap(),
        Some(base.clone())
    );
    assert_eq!(
        recovered
            .read_file(&f.actor, f.repository, &base, "file")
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
    pool.close().await;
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
    use githearth_server::export;

    let f = Fixture::new().await;
    f.mark("scion_only");
    let client = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let config = f.write_preview_config(client.path());
    let _http = Http::start(&config, &f).await;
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
    let output = server_command(&config)
        .arg("export")
        .arg("--archive")
        .arg(&archive)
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

    export::run_import_for_mode(&options, Some(InstallationMode::ScionOnly))
        .await
        .unwrap();
    let pool = sqlx::PgPool::connect(&dest.url).await.unwrap();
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
