use super::*;
use githearth_git::layout::{ObjectFormat, Storage};
use githearth_server::{backup, config::Config, maintenance};
use serde_json::{Value, json};
use std::{net::SocketAddr, path::Path, process::Stdio};
use tokio::process::Child;

fn git(root: &Path, args: &[&str]) -> Vec<u8> {
    let output = std::process::Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["-c", "core.hooksPath=/dev/null"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn oid(root: &Path, reference: &str) -> String {
    String::from_utf8(git(root, &["rev-parse", reference]))
        .unwrap()
        .trim_end()
        .into()
}

fn config(f: &Fixture, mode: InstallationMode, bind: SocketAddr) -> Config {
    Config {
        database_url: f.db.url.clone(),
        storage_root: f.root.path().into(),
        bind,
        ssh_enabled: false,
        installation_mode: mode,
        installation_key_file: f.keys.path().join("key"),
        housekeeping_enabled: false,
        ..Config::default()
    }
}

fn free_port() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

async fn start(path: &Path, mode: &str, addr: SocketAddr, hold: Option<&Path>) -> Child {
    let mut command = operations::server_command(path);
    command.arg(mode).stdout(Stdio::null());
    if let Some(hold) = hold {
        command.env("GITHEARTH_TEST_HOLD_HYBRID_EDIT_ADMITTED", hold);
    }
    let mut child = command.spawn().unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        while tokio::net::TcpStream::connect(addr).await.is_err() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "server quit during startup"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    child
}

async fn stop(mut child: Child) {
    // Tests have already proved the maintenance drain before stopping a writer.
    child.kill().await.unwrap();
}

async fn report(path: &Path, action: &str) -> Value {
    let output = operations::server_command(path)
        .args(["cutover", action])
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{action}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

async fn reverse_from_encrypted_backup(
    config: &Config,
    work: &Path,
    operation: Uuid,
    repository: Uuid,
    later: &str,
) {
    let work = work.canonicalize().unwrap();
    let key = b"phase twelve snapshot recovery key";
    let archive = work.join("scion.backup");
    let mut config = config.clone();
    config.backup_snapshot_mode = "fence".into();
    backup::run_backup(&config, None, key, &archive)
        .await
        .unwrap();

    let database = database::DisposableDatabase::reserve(
        &std::env::var("GITHEARTH_TEST_DATABASE_URL").unwrap(),
        database::DisposableDatabase::unique_name("cutover_restore"),
    );
    let restored_config = work.join("restored.toml");
    backup::run_restore(&backup::RestoreOptions {
        archive,
        passphrase: key.to_vec(),
        database_url: database.url.clone(),
        config_path: restored_config.clone(),
        storage_root: Some(work.join("restored-root")),
        ssh_host_key_path: None,
        accept_shredded: false,
    })
    .await
    .unwrap();
    let recovered = report(&restored_config, "reverse").await;
    assert_eq!(
        item(&recovered, repository)["replayed_operations"][operation.to_string()],
        later
    );
}

fn item(report: &Value, repository: Uuid) -> &Value {
    report["repositories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["repository"] == repository.to_string())
        .unwrap()
}

fn edit(base: &str, name: &str) -> Value {
    json!({
        "base": base, "expected_target": base, "target_ref": MAIN, "message": name,
        "edits": [{"op": "add", "path": name, "content": "AGFi/w==", "executable": true}],
    })
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_drains_hybrid_and_replays_scion_after_an_interrupted_reverse() {
    let f = Fixture::new().await;
    f.mark("hybrid");
    let owner = f.actor.account_id().unwrap();
    let work = tempfile::tempdir().unwrap();
    let storage = Storage::open(f.root.path()).unwrap();
    let bare = storage
        .create(f.repository, Uuid::new_v4(), ObjectFormat::Sha1)
        .unwrap();
    let fork = create_repo(&f.db.pool, f.organization, owner, "fork").await;
    storage
        .create(fork, Uuid::new_v4(), ObjectFormat::Sha1)
        .unwrap();
    sqlx::query("UPDATE repositories SET parent_repository_id=$1 WHERE id=$2")
        .bind(f.repository)
        .bind(fork)
        .execute(&f.db.pool)
        .await
        .unwrap();

    git(work.path(), &["init", "-b", "main"]);
    let key = work.path().join("signing-key");
    assert!(
        std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap()
            .success()
    );
    for (setting, value) in [
        ("user.name", "Owner"),
        ("user.email", "owner@example.test"),
        ("gpg.format", "ssh"),
        ("user.signingkey", key.to_str().unwrap()),
    ] {
        git(work.path(), &["config", setting, value]);
    }
    fs::write(work.path().join("seed"), b"seed\n").unwrap();
    git(work.path(), &["add", "seed"]);
    git(work.path(), &["commit", "-S", "-m", "signed baseline"]);
    git(work.path(), &["tag", "-s", "-m", "signed tag", "v1"]);
    let baseline = oid(work.path(), "HEAD");
    let tag = oid(work.path(), "refs/tags/v1");
    git(
        &bare,
        &[
            "fetch",
            work.path().to_str().unwrap(),
            "+refs/heads/main:refs/heads/main",
            "+refs/tags/v1:refs/tags/v1",
        ],
    );
    storage.fetch_refs(fork, f.repository).unwrap();
    let original_commit = git(&bare, &["cat-file", "commit", &baseline]);
    let original_tag = git(&bare, &["cat-file", "tag", &tag]);
    let pull = Uuid::new_v4();
    let review = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO pull_requests (id, repository_id, source_repository_id, number, title, author_id, source_branch, target_branch)
         VALUES ($1, $2, $3, 1, 'Fork review', $4, 'main', 'main')",
    ).bind(pull).bind(f.repository).bind(fork).bind(owner).execute(&f.db.pool).await.unwrap();
    sqlx::query(
        "INSERT INTO pull_request_reviews (id, pull_request_id, reviewer_id, verdict, commit_id)
         VALUES ($1, $2, $3, 'approved', $4)",
    )
    .bind(review)
    .bind(pull)
    .bind(owner)
    .bind(&baseline)
    .execute(&f.db.pool)
    .await
    .unwrap();

    let hybrid = config(&f, InstallationMode::Hybrid, free_port());
    let scion = config(&f, InstallationMode::ScionOnly, free_port());
    let hybrid_path = work.path().join("hybrid.toml");
    let scion_path = work.path().join("scion.toml");
    fs::write(&hybrid_path, toml::to_string(&hybrid).unwrap()).unwrap();
    fs::write(&scion_path, toml::to_string(&scion).unwrap()).unwrap();

    let dry = report(&hybrid_path, "dry-run").await;
    assert_eq!(dry["metadata_matches"], true);
    assert_eq!(dry["metadata"]["organizations"], json!([f.organization]));
    assert_eq!(dry["metadata"]["pull_requests"][0][1], fork.to_string());
    assert_eq!(
        dry["metadata"]["reviews"][0],
        json!([review, pull, baseline])
    );
    let original_revision = &item(&dry, f.repository)["revisions"][&baseline];
    assert!(original_revision.is_string());
    assert_ne!(item(&dry, fork)["revisions"][&baseline], *original_revision);
    assert_eq!(
        item(&dry, f.repository)["signed_git_objects"][&tag],
        digest(&original_tag)
    );
    assert_eq!(
        item(&dry, f.repository)["signed_git_objects"][&baseline],
        digest(&original_commit)
    );
    assert_eq!(f.counts().await.0, 0);
    assert!(!f.dir().exists());
    assert_eq!(
        item(&report(&hybrid_path, "catch-up").await, f.repository)["imported"],
        1
    );
    assert_eq!(
        item(&report(&hybrid_path, "catch-up").await, f.repository)["imported"],
        0
    );

    let admitted = work.path().join("admitted");
    let mut source = start(&hybrid_path, "serve", hybrid.bind, Some(&admitted)).await;
    let session = f.session().await;
    let edit_path = format!("{SOURCE}/edits");
    let in_flight = {
        let session = session.clone();
        let input = edit(&baseline, "in-flight");
        let path = edit_path.clone();
        tokio::spawn(async move {
            Http::request_at(
                hybrid.bind,
                "POST",
                &path,
                &session,
                Some(input),
                Some(Uuid::new_v4()),
            )
            .await
        })
    };
    operations::wait_for_marker(&admitted, &mut source).await;
    let fencing = tokio::spawn({
        let path = hybrid_path.clone();
        async move { report(&path, "fence").await }
    });
    let token = maintenance::control_token(&hybrid).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while maintenance::request_status(hybrid.bind, &token)
            .await
            .unwrap()
            .phase
            != maintenance::Phase::Draining
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(!fencing.is_finished());
    assert_eq!(
        Http::request_at(
            hybrid.bind,
            "POST",
            &edit_path,
            &session,
            Some(edit(&baseline, "late")),
            Some(Uuid::new_v4())
        )
        .await
        .0,
        503
    );
    fs::write(admitted.with_extension("release"), "").unwrap();
    let (status, receipt, _, _) = in_flight.await.unwrap();
    assert_eq!(status, 201, "{receipt}");
    let final_git = oid(&bare, MAIN);
    assert_eq!(receipt["commit"], final_git);
    assert!(
        fencing.await.unwrap()["late_write_handling"]
            .as_str()
            .unwrap()
            .contains("drained")
    );
    assert!(
        maintenance::request_stop(hybrid.bind, &token)
            .await
            .is_err()
    );
    assert!(
        !operations::server_command(&hybrid_path)
            .args(["cutover", "switch"])
            .output()
            .await
            .unwrap()
            .status
            .success()
    );

    stop(source).await;
    let source = start(&hybrid_path, "serve", hybrid.bind, None).await;
    assert_eq!(
        Http::request_at(
            hybrid.bind,
            "POST",
            &edit_path,
            &session,
            Some(edit(&final_git, "late-restart")),
            Some(Uuid::new_v4())
        )
        .await
        .0,
        503
    );
    stop(source).await;
    let switched = report(&hybrid_path, "switch").await;
    assert_eq!(switched["authority"], "scion_only");
    let converted = item(&switched, f.repository);
    assert_eq!(converted["git_refs"][MAIN], final_git);
    assert_eq!(
        converted["scion_refs"][MAIN],
        converted["revisions"][&final_git]
    );
    assert!(converted["journal_position"].as_u64().unwrap() > 0);
    assert!(
        !operations::server_command(&hybrid_path)
            .arg("serve")
            .output()
            .await
            .unwrap()
            .status
            .success()
    );

    let scion_server = start(&scion_path, "serve-scion-preview", scion.bind, None).await;
    let scion_base = format!(
        "scion:sha256:{}",
        converted["scion_refs"][MAIN].as_str().unwrap()
    );
    let (status, sparse, _, _) = Http::request_at(
        scion.bind,
        "POST",
        &format!("{SOURCE}/batch-read"),
        &session,
        Some(json!({"commit": scion_base, "paths": ["in-flight", "late"]})),
        None,
    )
    .await;
    assert_eq!(status, 200, "{sparse}");
    assert_eq!(sparse["files"][0]["content"], "AGFi/w==");
    assert_eq!(sparse["files"][1]["status"], "missing");
    let op = Uuid::new_v4();
    let (status, receipt, _, _) = Http::request_at(
        scion.bind,
        "POST",
        &edit_path,
        &session,
        Some(edit(&scion_base, "scion-write")),
        Some(op),
    )
    .await;
    assert_eq!(status, 201, "{receipt}");
    let later = receipt["revision"]
        .as_str()
        .unwrap()
        .strip_prefix("scion:sha256:")
        .unwrap();
    let mut conflict = edit(&scion_base, "conflicting-name");
    conflict["target_ref"] = json!("refs/heads/MAIN/topic");
    conflict["expected_target"] = Value::Null;
    assert_eq!(
        Http::request_at(
            scion.bind,
            "POST",
            &edit_path,
            &session,
            Some(conflict),
            Some(Uuid::new_v4())
        )
        .await
        .0,
        422
    );
    let native_store = f.open();
    let detached = native_store
        .publish(
            &f.actor,
            f.repository,
            change(
                None,
                None,
                &[receipt["revision"].as_str().unwrap().parse().unwrap()],
                "detached",
                b"kept",
            ),
        )
        .await
        .unwrap();
    report(&scion_path, "fence").await;
    stop(scion_server).await;
    reverse_from_encrypted_backup(&scion, work.path(), op, f.repository, later).await;
    let interrupted = work.path().join("reverse");
    let mut reverse = operations::server_command(&scion_path)
        .args(["cutover", "reverse"])
        .env("GITHEARTH_TEST_HOLD_CUTOVER_REVERSE_REF", &interrupted)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    operations::wait_for_marker(&interrupted, &mut reverse).await;
    reverse.kill().await.unwrap();

    let reversed = report(&scion_path, "reverse").await;
    let replay = item(&reversed, f.repository);
    assert_eq!(reversed["authority"], "hybrid");
    assert_eq!(reversed["metadata"], switched["metadata"]);
    assert_eq!(replay["replayed_operations"][op.to_string()], later);
    let replayed_git = replay["replayed_revisions"][later].as_str().unwrap();
    assert_eq!(oid(&bare, MAIN), replayed_git);
    assert_eq!(oid(&bare, "main^"), final_git);
    assert_eq!(git(&bare, &["show", "main:scion-write"]), b"\0ab\xff");
    assert_eq!(git(&bare, &["show", "main:in-flight"]), b"\0ab\xff");
    assert_eq!(
        git(&bare, &["ls-tree", "main", "scion-write"])[..6],
        *b"100755"
    );
    let detached_revision = detached.revision.to_string();
    let detached_id = detached_revision.strip_prefix("scion:sha256:").unwrap();
    let recovered = format!("refs/githearth/cutover/{detached_id}:detached");
    assert_eq!(git(&bare, &["show", &recovered]), b"kept");
    assert_eq!(
        git(&bare, &["cat-file", "commit", &baseline]),
        original_commit
    );
    assert_eq!(git(&bare, &["cat-file", "tag", &tag]), original_tag);
    let applied: i64 = sqlx::query_scalar("SELECT journal_applied FROM repositories WHERE id=$1")
        .bind(f.repository)
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
    assert_eq!(replay["journal_position"], applied);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ref_updates WHERE repository_id=$1 AND new_oid=$2",
    )
    .bind(f.repository)
    .bind(replayed_git)
    .fetch_one(&f.db.pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
    let hybrid_server = start(&hybrid_path, "serve", hybrid.bind, None).await;
    stop(hybrid_server).await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_rejects_unsupported_tree_without_changing_mode() {
    let f = Fixture::new().await;
    f.mark("hybrid");
    let work = tempfile::tempdir().unwrap();
    let storage = Storage::open(f.root.path()).unwrap();
    let bare = storage
        .create(f.repository, Uuid::new_v4(), ObjectFormat::Sha1)
        .unwrap();
    git(work.path(), &["init", "-b", "main"]);
    git(work.path(), &["config", "user.name", "Owner"]);
    git(work.path(), &["config", "user.email", "owner@example.test"]);
    symlink("missing", work.path().join("link")).unwrap();
    git(work.path(), &["add", "link"]);
    git(work.path(), &["commit", "-m", "unrepresentable"]);
    git(
        &bare,
        &[
            "fetch",
            work.path().to_str().unwrap(),
            "HEAD:refs/heads/main",
        ],
    );

    let hybrid = config(&f, InstallationMode::Hybrid, free_port());
    let hybrid_path = work.path().join("hybrid.toml");
    fs::write(&hybrid_path, toml::to_string(&hybrid).unwrap()).unwrap();
    let error = operations::server_command(&hybrid_path)
        .args(["cutover", "dry-run"])
        .output()
        .await
        .unwrap();
    assert!(!error.status.success());
    assert!(String::from_utf8_lossy(&error.stderr).contains("unsupported 120000 blob"));
    report(&hybrid_path, "fence").await;
    let error = operations::server_command(&hybrid_path)
        .args(["cutover", "switch"])
        .output()
        .await
        .unwrap();
    assert!(!error.status.success());
    assert!(String::from_utf8_lossy(&error.stderr).contains("unsupported 120000 blob"));
    assert_eq!(
        fs::read_to_string(f.root.path().join(".githearth-installation-mode")).unwrap(),
        "hybrid\n"
    );
    assert_eq!(f.counts().await.0, 0);
    assert!(
        !f.root
            .path()
            .join(".githearth-cutover-switch.json")
            .exists()
    );
}
