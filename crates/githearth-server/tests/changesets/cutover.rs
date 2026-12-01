use super::*;
use githearth_git::layout::{CUTOVER_REF_PREFIX, ObjectFormat, Storage, cutover_path};
use githearth_server::{backup, config::Config, maintenance};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Stdio,
};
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

fn strand_recovery_lock(repo: &Path, revision: &Value) -> PathBuf {
    let revision = revision.as_str().unwrap();
    let lock = cutover_path(repo).join(format!("{CUTOVER_REF_PREFIX}{revision}.lock"));
    fs::create_dir_all(lock.parent().unwrap()).unwrap();
    fs::write(&lock, b"interrupted update-ref").unwrap();
    lock
}

async fn hybrid_fixture() -> Fixture {
    let fixture = Fixture::new().await;
    fixture.mark("hybrid");
    fixture.bind_mode(InstallationMode::Hybrid).await;
    fixture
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

async fn start(path: &Path, mode: &str, addr: SocketAddr, hold: Option<(&str, &Path)>) -> Child {
    let mut command = operations::server_command(path);
    command.arg(mode).stdout(Stdio::null());
    if let Some((name, hold)) = hold {
        command.env(format!("GITHEARTH_TEST_HOLD_{name}"), hold);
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
) -> String {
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
    item(&recovered, repository)["replayed_revisions"][later]
        .as_str()
        .unwrap()
        .to_owned()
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

fn storage_snapshot(root: &Path) -> BTreeMap<PathBuf, Option<String>> {
    let mut entries = BTreeMap::new();
    let mut directories = vec![root.to_owned()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let content = if entry.file_type().unwrap().is_dir() {
                directories.push(path.clone());
                None
            } else {
                Some(digest(&fs::read(&path).unwrap()))
            };
            entries.insert(path, content);
        }
    }
    entries
}

async fn projection_writes(pool: &PgPool) -> Vec<(String, i64)> {
    // PostgreSQL counts attempted tuple writes even if a transaction rolls back.
    sqlx::query_as(
        "SELECT relname, n_tup_ins + n_tup_upd + n_tup_del
         FROM pg_stat_user_tables
         WHERE starts_with(relname, 'scion_') OR starts_with(relname, 'cutover_')
         ORDER BY relname",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_drains_hybrid_and_replays_scion_after_an_interrupted_reverse() {
    let f = hybrid_fixture().await;
    let owner = f.actor.account_id().unwrap();
    let work = tempfile::tempdir().unwrap();
    let storage = Storage::open(f.root.path()).unwrap();
    let bare = storage
        .create(f.repository, Uuid::new_v4(), ObjectFormat::Sha1)
        .unwrap();
    let deleted = create_repo(&f.db.pool, f.organization, owner, "later-deleted").await;
    storage
        .create(deleted, Uuid::new_v4(), ObjectFormat::Sha1)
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
    storage.fetch_refs(deleted, f.repository).unwrap();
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

    drop(
        githearth_server::cutover::command_lease(&hybrid, &f.db.pool)
            .await
            .unwrap(),
    );
    let storage_id_path = f.root.path().join(".githearth-storage-id");
    let storage_id = fs::read(&storage_id_path).unwrap();
    let files_before = storage_snapshot(f.root.path());
    let writes_before = projection_writes(&f.db.pool).await;
    let dry = report(&hybrid_path, "dry-run").await;
    assert_eq!(storage_snapshot(f.root.path()), files_before);
    assert_eq!(projection_writes(&f.db.pool).await, writes_before);
    assert_eq!(dry["metadata_matches"], true);
    assert_eq!(dry["metadata"]["organizations"], json!([f.organization]));
    assert_eq!(dry["metadata"]["pull_requests"][0][1], fork.to_string());
    assert_eq!(
        dry["metadata"]["reviews"][0],
        json!([review, pull, baseline, null])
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
    let lock = strand_recovery_lock(&bare, original_revision);
    let side = cutover_path(&bare);
    let config_lock = side.join("config.lock");
    let packed_refs_lock = side.join("packed-refs.lock");
    fs::write(&config_lock, b"interrupted init").unwrap();
    fs::write(&packed_refs_lock, b"interrupted pack-refs").unwrap();
    let fork_path = storage.read_path(fork).unwrap();
    let staged = fork_path.join(".githearth-cutover-init");
    fs::create_dir(&staged).unwrap();
    fs::write(staged.join("config.lock"), b"interrupted staged init").unwrap();
    let caught_up = report(&hybrid_path, "catch-up").await;
    assert!(
        [&lock, &config_lock, &packed_refs_lock, &staged]
            .into_iter()
            .all(|path| !path.exists())
    );
    assert!(cutover_path(&fork_path).join("config").is_file());
    assert_eq!(item(&caught_up, f.repository)["imported"], 1);
    assert_eq!(
        dry["scion_revisions_sha256"],
        caught_up["scion_revisions_sha256"]
    );
    assert_eq!(
        item(&report(&hybrid_path, "catch-up").await, f.repository)["imported"],
        0
    );

    let admitted = work.path().join("admitted");
    let mut source = start(
        &hybrid_path,
        "serve",
        hybrid.bind,
        Some(("HYBRID_EDIT_ADMITTED", &admitted)),
    )
    .await;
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
    let lock = strand_recovery_lock(&bare, original_revision);
    let switched = report(&hybrid_path, "switch").await;
    assert!(!lock.exists());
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
    let deleted_path = SOURCE.replace("/first", "/later-deleted");
    let deleted_base = format!(
        "scion:sha256:{}",
        item(&switched, deleted)["scion_refs"][MAIN]
            .as_str()
            .unwrap()
    );
    let (status, deleted_receipt, _, _) = Http::request_at(
        scion.bind,
        "POST",
        &format!("{deleted_path}/edits"),
        &session,
        Some(edit(&deleted_base, "deleted-edit")),
        Some(Uuid::new_v4()),
    )
    .await;
    assert_eq!(status, 201, "{deleted_receipt}");
    let (status, body, _, _) = Http::request_at(
        scion.bind,
        "DELETE",
        &deleted_path,
        &session,
        None,
        Some(Uuid::new_v4()),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    let publication_time: i64 = sqlx::query_scalar(
        "SELECT floor(extract(epoch FROM created_at))::bigint
         FROM scion_changesets WHERE repository_id=$1 AND revision=$2",
    )
    .bind(f.repository)
    .bind(later)
    .fetch_one(&f.db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE accounts SET username='renamed' WHERE id=$1")
        .bind(owner)
        .execute(&f.db.pool)
        .await
        .unwrap();
    report(&scion_path, "fence").await;
    stop(scion_server).await;
    let independently_replayed =
        reverse_from_encrypted_backup(&scion, work.path(), op, f.repository, later).await;
    let revision = deleted_receipt["revision"]
        .as_str()
        .unwrap()
        .strip_prefix("scion:sha256:")
        .unwrap();
    let retained = storage.trash(deleted).unwrap();
    let locks = [
        bare.join(format!("{MAIN}.lock")),
        cutover_path(&bare).join(format!("{CUTOVER_REF_PREFIX}{later}.lock")),
        retained.join(format!("{MAIN}.lock")),
        cutover_path(&retained).join(format!("{CUTOVER_REF_PREFIX}{revision}.lock")),
        retained.join("packed-refs.lock"),
    ];
    for seam in ["CUTOVER_REVERSE_PREPARED", "CUTOVER_REVERSE_REF"] {
        let interrupted = work.path().join(seam);
        let mut reverse = operations::server_command(&scion_path)
            .args(["cutover", "reverse"])
            .env(format!("GITHEARTH_TEST_HOLD_{seam}"), &interrupted)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        operations::wait_for_marker(&interrupted, &mut reverse).await;
        reverse.kill().await.unwrap();
        for path in &locks {
            fs::write(path, "interrupted update").unwrap();
        }
    }

    let committed = work.path().join("profile-committed");
    let mut reverse = operations::server_command(&scion_path)
        .args(["cutover", "reverse"])
        .env("GITHEARTH_TEST_HOLD_CUTOVER_PROFILE_COMMITTED", &committed)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    operations::wait_for_marker(&committed, &mut reverse).await;
    reverse.kill().await.unwrap();
    for (path, command) in [
        (&scion_path, "serve-scion-preview"),
        (&hybrid_path, "serve"),
    ] {
        let output = operations::server_command(path)
            .arg(command)
            .output()
            .await
            .unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("resume cutover with `cutover reverse`"),
            "{error}"
        );
    }
    let reversed = report(&scion_path, "reverse").await;
    githearth_server::installation::verify(&f.db.pool, &hybrid)
        .await
        .unwrap();
    assert_eq!(fs::read(storage_id_path).unwrap(), storage_id);
    assert!(locks.iter().all(|path| !path.exists()));
    let replay = item(&reversed, f.repository);
    assert_eq!(reversed["authority"], "hybrid");
    let mut expected_metadata = switched["metadata"].clone();
    for row in expected_metadata["repositories"].as_array_mut().unwrap() {
        if row[0] == deleted.to_string() {
            row[3] = json!("deleted");
        }
    }
    assert_eq!(reversed["metadata"], expected_metadata);
    assert_eq!(replay["replayed_operations"][op.to_string()], later);
    let replayed_git = replay["replayed_revisions"][later].as_str().unwrap();
    assert_eq!(oid(&bare, MAIN), replayed_git);
    assert_eq!(replayed_git, independently_replayed);
    assert_eq!(oid(&bare, "main^"), final_git);
    assert_eq!(
        git(&bare, &["show", "-s", "--format=%an|%ae|%at|%cn|%ce|%ct", replayed_git]),
        format!("owner|owner@users.noreply.githearth.invalid|{publication_time}|owner|owner@users.noreply.githearth.invalid|{publication_time}\n").as_bytes(),
    );
    assert_eq!(git(&bare, &["show", "main:scion-write"]), b"\0ab\xff");
    assert_eq!(git(&bare, &["show", "main:in-flight"]), b"\0ab\xff");
    assert_eq!(
        git(&bare, &["ls-tree", "main", "scion-write"])[..6],
        *b"100755"
    );
    let detached_revision = detached.revision.to_string();
    let detached_id = detached_revision.strip_prefix("scion:sha256:").unwrap();
    let recovered = format!("{CUTOVER_REF_PREFIX}{detached_id}:detached");
    assert_eq!(git(&cutover_path(&bare), &["show", &recovered]), b"kept");
    let detached_git = replay["replayed_revisions"][detached_id].as_str().unwrap();
    assert!(
        !storage
            .repository_has_object(f.repository, detached_git)
            .unwrap()
    );
    let side = cutover_path(&bare);
    let garbage = work.path().join("unreachable-side-blob");
    fs::write(&garbage, b"unreachable cutover scratch").unwrap();
    let garbage_oid = String::from_utf8(git(
        &side,
        &["hash-object", "-w", garbage.to_str().unwrap()],
    ))
    .unwrap();
    let mut gc = hybrid.clone();
    gc.housekeeping_grace_seconds = 0;
    let state = githearth_server::AppState::new(f.db.pool.clone(), gc)
        .await
        .unwrap();
    assert!(matches!(
        githearth_server::housekeeping::run_repository_now(&state, f.repository)
            .await
            .unwrap(),
        githearth_server::housekeeping::Outcome::Completed(_)
    ));
    assert_eq!(git(&side, &["show", &recovered]), b"kept");
    let (fanout, object) = garbage_oid.trim().split_at(2);
    assert!(!side.join("objects").join(fanout).join(object).exists());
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
    let trash = storage.find_trash(deleted).unwrap().unwrap();
    let deleted_tip = item(&reversed, deleted)["replayed_revisions"][revision]
        .as_str()
        .unwrap();
    assert_eq!(oid(&trash.path, MAIN), deleted_tip);
    let hybrid_server = start(&hybrid_path, "serve", hybrid.bind, None).await;
    let (status, body, _, _) = Http::request_at(
        hybrid.bind,
        "POST",
        &format!("{deleted_path}/restore"),
        &session,
        None,
        Some(Uuid::new_v4()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let restored = storage.read_path(deleted).unwrap();
    assert_eq!(oid(&restored, MAIN), deleted_tip);
    assert_eq!(git(&restored, &["show", "main:deleted-edit"]), b"\0ab\xff");
    stop(hybrid_server).await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_rejects_unsupported_tree_without_changing_mode() {
    let f = hybrid_fixture().await;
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

fn seeded_repository(f: &Fixture, work: &Path) -> (Storage, PathBuf, String) {
    let storage = Storage::open(f.root.path()).unwrap();
    let bare = storage
        .create(f.repository, Uuid::new_v4(), ObjectFormat::Sha1)
        .unwrap();
    git(work, &["init", "-b", "main"]);
    git(work, &["config", "user.name", "Owner"]);
    git(work, &["config", "user.email", "owner@example.test"]);
    git(work, &["commit", "--allow-empty", "-m", "baseline"]);
    git(
        &bare,
        &["fetch", work.to_str().unwrap(), "HEAD:refs/heads/main"],
    );
    let baseline = oid(work, "HEAD");
    fs::write(work.join("new-file"), "pushed").unwrap();
    git(work, &["add", "new-file"]);
    git(work, &["commit", "-m", "push"]);
    (storage, bare, baseline)
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_carries_failed_provisioning_as_metadata_only() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (storage, _, baseline) = seeded_repository(&f, work.path());
    let failed = repositories::insert_creating(
        &mut f.db.pool.acquire().await.unwrap(),
        f.organization,
        "failed-provisioning",
        f.actor.account_id().unwrap(),
        Uuid::new_v4(),
        "private",
        "",
    )
    .await
    .unwrap()
    .id;
    assert!(
        repositories::set_status(
            &mut f.db.pool.acquire().await.unwrap(),
            failed,
            RepositoryStatus::Creating,
            RepositoryStatus::Failed,
        )
        .await
        .unwrap()
    );
    let (hybrid, scion) = mode_configs(&f, work.path());
    let live = storage
        .create(failed, Uuid::new_v4(), ObjectFormat::Sha1)
        .unwrap();
    let rejected = operations::server_command(&hybrid)
        .args(["cutover", "dry-run"])
        .output()
        .await
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("still has retained Git storage"));
    fs::remove_dir_all(live).unwrap();

    let dry = report(&hybrid, "dry-run").await;
    let caught_up = report(&hybrid, "catch-up").await;
    report(&hybrid, "fence").await;
    let switched = report(&hybrid, "switch").await;
    report(&scion, "fence").await;

    storage
        .create(failed, Uuid::new_v4(), ObjectFormat::Sha1)
        .unwrap();
    let trash = storage.trash(failed).unwrap();
    let rejected = operations::server_command(&scion)
        .args(["cutover", "reverse"])
        .output()
        .await
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("still has retained Git storage"));
    fs::remove_dir_all(trash).unwrap();

    let reversed = report(&scion, "reverse").await;
    assert_eq!(reversed["authority"], "hybrid");
    assert_eq!(item(&switched, f.repository)["git_refs"][MAIN], baseline);
    for observed in [&dry, &caught_up, &switched, &reversed] {
        assert_eq!(observed["metadata_matches"], true);
        assert_eq!(observed["metadata"], dry["metadata"]);
        assert!(
            observed["metadata"]["repositories"]
                .as_array()
                .unwrap()
                .contains(&json!([failed, f.organization, null, "failed"]))
        );
        let failed_item = item(observed, failed);
        assert_eq!(failed_item["metadata_only"], true);
        assert_eq!(failed_item["trash_expired"], false);
        assert_eq!(failed_item["revisions"], json!({}));
        assert_eq!(failed_item["scion_refs"], json!({}));
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_verifies_fork_candidate_reviews_and_pins_in_the_target() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (storage, bare, base) = seeded_repository(&f, work.path());
    let owner = f.actor.account_id().unwrap();
    let fork = create_repo(&f.db.pool, f.organization, owner, "fork").await;
    let fork_path = storage
        .create(fork, Uuid::new_v4(), ObjectFormat::Sha1)
        .unwrap();
    git(
        &fork_path,
        &[
            "fetch",
            work.path().to_str().unwrap(),
            "HEAD:refs/heads/main",
        ],
    );
    let head = oid(&fork_path, MAIN);
    let tree = oid(work.path(), "HEAD^{tree}");
    let candidate = String::from_utf8(git(
        work.path(),
        &[
            "commit-tree",
            &tree,
            "-p",
            &base,
            "-p",
            &head,
            "-m",
            "Merge candidate",
        ],
    ))
    .unwrap();
    let candidate = candidate.trim_end();
    git(
        work.path(),
        &["update-ref", "refs/heads/candidate", candidate],
    );
    git(
        &bare,
        &[
            "fetch",
            work.path().to_str().unwrap(),
            "refs/heads/candidate",
        ],
    );
    let pull = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO pull_requests (id, repository_id, source_repository_id, number, title, author_id, source_branch, target_branch)
         VALUES ($1, $2, $3, 1, 'Fork candidate review', $4, 'main', 'main')",
    )
    .bind(pull)
    .bind(f.repository)
    .bind(fork)
    .bind(owner)
    .execute(&f.db.pool)
    .await
    .unwrap();
    let review = Uuid::new_v4();
    let candidate_id = Uuid::new_v4();
    // A replaced candidate keeps its review and pin after the preparation row is removed.
    sqlx::query(
        "INSERT INTO pull_request_reviews (id, pull_request_id, reviewer_id, verdict, commit_id, candidate_id)
         VALUES ($1, $2, $3, 'approved', $4, $5)",
    )
    .bind(review)
    .bind(pull)
    .bind(owner)
    .bind(candidate)
    .bind(candidate_id)
    .execute(&f.db.pool)
    .await
    .unwrap();
    githearth_server::pins::pin_review_commit(
        &mut f.db.pool.acquire().await.unwrap(),
        f.repository,
        candidate,
    )
    .await
    .unwrap();
    let pin: Uuid = sqlx::query_scalar(
        "SELECT id FROM pinned_commits WHERE repository_id = $1 AND commit_oid = $2",
    )
    .bind(f.repository)
    .bind(candidate)
    .fetch_one(&f.db.pool)
    .await
    .unwrap();

    let (hybrid, scion) = mode_configs(&f, work.path());
    let dry = report(&hybrid, "dry-run").await;
    let revision = item(&dry, f.repository)["revisions"][candidate]
        .as_str()
        .unwrap();
    let expected = json!([
        {"kind": "pin", "id": pin, "git_oid": candidate, "scion_revision": revision},
        {"kind": "review", "id": review, "git_oid": candidate, "scion_revision": revision},
    ]);
    report(&hybrid, "fence").await;
    let switched = report(&hybrid, "switch").await;
    report(&scion, "fence").await;
    let reversed = report(&scion, "reverse").await;
    for observed in [&dry, &switched, &reversed] {
        assert_eq!(observed["metadata_matches"], true);
        assert_eq!(item(observed, f.repository)["anchors"], expected);
        assert_eq!(item(observed, fork)["anchors"], json!([]));
        assert_eq!(item(observed, fork)["revisions"][candidate], Value::Null);
    }

    let missing = "f".repeat(40);
    let missing_review = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO pull_request_reviews (id, pull_request_id, reviewer_id, verdict, commit_id, candidate_id)
         VALUES ($1, $2, $3, 'approved', $4, $5)",
    )
    .bind(missing_review)
    .bind(pull)
    .bind(owner)
    .bind(&missing)
    .bind(Uuid::new_v4())
    .execute(&f.db.pool)
    .await
    .unwrap();
    let incomplete = report(&hybrid, "dry-run").await;
    assert_eq!(incomplete["metadata_matches"], false);
    assert!(
        item(&incomplete, f.repository)["anchors"]
            .as_array()
            .unwrap()
            .contains(&json!({
                "kind": "review", "id": missing_review, "git_oid": missing, "scion_revision": null
            }))
    );
    assert_eq!(
        item(&incomplete, f.repository)["historical_links_without_revision"],
        json!([missing])
    );
    assert_eq!(item(&incomplete, fork)["anchors"], json!([]));
}

async fn push_count(pool: &PgPool, oid: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM ref_updates WHERE new_oid=$1")
        .bind(oid)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_recovers_acknowledged_http_push_after_crash() {
    for restart in [false, true] {
        let f = hybrid_fixture().await;
        let work = tempfile::tempdir().unwrap();
        let (_, bare, _) = seeded_repository(&f, work.path());
        let hash = githearth_server::hash_password("test-cutover-push-password").unwrap();
        sqlx::query("UPDATE accounts SET password_hash=$1 WHERE username='owner'")
            .bind(hash)
            .execute(&f.db.pool)
            .await
            .unwrap();
        let hybrid = config(&f, InstallationMode::Hybrid, free_port());
        let hybrid_path = work.path().join("hybrid.toml");
        fs::write(&hybrid_path, toml::to_string(&hybrid).unwrap()).unwrap();
        let after_exit = work.path().join("after-exit");
        let mut source = start(
            &hybrid_path,
            "serve",
            hybrid.bind,
            Some(("HTTP_PUSH_AFTER_EXIT", &after_exit)),
        )
        .await;
        let remote = format!(
            "http://owner:test-cutover-push-password@{}/preview/first.git",
            hybrid.bind
        );
        git(
            work.path(),
            &["-c", "credential.helper=", "push", &remote, MAIN],
        );
        operations::wait_for_marker(&after_exit, &mut source).await;
        let tip = oid(&bare, MAIN);
        assert_eq!(tip, oid(work.path(), "HEAD"));
        assert_eq!(push_count(&f.db.pool, &tip).await, 0);
        stop(source).await;
        report(&hybrid_path, "fence").await;
        if restart {
            let source = start(&hybrid_path, "serve", hybrid.bind, None).await;
            assert_eq!(push_count(&f.db.pool, &tip).await, 1);
            stop(source).await;
        }
        let switched = report(&hybrid_path, "switch").await;
        assert_eq!(item(&switched, f.repository)["git_refs"][MAIN], tip);
        assert_eq!(push_count(&f.db.pool, &tip).await, 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_keeps_private_fork_recovery_roots_out_of_git_fetch() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (storage, bare, baseline) = seeded_repository(&f, work.path());
    let owner = f.actor.account_id().unwrap();
    let fork = create_repo(&f.db.pool, f.organization, owner, "fork").await;
    let fork_path = storage
        .create(fork, Uuid::new_v4(), ObjectFormat::Sha1)
        .unwrap();
    git(
        &fork_path,
        &[
            "fetch",
            work.path().to_str().unwrap(),
            "HEAD:refs/heads/main",
        ],
    );
    let private_commit = oid(&fork_path, MAIN);
    assert_ne!(private_commit, baseline);
    let private_tree = oid(&fork_path, "main^{tree}");
    let private_blob = oid(&fork_path, "main:new-file");
    storage
        .mirror_objects(f.repository, fork, &private_commit, None)
        .unwrap();
    sqlx::query("UPDATE repositories SET visibility='public' WHERE id=$1")
        .bind(f.repository)
        .execute(&f.db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE repositories SET parent_repository_id=$1 WHERE id=$2")
        .bind(f.repository)
        .bind(fork)
        .execute(&f.db.pool)
        .await
        .unwrap();
    let pull = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO pull_requests (id, repository_id, source_repository_id, number, title, author_id, source_branch, target_branch)
         VALUES ($1, $2, $3, 1, 'Private fork review', $4, 'main', 'main')",
    )
    .bind(pull)
    .bind(f.repository)
    .bind(fork)
    .bind(owner)
    .execute(&f.db.pool)
    .await
    .unwrap();
    githearth_server::pins::pin_target_copy(
        &mut f.db.pool.acquire().await.unwrap(),
        f.repository,
        pull,
        &private_commit,
        30,
    )
    .await
    .unwrap();

    // The reader has an SSH key for Git and no credentials for the PR API.
    let reader = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO accounts (id, username, password_hash) VALUES ($1, 'reader', 'unused')",
    )
    .bind(reader)
    .execute(&f.db.pool)
    .await
    .unwrap();
    let mut hybrid = config(&f, InstallationMode::Hybrid, free_port());
    let ssh = ssh_client(&f, &mut hybrid, work.path(), reader).await;
    let hybrid_path = work.path().join("hybrid.toml");
    fs::write(&hybrid_path, toml::to_string(&hybrid).unwrap()).unwrap();
    let served_objects = storage_snapshot(&bare.join("objects"));
    let caught_up = report(&hybrid_path, "catch-up").await;
    let revision = item(&caught_up, f.repository)["revisions"][&private_commit]
        .as_str()
        .unwrap();
    let recovery_ref = format!("{CUTOVER_REF_PREFIX}{revision}");
    let side = cutover_path(&bare);
    assert_eq!(storage_snapshot(&bare.join("objects")), served_objects);
    assert_eq!(oid(&side, &recovery_ref), private_commit);
    assert!(!bare.join("objects/info/alternates").exists());
    git(&side, &["pack-refs", "--all"]);
    assert!(!side.join(&recovery_ref).exists());
    // Once the original pin expires, served Git can prune its copy. Only the
    // independent recovery store should keep the private object closure.
    sqlx::query("UPDATE pinned_commits SET retain_until=now() WHERE repository_id=$1")
        .bind(f.repository)
        .execute(&f.db.pool)
        .await
        .unwrap();
    git(&bare, &["gc", "--prune=now"]);
    for oid in [&private_commit, &private_tree, &private_blob] {
        assert!(!storage.repository_has_object(f.repository, oid).unwrap());
    }
    let dry = report(&hybrid_path, "dry-run").await;
    assert_eq!(
        item(&dry, f.repository)["revisions"][&private_commit],
        revision
    );

    let scion_path = work.path().join("scion.toml");
    let scion = config(&f, InstallationMode::ScionOnly, free_port());
    fs::write(&scion_path, toml::to_string(&scion).unwrap()).unwrap();
    for after_reversal in [false, true] {
        if after_reversal {
            report(&hybrid_path, "fence").await;
            report(&hybrid_path, "switch").await;
            // The mapping must restore a missing retention ref while the
            // original review objects are still available.
            git(&side, &["update-ref", "-d", &recovery_ref]);
            report(&scion_path, "fence").await;
            let reversed = report(&scion_path, "reverse").await;
            assert_eq!(
                item(&reversed, f.repository)["revisions"][&private_commit],
                revision
            );
            assert_eq!(oid(&side, &recovery_ref), private_commit);
        }
        let hybrid_server = start(&hybrid_path, "serve", hybrid.bind, None).await;
        assert_eq!(
            Http::request_at(
                hybrid.bind,
                "GET",
                &format!("{SOURCE}/pulls/1"),
                "",
                None,
                None
            )
            .await
            .0,
            401
        );
        for remote in [
            format!("http://{}/preview", hybrid.bind),
            format!("ssh://git@{}/preview", hybrid.ssh_bind),
        ] {
            let target = format!("{remote}/first.git");
            for version in [
                "protocol.version=0",
                "protocol.version=1",
                "protocol.version=2",
            ] {
                let client = tempfile::tempdir().unwrap();
                git(client.path(), &["init"]);
                let run = |args: &[&str]| {
                    let mut command = tokio::process::Command::new("git");
                    command
                        .current_dir(client.path())
                        .kill_on_drop(true)
                        .env("GIT_TRACE_PACKET", "1")
                        .env("GIT_CONFIG_NOSYSTEM", "1")
                        .env("GIT_CONFIG_GLOBAL", "/dev/null")
                        .env("GIT_TERMINAL_PROMPT", "0")
                        .env("GIT_SSH_COMMAND", &ssh)
                        .args(["-c", version])
                        .args(args);
                    command
                };
                let refs = run(&["ls-remote", "--refs", &target])
                    .output()
                    .await
                    .unwrap();
                assert!(refs.status.success(), "{target}: {:?}", refs.stderr);
                assert_eq!(refs.stdout, format!("{baseline}\t{MAIN}\n").as_bytes());
                let trace = String::from_utf8_lossy(&refs.stderr);
                assert_eq!(
                    trace.contains("< version 2"),
                    version.ends_with('2'),
                    "{trace}"
                );
                assert!(
                    !run(&["ls-remote", &format!("{remote}/fork.git")])
                        .output()
                        .await
                        .unwrap()
                        .status
                        .success()
                );
                for want in [&recovery_ref, &private_commit, &private_tree, &private_blob] {
                    let fetch = run(&["fetch", &target, want]).output().await.unwrap();
                    assert!(
                        !fetch.status.success(),
                        "{target} served {want} via {version}"
                    );
                }
                let fetch = run(&["fetch", "--depth=1", &target, MAIN])
                    .output()
                    .await
                    .unwrap();
                assert!(fetch.status.success(), "{target}: {:?}", fetch.stderr);
                assert_eq!(oid(client.path(), "FETCH_HEAD"), baseline);
                let fetch = run(&["fetch", "--unshallow", &target, MAIN])
                    .output()
                    .await
                    .unwrap();
                assert!(fetch.status.success(), "{target}: {:?}", fetch.stderr);
                for oid in [&private_commit, &private_tree, &private_blob] {
                    assert!(
                        !run(&["cat-file", "-e", oid])
                            .output()
                            .await
                            .unwrap()
                            .status
                            .success()
                    );
                }
            }
        }
        stop(hybrid_server).await;
    }
}

async fn ssh_client(f: &Fixture, hybrid: &mut Config, work: &Path, account: Uuid) -> String {
    hybrid.ssh_enabled = true;
    hybrid.ssh_bind = free_port();
    hybrid.ssh_host_key_path = work.join("host-key");
    let client_key = work.join("client-key");
    for key in [&hybrid.ssh_host_key_path, &client_key] {
        assert!(
            std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(key)
                .status()
                .unwrap()
                .success()
        );
    }
    let public = fs::read_to_string(client_key.with_extension("pub")).unwrap();
    let key = russh::keys::PublicKey::from_openssh(&public).unwrap();
    sqlx::query(
        "INSERT INTO ssh_keys (id, account_id, name, algorithm, public_key, fingerprint)
         VALUES ($1, $2, 'cutover', 'ssh-ed25519', $3, $4)",
    )
    .bind(Uuid::new_v4())
    .bind(account)
    .bind(public.trim())
    .bind(key.fingerprint(russh::keys::HashAlg::Sha256).to_string())
    .execute(&f.db.pool)
    .await
    .unwrap();
    format!(
        "ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i {}",
        client_key.display(),
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_waits_for_orphaned_ssh_receive_pack_before_snapshot() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (_, bare, baseline) = seeded_repository(&f, work.path());
    let mut hybrid = config(&f, InstallationMode::Hybrid, free_port());
    let ssh = ssh_client(&f, &mut hybrid, work.path(), f.actor.account_id().unwrap()).await;
    let hybrid_path = work.path().join("hybrid.toml");
    fs::write(&hybrid_path, toml::to_string(&hybrid).unwrap()).unwrap();
    let source = start(&hybrid_path, "serve", hybrid.bind, None).await;
    let hook = f.root.path().join("hooks/reference-transaction");
    let original = hook.with_file_name("original-reference-transaction");
    fs::rename(&hook, original).unwrap();
    fs::write(
        &hook,
        r#"#!/bin/sh
dir=$(dirname "$0")
"$dir/original-reference-transaction" "$@" || exit $?
if [ "$1" = prepared ]; then
    touch "$dir/receive-prepared"
    for i in $(seq 1 400); do
        [ ! -f "$dir/receive-release" ] || exit 0
        sleep 0.05
    done
    exit 1
fi
"#,
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o700)).unwrap();
    let remote = format!("ssh://git@{}/preview/first.git", hybrid.ssh_bind);
    let mut client = tokio::process::Command::new("git")
        .kill_on_drop(true)
        .current_dir(work.path())
        .env("GIT_SSH_COMMAND", ssh)
        .args(["push", &remote, MAIN])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    operations::wait_for_marker(&hook.with_file_name("receive-prepared"), &mut client).await;
    assert_eq!(oid(&bare, MAIN), baseline);
    let mut fencing = operations::server_command(&hybrid_path)
        .args(["cutover", "fence"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    operations::wait_for_marker(
        &f.root.path().join(".githearth-cutover-fence"),
        &mut fencing,
    )
    .await;
    stop(source).await;
    fencing.kill().await.unwrap();
    let busy = operations::server_command(&hybrid_path)
        .args(["cutover", "switch"])
        .output()
        .await
        .unwrap();
    assert!(!busy.status.success());
    assert!(String::from_utf8_lossy(&busy.stderr).contains("installation is busy"));
    assert_eq!(oid(&bare, MAIN), baseline);

    fs::write(hook.with_file_name("receive-release"), "").unwrap();
    let switched = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let output = operations::server_command(&hybrid_path)
                .args(["cutover", "switch"])
                .output()
                .await
                .unwrap();
            if output.status.success() {
                break serde_json::from_slice::<Value>(&output.stdout).unwrap();
            }
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains("installation is busy"), "{error}");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .unwrap();
    let tip = oid(work.path(), "HEAD");
    assert_eq!(item(&switched, f.repository)["git_refs"][MAIN], tip);
    assert_eq!(push_count(&f.db.pool, &tip).await, 1);
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_validates_retained_trash_and_reports_expired_trash() {
    use githearth_git::journal::{Journal, Kind, Update};

    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (storage, bare, baseline) = seeded_repository(&f, work.path());
    let owner = f.actor.account_id().unwrap();
    let operation = Uuid::new_v4();
    let mut journal = Journal::open(&bare).unwrap();
    journal
        .append_prepared(
            operation,
            Some(owner),
            vec![Update {
                old: "0".repeat(baseline.len()),
                new: baseline.clone(),
                reference: MAIN.into(),
            }],
            None,
        )
        .unwrap();
    let end = journal.append_marker(operation, Kind::Committed).unwrap();
    drop(journal);
    journal::checkpoint_fixture(&f.db.pool, f.repository, &bare).await;
    let hybrid = config(&f, InstallationMode::Hybrid, free_port());
    let hybrid_path = work.path().join("hybrid.toml");
    fs::write(&hybrid_path, toml::to_string(&hybrid).unwrap()).unwrap();
    githearth_server::cutover::recover_hybrid_journals(&hybrid, &f.db.pool)
        .await
        .unwrap();
    assert_eq!(push_count(&f.db.pool, &baseline).await, 1);
    let mut deletion = f.db.pool.begin().await.unwrap();
    assert!(
        repositories::set_status(
            &mut deletion,
            f.repository,
            RepositoryStatus::Active,
            RepositoryStatus::Deleting,
        )
        .await
        .unwrap()
    );
    let trash = storage.trash(f.repository).unwrap();
    assert!(
        repositories::finish_delete(&mut deletion, f.repository, owner)
            .await
            .unwrap()
    );
    deletion.commit().await.unwrap();
    let dry = report(&hybrid_path, "dry-run").await;
    assert_eq!(item(&dry, f.repository)["journal_position"], end);
    assert_eq!(item(&dry, f.repository)["git_refs"][MAIN], baseline);
    let revision = &item(&dry, f.repository)["revisions"][&baseline];
    let lock = strand_recovery_lock(&trash, revision);
    report(&hybrid_path, "catch-up").await;
    assert!(!lock.exists());
    let lock = strand_recovery_lock(&trash, revision);
    let empty = trash.join("refs/heads/Feature");
    fs::create_dir_all(empty.join("nested")).unwrap();
    report(&hybrid_path, "fence").await;
    // Switch and reversal preserve the trash entry so Hybrid can restore it.
    let scion_path = work.path().join("scion.toml");
    let scion = config(&f, InstallationMode::ScionOnly, free_port());
    fs::write(&scion_path, toml::to_string(&scion).unwrap()).unwrap();
    report(&hybrid_path, "switch").await;
    assert!(!lock.exists());
    assert!(!empty.exists());
    fs::create_dir(&empty).unwrap();
    report(&scion_path, "fence").await;
    report(&scion_path, "reverse").await;
    assert!(!empty.exists());
    git(&trash, &["update-ref", "-d", MAIN]);
    let corrupt = operations::server_command(&hybrid_path)
        .args(["cutover", "dry-run"])
        .output()
        .await
        .unwrap();
    assert!(!corrupt.status.success());
    assert!(String::from_utf8_lossy(&corrupt.stderr).contains("journal"));
    git(&trash, &["update-ref", MAIN, &baseline]);
    let trash = storage.find_trash(f.repository).unwrap().unwrap();
    storage.retain_trash_journal(&trash).unwrap();
    storage.remove_trash_entry(&trash).unwrap();
    report(&hybrid_path, "fence").await;
    let switched = report(&hybrid_path, "switch").await;
    assert_eq!(item(&switched, f.repository)["trash_expired"], true);
    assert_eq!(item(&switched, f.repository)["metadata_only"], true);
    assert_eq!(item(&switched, f.repository)["journal_position"], end);
    assert_eq!(push_count(&f.db.pool, &baseline).await, 1);
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_rejects_case_aliases_in_branch_directories_before_reversal() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (_, bare, baseline) = seeded_repository(&f, work.path());
    let existing = "refs/heads/Feature/a";
    git(&bare, &["update-ref", existing, &baseline]);
    assert!(bare.join(existing).is_file());

    let (hybrid_path, scion_path) = mode_configs(&f, work.path());
    report(&hybrid_path, "fence").await;
    let switched = report(&hybrid_path, "switch").await;
    let tip = scion_tip(&switched, f.repository, existing);
    let store = f.open();
    for (branch, status) in [
        ("refs/heads/feature/b", StatusCode::UNPROCESSABLE_ENTITY),
        ("refs/heads/Feature/b", StatusCode::CREATED),
        ("refs/heads/Feature/Topic/a", StatusCode::CREATED),
        (
            "refs/heads/Feature/topic/b",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        ("refs/heads/Other/topic/b", StatusCode::CREATED),
    ] {
        let publication = change(
            Some(branch),
            None,
            std::slice::from_ref(&tip),
            "new",
            b"edit",
        );
        let result = store.publish(&f.actor, f.repository, publication).await;
        if status == StatusCode::CREATED {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.status_code(), status, "{branch}");
            assert_eq!(error.message(), "branch cannot be replayed to Hybrid");
        }
    }
    report(&scion_path, "fence").await;
    let reversed = report(&scion_path, "reverse").await;
    assert_eq!(reversed["authority"], "hybrid");
    let refs = item(&reversed, f.repository)["git_refs"]
        .as_object()
        .unwrap();
    assert_eq!(refs[existing], baseline);
    assert_eq!(
        refs.keys()
            .filter(|name| name.starts_with("refs/heads/"))
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            existing,
            "refs/heads/Feature/Topic/a",
            "refs/heads/Feature/b",
            "refs/heads/Other/topic/b",
            MAIN
        ])
    );
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_reverses_branch_after_interrupted_hybrid_branch_creation() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (_, bare, _) = seeded_repository(&f, work.path());
    let stranded = bare.join("refs/heads/Feature");
    fs::create_dir(&stranded).unwrap();
    fs::write(stranded.join("a.lock"), b"interrupted branch creation").unwrap();

    let (hybrid_path, scion_path) = mode_configs(&f, work.path());
    report(&hybrid_path, "fence").await;
    let switched = report(&hybrid_path, "switch").await;
    assert!(!stranded.exists());
    let tip = scion_tip(&switched, f.repository, MAIN);
    let store = f.open();
    let branch = "refs/heads/feature/b";
    let publication = change(Some(branch), None, &[tip], "new branch", b"edit");

    fs::create_dir(&stranded).unwrap();
    let error = store
        .publish(&f.actor, f.repository, publication.clone())
        .await
        .unwrap_err();
    assert_eq!(error.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error.message(), "branch cannot be replayed to Hybrid");
    fs::remove_dir(&stranded).unwrap();
    let receipt = store
        .publish(&f.actor, f.repository, publication)
        .await
        .unwrap();

    fs::create_dir(&stranded).unwrap();
    report(&scion_path, "fence").await;
    let reversed = report(&scion_path, "reverse").await;
    let repository = item(&reversed, f.repository);
    let revision = receipt.revision.to_string();
    let revision = revision.strip_prefix("scion:sha256:").unwrap();
    assert_eq!(reversed["authority"], "hybrid");
    assert_eq!(
        repository["git_refs"][branch].as_str().unwrap(),
        repository["replayed_revisions"][revision].as_str().unwrap()
    );
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_replays_branch_publications_in_order_with_their_principals() {
    const FEATURE: &str = "refs/heads/feature";
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (_, bare, baseline) = seeded_repository(&f, work.path());
    git(&bare, &["update-ref", FEATURE, &baseline]);
    let owner = f.actor.account_id().unwrap();
    let collaborator = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO accounts (id, username, password_hash) VALUES ($1, 'collaborator', 'unused')",
    )
    .bind(collaborator)
    .execute(&f.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO memberships (organization_id, account_id, role) VALUES ($1, $2, 'member')",
    )
    .bind(f.organization)
    .bind(collaborator)
    .execute(&f.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO grants (id, role, subject_kind, subject_id, scope_kind, scope_id, granted_by)
         VALUES ($1, 'write', 'account', $2, 'organization', $3, $4)",
    )
    .bind(Uuid::new_v4())
    .bind(collaborator)
    .bind(f.organization)
    .bind(owner)
    .execute(&f.db.pool)
    .await
    .unwrap();
    let pull = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO pull_requests
         (id, repository_id, source_repository_id, number, title, author_id, source_branch, target_branch)
         VALUES ($1, $2, $2, 1, 'Feature', $3, 'feature', 'main')",
    )
    .bind(pull)
    .bind(f.repository)
    .bind(owner)
    .execute(&f.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO auto_merges (pull_request_id, method, source_oid, enabled_by)
         VALUES ($1, 'merge', $2, $3)",
    )
    .bind(pull)
    .bind(&baseline)
    .bind(owner)
    .execute(&f.db.pool)
    .await
    .unwrap();

    let (hybrid_path, scion_path) = mode_configs(&f, work.path());
    report(&hybrid_path, "fence").await;
    let switched = report(&hybrid_path, "switch").await;
    let mut tip = scion_tip(&switched, f.repository, FEATURE);
    let collaborator_actor = actor(collaborator, "collaborator");
    let store = f.open();
    let mut revisions = Vec::new();
    for (publisher, file) in [
        (&f.actor, "owner-before"),
        (&collaborator_actor, "collaborator"),
        (&f.actor, "owner-after"),
    ] {
        tip = store
            .publish(
                publisher,
                f.repository,
                change(
                    Some(FEATURE),
                    Some(&tip),
                    std::slice::from_ref(&tip),
                    file,
                    b"edit",
                ),
            )
            .await
            .unwrap()
            .revision;
        revisions.push(tip.to_string().rsplit_once(':').unwrap().1.to_owned());
    }
    report(&scion_path, "fence").await;
    let reversed = report(&scion_path, "reverse").await;
    let replayed = &item(&reversed, f.repository)["replayed_revisions"];
    let pushes: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT p.actor_id, u.old_oid, u.new_oid FROM repository_pushes p
         JOIN ref_updates u USING (repository_id, journal_sequence)
         WHERE p.repository_id = $1 AND u.ref_name = $2 ORDER BY p.journal_sequence",
    )
    .bind(f.repository)
    .bind(FEATURE)
    .fetch_all(&f.db.pool)
    .await
    .unwrap();
    let git_tips: Vec<_> = revisions
        .iter()
        .map(|revision| replayed[revision].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        pushes,
        [
            (owner, baseline, git_tips[0].clone()),
            (collaborator, git_tips[0].clone(), git_tips[1].clone()),
            (owner, git_tips[1].clone(), git_tips[2].clone()),
        ]
    );
    let enabled: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM auto_merges WHERE pull_request_id = $1)")
            .bind(pull)
            .fetch_one(&f.db.pool)
            .await
            .unwrap();
    assert!(
        !enabled,
        "the collaborator's push must cancel the owner's auto-merge"
    );
    let cancelled_by: Uuid = sqlx::query_scalar(
        "SELECT actor_id FROM audit_events WHERE kind = 'pull_request.auto_merge_cancelled'",
    )
    .fetch_one(&f.db.pool)
    .await
    .unwrap();
    assert_eq!(cancelled_by, collaborator);
}

fn mode_configs(f: &Fixture, work: &Path) -> (PathBuf, PathBuf) {
    let hybrid_path = work.join("hybrid.toml");
    let scion_path = work.join("scion.toml");
    for (path, mode) in [
        (&hybrid_path, InstallationMode::Hybrid),
        (&scion_path, InstallationMode::ScionOnly),
    ] {
        fs::write(
            path,
            toml::to_string(&config(f, mode, free_port())).unwrap(),
        )
        .unwrap();
    }
    (hybrid_path, scion_path)
}

async fn rewind_to_0083(f: &Fixture) {
    // Later migrations only add installation identity state. Keep the
    // rehearsal's layout, data, and original migration checksums.
    sqlx::raw_sql(
        "DROP TABLE installation_identity;
         DELETE FROM _sqlx_migrations WHERE version = 79 OR version > 83",
    )
    .execute(&f.db.pool)
    .await
    .unwrap();
    fs::remove_file(f.root.path().join(".githearth-storage-id")).unwrap();
}

async fn run_migrate_0083(f: &Fixture, path: &Path) {
    let output = operations::server_command(path)
        .arg("migrate")
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    githearth_server::doctor::schema_check(&f.db.pool)
        .await
        .unwrap();
}

async fn verify_installation(f: &Fixture, path: &Path) {
    let config = Config::load_operations(Some(path)).unwrap();
    githearth_server::installation::verify(&f.db.pool, &config)
        .await
        .unwrap();
}

async fn migrate_0083(f: &Fixture, path: &Path) {
    run_migrate_0083(f, path).await;
    verify_installation(f, path).await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_upgrades_0083_catch_up_switch_and_reversal() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (_, bare, _) = seeded_repository(&f, work.path());
    git(
        &bare,
        &[
            "fetch",
            work.path().to_str().unwrap(),
            "HEAD:refs/heads/main",
        ],
    );
    let (hybrid, scion) = mode_configs(&f, work.path());

    for (source, action, destination) in [
        (&hybrid, "catch-up", &hybrid),
        (&hybrid, "switch", &scion),
        (&scion, "reverse", &hybrid),
    ] {
        if action != "catch-up" {
            report(source, "fence").await;
        }
        report(source, action).await;
        assert!(f.dir().is_dir());
        assert!(bare.is_dir());

        rewind_to_0083(&f).await;
        migrate_0083(&f, destination).await;
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_upgrades_0083_catch_up_with_empty_git_repository() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    Storage::open(f.root.path())
        .unwrap()
        .create(f.repository, Uuid::new_v4(), ObjectFormat::Sha1)
        .unwrap();
    let (hybrid, scion) = mode_configs(&f, work.path());
    report(&hybrid, "catch-up").await;
    assert!(fs::read_dir(f.dir()).unwrap().next().is_none());
    let mappings: i64 = sqlx::query_scalar("SELECT count(*) FROM cutover_revisions")
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
    assert_eq!(mappings, 0);
    rewind_to_0083(&f).await;

    // Without the 0083 projection schema, a valid digest still cannot
    // establish that this is a Hybrid rehearsal store.
    let orphan = f.dir().join(digest(b"orphan"));
    fs::write(&orphan, b"orphan").unwrap();
    sqlx::query("ALTER TABLE cutover_revisions RENAME TO saved_cutover_revisions")
        .execute(&f.db.pool)
        .await
        .unwrap();
    let output = operations::server_command(&hybrid)
        .arg("migrate")
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("storage contains Scion data"));
    sqlx::query("ALTER TABLE saved_cutover_revisions RENAME TO cutover_revisions")
        .execute(&f.db.pool)
        .await
        .unwrap();
    fs::remove_file(orphan).unwrap();

    let foreign_payload = f.dir().join("foreign-payload");
    fs::write(&foreign_payload, b"unexpected Scion content").unwrap();
    let output = operations::server_command(&hybrid)
        .arg("migrate")
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("storage contains Scion data"));
    fs::remove_file(foreign_payload).unwrap();

    migrate_0083(&f, &hybrid).await;
    for (source, action, destination) in [(&hybrid, "switch", &scion), (&scion, "reverse", &hybrid)]
    {
        report(source, "fence").await;
        report(source, action).await;
        rewind_to_0083(&f).await;
        migrate_0083(&f, destination).await;
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_upgrades_every_0083_projection_write_prefix() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum Step {
        StoreCreated,
        RepositoryOpened,
        StagingCreated,
        StagingPartiallyWritten,
        StagingWritten,
        PayloadRenamed,
        ManifestAndIndexesInserted,
        MappingInserted,
        ProjectedRefsInserted,
        ProjectionCommitted,
        SwitchBaselineCommitted,
        SwitchReportStaged,
        SwitchReportPublished,
        SwitchMarkerStaged,
        SwitchMarkerPublished,
    }

    use Step::*;
    for (step, delete_branch, retry, marked) in [
        (StoreCreated, false, false),
        (RepositoryOpened, false, false),
        (StagingCreated, false, false),
        (StagingPartiallyWritten, false, false),
        (StagingPartiallyWritten, false, true),
        (StagingWritten, false, false),
        (PayloadRenamed, false, false),
        (PayloadRenamed, false, true),
        (PayloadRenamed, true, false),
        (PayloadRenamed, true, true),
        (ManifestAndIndexesInserted, false, false),
        (MappingInserted, false, false),
        (ProjectedRefsInserted, false, false),
        (ProjectionCommitted, false, false),
        (ProjectionCommitted, true, false),
        (ProjectionCommitted, true, true),
        (SwitchBaselineCommitted, false, false),
        (SwitchReportStaged, false, false),
        (SwitchReportPublished, false, false),
        (SwitchMarkerStaged, false, false),
        (SwitchMarkerPublished, false, false),
    ]
    .into_iter()
    .flat_map(|(step, delete_branch, retry)| {
        [false, true].map(|marked| (step, delete_branch, retry, marked))
    }) {
        let f = hybrid_fixture().await;
        let work = tempfile::tempdir().unwrap();
        let (_, bare, baseline) = seeded_repository(&f, work.path());
        let branch = "refs/heads/discard";
        git(
            &bare,
            &[
                "fetch",
                work.path().to_str().unwrap(),
                "HEAD:refs/heads/discard",
            ],
        );
        let (hybrid, scion) = mode_configs(&f, work.path());
        let store = f.dir();
        let staging = store.join(format!(".tmp-{}", Uuid::new_v4().simple()));
        let payload = store.join(digest(b"pushed"));
        let mode = f.root.path().join(".githearth-installation-mode");
        let switch_report = f.root.path().join(".githearth-cutover-switch.json");

        match step {
            StoreCreated => fs::create_dir(store.parent().unwrap()).unwrap(),
            RepositoryOpened => fs::create_dir_all(&store).unwrap(),
            StagingCreated | StagingPartiallyWritten | StagingWritten => {
                fs::create_dir_all(&store).unwrap();
                let bytes: &[u8] = match step {
                    StagingCreated => b"",
                    StagingPartiallyWritten => b"pu",
                    _ => b"pushed",
                };
                fs::write(&staging, bytes).unwrap();
            }
            PayloadRenamed => {
                // Rename and the following directory syncs expose the same name.
                fs::create_dir_all(&store).unwrap();
                fs::write(&staging, b"pushed").unwrap();
                fs::rename(&staging, &payload).unwrap();
            }
            ManifestAndIndexesInserted | MappingInserted | ProjectedRefsInserted => {
                // Interrupt the real writer on the next write or at commit.
                // PostgreSQL rolls back the entire projection in each case.
                let (table, constraint) = match step {
                    ManifestAndIndexesInserted => (
                        "cutover_revisions",
                        format!("CHECK (git_oid = '{baseline}')"),
                    ),
                    MappingInserted => ("scion_refs", "CHECK (false)".to_owned()),
                    _ => {
                        sqlx::query("CREATE TABLE missing_repositories (id uuid PRIMARY KEY)")
                            .execute(&f.db.pool)
                            .await
                            .unwrap();
                        (
                            "scion_refs",
                            "FOREIGN KEY (repository_id) REFERENCES missing_repositories
                             DEFERRABLE INITIALLY DEFERRED"
                                .to_owned(),
                        )
                    }
                };
                sqlx::query(&format!(
                    "ALTER TABLE {table} ADD CONSTRAINT interrupt_projection {constraint} NOT VALID"
                ))
                .execute(&f.db.pool)
                .await
                .unwrap();
                let output = operations::server_command(&hybrid)
                    .args(["cutover", "catch-up"])
                    .output()
                    .await
                    .unwrap();
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    !output.status.success() && stderr.contains("interrupt_projection"),
                    "{stderr}"
                );
                sqlx::query(&format!(
                    "ALTER TABLE {table} DROP CONSTRAINT interrupt_projection"
                ))
                .execute(&f.db.pool)
                .await
                .unwrap();
                assert_eq!(f.counts().await, (0, 0, 0, 0, 0, 0, 0), "{step:?}");
                assert_eq!(fs::read(&payload).unwrap(), b"pushed", "{step:?}");
                if step == ProjectedRefsInserted {
                    sqlx::query("DROP TABLE missing_repositories")
                        .execute(&f.db.pool)
                        .await
                        .unwrap();
                }
            }
            ProjectionCommitted => {
                assert_eq!(
                    item(&report(&hybrid, "catch-up").await, f.repository)["imported"],
                    2
                );
            }
            _ => {
                report(&hybrid, "fence").await;
                report(&hybrid, "switch").await;
                // Recreate publication boundaries after the atomic switch DB
                // commit. Before the mode rename the marked root is Hybrid.
                if step < SwitchMarkerPublished {
                    if step == SwitchMarkerStaged {
                        fs::rename(&mode, f.root.path().join(".tmp-marker")).unwrap();
                    }
                    f.mark("hybrid");
                }
                if step == SwitchReportStaged {
                    fs::rename(&switch_report, f.root.path().join(".tmp-report")).unwrap();
                } else if step == SwitchBaselineCommitted {
                    fs::remove_file(&switch_report).unwrap();
                }
            }
        }

        if delete_branch {
            let old = oid(&bare, branch);
            journal_ref_change(&f, &hybrid, &bare, branch, &old, &"0".repeat(old.len())).await;
        }
        if retry {
            let expected_imports = match (step, delete_branch) {
                (ProjectionCommitted, _) => 0,
                (_, true) => 1,
                _ => 2,
            };
            assert_eq!(
                item(&report(&hybrid, "catch-up").await, f.repository)["imported"],
                expected_imports,
                "{step:?}, deleted branch: {delete_branch}"
            );
        }
        rewind_to_0083(&f).await;
        if !marked && step < SwitchMarkerPublished {
            fs::remove_file(&mode).unwrap();
        }

        let destination = if step == SwitchMarkerPublished {
            &scion
        } else {
            &hybrid
        };
        if !marked && (SwitchBaselineCommitted..SwitchMarkerPublished).contains(&step) {
            run_migrate_0083(&f, destination).await;
            assert!(!mode.exists(), "{step:?}");
            assert_pending_legacy_switch(&f).await;
            report(&hybrid, "switch").await;
            verify_installation(&f, &scion).await;
        } else {
            migrate_0083(&f, destination).await;
        }
        if step == StagingPartiallyWritten {
            assert_eq!(fs::read(&staging).unwrap(), b"pu");
        }
        if step == PayloadRenamed {
            assert_eq!(fs::read(&payload).unwrap(), b"pushed");
        }
    }
}

async fn assert_pending_legacy_switch(f: &Fixture) {
    let (profile, source, pending_root): (String, Option<String>, Option<String>) =
        sqlx::query_as("SELECT profile, cutover_source, pending_root FROM installation_identity")
            .fetch_one(&f.db.pool)
            .await
            .unwrap();
    assert_eq!(profile, "scion_only");
    assert_eq!(source.as_deref(), Some("hybrid"));
    assert!(pending_root.is_none());
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_upgrades_0083_unmarked_catch_up_with_projected_history() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (storage, bare, baseline) = seeded_repository(&f, work.path());
    let empty = create_repo(
        &f.db.pool,
        f.organization,
        f.actor.account_id().unwrap(),
        "empty",
    )
    .await;
    storage
        .create(empty, Uuid::new_v4(), ObjectFormat::Sha1)
        .unwrap();
    git(
        &bare,
        &[
            "fetch",
            work.path().to_str().unwrap(),
            "HEAD:refs/heads/main",
        ],
    );
    let (hybrid, _) = mode_configs(&f, work.path());
    report(&hybrid, "catch-up").await;
    assert!(fs::read_dir(f.dir()).unwrap().next().is_some());
    let mappings: i64 = sqlx::query_scalar("SELECT count(*) FROM cutover_revisions")
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
    assert_eq!(mappings, 2);
    rewind_to_0083(&f).await;
    // Catch-up on a pre-marker Hybrid root left the mode marker absent.
    let mode = f.root.path().join(".githearth-installation-mode");
    fs::remove_file(&mode).unwrap();

    let empty_dir = f.dir().with_file_name(empty.simple().to_string());
    assert!(fs::read_dir(&empty_dir).unwrap().next().is_none());
    let payload = fs::read_dir(f.dir()).unwrap().next().unwrap().unwrap();
    let reject = async |expected: &str| {
        let output = operations::server_command(&hybrid)
            .arg("migrate")
            .output()
            .await
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains(expected),
            "{stderr}"
        );
        assert!(!mode.exists());
        assert!(!f.root.path().join(".githearth-storage-id").exists());
    };

    // A valid digest in a second repository is allowed as an orphan, but
    // cannot satisfy the original repository's manifest.
    let misplaced = empty_dir.join(payload.file_name());
    fs::rename(payload.path(), &misplaced).unwrap();
    reject("cannot verify Scion blobs").await;
    fs::copy(&misplaced, payload.path()).unwrap();

    let corrupt = empty_dir.join("0".repeat(64));
    fs::copy(payload.path(), &corrupt).unwrap();
    reject("Scion file digest mismatch").await;
    fs::remove_file(corrupt).unwrap();

    let malformed = f.dir().join(format!(".tmp-{}", Uuid::new_v4()));
    fs::copy(payload.path(), &malformed).unwrap();
    reject("invalid payload name").await;
    fs::remove_file(malformed).unwrap();

    let foreign_repo = f.dir().with_file_name(Uuid::new_v4().simple().to_string());
    fs::create_dir(&foreign_repo).unwrap();
    reject("without a database row").await;
    fs::remove_dir(foreign_repo).unwrap();

    let (git_oid, revision): (String, String) = sqlx::query_as(
        "DELETE FROM cutover_revisions WHERE repository_id = $1 AND git_oid = $2
         RETURNING git_oid, scion_revision",
    )
    .bind(f.repository)
    .bind(oid(&bare, MAIN))
    .fetch_one(&f.db.pool)
    .await
    .unwrap();
    reject("database contains Scion history").await;
    sqlx::query("INSERT INTO cutover_revisions VALUES ($1, $2, $3)")
        .bind(f.repository)
        .bind(&git_oid)
        .bind(&revision)
        .execute(&f.db.pool)
        .await
        .unwrap();

    let retained_ref = format!("{CUTOVER_REF_PREFIX}{revision}");
    let side = cutover_path(&bare);
    git(&side, &["update-ref", &retained_ref, &baseline, &git_oid]);
    reject("cutover retention ref").await;
    git(&side, &["update-ref", &retained_ref, &git_oid, &baseline]);

    let replace_manifest = |manifest: Vec<u8>| {
        sqlx::query(
            "UPDATE scion_changesets SET manifest = $3 WHERE repository_id = $1 AND revision = $2",
        )
        .bind(f.repository)
        .bind(&revision)
        .bind(manifest)
        .execute(&f.db.pool)
    };
    let manifest: Vec<u8> = sqlx::query_scalar(
        "SELECT manifest FROM scion_changesets WHERE repository_id = $1 AND revision = $2",
    )
    .bind(f.repository)
    .bind(&revision)
    .fetch_one(&f.db.pool)
    .await
    .unwrap();
    replace_manifest(b"{}".to_vec()).await.unwrap();
    reject("invalid Scion manifest").await;
    replace_manifest(manifest).await.unwrap();

    migrate_0083(&f, &hybrid).await;
    assert_eq!(fs::read_to_string(mode).unwrap(), "hybrid\n");
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_refuses_conflicting_0083_switch_evidence() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    seeded_repository(&f, work.path());
    let (hybrid, scion) = mode_configs(&f, work.path());
    report(&hybrid, "fence").await;
    let switched = report(&hybrid, "switch").await;
    let tip = scion_tip(&switched, f.repository, MAIN);
    f.open()
        .publish(
            &f.actor,
            f.repository,
            change(
                Some(MAIN),
                Some(&tip),
                std::slice::from_ref(&tip),
                "edited",
                b"edit",
            ),
        )
        .await
        .unwrap();
    report(&scion, "fence").await;
    report(&scion, "reverse").await;
    rewind_to_0083(&f).await;

    let mode = f.root.path().join(".githearth-installation-mode");
    let switch_report = f.root.path().join(".githearth-cutover-switch.json");
    let saved_report = fs::read(&switch_report).unwrap();
    let reject = async |config: &Path, expected: &str| {
        let output = operations::server_command(config)
            .arg("migrate")
            .output()
            .await
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains(expected),
            "{stderr}"
        );
        assert!(!f.root.path().join(".githearth-storage-id").exists());
    };

    fs::remove_file(&mode).unwrap();
    reject(&hybrid, "evidence of Scion writes or reversal").await;
    let reverse_report = f.root.path().join(".githearth-cutover-reverse.json");
    let saved_reverse = fs::read(&reverse_report).unwrap();
    fs::remove_file(&reverse_report).unwrap();
    reject(&hybrid, "evidence of Scion writes or reversal").await;
    fs::write(reverse_report, saved_reverse).unwrap();
    assert!(!mode.exists());

    fs::remove_file(&switch_report).unwrap();
    f.mark("scion_only");
    reject(&scion, "database switch baseline but no switch report").await;

    fs::write(&switch_report, saved_report).unwrap();
    let baseline: i64 = sqlx::query_scalar("DELETE FROM cutover_site RETURNING replay_baseline")
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
    reject(&scion, "switch report has no database switch baseline").await;
    sqlx::query("INSERT INTO cutover_site (replay_baseline) VALUES ($1)")
        .bind(baseline)
        .execute(&f.db.pool)
        .await
        .unwrap();
    f.mark("hybrid");
    migrate_0083(&f, &hybrid).await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_rejects_stale_0083_storage_after_an_empty_commit() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (_, bare, _) = seeded_repository(&f, work.path());
    git(
        work.path(),
        &["push", bare.to_str().unwrap(), "HEAD:refs/heads/main"],
    );
    let (hybrid, scion) = mode_configs(&f, work.path());
    report(&hybrid, "catch-up").await;

    let stale = tempfile::tempdir().unwrap();
    assert!(
        std::process::Command::new("cp")
            .arg("-R")
            .arg(f.root.path().join("."))
            .arg(stale.path())
            .status()
            .unwrap()
            .success()
    );
    for marker in [".githearth-installation-mode", ".githearth-storage-id"] {
        fs::remove_file(stale.path().join(marker)).unwrap();
    }
    let stale_config = work.path().join("stale.toml");
    let mut settings = Config::load_operations(Some(&hybrid)).unwrap();
    settings.storage_root = stale.path().canonicalize().unwrap();
    fs::write(&stale_config, toml::to_string(&settings).unwrap()).unwrap();

    git(
        work.path(),
        &["commit", "--allow-empty", "-m", "empty push"],
    );
    git(
        work.path(),
        &["push", bare.to_str().unwrap(), "HEAD:refs/heads/main"],
    );
    let tip = oid(&bare, MAIN);
    report(&hybrid, "fence").await;
    report(&hybrid, "switch").await;
    rewind_to_0083(&f).await;
    for marker in [
        ".githearth-installation-mode",
        ".githearth-cutover-switch.json",
    ] {
        fs::remove_file(f.root.path().join(marker)).unwrap();
    }
    let payloads = |root: &Path| {
        storage_snapshot(&root.join(f.dir().strip_prefix(f.root.path()).unwrap()))
            .into_iter()
            .map(|(path, digest)| (path.file_name().unwrap().to_owned(), digest))
            .collect::<BTreeMap<_, _>>()
    };
    assert_eq!(payloads(stale.path()), payloads(f.root.path()));

    let before = storage_snapshot(stale.path());
    let output = operations::server_command(&stale_config)
        .arg("migrate")
        .output()
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("legacy Git storage is stale"), "{stderr}");
    assert!(
        stderr.contains(&format!("mapped Git commit {tip} is missing")),
        "{stderr}"
    );
    assert_eq!(storage_snapshot(stale.path()), before);
    let unbound: bool = sqlx::query_scalar("SELECT to_regclass('installation_identity') IS NULL")
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
    assert!(unbound);

    run_migrate_0083(&f, &hybrid).await;
    assert_pending_legacy_switch(&f).await;
    report(&hybrid, "switch").await;
    verify_installation(&f, &scion).await;
    assert_eq!(oid(&bare, MAIN), tip);
}

fn legacy_snapshot(f: &Fixture) -> tempfile::TempDir {
    let snapshot = tempfile::tempdir().unwrap();
    assert!(
        std::process::Command::new("cp")
            .arg("-R")
            .arg(f.root.path().join("."))
            .arg(snapshot.path())
            .status()
            .unwrap()
            .success()
    );
    fs::remove_file(snapshot.path().join(".githearth-storage-id")).unwrap();
    snapshot
}

async fn reject_0083_snapshot(
    f: &Fixture,
    config: &Path,
    snapshot: &Path,
    destination: &Path,
    reason: &str,
) {
    let mut settings = Config::load_operations(Some(config)).unwrap();
    settings.storage_root = snapshot.canonicalize().unwrap();
    fs::write(destination, toml::to_string(&settings).unwrap()).unwrap();
    let snapshot_files = || {
        let mut files = storage_snapshot(snapshot);
        files.remove(&snapshot.join(".githearth-installation.lock"));
        files
    };
    let before = snapshot_files();
    let output = operations::server_command(destination)
        .arg("migrate")
        .output()
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("legacy Git storage is stale"), "{stderr}");
    assert!(stderr.contains(reason), "{stderr}");
    assert_eq!(snapshot_files(), before);
    let unbound: bool = sqlx::query_scalar("SELECT to_regclass('installation_identity') IS NULL")
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
    assert!(unbound);
    assert!(!f.root.path().join(".githearth-storage-id").exists());
}

async fn journal_ref_change(
    f: &Fixture,
    config: &Path,
    bare: &Path,
    reference: &str,
    old: &str,
    new: &str,
) {
    use githearth_git::journal::{Journal, Kind, Update};

    let mut journal = Journal::open(bare).unwrap();
    let operation = Uuid::new_v4();
    journal
        .append_prepared(
            operation,
            f.actor.account_id(),
            vec![Update {
                old: old.into(),
                new: new.into(),
                reference: reference.into(),
            }],
            None,
        )
        .unwrap();
    git(bare, &["update-ref", reference, new, old]);
    journal.append_marker(operation, Kind::Committed).unwrap();
    drop(journal);
    journal::checkpoint_fixture(&f.db.pool, f.repository, bare).await;
    let config = Config::load_operations(Some(config)).unwrap();
    githearth_server::cutover::recover_hybrid_journals(&config, &f.db.pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_rejects_0083_hybrid_journal_and_served_ref_mismatches() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (_, bare, initial) = seeded_repository(&f, work.path());
    let (hybrid, _) = mode_configs(&f, work.path());
    git(
        &bare,
        &[
            "fetch",
            work.path().to_str().unwrap(),
            "HEAD:refs/heads/next",
        ],
    );
    let next = oid(&bare, "refs/heads/next");
    let stale = legacy_snapshot(&f);
    journal_ref_change(&f, &hybrid, &bare, MAIN, &initial, &next).await;

    let stale_ref = legacy_snapshot(&f);
    let stale_bare = stale_ref
        .path()
        .join(bare.strip_prefix(f.root.path()).unwrap());
    git(&stale_bare, &["update-ref", MAIN, &initial, &next]);
    rewind_to_0083(&f).await;

    let stale_config = work.path().join("stale.toml");
    reject_0083_snapshot(&f, &hybrid, stale.path(), &stale_config, "journal head").await;
    for marked in [true, false] {
        if !marked {
            fs::remove_file(stale_ref.path().join(".githearth-installation-mode")).unwrap();
        }
        reject_0083_snapshot(&f, &hybrid, stale_ref.path(), &stale_config, MAIN).await;
    }
    migrate_0083(&f, &hybrid).await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_rejects_0083_snapshots_with_current_objects_and_stale_refs() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (_, bare, initial) = seeded_repository(&f, work.path());
    git(
        &bare,
        &[
            "fetch",
            work.path().to_str().unwrap(),
            "HEAD:refs/heads/next",
        ],
    );
    let next = oid(&bare, "refs/heads/next");
    let (hybrid, scion) = mode_configs(&f, work.path());
    let mode = ".githearth-installation-mode";
    let stale_path = work.path().join("stale.toml");

    report(&hybrid, "catch-up").await;
    let stale_hybrid = legacy_snapshot(&f);
    git(&bare, &["update-ref", MAIN, &next, &initial]);
    assert_eq!(
        item(&report(&hybrid, "catch-up").await, f.repository)["imported"],
        0
    );
    rewind_to_0083(&f).await;

    for marked in [true, false] {
        if !marked {
            fs::remove_file(stale_hybrid.path().join(mode)).unwrap();
        }
        reject_0083_snapshot(&f, &hybrid, stale_hybrid.path(), &stale_path, MAIN).await;
    }
    migrate_0083(&f, &hybrid).await;

    // Reuse the same already-projected commits across both switches, with
    // identical mappings, payloads, and journal positions at each switch.
    git(&bare, &["update-ref", MAIN, &initial, &next]);
    report(&hybrid, "fence").await;
    report(&hybrid, "switch").await;
    let stale_switch = legacy_snapshot(&f);
    report(&scion, "fence").await;
    report(&scion, "reverse").await;
    git(&bare, &["update-ref", MAIN, &next, &initial]);
    report(&hybrid, "fence").await;
    assert_eq!(
        item(&report(&hybrid, "switch").await, f.repository)["imported"],
        0
    );
    rewind_to_0083(&f).await;

    reject_0083_snapshot(
        &f,
        &scion,
        stale_switch.path(),
        &stale_path,
        "switch report",
    )
    .await;
    let switch_report = ".githearth-cutover-switch.json";
    let old_report = fs::read(stale_switch.path().join(switch_report)).unwrap();
    fs::copy(
        f.root.path().join(switch_report),
        stale_switch.path().join(switch_report),
    )
    .unwrap();
    reject_0083_snapshot(&f, &scion, stale_switch.path(), &stale_path, MAIN).await;
    fs::write(stale_switch.path().join(switch_report), old_report).unwrap();
    fs::write(stale_switch.path().join(mode), "hybrid\n").unwrap();
    reject_0083_snapshot(
        &f,
        &hybrid,
        stale_switch.path(),
        &stale_path,
        "switch report",
    )
    .await;
    fs::remove_file(stale_switch.path().join(mode)).unwrap();
    fs::remove_file(stale_switch.path().join(switch_report)).unwrap();
    reject_0083_snapshot(&f, &hybrid, stale_switch.path(), &stale_path, MAIN).await;

    migrate_0083(&f, &scion).await;
    report(&scion, "fence").await;
    report(&scion, "reverse").await;
    verify_installation(&f, &hybrid).await;
    assert_eq!(oid(&bare, MAIN), next);
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_rejects_0083_snapshot_before_reverse_replay() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (_, bare, _) = seeded_repository(&f, work.path());
    let (hybrid, scion) = mode_configs(&f, work.path());
    report(&hybrid, "fence").await;
    let switched = report(&hybrid, "switch").await;
    let tip = scion_tip(&switched, f.repository, MAIN);
    f.open()
        .publish(
            &f.actor,
            f.repository,
            change(
                Some(MAIN),
                Some(&tip),
                std::slice::from_ref(&tip),
                "edit",
                b"same payload",
            ),
        )
        .await
        .unwrap();
    rewind_to_0083(&f).await;
    migrate_0083(&f, &scion).await;
    report(&scion, "fence").await;
    let stale = legacy_snapshot(&f);
    report(&scion, "reverse").await;
    let replayed = oid(&bare, MAIN);
    rewind_to_0083(&f).await;

    let stale_config = work.path().join("stale.toml");
    // The old Scion marker can still be present while reverse has replayed
    // refs and committed its receipts. Compare the database journal head.
    reject_0083_snapshot(&f, &scion, stale.path(), &stale_config, "journal head").await;
    fs::write(
        stale.path().join(".githearth-installation-mode"),
        "hybrid\n",
    )
    .unwrap();
    reject_0083_snapshot(&f, &hybrid, stale.path(), &stale_config, "journal head").await;
    let reverse_report = f.root.path().join(".githearth-cutover-reverse.json");
    let committed_reverse = fs::read(&reverse_report).unwrap();
    fs::remove_file(&reverse_report).unwrap();
    f.mark("scion_only");
    // The reverse replay is durable, but the legacy report and new mode
    // marker have not been published. The same root can finish the reversal.
    migrate_0083(&f, &scion).await;
    rewind_to_0083(&f).await;
    fs::write(reverse_report, committed_reverse).unwrap();
    // The next prefix has the report but still carries the source marker.
    migrate_0083(&f, &scion).await;
    rewind_to_0083(&f).await;
    f.mark("hybrid");
    migrate_0083(&f, &hybrid).await;
    assert_eq!(oid(&bare, MAIN), replayed);
}

fn write_0083_report(path: &Path, mut report: Value) {
    report.as_object_mut().unwrap().remove("replay_baseline");
    fs::write(path, serde_json::to_vec(&report).unwrap()).unwrap();
}

async fn interrupt_reverse(config: &Path, work: &Path, seam: &str) {
    let marker = work.join(seam);
    let mut reverse = operations::server_command(config)
        .args(["cutover", "reverse"])
        .env(format!("GITHEARTH_TEST_HOLD_{seam}"), &marker)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    operations::wait_for_marker(&marker, &mut reverse).await;
    reverse.kill().await.unwrap();
}

async fn assert_legacy_handoff_pending(f: &Fixture, path: &Path, action: &str) {
    let pending: String =
        sqlx::query_scalar("SELECT legacy_cutover_pending FROM installation_identity")
            .fetch_one(&f.db.pool)
            .await
            .unwrap();
    assert_eq!(pending, action);
    let config = Config::load_operations(Some(path)).unwrap();
    let error = githearth_server::installation::verify(&f.db.pool, &config)
        .await
        .unwrap_err();
    assert!(error.to_string().contains(&format!("`cutover {action}`")));
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_upgrades_0083_unapplied_reverse_journal() {
    use githearth_git::journal::Journal;

    for (step, mapping_lost) in [
        ("PREPARED", false),
        ("REF", false),
        ("COMMITTED", false),
        ("RECOVERED", false),
        ("RECOVERED_ABORT", false),
        ("RECEIPT", false),
        ("PREPARED", true),
        ("REF", true),
        ("COMMITTED", true),
    ] {
        let f = hybrid_fixture().await;
        let work = tempfile::tempdir().unwrap();
        let (_, bare, initial) = seeded_repository(&f, work.path());
        let (hybrid, scion) = mode_configs(&f, work.path());
        report(&hybrid, "fence").await;
        let switched = report(&hybrid, "switch").await;
        let tip = scion_tip(&switched, f.repository, MAIN);
        let first = f
            .open()
            .publish(
                &f.actor,
                f.repository,
                change(
                    Some(MAIN),
                    Some(&tip),
                    std::slice::from_ref(&tip),
                    "edit",
                    b"edited",
                ),
            )
            .await
            .unwrap();
        let first = first.revision;
        let edited = f
            .open()
            .publish(
                &f.actor,
                f.repository,
                change(
                    Some(MAIN),
                    Some(&first),
                    std::slice::from_ref(&first),
                    "later",
                    b"later",
                ),
            )
            .await
            .unwrap();
        let switch_path = f.root.path().join(".githearth-cutover-switch.json");
        write_0083_report(&switch_path, switched);
        report(&scion, "fence").await;
        let journal = bare.join("githearth/journal");
        let initial_len = journal.metadata().map_or(0, |entry| entry.len());

        if step == "RECEIPT" {
            // Fail the cursor write after committing the push and ref receipts.
            sqlx::query("ALTER TABLE repositories ADD CONSTRAINT stop_replay CHECK (journal_applied = 0) NOT VALID")
                .execute(&f.db.pool).await.unwrap();
            let output = operations::server_command(&scion)
                .args(["cutover", "reverse"])
                .output()
                .await
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success() && stderr.contains("stop_replay"),
                "{stderr}"
            );
            sqlx::query("ALTER TABLE repositories DROP CONSTRAINT stop_replay")
                .execute(&f.db.pool)
                .await
                .unwrap();
        } else {
            let first = match step {
                "RECOVERED" => "REF",
                "RECOVERED_ABORT" => "PREPARED",
                _ => step,
            };
            interrupt_reverse(&scion, work.path(), &format!("CUTOVER_REVERSE_{first}")).await;
            if step.starts_with("RECOVERED") {
                interrupt_reverse(&scion, work.path(), "CUTOVER_REVERSE_RECOVERED").await;
            }
        }

        let invalid = (step == "PREPARED").then(|| {
            let invalid = legacy_snapshot(&f);
            let path = invalid
                .path()
                .join(bare.strip_prefix(f.root.path()).unwrap());
            let prepared = Journal::inspect(&path, false)
                .unwrap()
                .records_after(0)
                .last()
                .unwrap()
                .clone();
            fs::OpenOptions::new()
                .write(true)
                .open(path.join("githearth/journal"))
                .unwrap()
                .set_len(initial_len)
                .unwrap();
            Journal::open(&path)
                .unwrap()
                .append_prepared(
                    prepared.operation,
                    Some(Uuid::new_v4()),
                    prepared.updates,
                    None,
                )
                .unwrap();
            invalid
        });
        if mapping_lost {
            // Model crash recovery to the WAL position immediately before
            // the async mapping transaction. The Scion publications survive.
            sqlx::query(
                "DELETE FROM cutover_revisions WHERE repository_id = $1
                 AND scion_revision IN (SELECT revision FROM scion_operations WHERE repository_id = $1)",
            )
            .bind(f.repository)
            .execute(&f.db.pool)
            .await
            .unwrap();
        }
        let lost_retention = (step == "PREPARED" && mapping_lost).then(|| {
            let snapshot = legacy_snapshot(&f);
            let path = snapshot
                .path()
                .join(bare.strip_prefix(f.root.path()).unwrap());
            let revision = first.to_string();
            let revision = revision.strip_prefix("scion:sha256:").unwrap();
            git(
                &cutover_path(&path),
                &[
                    "update-ref",
                    "-d",
                    &format!("{CUTOVER_REF_PREFIX}{revision}"),
                ],
            );
            snapshot
        });
        rewind_to_0083(&f).await;
        if let Some(snapshot) = lost_retention {
            reject_0083_snapshot(
                &f,
                &scion,
                snapshot.path(),
                &work.path().join("lost-retention.toml"),
                "no durable Git mapping",
            )
            .await;
        }
        if let Some(invalid) = invalid {
            reject_0083_snapshot(
                &f,
                &scion,
                invalid.path(),
                &work.path().join("invalid.toml"),
                "next recorded Scion publication",
            )
            .await;
        }
        let before = fs::read(&journal).unwrap();
        run_migrate_0083(&f, &scion).await;
        assert_legacy_handoff_pending(&f, &scion, "reverse").await;
        assert_eq!(fs::read(journal).unwrap(), before, "{step}");
        let reversed = report(&scion, "reverse").await;
        verify_installation(&f, &hybrid).await;
        assert_ne!(oid(&bare, MAIN), initial, "{step}");
        assert_eq!(
            item(&reversed, f.repository)["scion_refs"][MAIN],
            edited
                .revision
                .to_string()
                .strip_prefix("scion:sha256:")
                .unwrap()
        );
        let pushes: i64 =
            sqlx::query_scalar("SELECT count(*) FROM repository_pushes WHERE repository_id = $1")
                .bind(f.repository)
                .fetch_one(&f.db.pool)
                .await
                .unwrap();
        assert_eq!(pushes, 2, "{step}");
    }
}

fn substitute_reverse_commit(
    bare: &Path,
    scratch: &Path,
    revision: &str,
    trailer_matches: bool,
) -> (String, String) {
    use githearth_git::journal::{Journal, Kind};

    let side = cutover_path(bare);
    let retention = format!("{CUTOVER_REF_PREFIX}{revision}");
    let original = oid(&side, &retention);
    let commit = String::from_utf8(git(bare, &["cat-file", "commit", &original])).unwrap();
    let (headers, _) = commit.split_once("\n\n").unwrap();
    let trailer = if trailer_matches { revision } else { "wrong" };
    let object = scratch.join("different-commit");
    fs::write(
        &object,
        format!("{headers}\n\ndifferent commit message\n\nScion-Revision: {trailer}\n"),
    )
    .unwrap();
    let write = |repo: &Path| {
        String::from_utf8(git(
            repo,
            &[
                "hash-object",
                "-t",
                "commit",
                "-w",
                object.to_str().unwrap(),
            ],
        ))
        .unwrap()
        .trim_end()
        .to_owned()
    };
    let substituted = write(bare);
    assert_ne!(substituted, original);
    assert_eq!(write(&side), substituted);
    git(&side, &["update-ref", &retention, &substituted, &original]);
    if oid(bare, MAIN) == original {
        git(bare, &["update-ref", MAIN, &substituted, &original]);
    }

    let records = githearth_git::journal::read_complete_prefix(bare).unwrap();
    fs::remove_file(bare.join("githearth/journal")).unwrap();
    let mut journal = Journal::open(bare).unwrap();
    for record in records {
        let sequence = if record.kind == Kind::Prepared {
            let mut updates = record.updates;
            for update in &mut updates {
                if update.old == original {
                    update.old.clone_from(&substituted);
                }
                if update.new == original {
                    update.new.clone_from(&substituted);
                }
            }
            journal
                .append_prepared_as(
                    record.operation,
                    record.actor,
                    record.principal,
                    updates,
                    record.origin,
                )
                .unwrap()
        } else {
            journal
                .append_marker(record.operation, record.kind)
                .unwrap()
        };
        assert_eq!(sequence, record.sequence);
    }
    (original, substituted)
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_rejects_0083_substituted_reverse_commits() {
    for count in [2, 3] {
        let f = hybrid_fixture().await;
        let work = tempfile::tempdir().unwrap();
        let (_, bare, _) = seeded_repository(&f, work.path());
        let (hybrid, scion) = mode_configs(&f, work.path());
        report(&hybrid, "fence").await;
        let switched = report(&hybrid, "switch").await;
        let mut tip = scion_tip(&switched, f.repository, MAIN);
        let mut revisions = Vec::new();
        for index in 0..count {
            let name = format!("edit-{index}");
            tip = f
                .open()
                .publish(
                    &f.actor,
                    f.repository,
                    change(
                        Some(MAIN),
                        Some(&tip),
                        std::slice::from_ref(&tip),
                        &name,
                        name.as_bytes(),
                    ),
                )
                .await
                .unwrap()
                .revision;
            revisions.push(
                tip.to_string()
                    .strip_prefix("scion:sha256:")
                    .unwrap()
                    .to_owned(),
            );
        }
        write_0083_report(
            &f.root.path().join(".githearth-cutover-switch.json"),
            switched,
        );
        report(&scion, "fence").await;
        // Let all Git writes finish, then stop at the first PostgreSQL receipt.
        sqlx::query(
            "ALTER TABLE repository_pushes ADD CONSTRAINT stop_replay CHECK (false) NOT VALID",
        )
        .execute(&f.db.pool)
        .await
        .unwrap();
        let output = operations::server_command(&scion)
            .args(["cutover", "reverse"])
            .output()
            .await
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains("stop_replay"),
            "{stderr}"
        );
        sqlx::raw_sql(
            "ALTER TABLE repository_pushes DROP CONSTRAINT stop_replay;
             DELETE FROM cutover_revisions WHERE scion_revision IN (SELECT revision FROM scion_operations);",
        )
        .execute(&f.db.pool)
        .await
        .unwrap();

        let relative = bare.strip_prefix(f.root.path()).unwrap();
        let final_tip = oid(&bare, MAIN);
        let substitutions: &[(usize, bool)] = if count == 2 {
            &[(0, true)]
        } else {
            &[(0, true), (1, true), (2, true), (1, false)]
        };
        let snapshots: Vec<_> = substitutions
            .iter()
            .map(|&(index, trailer_matches)| {
                let snapshot = legacy_snapshot(&f);
                let path = snapshot.path().join(relative);
                let (_, substituted) = substitute_reverse_commit(
                    &path,
                    work.path(),
                    &revisions[index],
                    trailer_matches,
                );
                assert_eq!(
                    &oid(&path, MAIN),
                    if index == count - 1 {
                        &substituted
                    } else {
                        &final_tip
                    }
                );
                snapshot
            })
            .collect();
        let intact = (count == 2).then(|| legacy_snapshot(&f));
        rewind_to_0083(&f).await;
        for snapshot in &snapshots {
            reject_0083_snapshot(
                &f,
                &scion,
                snapshot.path(),
                &work.path().join("substituted.toml"),
                "differs from deterministic replay",
            )
            .await;
        }
        if let Some(intact) = intact {
            let substituted = oid(
                &cutover_path(&snapshots[0].path().join(relative)),
                &format!("{CUTOVER_REF_PREFIX}{}", revisions[0]),
            );
            sqlx::query("INSERT INTO cutover_revisions VALUES ($1, $2, $3)")
                .bind(f.repository)
                .bind(substituted)
                .bind(&revisions[0])
                .execute(&f.db.pool)
                .await
                .unwrap();
            reject_0083_snapshot(
                &f,
                &scion,
                snapshots[0].path(),
                &work.path().join("substituted.toml"),
                "recorded Git commit",
            )
            .await;
            sqlx::query("DELETE FROM cutover_revisions WHERE scion_revision = $1")
                .bind(&revisions[0])
                .execute(&f.db.pool)
                .await
                .unwrap();

            let records = githearth_git::journal::read_complete_prefix(&bare).unwrap();
            let prepare = &records[0];
            let first = &prepare.updates[0];
            sqlx::query(
                "INSERT INTO repository_pushes (repository_id, journal_sequence, operation_id, actor_id)
                 VALUES ($1, 1, $2, $3)",
            ).bind(f.repository).bind(prepare.operation).bind(prepare.actor)
                .execute(&f.db.pool).await.unwrap();
            sqlx::query("INSERT INTO ref_updates VALUES ($1, 1, $2, $3, $4)")
                .bind(f.repository)
                .bind(MAIN)
                .bind(&first.old)
                .bind(&final_tip)
                .execute(&f.db.pool)
                .await
                .unwrap();
            sqlx::query("UPDATE repositories SET journal_applied = 2 WHERE id = $1")
                .bind(f.repository)
                .execute(&f.db.pool)
                .await
                .unwrap();
            reject_0083_snapshot(
                &f,
                &scion,
                intact.path(),
                &work.path().join("invalid-receipt.toml"),
                "disagrees with PostgreSQL push receipts or ref updates",
            )
            .await;
            sqlx::raw_sql("DELETE FROM ref_updates; DELETE FROM repository_pushes;")
                .execute(&f.db.pool)
                .await
                .unwrap();
            reject_0083_snapshot(
                &f,
                &scion,
                intact.path(),
                &work.path().join("invalid-cursor.toml"),
                "cursor is ahead of PostgreSQL push receipts",
            )
            .await;
            sqlx::query("UPDATE repositories SET journal_applied = 0 WHERE id = $1")
                .bind(f.repository)
                .execute(&f.db.pool)
                .await
                .unwrap();
        }
        run_migrate_0083(&f, &scion).await;
        assert_legacy_handoff_pending(&f, &scion, "reverse").await;

        // Also check the bound source. The command must validate the journal
        // again before the ordinary Git replay can record a receipt.
        let journal = bare.join("githearth/journal");
        let original_journal = fs::read(&journal).unwrap();
        let (original, _) = substitute_reverse_commit(&bare, work.path(), &revisions[0], true);
        let output = operations::server_command(&scion)
            .args(["cutover", "reverse"])
            .output()
            .await
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains("journal authentication failed"), "{stderr}");
        assert!(stderr.contains("fenced-backup recovery"), "{stderr}");
        assert_legacy_handoff_pending(&f, &scion, "reverse").await;
        let state: (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT journal_applied FROM repositories WHERE id = $1),
                    (SELECT count(*) FROM repository_pushes WHERE repository_id = $1),
                    (SELECT count(*) FROM cutover_revisions WHERE repository_id = $1 AND scion_revision = ANY($2))",
        )
        .bind(f.repository)
        .bind(&revisions)
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
        assert_eq!(state, (0, 0, 0));
        fs::write(journal, original_journal).unwrap();
        git(
            &cutover_path(&bare),
            &[
                "update-ref",
                &format!("{CUTOVER_REF_PREFIX}{}", revisions[0]),
                &original,
            ],
        );
        report(&scion, "reverse").await;
        verify_installation(&f, &hybrid).await;
        assert_eq!(oid(&bare, MAIN), final_tip);
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_upgrades_0083_reverse_report_ahead_of_wal() {
    for (marker, loss) in [
        ("scion_only", "receipts"),
        ("hybrid", "cursor"),
        ("hybrid", "mappings"),
        ("hybrid", "detached"),
    ] {
        let f = hybrid_fixture().await;
        let work = tempfile::tempdir().unwrap();
        let (_, bare, initial) = seeded_repository(&f, work.path());
        let (hybrid, scion) = mode_configs(&f, work.path());
        report(&hybrid, "fence").await;
        let switched = report(&hybrid, "switch").await;
        let tip = scion_tip(&switched, f.repository, MAIN);
        let detached = loss == "detached";
        let edited = f
            .open()
            .publish(
                &f.actor,
                f.repository,
                change(
                    (!detached).then_some(MAIN),
                    (!detached).then_some(&tip),
                    std::slice::from_ref(&tip),
                    "edit",
                    b"edited",
                ),
            )
            .await
            .unwrap();
        let revision = edited.revision.to_string();
        let revision = revision.strip_prefix("scion:sha256:").unwrap();
        write_0083_report(
            &f.root.path().join(".githearth-cutover-switch.json"),
            switched,
        );
        report(&scion, "fence").await;
        let reversed = report(&scion, "reverse").await;
        let replayed = item(&reversed, f.repository)["replayed_revisions"][revision]
            .as_str()
            .unwrap()
            .to_owned();
        write_0083_report(
            &f.root.path().join(".githearth-cutover-reverse.json"),
            reversed,
        );

        // Restore exactly the DB prefix present at a crash with async commits.
        // The side store, journal, refs, report and marker are already durable.
        if matches!(loss, "receipts" | "mappings") {
            sqlx::raw_sql(
                "DELETE FROM outbox_events WHERE kind = 'repository.pushed';
                 ALTER TABLE audit_events DISABLE TRIGGER audit_events_reject_delete;
                 WITH lost AS (
                     DELETE FROM audit_events WHERE kind = 'repository.pushed'
                     RETURNING organization_id, seq, prev_hash
                 )
                 UPDATE audit_chain
                 SET last_seq = lost.seq - 1, last_hash = lost.prev_hash
                 FROM lost WHERE chain = lost.organization_id;
                 ALTER TABLE audit_events ENABLE TRIGGER audit_events_reject_delete;
                 DELETE FROM ref_updates;
                 DELETE FROM repository_pushes;",
            )
            .execute(&f.db.pool)
            .await
            .unwrap();
        }
        if !detached {
            sqlx::query("UPDATE repositories SET journal_applied = 0")
                .execute(&f.db.pool)
                .await
                .unwrap();
        }
        if matches!(loss, "mappings" | "detached") {
            sqlx::query(
                "DELETE FROM cutover_revisions WHERE repository_id = $1 AND scion_revision = $2",
            )
            .bind(f.repository)
            .bind(revision)
            .execute(&f.db.pool)
            .await
            .unwrap();
        }
        let invalid_report = detached.then(|| {
            let snapshot = legacy_snapshot(&f);
            let path = snapshot.path().join(".githearth-cutover-reverse.json");
            let mut report: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            report["repositories"][0]["replayed_revisions"][revision] = json!(initial);
            write_0083_report(&path, report);
            snapshot
        });
        rewind_to_0083(&f).await;
        f.mark(marker);
        if let Some(snapshot) = invalid_report {
            reject_0083_snapshot(
                &f,
                &scion,
                snapshot.path(),
                &work.path().join("invalid-report.toml"),
                "reverse report replayed revisions differ",
            )
            .await;
        }
        run_migrate_0083(&f, &scion).await;
        assert_legacy_handoff_pending(&f, &scion, "reverse").await;
        let journal = bare.join("githearth/journal");
        let before = fs::read(&journal).ok();
        let resumed = report(&scion, "reverse").await;
        verify_installation(&f, &hybrid).await;
        assert_eq!(
            item(&resumed, f.repository)["replayed_revisions"][revision],
            replayed,
            "{loss}"
        );
        assert_eq!(oid(&bare, MAIN), if detached { initial } else { replayed });
        assert_eq!(fs::read(journal).ok(), before, "{loss}");
        let (pushes, updates, events): (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM repository_pushes),
                    (SELECT count(*) FROM ref_updates),
                    (SELECT count(*) FROM audit_events WHERE kind = 'repository.pushed')",
        )
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
        let expected = i64::from(!detached);
        assert_eq!(
            (pushes, updates, events),
            (expected, expected, expected),
            "{loss}"
        );
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_upgrades_0083_interrupted_second_switch() {
    for (report_replaced, baseline_advanced) in [(false, true), (true, true), (false, false)] {
        let f = hybrid_fixture().await;
        let work = tempfile::tempdir().unwrap();
        let (_, bare, _) = seeded_repository(&f, work.path());
        let (hybrid, scion) = mode_configs(&f, work.path());
        let switch_path = f.root.path().join(".githearth-cutover-switch.json");
        let reverse_path = f.root.path().join(".githearth-cutover-reverse.json");
        report(&hybrid, "fence").await;
        let first = report(&hybrid, "switch").await;
        if baseline_advanced {
            let tip = scion_tip(&first, f.repository, MAIN);
            f.open()
                .publish(
                    &f.actor,
                    f.repository,
                    change(
                        Some(MAIN),
                        Some(&tip),
                        std::slice::from_ref(&tip),
                        "edit",
                        b"edited",
                    ),
                )
                .await
                .unwrap();
        }
        report(&scion, "fence").await;
        let stale = legacy_snapshot(&f);
        write_0083_report(
            &stale.path().join(".githearth-cutover-switch.json"),
            first.clone(),
        );
        fs::write(
            stale.path().join(".githearth-installation-mode"),
            "hybrid\n",
        )
        .unwrap();
        let reversed = report(&scion, "reverse").await;
        write_0083_report(&reverse_path, reversed);
        let first_reverse = fs::read(&reverse_path).unwrap();
        let replayed = oid(&bare, MAIN);
        journal_ref_change(
            &f,
            &hybrid,
            &bare,
            "refs/heads/hybrid-only",
            &"0".repeat(replayed.len()),
            &replayed,
        )
        .await;
        report(&hybrid, "fence").await;
        let second = report(&hybrid, "switch").await;
        assert_eq!(
            first["replay_baseline"] != second["replay_baseline"],
            baseline_advanced
        );
        write_0083_report(
            &switch_path,
            if report_replaced {
                second.clone()
            } else {
                first
            },
        );
        f.mark("hybrid");
        rewind_to_0083(&f).await;
        reject_0083_snapshot(
            &f,
            &hybrid,
            stale.path(),
            &work.path().join("stale.toml"),
            "journal head",
        )
        .await;
        run_migrate_0083(&f, &hybrid).await;
        if report_replaced || !baseline_advanced {
            verify_installation(&f, &hybrid).await;
        } else {
            assert_legacy_handoff_pending(&f, &hybrid, "switch").await;
        }
        let resumed = report(&hybrid, "switch").await;
        assert_eq!(resumed["replay_baseline"], second["replay_baseline"]);
        assert_eq!(item(&resumed, f.repository)["git_refs"][MAIN], replayed);
        verify_installation(&f, &scion).await;

        // An old reverse report can also survive while a later reversal is
        // in progress. The newer switch is the checkpoint for that replay.
        let tip = scion_tip(&resumed, f.repository, MAIN);
        f.open()
            .publish(
                &f.actor,
                f.repository,
                change(
                    Some(MAIN),
                    Some(&tip),
                    std::slice::from_ref(&tip),
                    "next",
                    b"next",
                ),
            )
            .await
            .unwrap();
        report(&scion, "fence").await;
        interrupt_reverse(&scion, work.path(), "CUTOVER_REVERSE_REF").await;
        write_0083_report(&switch_path, resumed);
        rewind_to_0083(&f).await;
        run_migrate_0083(&f, &scion).await;
        assert_legacy_handoff_pending(&f, &scion, "reverse").await;
        let second_reverse = report(&scion, "reverse").await;
        verify_installation(&f, &hybrid).await;
        assert_ne!(oid(&bare, MAIN), replayed);

        // The whole replay may be applied before the newer reverse report
        // replaces the first. The source can still finish publishing Hybrid.
        rewind_to_0083(&f).await;
        fs::write(&reverse_path, first_reverse).unwrap();
        f.mark("scion_only");
        migrate_0083(&f, &scion).await;
        report(&scion, "reverse").await;
        rewind_to_0083(&f).await;
        write_0083_report(&reverse_path, second_reverse);
        migrate_0083(&f, &hybrid).await;
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_upgrades_a_pending_0084_reversal() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    seeded_repository(&f, work.path());
    let (hybrid, scion) = mode_configs(&f, work.path());
    report(&hybrid, "fence").await;
    report(&hybrid, "switch").await;
    report(&scion, "fence").await;
    interrupt_reverse(&scion, work.path(), "CUTOVER_PROFILE_COMMITTED").await;
    sqlx::raw_sql(
        "ALTER TABLE installation_identity DROP COLUMN legacy_cutover_pending;
         DELETE FROM _sqlx_migrations WHERE version = 85",
    )
    .execute(&f.db.pool)
    .await
    .unwrap();
    run_migrate_0083(&f, &scion).await;
    let mode = f.root.path().join(".githearth-installation-mode");
    assert_eq!(fs::read_to_string(&mode).unwrap(), "scion_only\n");
    report(&scion, "reverse").await;
    verify_installation(&f, &hybrid).await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_binding_transactions_override_async_commit() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (hybrid, scion) = mode_configs(&f, work.path());
    seeded_repository(&f, work.path());
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
    sqlx::query(&format!(
        "ALTER DATABASE \"{database}\" SET synchronous_commit = off"
    ))
    .execute(&f.db.pool)
    .await
    .unwrap();
    let connection = PgPool::connect(&f.db.url).await.unwrap();
    let setting: String = sqlx::query_scalar("SHOW synchronous_commit")
        .fetch_one(&connection)
        .await
        .unwrap();
    assert_eq!(setting, "off");
    connection.close().await;

    // Recreate an unbound pre-0084 database, keeping a trigger on the identity
    // table so each reservation and handoff must override the session default.
    sqlx::raw_sql(
        "DELETE FROM installation_identity;
         ALTER TABLE installation_identity DROP COLUMN legacy_cutover_pending, DROP COLUMN cutover_source;
         DELETE FROM _sqlx_migrations WHERE version >= 84;
         CREATE FUNCTION assert_durable_binding() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF current_setting('synchronous_commit') <> 'on' THEN
                 RAISE EXCEPTION 'installation identity write must commit synchronously';
             END IF;
             RETURN NEW;
         END;
         $$;
         CREATE TRIGGER durable_binding BEFORE INSERT OR UPDATE ON installation_identity
             FOR EACH ROW EXECUTE FUNCTION assert_durable_binding();",
    )
    .execute(&f.db.pool)
    .await
    .unwrap();
    fs::remove_file(f.root.path().join(".githearth-storage-id")).unwrap();
    fs::remove_file(f.root.path().join(".githearth-installation-mode")).unwrap();
    migrate_0083(&f, &hybrid).await;
    report(&hybrid, "fence").await;
    report(&hybrid, "switch").await;
    verify_installation(&f, &scion).await;

    // Exercise the migration path that publishes a UUID and records an
    // already committed legacy switch as a pending profile in 0084.
    sqlx::query("DELETE FROM installation_identity")
        .execute(&f.db.pool)
        .await
        .unwrap();
    for marker in [
        ".githearth-storage-id",
        ".githearth-installation-mode",
        ".githearth-cutover-switch.json",
    ] {
        fs::remove_file(f.root.path().join(marker)).unwrap();
    }
    run_migrate_0083(&f, &hybrid).await;
    assert_pending_legacy_switch(&f).await;
    report(&scion, "reverse").await;
    verify_installation(&f, &hybrid).await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_resumes_0083_unmarked_switch_in_either_direction() {
    for (action, interrupt) in [("switch", false), ("reverse", false), ("reverse", true)] {
        let f = hybrid_fixture().await;
        let work = tempfile::tempdir().unwrap();
        let (_, bare, baseline) = seeded_repository(&f, work.path());
        let (hybrid, scion) = mode_configs(&f, work.path());
        report(&hybrid, "fence").await;
        report(&hybrid, "switch").await;
        rewind_to_0083(&f).await;
        let mode = f.root.path().join(".githearth-installation-mode");
        fs::remove_file(&mode).unwrap();
        fs::remove_file(f.root.path().join(".githearth-cutover-switch.json")).unwrap();

        run_migrate_0083(&f, &hybrid).await;
        assert_pending_legacy_switch(&f).await;
        assert!(!mode.exists());
        let storage_id = f.root.path().join(".githearth-storage-id");
        let original_id = fs::read(&storage_id).unwrap();

        // The binding blocks both modes even if the old fence is removed.
        let fence = f.root.path().join(".githearth-cutover-fence");
        fs::remove_file(&fence).unwrap();
        for (config, args) in [
            (&hybrid, vec!["serve"]),
            (&scion, vec!["serve-scion-preview"]),
            (&hybrid, vec!["reset-admin", "--username", "owner"]),
        ] {
            let output = operations::server_command(config)
                .args(args)
                .output()
                .await
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{stderr}");
            assert!(
                stderr.contains("resume cutover with `cutover switch`"),
                "{stderr}"
            );
            assert!(stderr.contains("or `cutover reverse`"), "{stderr}");
        }
        fs::write(&fence, "hybrid\n").unwrap();

        let (source, destination, profile) = if action == "switch" {
            (&hybrid, &scion, "scion_only")
        } else {
            (&scion, &hybrid, "hybrid")
        };
        if interrupt {
            // A crash after committing the reversal still leaves the mode
            // marker absent. The next reverse must use its durable report.
            let committed = work.path().join("reverse-profile-committed");
            let mut reverse = operations::server_command(&scion)
                .args(["cutover", "reverse"])
                .env("GITHEARTH_TEST_HOLD_CUTOVER_PROFILE_COMMITTED", &committed)
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            operations::wait_for_marker(&committed, &mut reverse).await;
            reverse.kill().await.unwrap();
            assert!(!mode.exists());
        }
        assert_eq!(report(source, action).await["authority"], profile);
        migrate_0083(&f, destination).await;
        let config = Config::load_operations(Some(destination)).unwrap();
        assert!(!githearth_server::cutover::fenced(&config).unwrap());
        assert_eq!(fs::read_to_string(&mode).unwrap().trim_end(), profile);
        assert_eq!(fs::read(storage_id).unwrap(), original_id);
        assert_eq!(oid(&bare, MAIN), baseline);
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_pending_handoff_blocks_startup_offline_writes_and_backup() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    seeded_repository(&f, work.path());
    let (hybrid, scion) = mode_configs(&f, work.path());
    let storage_id = f.root.path().join(".githearth-storage-id");
    let initial_id = fs::read(&storage_id).unwrap();

    report(&hybrid, "fence").await;
    let fence = f.root.path().join(".githearth-cutover-fence");
    let committed = work.path().join("profile-committed");
    let mut switch = operations::server_command(&hybrid)
        .args(["cutover", "switch"])
        .env("GITHEARTH_TEST_HOLD_CUTOVER_PROFILE_COMMITTED", &committed)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    operations::wait_for_marker(&committed, &mut switch).await;
    switch.kill().await.unwrap();

    // Exercise the former runbook's removal path as well as both startup paths.
    fs::remove_file(&fence).unwrap();
    for (config, args) in [
        (&hybrid, vec!["serve"]),
        (&scion, vec!["serve-scion-preview"]),
        (
            &hybrid,
            vec![
                "repository",
                "restore",
                "--organization",
                "preview",
                "--name",
                "example",
                "--actor",
                "owner",
            ],
        ),
        (&hybrid, vec!["reset-admin", "--username", "owner"]),
        (&hybrid, vec!["migrate"]),
    ] {
        let output = operations::server_command(config)
            .args(args)
            .output()
            .await
            .unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("resume cutover with `cutover switch`"),
            "{error}"
        );
    }
    let archive = work.path().join("pending.backup");
    for path in [&hybrid, &scion] {
        let config = Config::load_operations(Some(path)).unwrap();
        let error = backup::run_backup(&config, None, b"pending handoff test key", &archive)
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("resume cutover with `cutover switch`"),
            "{error:#}"
        );
        assert!(!archive.exists());
    }
    fs::write(&fence, "hybrid\n").unwrap();

    // Retry can also finish a marker that was already durably published.
    let published = work.path().join("mode-published");
    let mut resumed = operations::server_command(&hybrid)
        .args(["cutover", "switch"])
        .env("GITHEARTH_TEST_HOLD_CUTOVER_MODE_PUBLISHED", &published)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    operations::wait_for_marker(&published, &mut resumed).await;
    resumed.kill().await.unwrap();
    let output = operations::server_command(&scion)
        .arg("serve-scion-preview")
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("resume cutover"));
    report(&hybrid, "switch").await;
    let scion_config = Config::load_operations(Some(&scion)).unwrap();
    githearth_server::installation::verify(&f.db.pool, &scion_config)
        .await
        .unwrap();
    assert_eq!(fs::read(storage_id).unwrap(), initial_id);
}

fn scion_tip(report: &Value, repository: Uuid, branch: &str) -> RevisionId {
    let raw = item(report, repository)["scion_refs"][branch]
        .as_str()
        .unwrap();
    format!("scion:sha256:{raw}").parse().unwrap()
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_backup_rejects_missing_hybrid_side_store_after_catch_up() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (storage, bare, baseline) = seeded_repository(&f, work.path());
    let (hybrid_path, _) = mode_configs(&f, work.path());
    report(&hybrid_path, "catch-up").await;

    let replacement = String::from_utf8(git(
        work.path(),
        &["commit-tree", "HEAD^{tree}", "-m", "replacement root"],
    ))
    .unwrap();
    git(
        work.path(),
        &["update-ref", "refs/heads/main", replacement.trim()],
    );
    git(
        &bare,
        &[
            "fetch",
            work.path().to_str().unwrap(),
            "+HEAD:refs/heads/main",
        ],
    );
    git(&bare, &["reflog", "expire", "--expire=now", "--all"]);
    git(&bare, &["gc", "--prune=now"]);
    assert!(
        !storage
            .repository_has_object(f.repository, &baseline)
            .unwrap()
    );
    report(&hybrid_path, "fence").await;

    let mut hybrid = config(&f, InstallationMode::Hybrid, free_port());
    hybrid.backup_snapshot_mode = "fence".into();
    let archive = work.path().canonicalize().unwrap().join("hybrid.backup");
    fs::remove_dir_all(cutover_path(&bare)).unwrap();
    let error = backup::run_backup(&hybrid, None, b"hybrid recovery test key", &archive)
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("missing its cutover store"),
        "{error:#}"
    );
    assert!(!archive.exists());
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_backup_rejects_missing_retained_tags_in_trash() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (storage, bare, baseline) = seeded_repository(&f, work.path());
    let key = work.path().join("signing-key");
    assert!(
        std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap()
            .success()
    );
    git(work.path(), &["config", "gpg.format", "ssh"]);
    git(
        work.path(),
        &["config", "user.signingkey", key.to_str().unwrap()],
    );
    git(
        work.path(),
        &["tag", "-a", "-m", "annotated tag", "unsigned", &baseline],
    );
    git(
        work.path(),
        &["tag", "-s", "-m", "signed tag", "signed", &baseline],
    );
    git(&bare, &["fetch", "--tags", work.path().to_str().unwrap()]);
    let unsigned = oid(&bare, "refs/tags/unsigned");
    let signed = oid(&bare, "refs/tags/signed");
    let mut deletion = f.db.pool.begin().await.unwrap();
    assert!(
        repositories::set_status(
            &mut deletion,
            f.repository,
            RepositoryStatus::Active,
            RepositoryStatus::Deleting,
        )
        .await
        .unwrap()
    );
    let trash = storage.trash(f.repository).unwrap();
    assert!(
        repositories::finish_delete(&mut deletion, f.repository, f.actor.account_id().unwrap())
            .await
            .unwrap()
    );
    deletion.commit().await.unwrap();
    let side = cutover_path(&trash);
    let (hybrid_path, _) = mode_configs(&f, work.path());
    report(&hybrid_path, "fence").await;
    report(&hybrid_path, "switch").await;

    let mut scion = config(&f, InstallationMode::ScionOnly, free_port());
    scion.backup_snapshot_mode = "fence".into();
    let archive = work.path().canonicalize().unwrap().join("tags.backup");
    let key = b"tag recovery test key";
    backup::run_backup(&scion, None, key, &archive)
        .await
        .unwrap();
    fs::remove_file(&archive).unwrap();

    let signed_ref = format!("refs/githearth/signed-tags/{signed}");
    let unsigned_ref = format!("refs/githearth/cutover-objects/{unsigned}");
    git(&side, &["update-ref", "-d", &signed_ref]);
    let error = backup::run_backup(&scion, None, key, &archive)
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(format!("{error:#}").contains(&signed_ref), "{error:#}");
    assert!(!archive.exists());
    git(&side, &["update-ref", &signed_ref, &signed]);

    for (tag, reference, expected) in [
        (&unsigned, &unsigned_ref, unsigned_ref.as_str()),
        (&signed, &signed_ref, "retained signed Git object"),
    ] {
        git(&side, &["update-ref", "-d", reference]);
        git(&side, &["gc", "--prune=now"]);
        assert!(
            !std::process::Command::new("git")
                .current_dir(&side)
                .args(["cat-file", "-e", tag])
                .status()
                .unwrap()
                .success()
        );
        let error = backup::run_backup(&scion, None, key, &archive)
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        assert!(!archive.exists());
        git(
            &side,
            &[
                "fetch",
                "--no-tags",
                trash.to_str().unwrap(),
                &format!("{tag}:{reference}"),
            ],
        );
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_backup_rejects_missing_recovery_store_and_mapped_commit() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (_, bare, baseline) = seeded_repository(&f, work.path());
    let (hybrid_path, _) = mode_configs(&f, work.path());
    report(&hybrid_path, "fence").await;
    report(&hybrid_path, "switch").await;

    let mut scion = config(&f, InstallationMode::ScionOnly, free_port());
    scion.backup_snapshot_mode = "fence".into();
    let archive = work.path().canonicalize().unwrap().join("recovery.backup");
    let side = cutover_path(&bare);
    fs::remove_dir_all(&side).unwrap();
    let key = b"cutover backup recovery test key";
    let error = backup::run_backup(&scion, None, key, &archive)
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("missing its cutover store"),
        "{error:#}"
    );
    assert!(!archive.exists());

    fs::create_dir(&side).unwrap();
    git(&side, &["init", "--bare"]);
    let error = backup::run_backup(&scion, None, key, &archive)
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(
        format!("{error:#}").contains(&format!("mapped Git commit {baseline} is missing")),
        "{error:#}"
    );
    assert!(!archive.exists());
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_validates_scion_edits_and_checks_all_objects_before_replaying_branches() {
    use base64::{Engine, engine::general_purpose::STANDARD};

    const VALID: &str = "[submodule \"lib\"]\npath = lib\nurl = ../lib\n";
    const INVALID: &str = "[submodule \"lib\"]\npath = lib\nurl = ../lib\nupdate = !false\n";

    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (storage, bare, _) = seeded_repository(&f, work.path());
    let other = create_repo(
        &f.db.pool,
        f.organization,
        f.actor.account_id().unwrap(),
        "other",
    )
    .await;
    let other_bare = storage
        .create(other, Uuid::new_v4(), ObjectFormat::Sha1)
        .unwrap();
    storage.fetch_refs(other, f.repository).unwrap();
    let (hybrid_path, scion_path) = mode_configs(&f, work.path());
    report(&hybrid_path, "fence").await;
    let switched = report(&hybrid_path, "switch").await;

    let http = Http::start(&scion_path, &f).await;
    let session = f.session().await;
    let edits = format!("{SOURCE}/edits");
    let base = scion_tip(&switched, f.repository, MAIN).to_string();
    let add = |path: &str, bytes: &str| json!({"op": "add", "path": path, "content": STANDARD.encode(bytes), "executable": false});
    let mut request = edit(&base, "valid submodule configuration");
    request["edits"] = json!([add(".gitmodules", VALID), add("config.txt", INVALID)]);
    let (status, receipt, _, _) = http
        .request(
            "POST",
            &edits,
            &session,
            Some(request),
            Some(Uuid::new_v4()),
        )
        .await;
    assert_eq!(status, 201, "{receipt}");

    let base = receipt["revision"].as_str().unwrap();
    let before = f.counts().await;
    for rejected in [
        json!({"op": "modify", "path": ".gitmodules", "content": STANDARD.encode(INVALID)}),
        json!({"op": "rename", "from": "config.txt", "to": "vendor/.GITMODULES "}),
        add(
            "vendor/.gitmodules",
            "[submodule \"lib\"]\npath = lib\nurl = -bad\n",
        ),
        add(
            "vendor/.gitmodules",
            "[submodule \"lib\"]\npath = -bad\nurl = ../lib\n",
        ),
        add("vendor/.gitmodules/file", ""),
        add("git~1/file", ""),
    ] {
        let mut request = edit(base, "invalid Git object");
        request["edits"] = json!([rejected]);
        let (status, body, _, _) = http
            .request(
                "POST",
                &edits,
                &session,
                Some(request),
                Some(Uuid::new_v4()),
            )
            .await;
        assert_eq!(status, 422, "{body}");
        assert_eq!(body["error"], "edit cannot be replayed to Hybrid");
    }
    assert_eq!(f.counts().await, before);
    drop(http);

    let store = f.open();
    let other_base = scion_tip(&switched, other, MAIN);
    let other_tip = store
        .publish(
            &f.actor,
            other,
            change(
                Some(MAIN),
                Some(&other_base),
                std::slice::from_ref(&other_base),
                "valid",
                b"valid",
            ),
        )
        .await
        .unwrap()
        .revision;
    // Model a prior release that admitted the bad revision and a later correction.
    // Put the bad history in the last repository visited during reversal.
    let replay_baseline: i64 =
        sqlx::query_scalar("DELETE FROM cutover_site RETURNING replay_baseline")
            .fetch_one(&f.db.pool)
            .await
            .unwrap();
    let repository = f.repository.max(other);
    let mut tip = if repository == other {
        other_tip
    } else {
        base.parse().unwrap()
    };
    for contents in [INVALID, VALID] {
        tip = store
            .publish(
                &f.actor,
                repository,
                change(
                    Some(MAIN),
                    Some(&tip),
                    std::slice::from_ref(&tip),
                    ".gitmodules",
                    contents.as_bytes(),
                ),
            )
            .await
            .unwrap()
            .revision;
    }
    sqlx::query("INSERT INTO cutover_site (replay_baseline) VALUES ($1)")
        .bind(replay_baseline)
        .execute(&f.db.pool)
        .await
        .unwrap();

    let refs_before = git(&bare, &["for-each-ref"]);
    let other_refs_before = git(&other_bare, &["for-each-ref"]);
    report(&scion_path, "fence").await;
    let reversed = operations::server_command(&scion_path)
        .args(["cutover", "reverse"])
        .output()
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&reversed.stderr);
    assert!(!reversed.status.success());
    assert!(stderr.contains("gitmodulesUpdate"), "{stderr}");
    assert_eq!(git(&bare, &["for-each-ref"]), refs_before);
    assert_eq!(git(&other_bare, &["for-each-ref"]), other_refs_before);
    assert_eq!(
        fs::read_to_string(f.root.path().join(".githearth-installation-mode")).unwrap(),
        "scion_only\n"
    );
}

const REPOSITORY_API: &str = "/api/v1/organizations/preview/repositories/first";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_finishes_an_admitted_hybrid_delete_after_a_crash() {
    use tokio::io::AsyncWriteExt;

    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (storage, bare, baseline) = seeded_repository(&f, work.path());
    let hybrid = config(&f, InstallationMode::Hybrid, free_port());
    let hybrid_path = work.path().join("hybrid.toml");
    fs::write(&hybrid_path, toml::to_string(&hybrid).unwrap()).unwrap();
    let held = work.path().join("delete-committed");
    let mut source = start(
        &hybrid_path,
        "serve",
        hybrid.bind,
        Some(("HYBRID_DELETE_AFTER_STATUS", &held)),
    )
    .await;
    let session = f.session().await;
    let mut request = tokio::net::TcpStream::connect(hybrid.bind).await.unwrap();
    request
        .write_all(
            format!(
                "DELETE {REPOSITORY_API} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {session}\r\nIdempotency-Key: {}\r\nContent-Length: 0\r\n\r\n",
                hybrid.bind,
                Uuid::new_v4(),
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    operations::wait_for_marker(&held, &mut source).await;
    let status: String = sqlx::query_scalar("SELECT status FROM repositories WHERE id = $1")
        .bind(f.repository)
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
    assert_eq!(status, "deleting");
    assert!(bare.is_dir());

    let fence = f.root.path().join(".githearth-cutover-fence");
    let mut fencing = operations::server_command(&hybrid_path)
        .args(["cutover", "fence"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    operations::wait_for_marker(&fence, &mut fencing).await;
    stop(source).await;
    drop(request);
    fencing.kill().await.unwrap();

    let switched = report(&hybrid_path, "switch").await;
    assert_eq!(fs::read_to_string(fence).unwrap(), "hybrid\n");
    assert_eq!(item(&switched, f.repository)["git_refs"][MAIN], baseline);
    assert!(!bare.exists());
    assert!(storage.find_trash(f.repository).unwrap().is_some());
    let status: String = sqlx::query_scalar("SELECT status FROM repositories WHERE id = $1")
        .bind(f.repository)
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
    assert_eq!(status, "deleted");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_reverses_again_after_previously_replayed_repository_trash_expires() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (storage, _, _) = seeded_repository(&f, work.path());
    let (hybrid_path, scion_path) = mode_configs(&f, work.path());
    report(&hybrid_path, "fence").await;
    let switched = report(&hybrid_path, "switch").await;
    let tip = scion_tip(&switched, f.repository, MAIN);
    let publication = change(
        Some(MAIN),
        Some(&tip),
        std::slice::from_ref(&tip),
        "edited",
        b"edit",
    );
    let operation = publication.operation_id;
    f.open()
        .publish(&f.actor, f.repository, publication)
        .await
        .unwrap();
    report(&scion_path, "fence").await;
    let first_reverse = report(&scion_path, "reverse").await;
    assert!(
        item(&first_reverse, f.repository)["replayed_operations"][operation.to_string()]
            .is_string()
    );

    let hybrid = Config::load(Some(&hybrid_path)).unwrap();
    let source = start(&hybrid_path, "serve", hybrid.bind, None).await;
    let (status, body, _, _) = Http::request_at(
        hybrid.bind,
        "DELETE",
        REPOSITORY_API,
        &f.session().await,
        None,
        Some(Uuid::new_v4()),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    report(&hybrid_path, "fence").await;
    stop(source).await;
    let trash = storage.find_trash(f.repository).unwrap().unwrap();
    storage.retain_trash_journal(&trash).unwrap();
    storage.remove_trash_entry(&trash).unwrap();

    let switched_again = report(&hybrid_path, "switch").await;
    assert_eq!(item(&switched_again, f.repository)["trash_expired"], true);
    report(&scion_path, "fence").await;
    let reversed_again = report(&scion_path, "reverse").await;
    assert_eq!(reversed_again["authority"], "hybrid");
    let repository = item(&reversed_again, f.repository);
    assert_eq!(repository["trash_expired"], true);
    assert_eq!(repository["metadata_only"], true);
    assert_eq!(repository["replayed_operations"], json!({}));
    let receipt_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM scion_operations WHERE repository_id = $1 AND operation_id = $2)",
    )
    .bind(f.repository)
    .bind(operation)
    .fetch_one(&f.db.pool)
    .await
    .unwrap();
    assert!(receipt_exists);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn cutover_skips_organization_erasure_journals_after_a_previous_reversal() {
    let f = hybrid_fixture().await;
    let work = tempfile::tempdir().unwrap();
    let (storage, bare, baseline) = seeded_repository(&f, work.path());
    let (hybrid_path, scion_path) = mode_configs(&f, work.path());
    journal_ref_change(
        &f,
        &hybrid_path,
        &bare,
        "refs/heads/erasure-check",
        &"0".repeat(baseline.len()),
        &baseline,
    )
    .await;
    report(&hybrid_path, "fence").await;
    let switched = report(&hybrid_path, "switch").await;
    let tip = scion_tip(&switched, f.repository, MAIN);
    f.open()
        .publish(
            &f.actor,
            f.repository,
            change(
                Some(MAIN),
                Some(&tip),
                std::slice::from_ref(&tip),
                "erased-file",
                b"erased Scion payload",
            ),
        )
        .await
        .unwrap();
    report(&scion_path, "fence").await;
    report(&scion_path, "reverse").await;

    sqlx::query("UPDATE accounts SET is_admin = true WHERE id = $1")
        .bind(f.actor.account_id().unwrap())
        .execute(&f.db.pool)
        .await
        .unwrap();
    let hybrid = Config::load(Some(&hybrid_path)).unwrap();
    let source = start(&hybrid_path, "serve", hybrid.bind, None).await;
    let (status, body, _, _) = Http::request_at(
        hybrid.bind,
        "DELETE",
        &format!("/api/v1/organizations/{}", f.organization),
        &f.session().await,
        None,
        None,
    )
    .await;
    assert_eq!(status, 204, "{body}");
    report(&hybrid_path, "fence").await;
    stop(source).await;
    assert!(!bare.exists());
    assert!(!f.dir().exists());
    let projected: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM scion_changesets WHERE repository_id = $1)",
    )
    .bind(f.repository)
    .fetch_one(&f.db.pool)
    .await
    .unwrap();
    assert!(!projected);
    assert!(storage.retained_journal(f.repository).unwrap().is_none());
    let (erased, sequence, applied): (bool, i64, i64) = sqlx::query_as(
        "SELECT h.erased, h.sequence, r.journal_applied FROM repository_journal_heads h
         JOIN repositories r ON r.id = h.repository_id WHERE r.id = $1",
    )
    .bind(f.repository)
    .fetch_one(&f.db.pool)
    .await
    .unwrap();
    assert!(erased);
    assert_eq!(sequence, 0);
    assert!(applied > 0);

    for (config, action) in [(&hybrid_path, "switch"), (&scion_path, "reverse")] {
        report(config, "fence").await;
        let result = report(config, action).await;
        let repository = item(&result, f.repository);
        assert_eq!(repository["metadata_only"], true);
        assert_eq!(repository["journal_position"], 0);
        assert_eq!(repository["replayed_operations"], json!({}));
    }

    githearth_server::cutover::recover_hybrid_journals(&hybrid, &f.db.pool)
        .await
        .unwrap();
    assert!(!bare.exists());
}
