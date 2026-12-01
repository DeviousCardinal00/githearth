#[path = "changesets/cutover.rs"]
mod cutover;
#[path = "support/database.rs"]
mod database;
#[path = "support/journal.rs"]
mod journal;
#[path = "support/migrated_database.rs"]
mod migrated_database;
#[path = "changesets/operations.rs"]
mod operations;

use std::{
    fs::{self, File, FileTimes},
    os::unix::fs::symlink,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::http::StatusCode;
use githearth_core::{RepositoryStatus, RevisionId};
use githearth_server::{
    Account, Actor,
    changesets::{ChangesetStore, FileChange, Publication, RefUpdate, Sweep},
    config::InstallationMode,
    repositories,
};
use migrated_database::TestDb;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

const MAIN: &str = "refs/heads/main";

struct Fixture {
    db: TestDb,
    root: tempfile::TempDir,
    keys: tempfile::TempDir,
    actor: Actor,
    organization: Uuid,
    repository: Uuid,
}

fn actor(id: Uuid, username: &str) -> Actor {
    Actor::Account {
        account: Account {
            id,
            username: username.into(),
            is_admin: false,
            read_only: false,
            confinement: None,
        },
        confinement: None,
    }
}

impl Fixture {
    async fn new() -> Self {
        let db = TestDb::new().await;
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let owner = Uuid::new_v4();
        let organization = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO accounts (id, username, password_hash) VALUES ($1, 'owner', 'unused')",
        )
        .bind(owner)
        .execute(&db.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO organizations (id, slug, name) VALUES ($1, 'preview', 'Preview')")
            .bind(organization)
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO memberships (organization_id, account_id, role) VALUES ($1, $2, 'owner')",
        )
        .bind(organization)
        .bind(owner)
        .execute(&db.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO grants (id, role, subject_kind, subject_id, scope_kind, scope_id, granted_by)
             VALUES ($1, 'owner', 'account', $2, 'organization', $3, $2)",
        )
        .bind(Uuid::new_v4())
        .bind(owner)
        .bind(organization)
        .execute(&db.pool)
        .await
        .unwrap();
        let repository = create_repo(&db.pool, organization, owner, "first").await;
        let keys = tempfile::tempdir().unwrap();
        githearth_server::secrets::generate_raw_key_file(&keys.path().join("key")).unwrap();
        Self {
            db,
            root,
            keys,
            actor: actor(owner, "owner"),
            organization,
            repository,
        }
    }

    fn open(&self) -> ChangesetStore {
        ChangesetStore::open(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy(&self.db.url)
                .unwrap(),
            InstallationMode::ScionOnly,
            self.root.path(),
        )
        .unwrap()
    }

    fn mark(&self, mode: &str) {
        fs::write(
            self.root.path().join(".githearth-installation-mode"),
            format!("{mode}\n"),
        )
        .unwrap();
    }

    async fn bind_installation(&self) {
        self.bind_mode(InstallationMode::ScionOnly).await;
    }

    async fn bind_mode(&self, mode: InstallationMode) {
        let storage_id = Uuid::new_v4();
        sqlx::query("INSERT INTO installation_identity (profile, storage_id) VALUES ($1, $2)")
            .bind(mode.as_str())
            .bind(storage_id)
            .execute(&self.db.pool)
            .await
            .unwrap();
        fs::write(
            self.root.path().join(".githearth-storage-id"),
            format!("{storage_id}\n"),
        )
        .unwrap();
    }

    fn dir(&self) -> PathBuf {
        self.root
            .path()
            .join("scion-v1")
            .join(self.repository.simple().to_string())
    }

    async fn session(&self) -> String {
        let session = Uuid::new_v4().simple().to_string().repeat(2);
        sqlx::query(
            "INSERT INTO sessions (token_hash, account_id, expires_at)
             VALUES (sha256($1::bytea), $2, clock_timestamp() + interval '1 hour')",
        )
        .bind(&session)
        .bind(self.actor.account_id().unwrap())
        .execute(&self.db.pool)
        .await
        .unwrap();
        session
    }

    fn write_preview_config(&self, directory: &std::path::Path) -> PathBuf {
        let config = githearth_server::config::Config {
            database_url: self.db.url.clone(),
            storage_root: self.root.path().to_owned(),
            installation_mode: InstallationMode::ScionOnly,
            installation_key_file: self.keys.path().join("key"),
            ..Default::default()
        };
        let path = directory.join("preview.toml");
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        path
    }

    async fn counts(&self) -> (i64, i64, i64, i64, i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM scion_changesets),
                    (SELECT count(*) FROM scion_changeset_parents),
                    (SELECT count(*) FROM scion_changeset_files),
                    (SELECT count(*) FROM scion_refs),
                    (SELECT count(*) FROM scion_operations),
                    (SELECT count(*) FROM audit_events WHERE kind = 'scion.changeset.published'),
                    (SELECT count(*) FROM outbox_events WHERE kind = 'scion.changeset.published')",
        )
        .fetch_one(&self.db.pool)
        .await
        .unwrap()
    }
}

async fn create_repo(pool: &PgPool, organization: Uuid, account: Uuid, name: &str) -> Uuid {
    let mut conn = pool.acquire().await.unwrap();
    let repo = repositories::insert_creating(
        &mut conn,
        organization,
        name,
        account,
        Uuid::new_v4(),
        "private",
        "",
    )
    .await
    .unwrap();
    repositories::set_status(
        &mut conn,
        repo.id,
        RepositoryStatus::Creating,
        RepositoryStatus::Active,
    )
    .await
    .unwrap();
    repo.id
}

fn change(
    reference: Option<&str>,
    expected: Option<&RevisionId>,
    parents: &[RevisionId],
    path: &str,
    bytes: &[u8],
) -> Publication {
    Publication {
        operation_id: Uuid::new_v4(),
        parents: parents.to_vec(),
        target: reference.map(|name| RefUpdate {
            name: name.into(),
            expected_tip: expected.cloned(),
        }),
        message: "preview publication".into(),
        changes: [(
            path.into(),
            FileChange::Put {
                bytes: bytes.to_vec(),
                executable: true,
            },
        )]
        .into(),
    }
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn age(path: PathBuf) {
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(FileTimes::new().set_modified(SystemTime::now() - Duration::from_secs(3600)))
        .unwrap();
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn mode_authorization_and_repository_boundaries() {
    let f = Fixture::new().await;
    let open = |mode| ChangesetStore::open(f.db.pool.clone(), mode, f.root.path());
    assert!(open(InstallationMode::ScionOnly).is_err());
    f.mark("hybrid");
    assert!(open(InstallationMode::ScionOnly).is_err());
    f.mark("scion_only");
    assert!(open(InstallationMode::Hybrid).is_err());
    assert!(!f.root.path().join("scion-v1").exists());
    let store = f.open();
    let request = change(Some(MAIN), None, &[], "file", b"private");
    let accepted = store
        .publish(&f.actor, f.repository, request.clone())
        .await
        .unwrap();

    let owner = f.actor.audit_actor().id;
    let other = create_repo(&f.db.pool, f.organization, owner, "second").await;
    assert_eq!(
        store
            .resolve(&f.actor, other, &accepted.revision)
            .await
            .unwrap_err()
            .status_code(),
        StatusCode::NOT_FOUND
    );
    let crossed = change(
        Some(MAIN),
        None,
        std::slice::from_ref(&accepted.revision),
        "file",
        b"crossed",
    );
    assert_eq!(
        store
            .publish(&f.actor, other, crossed)
            .await
            .unwrap_err()
            .status_code(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let outsider = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO accounts (id, username, password_hash) VALUES ($1, 'outsider', 'unused')",
    )
    .bind(outsider)
    .execute(&f.db.pool)
    .await
    .unwrap();
    let outsider = actor(outsider, "outsider");
    assert_eq!(
        store
            .read_file(&outsider, f.repository, &accepted.revision, "file")
            .await
            .unwrap_err()
            .status_code(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        store
            .publish(&outsider, f.repository, request.clone())
            .await
            .unwrap_err()
            .status_code(),
        StatusCode::NOT_FOUND
    );

    let mut read_only = f.actor.clone();
    if let Actor::Account { account, .. } = &mut read_only {
        account.read_only = true;
    }
    assert_eq!(
        store
            .publish(&read_only, f.repository, request)
            .await
            .unwrap_err()
            .status_code(),
        StatusCode::FORBIDDEN
    );
    let git_revision = format!("git:sha256:{}", digest(b"private"))
        .parse()
        .unwrap();
    assert_eq!(
        store
            .resolve(&f.actor, f.repository, &git_revision)
            .await
            .unwrap_err()
            .status_code(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(f.counts().await, (1, 0, 1, 1, 1, 1, 1));
    f.db.pool.close().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn symlinks_cannot_redirect_repository_objects() {
    let f = Fixture::new().await;
    f.mark("scion_only");
    let store = f.open();
    let other = create_repo(
        &f.db.pool,
        f.organization,
        f.actor.audit_actor().id,
        "second",
    )
    .await;
    let shared = b"same file bytes";
    let accepted = store
        .publish(
            &f.actor,
            f.repository,
            change(None, None, &[], "file", shared),
        )
        .await
        .unwrap();
    let mut request = change(None, None, &[], "file", shared);
    let other_only = b"reachable only in second";
    request.changes.insert(
        "other".into(),
        FileChange::Put {
            bytes: other_only.to_vec(),
            executable: false,
        },
    );
    store.publish(&f.actor, other, request).await.unwrap();

    let dir = f.dir();
    let other_dir = dir.with_file_name(other.simple().to_string());
    let relocated = dir.with_extension("saved");
    fs::rename(&dir, &relocated).unwrap();
    symlink(&other_dir, &dir).unwrap();
    let new_object = b"must never reach the second repository";
    for error in [
        store
            .read_file(&f.actor, f.repository, &accepted.revision, "file")
            .await
            .unwrap_err(),
        store
            .publish(
                &f.actor,
                f.repository,
                change(None, None, &[], "new", new_object),
            )
            .await
            .unwrap_err(),
        store.sweep(f.repository, Duration::ZERO).await.unwrap_err(),
    ] {
        assert_eq!(error.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    }
    assert!(!other_dir.join(digest(new_object)).exists());
    assert_eq!(
        fs::read(other_dir.join(digest(other_only))).unwrap(),
        other_only
    );

    fs::remove_file(&dir).unwrap();
    fs::rename(relocated, &dir).unwrap();
    let object = dir.join(digest(shared));
    fs::remove_file(&object).unwrap();
    symlink(other_dir.join(digest(shared)), &object).unwrap();
    for error in [
        store
            .read_file(&f.actor, f.repository, &accepted.revision, "file")
            .await
            .unwrap_err(),
        store
            .publish(
                &f.actor,
                f.repository,
                change(None, None, &[], "adopt", shared),
            )
            .await
            .unwrap_err(),
    ] {
        assert_eq!(error.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    }
    let unreferenced_link = dir.join(digest(other_only));
    symlink(other_dir.join(digest(other_only)), &unreferenced_link).unwrap();
    assert_eq!(
        store.sweep(f.repository, Duration::ZERO).await.unwrap(),
        Sweep::Removed(0)
    );
    assert!(unreferenced_link.is_symlink());
    assert_eq!(
        fs::read(other_dir.join(digest(other_only))).unwrap(),
        other_only
    );
    assert_eq!(f.counts().await, (2, 0, 3, 0, 2, 2, 2));
    f.db.pool.close().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn oversized_paths_are_rejected_before_object_publication() {
    let f = Fixture::new().await;
    f.mark("scion_only");
    let store = f.open();
    let mut long_path = (0_u32..64)
        .map(|part| digest(&part.to_le_bytes()))
        .collect::<Vec<_>>()
        .join("/");
    long_path.truncate(4000);
    assert_eq!(long_path.len(), 4000);
    assert!(githearth_git::browse::valid_path(&long_path));
    let deep_path = vec!["p"; 129].join("/");
    for path in [long_path, deep_path] {
        let error = store
            .publish(
                &f.actor,
                f.repository,
                change(Some(MAIN), None, &[], &path, b"unused"),
            )
            .await
            .unwrap_err();
        assert_eq!(error.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            error.message(),
            "Scion paths may contain at most 2048 bytes and 128 components"
        );
        assert!(!f.dir().exists());
    }
    assert_eq!(f.counts().await, (0, 0, 0, 0, 0, 0, 0));
    f.db.pool.close().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn divergent_history_ordered_merge_stale_writer_and_receipt_recovery() {
    let f = Fixture::new().await;
    f.mark("scion_only");
    let store = f.open();
    let initial = change(Some(MAIN), None, &[], "executable", b"base");
    let base = store
        .publish(&f.actor, f.repository, initial.clone())
        .await
        .unwrap()
        .revision;
    let left_request = change(
        Some(MAIN),
        Some(&base),
        std::slice::from_ref(&base),
        "left",
        b"left",
    );
    let left = store
        .publish(&f.actor, f.repository, left_request.clone())
        .await
        .unwrap();
    let stale = change(
        Some(MAIN),
        Some(&base),
        std::slice::from_ref(&base),
        "stale",
        b"stale",
    );
    assert_eq!(
        store
            .publish(&f.actor, f.repository, stale)
            .await
            .unwrap_err()
            .message(),
        "stale expected tip"
    );
    assert!(!f.dir().join(digest(b"stale")).exists());
    let right = store
        .publish(
            &f.actor,
            f.repository,
            change(Some("refs/heads/right"), None, &[base], "right", b"right"),
        )
        .await
        .unwrap()
        .revision;
    let parents = [left.revision.clone(), right];
    let mut merge = change(
        Some(MAIN),
        Some(&left.revision),
        &parents,
        "right",
        b"right",
    );
    merge.changes.insert("left".into(), FileChange::Delete);
    let merged = store.publish(&f.actor, f.repository, merge).await.unwrap();
    drop(store);

    let store = f.open();
    let snapshot = store
        .resolve(&f.actor, f.repository, &merged.revision)
        .await
        .unwrap();
    assert_eq!(snapshot.parents, parents);
    assert_eq!(
        snapshot.files.keys().collect::<Vec<_>>(),
        &["executable", "right"]
    );
    assert!(snapshot.files["executable"].executable);
    assert_eq!(
        store
            .read_file(&f.actor, f.repository, &merged.revision, "executable")
            .await
            .unwrap(),
        b"base"
    );
    assert_eq!(
        store
            .read_file(&f.actor, f.repository, &merged.revision, "right")
            .await
            .unwrap(),
        b"right"
    );
    assert_eq!(
        store.tip(&f.actor, f.repository, MAIN).await.unwrap(),
        Some(merged.revision)
    );
    assert_eq!(
        store
            .publish(&f.actor, f.repository, left_request.clone())
            .await
            .unwrap(),
        left
    );
    let mut mismatch = left_request;
    mismatch.message = "different request".into();
    assert_eq!(
        store
            .publish(&f.actor, f.repository, mismatch)
            .await
            .unwrap_err()
            .status_code(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(f.counts().await, (4, 4, 7, 2, 4, 4, 4));

    // Old history remains a GC root when a later changeset removes its path.
    age(f.dir().join(digest(b"left")));
    assert_eq!(
        store.sweep(f.repository, Duration::ZERO).await.unwrap(),
        Sweep::Removed(0)
    );
    assert_eq!(
        store
            .read_file(&f.actor, f.repository, &left.revision, "left")
            .await
            .unwrap(),
        b"left"
    );
    f.db.pool.close().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn commit_failure_leaves_only_collectable_content() {
    let f = Fixture::new().await;
    f.mark("scion_only");
    sqlx::raw_sql(
        "CREATE FUNCTION fail_publication() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN RAISE EXCEPTION 'injected publication failure'; END $$;
         CREATE CONSTRAINT TRIGGER fail_publication AFTER INSERT ON scion_operations
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_publication();",
    )
    .execute(&f.db.pool)
    .await
    .unwrap();
    let store = f.open();
    let request = change(Some(MAIN), None, &[], "orphan", b"orphan data");
    assert!(
        store
            .publish(&f.actor, f.repository, request.clone())
            .await
            .is_err()
    );
    assert_eq!(
        fs::read(f.dir().join(digest(b"orphan data"))).unwrap(),
        b"orphan data"
    );
    assert_eq!(f.counts().await, (0, 0, 0, 0, 0, 0, 0));
    drop(store);

    let store = f.open();
    let grace = Duration::from_secs(600);
    let tmp = f.dir().join(format!(".tmp-{}", Uuid::new_v4().simple()));
    fs::write(&tmp, b"interrupted temporary write").unwrap();
    assert_eq!(
        store.sweep(f.repository, grace).await.unwrap(),
        Sweep::Removed(0)
    );
    age(f.dir().join(digest(b"orphan data")));
    age(tmp);
    assert_eq!(
        store.sweep(f.repository, grace).await.unwrap(),
        Sweep::Removed(0)
    );
    let short_grace = Duration::from_millis(20);
    tokio::time::sleep(short_grace).await;
    assert_eq!(
        store.sweep(f.repository, short_grace).await.unwrap(),
        Sweep::Removed(2)
    );
    assert_eq!(fs::read_dir(f.dir()).unwrap().count(), 0);

    sqlx::query("DROP TRIGGER fail_publication ON scion_operations")
        .execute(&f.db.pool)
        .await
        .unwrap();
    let receipt = store
        .publish(&f.actor, f.repository, request)
        .await
        .unwrap();
    assert_eq!(
        store
            .read_file(&f.actor, f.repository, &receipt.revision, "orphan")
            .await
            .unwrap(),
        b"orphan data"
    );
    f.db.pool.close().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn competing_publishers_commit_one_tip_and_keep_detached_history() {
    let f = Fixture::new().await;
    f.mark("scion_only");
    let store = f.open();
    let other = f.open();
    let detached = store
        .publish(
            &f.actor,
            f.repository,
            change(None, None, &[], "base", b"base"),
        )
        .await
        .unwrap();
    assert!(detached.reference.is_none());
    assert!(
        store
            .tip(&f.actor, f.repository, MAIN)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.sweep(f.repository, Duration::ZERO).await.unwrap(),
        Sweep::Removed(0)
    );

    let first = change(
        Some(MAIN),
        None,
        std::slice::from_ref(&detached.revision),
        "first",
        b"first",
    );
    let second = change(
        Some(MAIN),
        None,
        std::slice::from_ref(&detached.revision),
        "second",
        b"second",
    );
    let (first, second) = tokio::join!(
        store.publish(&f.actor, f.repository, first),
        other.publish(&f.actor, f.repository, second),
    );
    let (winner, rejected) = match (first, second) {
        (Ok(winner), Err(rejected)) | (Err(rejected), Ok(winner)) => (winner, rejected),
        results => panic!("expected one committed ref, got {results:?}"),
    };
    assert_eq!(rejected.message(), "stale expected tip");
    assert_eq!(
        store.tip(&f.actor, f.repository, MAIN).await.unwrap(),
        Some(winner.revision.clone())
    );
    let snapshot = store
        .resolve(&f.actor, f.repository, &winner.revision)
        .await
        .unwrap();
    assert_eq!(snapshot.parents, [detached.revision]);
    assert_eq!(snapshot.files.len(), 2);
    assert_eq!(f.counts().await, (2, 1, 3, 1, 2, 2, 2));
    f.db.pool.close().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn sweep_defers_in_flight_content_and_interrupted_publication_recovers() {
    let f = Fixture::new().await;
    f.mark("scion_only");
    sqlx::raw_sql(
        "CREATE FUNCTION pause_publication() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(879446); RETURN NEW; END $$;
         CREATE TRIGGER pause_publication BEFORE INSERT ON scion_changesets
         FOR EACH ROW EXECUTE FUNCTION pause_publication();",
    )
    .execute(&f.db.pool)
    .await
    .unwrap();
    let mut blocker = f.db.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(879446)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let store = Arc::new(f.open());
    let request = change(Some(MAIN), None, &[], "pending", b"pending bytes");
    let writer = tokio::spawn({
        let store = store.clone();
        let actor = f.actor.clone();
        let repository = f.repository;
        let request = request.clone();
        async move { store.publish(&actor, repository, request).await }
    });

    // The trigger waits after file and directory fsync and before metadata exists.
    let pid: i32 = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let pid = sqlx::query_scalar(
                "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND objid = 879446 AND NOT granted",
            ).fetch_optional(&f.db.pool).await.unwrap();
            if let Some(pid) = pid {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    let path = f.dir().join(digest(b"pending bytes"));
    age(path.clone());
    let sweep = f.open();
    assert_eq!(
        sweep
            .sweep(f.repository, Duration::from_secs(600))
            .await
            .unwrap(),
        Sweep::Busy
    );
    assert!(path.is_file());
    assert_eq!(f.counts().await, (0, 0, 0, 0, 0, 0, 0));

    // Terminate the publisher's PostgreSQL connection while the guard is held.
    let killed: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1, 5000)")
        .bind(pid)
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
    assert!(killed);
    assert!(writer.await.unwrap().is_err());
    blocker.rollback().await.unwrap();
    assert_eq!(f.counts().await, (0, 0, 0, 0, 0, 0, 0));

    // Retrying can adopt the durable file left by the interrupted attempt.
    let receipt = sweep
        .publish(&f.actor, f.repository, request)
        .await
        .unwrap();
    assert_eq!(
        sweep.sweep(f.repository, Duration::ZERO).await.unwrap(),
        Sweep::Removed(0)
    );
    assert_eq!(
        sweep
            .read_file(&f.actor, f.repository, &receipt.revision, "pending")
            .await
            .unwrap(),
        b"pending bytes"
    );
    f.db.pool.close().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn lost_response_after_commit_replays_without_duplicate_events() {
    let f = Fixture::new().await;
    f.mark("scion_only");
    let store = f.open();
    let request = change(Some(MAIN), None, &[], "file", b"committed bytes");
    let (committed_tx, committed_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let (response_tx, response_rx) = tokio::sync::oneshot::channel();
    let publisher = tokio::spawn({
        let actor = f.actor.clone();
        let repository = f.repository;
        let request = request.clone();
        async move {
            let receipt = store.publish(&actor, repository, request).await.unwrap();
            committed_tx.send(()).unwrap();
            release_rx.await.unwrap();
            response_tx.send(receipt).unwrap_err()
        }
    });

    committed_rx.await.unwrap();
    assert_eq!(f.counts().await, (1, 0, 1, 1, 1, 1, 1));
    drop(response_rx);
    release_tx.send(()).unwrap();
    let discarded = publisher.await.unwrap();

    let reopened = f.open();
    let replayed = reopened
        .publish(&f.actor, f.repository, request.clone())
        .await
        .unwrap();
    assert_eq!(replayed, discarded);
    assert_eq!(replayed.operation_id, request.operation_id);
    assert_eq!(
        reopened.tip(&f.actor, f.repository, MAIN).await.unwrap(),
        Some(replayed.revision)
    );
    assert_eq!(f.counts().await, (1, 0, 1, 1, 1, 1, 1));
    f.db.pool.close().await;
}

const SOURCE: &str = "/api/v1/organizations/preview/repositories/first";

struct Http {
    addr: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
    git_slots: Arc<tokio::sync::Semaphore>,
}

impl Drop for Http {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Http {
    async fn start(config_path: &std::path::Path, f: &Fixture) -> Self {
        let config =
            githearth_server::config::Config::load_scion_preview(Some(config_path)).unwrap();
        Self::start_with_config(config, f).await
    }

    async fn start_with_config(mut config: githearth_server::config::Config, f: &Fixture) -> Self {
        if config.installation_key_file.as_os_str().is_empty() {
            config.installation_key_file = f.keys.path().join("key");
        }
        let state = githearth_server::AppState::for_scion_preview(f.db.pool.clone(), config)
            .await
            .unwrap();
        let git_slots = state.git_slots.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                githearth_server::router(state)
                    .into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        Self {
            addr,
            task,
            git_slots,
        }
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<serde_json::Value>,
        operation: Option<Uuid>,
    ) -> (u16, serde_json::Value, usize, usize) {
        Self::request_at(self.addr, method, path, token, body, operation).await
    }

    async fn request_at(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        token: &str,
        body: Option<serde_json::Value>,
        operation: Option<Uuid>,
    ) -> (u16, serde_json::Value, usize, usize) {
        use std::io::{Read, Write};

        let body = body.map(|body| body.to_string()).unwrap_or_default();
        let operation = operation
            .map(|id| format!("Idempotency-Key: {id}\r\n"))
            .unwrap_or_default();
        let authorization = if token.is_empty() {
            String::new()
        } else {
            format!("Authorization: Bearer {token}\r\n")
        };
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{authorization}\
             Connection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{operation}\r\n{body}",
            body.len()
        );
        tokio::task::spawn_blocking(move || {
            let mut socket = std::net::TcpStream::connect(addr).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            socket.write_all(request.as_bytes()).unwrap();
            let mut wire = Vec::new();
            socket.read_to_end(&mut wire).unwrap();
            let end = wire
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .unwrap();
            let headers = std::str::from_utf8(&wire[..end]).unwrap();
            let status: u16 = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
            let bytes = &wire[end + 4..];
            let value = if (status == 204 || status == 408) && bytes.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::from_slice(bytes).unwrap_or_else(|_| {
                    if status == 503 {
                        return serde_json::Value::Null;
                    }
                    panic!("HTTP {status} {headers} {}", String::from_utf8_lossy(bytes))
                })
            };
            (status, value, bytes.len(), wire.len())
        })
        .await
        .unwrap()
    }

    async fn token(&self, session: &str, repository: Uuid, scopes: &[&str]) -> String {
        let (status, body, _, _) = self
            .request(
                "POST",
                "/api/v1/user/tokens",
                session,
                Some(serde_json::json!({
                    "name": Uuid::new_v4().to_string(),
                    "scopes": scopes,
                    "resource_set": [{"type": "repository", "id": repository}],
                    "audience": ["api"],
                    "expires_in_seconds": 600,
                })),
                None,
            )
            .await;
        assert_eq!(status, 201, "{body}");
        body["token"].as_str().unwrap().to_owned()
    }

    async fn cli(
        &self,
        binary: &std::path::Path,
        cwd: &std::path::Path,
        token: &str,
        command: &str,
        args: &[&str],
    ) -> String {
        let output = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::process::Command::new(binary)
                .kill_on_drop(true)
                .current_dir(cwd)
                .env("GITHEARTH_ALLOW_LOOPBACK_HTTP", "1")
                .env("GITHEARTH_TOKEN", token)
                .args([
                    "remote",
                    command,
                    &format!("http://{}", self.addr),
                    "preview/first",
                ])
                .args(args)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn scion_sparse_cli_and_rebuilt_index_at_same_position() {
    use serde_json::json;

    let f = Fixture::new().await;
    f.mark("scion_only");
    let store = f.open();
    let mut root = change(Some(MAIN), None, &[], "src/note.txt", b"old\n");
    root.changes.insert(
        "omit.bin".into(),
        FileChange::Put {
            bytes: vec![0xab; 1024 * 1024],
            executable: false,
        },
    );
    root.changes.insert(
        "tiny.bin".into(),
        FileChange::Put {
            bytes: vec![0, 0xff],
            executable: false,
        },
    );
    let base = store
        .publish(&f.actor, f.repository, root)
        .await
        .unwrap()
        .revision;
    let right = store
        .publish(
            &f.actor,
            f.repository,
            change(
                Some("refs/heads/right"),
                None,
                std::slice::from_ref(&base),
                "other.txt",
                b"right\n",
            ),
        )
        .await
        .unwrap()
        .revision;

    let client = tempfile::tempdir().unwrap();
    let config_path = f.write_preview_config(client.path());
    let http = Http::start(&config_path, &f).await;
    let session = f.session().await;
    let other = create_repo(
        &f.db.pool,
        f.organization,
        f.actor.account_id().unwrap(),
        "second",
    )
    .await;
    let allowed = http.token(&session, f.repository, &["repo:read"]).await;
    let writer = http
        .token(&session, f.repository, &["repo:read", "repo:write"])
        .await;
    let denied = http.token(&session, other, &["repo:read"]).await;
    let operation = Uuid::new_v4();

    let edit = json!({
        "base": base.to_string(),
        "expected_target": base.to_string(),
        "target_ref": MAIN,
        "message": "edit selected file",
        "edits": [{"op": "modify", "path": "src/note.txt", "content": "bmV3Cg=="}],
    });
    let path = format!("{SOURCE}/edits");
    assert_eq!(
        http.request("POST", &path, &allowed, Some(edit.clone()), Some(operation))
            .await
            .0,
        403
    );

    let binary = std::env::var_os("GITHEARTH_TEST_CLI").map(PathBuf::from);
    if let Some(binary) = &binary {
        let binary = binary.canonicalize().unwrap();
        let old = http
            .cli(
                &binary,
                client.path(),
                &allowed,
                "read",
                &[&base.to_string(), "src/note.txt"],
            )
            .await;
        assert!(old.contains("old\n"), "{old}");
        fs::write(client.path().join("edit.json"), edit.to_string()).unwrap();
        let revision = http
            .cli(
                &binary,
                client.path(),
                &writer,
                "edit",
                &[&operation.to_string(), "edit.json"],
            )
            .await;
        let review = http
            .cli(
                &binary,
                client.path(),
                &allowed,
                "diff",
                &[&base.to_string(), revision.trim(), "src/note.txt"],
            )
            .await;
        assert!(
            review.contains("-old\n") && review.contains("+new\n"),
            "{review}"
        );
        let new = http
            .cli(
                &binary,
                client.path(),
                &allowed,
                "read",
                &[revision.trim(), "src/note.txt"],
            )
            .await;
        assert!(new.contains("new\n"), "{new}");
    } else {
        assert_ne!(
            std::env::var("GITHEARTH_REQUIRE_TEST_CLI").as_deref(),
            Ok("1")
        );
    }

    let (status, receipt, _, _) = http
        .request("POST", &path, &writer, Some(edit.clone()), Some(operation))
        .await;
    assert_eq!(status, 201, "{receipt}");
    assert_eq!(receipt["operation_id"], operation.to_string());
    let head = receipt["revision"].as_str().unwrap();

    let batch = format!("{SOURCE}/batch-read");
    let input = json!({"commit": base.to_string(), "paths": ["src/note.txt", "tiny.bin", "absent", "src/note.txt"]});
    let (status, files, payload, wire) = http
        .request("POST", &batch, &allowed, Some(input.clone()), None)
        .await;
    assert_eq!(status, 200, "{files}");
    assert_eq!(files["revision"], base.to_string());
    assert_eq!(files["total_bytes"], 10);
    assert_eq!(files["files"][0]["content"], "old\n");
    assert_eq!(files["files"][1]["content"], "AP8=");
    assert_eq!(
        files["files"][2],
        json!({"path": "absent", "status": "missing"})
    );
    assert_eq!(files["files"][3], files["files"][0]);
    assert_eq!(payload, files.to_string().len());
    assert!(wire < 1280, "sparse wire bytes: {wire}");
    let (status, all, large_payload, large_wire) = http.request(
        "POST", &batch, &allowed,
        Some(json!({"commit": base.to_string(), "paths": ["src/note.txt", "tiny.bin", "absent", "src/note.txt", "omit.bin"]})), None,
    ).await;
    assert_eq!(status, 200);
    assert_eq!(all["total_bytes"], 1024 * 1024 + 10);
    assert!(large_wire > wire * 1000);
    eprintln!(
        "sparse HTTP response {wire} bytes ({payload} JSON), including omitted object {large_wire} bytes ({large_payload} JSON)"
    );

    let repeated = json!({
        "commit": base.to_string(),
        "paths": vec!["omit.bin"; 100],
        "max_bytes_per_file": 1,
    });
    let (status, repeated, _, _) = http
        .request("POST", &batch, &allowed, Some(repeated), None)
        .await;
    assert_eq!(status, 200, "{repeated}");
    assert_eq!(repeated["total_bytes"], 100);
    let repeated = repeated["files"].as_array().unwrap();
    assert_eq!(repeated.len(), 100);
    for file in repeated {
        assert_eq!(file["size"], 1024 * 1024);
        assert_eq!(file["content"], "qw==");
        assert_eq!(file["truncated"], true);
    }

    let locations = [
        format!("{SOURCE}/compare/{base}...{head}"),
        format!("{SOURCE}/compare/{right}...{head}"),
        format!("{SOURCE}/commits/{head}?path=src&limit=1"),
        format!("{SOURCE}/commits/{head}?path=src&limit=1&cursor=1"),
        format!("{SOURCE}/tree/{head}?path=src"),
        format!("{SOURCE}/tree/{head}"),
        format!("{SOURCE}/commit/{head}"),
        format!("{SOURCE}/blob/{head}?path=src/note.txt"),
        format!("{SOURCE}/refs"),
    ];
    let capture = || async {
        let mut matrix = Vec::new();
        for location in &locations {
            let (status, body, _, _) = http.request("GET", location, &allowed, None, None).await;
            assert_eq!(status, 200, "{location}: {body}");
            let (denied_status, refusal, _, _) =
                http.request("GET", location, &denied, None, None).await;
            assert_eq!(denied_status, 404, "{location}: {refusal}");
            matrix.push((body, refusal));
        }
        matrix
    };
    let before = capture().await;
    assert_eq!(before[0].0["ahead_by"], 1);
    assert_eq!(before[0].0["merge_base"], base.to_string());
    assert_eq!(before[1].0["behind_by"], 1);
    assert_eq!(before[1].0["merge_base"], base.to_string());
    assert_eq!(before[2].0["items"][0]["id"], head);
    assert_eq!(before[2].0["next"], "1");
    assert_eq!(before[3].0["items"][0]["id"], base.to_string());
    assert_eq!(before[4].0["entries"][0]["mode"], "100755");
    assert_eq!(before[7].0["text"], "new\n");

    f.bind_installation().await;
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_githearth-server"))
        .arg("--config")
        .arg(&config_path)
        .arg("rebuild-scion-index")
        .arg("--repository")
        .arg(f.repository.to_string())
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("rebuilt 3 Scion revisions"));
    assert_eq!(capture().await, before);
    let (status, rebuilt, _, _) = http
        .request("POST", &batch, &allowed, Some(input.clone()), None)
        .await;
    assert_eq!((status, rebuilt), (200, files));
    assert_eq!(
        http.request("POST", &batch, &denied, Some(input), None)
            .await
            .0,
        404
    );
    let (status, replay, _, _) = http
        .request("POST", &path, &writer, Some(edit.clone()), Some(operation))
        .await;
    assert_eq!((status, replay), (201, receipt));
    assert_eq!(
        http.request(
            "POST",
            &path,
            &writer,
            Some(edit.clone()),
            Some(Uuid::new_v4())
        )
        .await
        .0,
        409
    );
    let mut mismatch = edit;
    mismatch["message"] = json!("mismatched request");
    assert_eq!(
        http.request("POST", &path, &writer, Some(mismatch), Some(operation))
            .await
            .0,
        422
    );
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn scion_edit_revalidates_revoked_expired_and_narrowed_tokens_after_lock_wait() {
    use serde_json::json;

    let f = Fixture::new().await;
    f.mark("scion_only");
    let client = tempfile::tempdir().unwrap();
    let config_path = f.write_preview_config(client.path());
    let http = Http::start(&config_path, &f).await;
    let session = f.session().await;
    let path = format!("{SOURCE}/edits");
    let operation = Uuid::new_v4();
    let edit = json!({
        "base": null,
        "expected_target": null,
        "target_ref": MAIN,
        "message": "first edit",
        "edits": [{"op": "add", "path": "file", "content": "dGV4dA=="}],
    });
    let (status, receipt, _, _) = http
        .request("POST", &path, &session, Some(edit.clone()), Some(operation))
        .await;
    assert_eq!(status, 201, "{receipt}");

    let mut fresh_edit = edit.clone();
    fresh_edit["target_ref"] = json!("refs/heads/revoked");
    for (update, operation, edit, expected) in [
        (
            "revoked_at = clock_timestamp()",
            Uuid::new_v4(),
            fresh_edit,
            401,
        ),
        (
            "expires_at = clock_timestamp() + interval '200 milliseconds'",
            operation,
            edit.clone(),
            401,
        ),
        ("scopes = ARRAY['repo:read']", operation, edit.clone(), 403),
    ] {
        let token = http
            .token(&session, f.repository, &["repo:read", "repo:write"])
            .await;
        let hash = Sha256::digest(token.as_bytes()).to_vec();
        let mut blocker = f.db.pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM repositories WHERE id = $1 FOR NO KEY UPDATE")
            .bind(f.repository)
            .execute(&mut *blocker)
            .await
            .unwrap();
        let request = http.request("POST", &path, &token, Some(edit), Some(operation));
        let mut request = std::pin::pin!(request);
        tokio::select! {
            response = &mut request => panic!("edit did not wait for the publication lock: {response:?}"),
            () = async {
                tokio::time::timeout(Duration::from_secs(10), async {
                    loop {
                        let waiting: bool = sqlx::query_scalar(
                            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                             WHERE datname = current_database() AND wait_event_type = 'Lock'
                               AND query LIKE '%FROM repositories WHERE id = $1 FOR NO KEY UPDATE%')",
                        ).fetch_one(&f.db.pool).await.unwrap();
                        if waiting {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.unwrap();
            } => {}
        }
        sqlx::query(&format!(
            "UPDATE access_tokens SET {update} WHERE token_hash = $1"
        ))
        .bind(&hash)
        .execute(&f.db.pool)
        .await
        .unwrap();
        if update.starts_with("expires_at") {
            sqlx::query(
                "SELECT pg_sleep_until(expires_at) FROM access_tokens WHERE token_hash = $1",
            )
            .bind(&hash)
            .execute(&f.db.pool)
            .await
            .unwrap();
        }
        blocker.commit().await.unwrap();
        let (status, body, _, _) = request.await;
        assert_eq!(status, expected, "{update}: {body}");
        assert_eq!(f.counts().await, (1, 0, 1, 1, 1, 1, 1));
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn interrupted_scion_rebuild_fences_publication_until_recovery() {
    let f = Fixture::new().await;
    f.mark("scion_only");
    let store = f.open();
    let root = change(Some(MAIN), None, &[], "dir/file", b"inherited");
    let base = store
        .publish(&f.actor, f.repository, root.clone())
        .await
        .unwrap()
        .revision;
    let parents = std::slice::from_ref(&base);
    let collision = change(Some(MAIN), Some(&base), parents, "dir", b"collision");
    let valid = change(Some(MAIN), Some(&base), parents, "another", b"valid");

    assert_eq!(
        store
            .publish(&f.actor, f.repository, collision.clone())
            .await
            .unwrap_err()
            .status_code(),
        StatusCode::BAD_REQUEST
    );

    sqlx::raw_sql(
        "CREATE FUNCTION pause_scion_rebuild() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(879447); RETURN NEW; END $$;
         CREATE TRIGGER pause_scion_rebuild BEFORE INSERT ON scion_changeset_files
         FOR EACH ROW EXECUTE FUNCTION pause_scion_rebuild();",
    )
    .execute(&f.db.pool)
    .await
    .unwrap();

    // Interrupt one rebuild after the durable drop, then let a new operator
    // finish recovery while a separate store is trying to publish.
    for interrupt in [true, false] {
        let mut blocker = f.db.pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(879447)")
            .execute(&mut *blocker)
            .await
            .unwrap();
        let operator = f.open();
        let repository = f.repository;
        let rebuild = tokio::spawn(async move { operator.rebuild_index(repository).await });
        let pid: i32 = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let pid = sqlx::query_scalar(
                    "SELECT pid FROM pg_locks WHERE locktype = 'advisory'
                     AND objid = 879447 AND NOT granted",
                )
                .fetch_optional(&f.db.pool)
                .await
                .unwrap();
                if let Some(pid) = pid {
                    break pid;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let pending: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scion_index_rebuilds WHERE repository_id = $1)",
        )
        .bind(f.repository)
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
        assert!(pending);
        assert_eq!(f.counts().await, (1, 0, 0, 1, 1, 1, 1));

        let publisher = f.open();
        let mut waiting = std::pin::pin!(publisher.publish(&f.actor, f.repository, valid.clone()));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut waiting)
                .await
                .is_err()
        );
        if interrupt {
            let killed: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1, 5000)")
                .bind(pid)
                .fetch_one(&f.db.pool)
                .await
                .unwrap();
            assert!(killed);
            assert!(rebuild.await.unwrap().is_err());
            assert_eq!(
                waiting.await.unwrap_err().status_code(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            let reopened = f.open();
            for request in [root.clone(), collision.clone()] {
                assert_eq!(
                    reopened
                        .publish(&f.actor, f.repository, request)
                        .await
                        .unwrap_err()
                        .status_code(),
                    StatusCode::SERVICE_UNAVAILABLE
                );
            }
            assert_eq!(
                reopened
                    .sweep(f.repository, Duration::ZERO)
                    .await
                    .unwrap_err()
                    .status_code(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(f.counts().await, (1, 0, 0, 1, 1, 1, 1));
            blocker.rollback().await.unwrap();
        } else {
            blocker.commit().await.unwrap();
            assert_eq!(rebuild.await.unwrap().unwrap(), 1);
            let head = waiting.await.unwrap().revision;
            let snapshot = store.resolve(&f.actor, f.repository, &head).await.unwrap();
            assert_eq!(snapshot.parents, parents);
            assert_eq!(
                snapshot.files.keys().collect::<Vec<_>>(),
                &["another", "dir/file"]
            );
            assert_eq!(f.counts().await, (2, 1, 3, 1, 2, 2, 2));
        }
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn scion_long_history_bounds_publication_rebuild_and_history_metadata() {
    use serde_json::json;

    let f = Fixture::new().await;
    f.mark("scion_only");
    let store = f.open();
    let base = store
        .publish(
            &f.actor,
            f.repository,
            change(Some(MAIN), None, &[], "file", b"root"),
        )
        .await
        .unwrap()
        .revision;
    let mut head = base.clone();
    for version in 0..100u8 {
        let mut publication = change(
            Some(MAIN),
            Some(&head),
            std::slice::from_ref(&head),
            "file",
            &[version],
        );
        publication.message = "x".repeat(64 * 1024);
        head = store
            .publish(&f.actor, f.repository, publication)
            .await
            .unwrap()
            .revision;
    }
    let client = tempfile::tempdir().unwrap();
    let config = f.write_preview_config(client.path());
    let http = Http::start(&config, &f).await;
    let session = f.session().await;
    for path in [
        format!("{SOURCE}/commits/{head}?limit=100"),
        format!("{SOURCE}/commits/{head}?limit=100&path=file"),
        format!("{SOURCE}/commits/{head}?limit=15"),
        format!("{SOURCE}/compare/{base}...{head}"),
    ] {
        let (status, body, payload, _) = http.request("GET", &path, &session, None, None).await;
        assert_eq!(status, 413, "{path}: HTTP {status}");
        assert!(payload < 1024, "{body}");
    }
    let page = format!("{SOURCE}/commits/{head}?limit=14");
    let (status, body, payload, _) = http.request("GET", &page, &session, None, None).await;
    assert_eq!(status, 200);
    assert_eq!(body["items"].as_array().unwrap().len(), 14);
    assert_eq!(body["next"], "14");
    assert!(payload < 1 << 20);

    // Poison the oldest manifest so any publication-time traversal of the
    // chain deterministically fails, even on a fast database.
    let RevisionId::Scion(base_digest) = &base else {
        panic!("expected a Scion revision");
    };
    let base_digest = base_digest.as_str();
    let manifest: Vec<u8> = sqlx::query_scalar(
        "SELECT manifest FROM scion_changesets WHERE repository_id = $1 AND revision = $2",
    )
    .bind(f.repository)
    .bind(base_digest)
    .fetch_one(&f.db.pool)
    .await
    .unwrap();
    let replace_manifest =
        "UPDATE scion_changesets SET manifest = $3 WHERE repository_id = $1 AND revision = $2";
    sqlx::query(replace_manifest)
        .bind(f.repository)
        .bind(base_digest)
        .bind(b"invalid".as_slice())
        .execute(&f.db.pool)
        .await
        .unwrap();

    let edit = json!({
        "base": head.to_string(),
        "expected_target": head.to_string(),
        "target_ref": MAIN,
        "message": "edit one file",
        "edits": [{"op": "modify", "path": "file", "content": "bmV3"}],
    });
    let (status, receipt, _, _) = http
        .request(
            "POST",
            &format!("{SOURCE}/edits"),
            &session,
            Some(edit),
            Some(Uuid::new_v4()),
        )
        .await;
    assert_eq!(status, 201, "{receipt}");
    let edited = receipt["revision"].as_str().unwrap().parse().unwrap();
    assert!(store.rebuild_index(f.repository).await.is_err());
    assert_eq!(
        store
            .resolve(&f.actor, f.repository, &edited)
            .await
            .unwrap_err()
            .status_code(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query(replace_manifest)
        .bind(f.repository)
        .bind(base_digest)
        .bind(manifest)
        .execute(&f.db.pool)
        .await
        .unwrap();
    assert_eq!(store.rebuild_index(f.repository).await.unwrap(), 102);
    assert_eq!(
        store
            .read_file(&f.actor, f.repository, &edited, "file")
            .await
            .unwrap(),
        b"new"
    );
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn scion_listings_enforce_metadata_byte_budgets() {
    let f = Fixture::new().await;
    f.mark("scion_only");
    let revision = f
        .open()
        .publish(
            &f.actor,
            f.repository,
            change(None, None, &[], "seed", b"content"),
        )
        .await
        .unwrap()
        .revision;
    let RevisionId::Scion(digest) = &revision else {
        panic!("expected a Scion revision");
    };
    let files = "INSERT INTO scion_changeset_files (repository_id, revision, path, digest, executable)
                 SELECT repository_id, revision, 'dir/' || repeat('é', 956) || lpad(i::text, 8, '0'),
                        digest, executable FROM scion_changeset_files
                 CROSS JOIN generate_series($3, $4) i
                 WHERE repository_id = $1 AND revision = $2 AND path = 'seed'";
    let refs = "INSERT INTO scion_refs (repository_id, name, revision)
                SELECT $1, 'refs/heads/' || repeat('x', 877) || lpad(i::text, 8, '0'), $2
                FROM generate_series($3, $4) i";
    let client = tempfile::tempdir().unwrap();
    let http = Http::start(&f.write_preview_config(client.path()), &f).await;
    let session = f.session().await;
    for (query, path, field, count) in [
        (
            files,
            format!("{SOURCE}/tree/{revision}?path=dir"),
            "entries",
            512,
        ),
        (refs, format!("{SOURCE}/refs"), "branches", 1024),
    ] {
        // The first batch costs exactly 1 MiB, including per-entry overhead.
        let insert = |start: i32, end: i32| {
            sqlx::query(query)
                .bind(f.repository)
                .bind(digest.as_str())
                .bind(start)
                .bind(end)
                .execute(&f.db.pool)
        };
        insert(1, count).await.unwrap();
        let (status, body, _, _) = http.request("GET", &path, &session, None, None).await;
        assert_eq!(status, 200, "{path}");
        assert_eq!(body[field].as_array().unwrap().len(), count as usize);

        insert(count + 1, 8192).await.unwrap();
        let (status, body, payload, _) = http.request("GET", &path, &session, None, None).await;
        assert_eq!(status, 413, "{path}: HTTP {status}");
        assert!(payload < 1024, "{body}");
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn scion_edit_replays_receipt_when_the_original_name_is_reused() {
    use serde_json::json;

    let f = Fixture::new().await;
    f.mark("scion_only");
    let http = Http::start_with_config(
        githearth_server::config::Config {
            database_url: f.db.url.clone(),
            storage_root: f.root.path().to_owned(),
            installation_mode: InstallationMode::ScionOnly,
            ..Default::default()
        },
        &f,
    )
    .await;
    let session = f.session().await;
    let old_url = format!("{SOURCE}/edits");
    let operation = Uuid::new_v4();
    let edit = json!({
        "base": null,
        "expected_target": null,
        "target_ref": MAIN,
        "message": "initial edit",
        "edits": [{"op": "add", "path": "file", "content": "eA=="}],
    });
    let (status, receipt, _, _) = http
        .request(
            "POST",
            &old_url,
            &session,
            Some(edit.clone()),
            Some(operation),
        )
        .await;
    assert_eq!(status, 201, "{receipt}");

    let mut conn = f.db.pool.acquire().await.unwrap();
    assert!(
        repositories::rename(&mut conn, f.repository, "renamed")
            .await
            .unwrap()
    );
    drop(conn);
    let (status, replay, _, _) = http
        .request(
            "POST",
            &old_url,
            &session,
            Some(edit.clone()),
            Some(operation),
        )
        .await;
    assert_eq!((status, replay), (201, receipt.clone()));

    let fresh = json!({
        "base": receipt["revision"],
        "expected_target": receipt["revision"],
        "target_ref": MAIN,
        "message": "fresh edit",
        "edits": [{"op": "modify", "path": "file", "content": "bmV3"}],
    });
    let fresh_operation = Uuid::new_v4();
    let (status, refusal, _, _) = http
        .request(
            "POST",
            &old_url,
            &session,
            Some(fresh.clone()),
            Some(fresh_operation),
        )
        .await;
    assert_eq!((status, refusal), (404, json!({"error": "not found"})));
    let (status, second, _, _) = http
        .request(
            "POST",
            "/api/v1/organizations/preview/repositories/RENAMED/edits",
            &session,
            Some(fresh),
            Some(fresh_operation),
        )
        .await;
    assert_eq!(status, 201, "{second}");

    let replacement = create_repo(
        &f.db.pool,
        f.organization,
        f.actor.account_id().unwrap(),
        "first",
    )
    .await;
    let (status, replay, _, _) = http
        .request(
            "POST",
            "/api/v1/organizations/preview/repositories/FIRST/edits",
            &session,
            Some(edit.clone()),
            Some(operation),
        )
        .await;
    assert_eq!((status, replay), (201, receipt));
    let token = http
        .token(&session, replacement, &["repo:read", "repo:write"])
        .await;
    let (status, refusal, _, _) = http
        .request("POST", &old_url, &token, Some(edit), Some(operation))
        .await;
    assert_eq!((status, refusal), (404, json!({"error": "not found"})));
    assert_eq!(f.counts().await, (2, 1, 2, 1, 2, 2, 2));
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn scion_edit_replays_rename_after_lowering_upload_limits() {
    use serde_json::json;

    let f = Fixture::new().await;
    f.mark("scion_only");
    let base = f
        .open()
        .publish(
            &f.actor,
            f.repository,
            change(Some(MAIN), None, &[], "from", &[b'x'; 2048]),
        )
        .await
        .unwrap()
        .revision;
    let mut config = githearth_server::config::Config {
        database_url: f.db.url.clone(),
        storage_root: f.root.path().to_owned(),
        installation_mode: InstallationMode::ScionOnly,
        git_push_limit_bytes: 4096,
        ..Default::default()
    };
    let http = Http::start_with_config(config.clone(), &f).await;
    let session = f.session().await;
    let path = format!("{SOURCE}/edits");
    let operation = Uuid::new_v4();
    let edit = json!({
        "base": base.to_string(),
        "expected_target": base.to_string(),
        "target_ref": MAIN,
        "message": "rename ".repeat(200),
        "edits": [{"op": "rename", "from": "from", "to": "to"}],
    });
    assert!(edit.to_string().len() > 1024);
    let (status, receipt, _, _) = http
        .request("POST", &path, &session, Some(edit.clone()), Some(operation))
        .await;
    assert_eq!(status, 201, "{receipt}");
    let second = create_repo(
        &f.db.pool,
        f.organization,
        f.actor.account_id().unwrap(),
        "second",
    )
    .await;
    let outside = http
        .token(&session, second, &["repo:read", "repo:write"])
        .await;
    let reader = http.token(&session, f.repository, &["repo:read"]).await;
    drop(http);
    config.git_push_limit_bytes = 1024;
    for body_limit in [config.body_limit_bytes, 1024] {
        config.body_limit_bytes = body_limit;
        let http = Http::start_with_config(config.clone(), &f).await;
        let oversized = edit.to_string().len() > body_limit;
        for (token, status, error) in [
            (&outside, 404, "not found"),
            (&reader, 403, "not permitted"),
        ] {
            let expected = if oversized {
                (413, json!({"error": "edit request exceeds limit"}))
            } else {
                (status, json!({"error": error}))
            };
            for key in [operation, Uuid::new_v4()] {
                let (status, body, _, _) = http
                    .request("POST", &path, token, Some(edit.clone()), Some(key))
                    .await;
                assert_eq!((status, body), expected);
            }
        }

        let (status, replay, _, _) = http
            .request("POST", &path, &session, Some(edit.clone()), Some(operation))
            .await;
        assert_eq!((status, &replay), (201, &receipt));

        let mut changed = edit.clone();
        changed["message"] = json!("different ".repeat(200));
        assert_eq!(
            http.request("POST", &path, &session, Some(changed), Some(operation))
                .await
                .0,
            422
        );
        let fresh = json!({
            "base": receipt["revision"],
            "expected_target": receipt["revision"],
            "target_ref": MAIN,
            "message": "another rename",
            "edits": [{"op": "rename", "from": "to", "to": "next"}],
        });
        assert_eq!(
            http.request("POST", &path, &session, Some(fresh), Some(Uuid::new_v4()))
                .await
                .0,
            413
        );
    }
    let http = Http::start_with_config(config, &f).await;
    let fresh = json!({
        "base": receipt["revision"],
        "expected_target": receipt["revision"],
        "target_ref": MAIN,
        "message": edit["message"],
        "edits": [{"op": "add", "path": "new", "content": "eA=="}],
    });
    assert_eq!(
        http.request("POST", &path, &session, Some(fresh), Some(Uuid::new_v4()))
            .await
            .0,
        413
    );
    assert_eq!(f.counts().await, (2, 1, 2, 1, 2, 2, 2));
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn scion_edit_timeout_releases_scheduler_slot_while_rebuild_holds_fence() {
    use serde_json::json;

    let f = Fixture::new().await;
    f.mark("scion_only");
    let operator = f.open();
    let base = operator
        .publish(
            &f.actor,
            f.repository,
            change(Some(MAIN), None, &[], "file", b"root"),
        )
        .await
        .unwrap()
        .revision;
    let repository = f.repository;
    create_repo(
        &f.db.pool,
        f.organization,
        f.actor.account_id().unwrap(),
        "second",
    )
    .await;
    let http = Http::start_with_config(
        githearth_server::config::Config {
            database_url: f.db.url.clone(),
            storage_root: f.root.path().to_owned(),
            installation_mode: InstallationMode::ScionOnly,
            request_timeout_seconds: 2,
            body_limit_bytes: 1024,
            git_concurrency: 1,
            git_wait_millis: 10,
            ..Default::default()
        },
        &f,
    )
    .await;
    let session = f.session().await;
    let reader = http.token(&session, repository, &["repo:read"]).await;
    // Pause the rebuild after it owns the publication lock, but before it
    // commits the marker, so the HTTP edit passes preflight and must wait.
    let mut blocker = f.db.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM repositories WHERE id = $1 FOR NO KEY UPDATE")
        .bind(repository)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let rebuild = tokio::spawn(async move { operator.rebuild_index(repository).await });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock'
                   AND query LIKE '%FROM repositories WHERE id = $1 FOR NO KEY UPDATE%')",
            )
            .fetch_one(&f.db.pool)
            .await
            .unwrap();
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let edit = json!({
        "base": base.to_string(),
        "expected_target": base.to_string(),
        "target_ref": MAIN,
        "message": "edit during rebuild",
        "edits": [{"op": "modify", "path": "file", "content": "bmV3"}],
    });
    let path = format!("{SOURCE}/edits");
    let mut rename = edit.clone();
    rename["edits"] = json!([{"op": "rename", "from": "file", "to": "renamed"}]);
    for denied in [edit.clone(), rename] {
        let response = http.request("POST", &path, &reader, Some(denied), Some(Uuid::new_v4()));
        tokio::select! {
            response = response => assert_eq!(response.0, 403, "{response:?}"),
            () = async {
                while http.git_slots.available_permits() == 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            } => panic!("read-only edit acquired the scheduler slot"),
        }
    }
    assert_eq!(http.git_slots.available_permits(), 1);

    let mut oversized = edit.clone();
    oversized["message"] = json!("oversized edit ".repeat(100));
    assert!(oversized.to_string().len() > 1024);
    tokio::select! {
        response = http.request("POST", &path, &session, Some(oversized), Some(Uuid::new_v4())) => {
            assert_eq!(response.0, 413, "{response:?}");
        }
        () = async {
            while http.git_slots.available_permits() == 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        } => panic!("oversized fresh edit acquired the scheduler slot"),
    }
    assert_eq!(http.git_slots.available_permits(), 1);
    let (status, receipt, _, _) = http
        .request(
            "POST",
            "/api/v1/organizations/preview/repositories/second/edits",
            &session,
            Some(json!({
                "base": null,
                "expected_target": null,
                "target_ref": MAIN,
                "message": "edit another repository during rebuild",
                "edits": [{"op": "add", "path": "file", "content": "eA=="}],
            })),
            Some(Uuid::new_v4()),
        )
        .await;
    assert_eq!(status, 201, "{receipt}");
    assert!(!rebuild.is_finished());

    let expired = Uuid::new_v4();
    let request = http.request("POST", &path, &session, Some(edit.clone()), Some(expired));
    let mut request = std::pin::pin!(request);
    tokio::select! {
        response = &mut request => panic!("edit completed before acquiring its scheduler slot: {response:?}"),
        () = async {
            while http.git_slots.available_permits() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        } => {}
    }
    let other = http.request(
        "POST",
        &path,
        &session,
        Some(edit.clone()),
        Some(Uuid::new_v4()),
    );
    let (response, (busy, _, _, _)) = tokio::join!(&mut request, other);
    assert_eq!(busy, 503);
    assert_eq!(response.0, 408);
    let permit = tokio::time::timeout(Duration::from_millis(500), http.git_slots.acquire())
        .await
        .expect("expired edit must release its slot while rebuild still holds the lock")
        .unwrap();
    assert!(!rebuild.is_finished());
    blocker.commit().await.unwrap();
    assert_eq!(rebuild.await.unwrap().unwrap(), 1);
    assert_eq!(f.counts().await, (2, 0, 2, 2, 2, 2, 2));
    drop(permit);

    let (status, receipt, _, _) = http
        .request("POST", &path, &session, Some(edit), Some(Uuid::new_v4()))
        .await;
    assert_eq!(status, 201, "{receipt}");
    assert_eq!(f.counts().await, (3, 1, 3, 2, 3, 3, 3));
}
