#[path = "support/database.rs"]
mod database;

use std::{
    fs::{self, File, FileTimes},
    os::unix::fs::symlink,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::http::StatusCode;
use database::TestDb;
use githearth_core::{RepositoryStatus, RevisionId};
use githearth_server::{
    Account, Actor,
    changesets::{ChangesetStore, FileChange, Publication, RefUpdate, Sweep},
    config::InstallationMode,
    repositories,
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

const MAIN: &str = "refs/heads/main";

struct Fixture {
    db: TestDb,
    root: tempfile::TempDir,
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
        Self {
            db,
            root,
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

    fn dir(&self) -> PathBuf {
        self.root
            .path()
            .join("scion-v1")
            .join(self.repository.simple().to_string())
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
    f.db.drop_db().await;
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
    f.db.drop_db().await;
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
    f.db.drop_db().await;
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
    f.db.drop_db().await;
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
    f.db.drop_db().await;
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
    f.db.drop_db().await;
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
    f.db.drop_db().await;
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
    f.db.drop_db().await;
}
