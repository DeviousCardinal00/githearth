#[path = "support/database.rs"]
mod database;

#[path = "support/journal.rs"]
mod journal_support;
use journal_support::checkpoint_fixture;

use githearth_git::journal::{Journal, Kind, Record, Update};
use githearth_git::layout::ObjectFormat;
use githearth_server::{AppState, MIGRATOR, pushes};
use sqlx::{ConnectOptions, PgPool};
use std::str::FromStr;
use uuid::Uuid;

async fn pool() -> PgPool {
    let cfg = sqlx::postgres::PgConnectOptions::from_str(
        &std::env::var("GITHEARTH_TEST_DATABASE_URL").expect("set GITHEARTH_TEST_DATABASE_URL"),
    )
    .unwrap()
    .disable_statement_logging();
    let pool = PgPool::connect_with(cfg).await.unwrap();
    MIGRATOR.run(&pool).await.unwrap();
    pool
}

fn tag(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn sha1(c: char) -> String {
    format!("{:0>40}", c.to_string().repeat(40))
}

fn sha256(c: char) -> String {
    format!("{:0>64}", c.to_string().repeat(64))
}

async fn fixture(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
    let org_id = Uuid::new_v4();
    let actor = Uuid::new_v4();
    let repo_id = Uuid::new_v4();
    sqlx::query("INSERT INTO accounts (id,username,password_hash) VALUES ($1,$2,'hash')")
        .bind(actor)
        .bind(tag("actor"))
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id,slug,name) VALUES ($1,$2,'Test Org')")
        .bind(org_id)
        .bind(tag("org"))
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO repositories (id,organization_id,name,created_by,operation_id,status,visibility) VALUES ($1,$2,$3,$4,$5,'active','private')")
        .bind(repo_id)
        .bind(org_id)
        .bind("test-repo")
        .bind(actor)
        .bind(Uuid::new_v4())
        .execute(pool)
        .await
        .unwrap();
    (org_id, actor, repo_id)
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn apply_once_true_and_rows_created() {
    let pool = pool().await;
    let (_org, actor, repo_id) = fixture(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    let record = Record {
        sequence: 1,
        operation: Uuid::new_v4(),
        kind: Kind::Prepared,
        prepared_sequence: None,
        actor: Some(actor),
        principal: None,
        origin: None,
        updates: vec![Update {
            old: sha1('a'),
            new: sha1('b'),
            reference: "refs/heads/main".into(),
        }],
    };
    let (applied, _) = pushes::apply_committed(&mut conn, repo_id, &record)
        .await
        .unwrap();
    assert!(applied);

    let pc: i64 =
        sqlx::query_scalar("SELECT count(*) FROM repository_pushes WHERE repository_id=$1")
            .bind(repo_id)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(pc, 1);

    let rc: i64 = sqlx::query_scalar("SELECT count(*) FROM ref_updates WHERE repository_id=$1")
        .bind(repo_id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(rc, 1);

    let ac: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE kind='repository.pushed' AND actor_id=$1",
    )
    .bind(actor)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(ac, 1);

    let oc: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM outbox_events WHERE kind='repository.pushed' AND payload->>'repository_id' = $1",
    )
    .bind(repo_id.to_string())
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(oc, 1);

    let payload: serde_json::Value =
        sqlx::query_scalar("SELECT payload FROM outbox_events WHERE kind='repository.pushed' AND payload->>'repository_id' = $1")
            .bind(repo_id.to_string())            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(payload["repository_id"], repo_id.to_string());
    assert_eq!(payload["journal_sequence"], 1);
    assert_eq!(payload["actor_id"], actor.to_string());
    assert_eq!(payload["updates"].as_array().unwrap().len(), 1);

    let ja: i64 = sqlx::query_scalar("SELECT journal_applied FROM repositories WHERE id=$1")
        .bind(repo_id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(ja, 0, "apply_committed must not move the resume mark");

    drop(conn);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn apply_twice_no_duplicates() {
    let pool = pool().await;
    let (_org, actor, repo_id) = fixture(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    let record = Record {
        sequence: 1,
        operation: Uuid::new_v4(),
        kind: Kind::Prepared,
        prepared_sequence: None,
        actor: Some(actor),
        principal: None,
        origin: None,
        updates: vec![Update {
            old: sha1('0'),
            new: sha1('1'),
            reference: "refs/heads/main".into(),
        }],
    };
    assert!(
        pushes::apply_committed(&mut conn, repo_id, &record)
            .await
            .unwrap()
            .0
    );
    assert!(
        !pushes::apply_committed(&mut conn, repo_id, &record)
            .await
            .unwrap()
            .0
    );
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM repository_pushes WHERE repository_id=$1")
            .bind(repo_id)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(count, 1);
    drop(conn);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn out_of_order_keeps_highest_watermark() {
    let pool = pool().await;
    let (_org, actor, repo_id) = fixture(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    let r5 = Record {
        sequence: 5,
        operation: Uuid::new_v4(),
        kind: Kind::Prepared,
        prepared_sequence: None,
        actor: Some(actor),
        principal: None,
        origin: None,
        updates: vec![Update {
            old: sha1('0'),
            new: sha1('5'),
            reference: "refs/heads/main".into(),
        }],
    };
    let r3 = Record {
        sequence: 3,
        operation: Uuid::new_v4(),
        kind: Kind::Prepared,
        prepared_sequence: None,
        actor: Some(actor),
        principal: None,
        origin: None,
        updates: vec![Update {
            old: sha1('0'),
            new: sha1('3'),
            reference: "refs/heads/feature".into(),
        }],
    };
    assert!(
        pushes::apply_committed(&mut conn, repo_id, &r5)
            .await
            .unwrap()
            .0
    );
    assert!(
        pushes::apply_committed(&mut conn, repo_id, &r3)
            .await
            .unwrap()
            .0
    );
    let ja: i64 = sqlx::query_scalar("SELECT journal_applied FROM repositories WHERE id=$1")
        .bind(repo_id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(ja, 0, "out-of-order applies must not move the resume mark");
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM repository_pushes WHERE repository_id=$1")
            .bind(repo_id)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(count, 2);
    drop(conn);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn all_invalid_cases_table_driven() {
    let pool = pool().await;
    let (_org, actor, repo_id) = fixture(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    let good_oid = sha1('g');

    let cases: Vec<(&str, Record)> = vec![
        (
            "wrong kind (Committed)",
            Record {
                sequence: 1,
                operation: Uuid::new_v4(),
                kind: Kind::Committed,
                prepared_sequence: None,
                actor: Some(actor),
                principal: None,
                origin: None,
                updates: vec![Update {
                    old: good_oid.clone(),
                    new: good_oid.clone(),
                    reference: "refs/heads/main".into(),
                }],
            },
        ),
        (
            "empty updates",
            Record {
                sequence: 1,
                operation: Uuid::new_v4(),
                kind: Kind::Prepared,
                prepared_sequence: None,
                actor: Some(actor),
                principal: None,
                origin: None,
                updates: vec![],
            },
        ),
        (
            "no actor",
            Record {
                sequence: 1,
                operation: Uuid::new_v4(),
                kind: Kind::Prepared,
                prepared_sequence: None,
                actor: None,
                principal: None,
                origin: None,
                updates: vec![Update {
                    old: good_oid.clone(),
                    new: good_oid.clone(),
                    reference: "refs/heads/main".into(),
                }],
            },
        ),
        (
            "bad old oid",
            Record {
                sequence: 1,
                operation: Uuid::new_v4(),
                kind: Kind::Prepared,
                prepared_sequence: None,
                actor: Some(actor),
                principal: None,
                origin: None,
                updates: vec![Update {
                    old: "short".into(),
                    new: good_oid.clone(),
                    reference: "refs/heads/main".into(),
                }],
            },
        ),
        (
            "bad new oid",
            Record {
                sequence: 1,
                operation: Uuid::new_v4(),
                kind: Kind::Prepared,
                prepared_sequence: None,
                actor: Some(actor),
                principal: None,
                origin: None,
                updates: vec![Update {
                    old: good_oid.clone(),
                    new: "short".into(),
                    reference: "refs/heads/main".into(),
                }],
            },
        ),
        (
            "mixed OID lengths",
            Record {
                sequence: 1,
                operation: Uuid::new_v4(),
                kind: Kind::Prepared,
                prepared_sequence: None,
                actor: Some(actor),
                principal: None,
                origin: None,
                updates: vec![Update {
                    old: good_oid.clone(),
                    new: "b".repeat(64),
                    reference: "refs/heads/main".into(),
                }],
            },
        ),
        (
            "bad ref namespace",
            Record {
                sequence: 1,
                operation: Uuid::new_v4(),
                kind: Kind::Prepared,
                prepared_sequence: None,
                actor: Some(actor),
                principal: None,
                origin: None,
                updates: vec![Update {
                    old: good_oid.clone(),
                    new: good_oid,
                    reference: "refs/notes/commits".into(),
                }],
            },
        ),
    ];
    for (label, rec) in cases {
        let err = pushes::apply_committed(&mut conn, repo_id, &rec)
            .await
            .unwrap_err();
        assert!(
            matches!(err, pushes::PushError::Invalid(_)),
            "case '{label}' should be Invalid, got {err:?}"
        );
    }
    drop(conn);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn advance() {
    let pool = pool().await;
    let (_org, _actor, repo_id) = fixture(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    pushes::advance(&mut conn, repo_id, 7).await.unwrap();
    let ja: i64 = sqlx::query_scalar("SELECT journal_applied FROM repositories WHERE id=$1")
        .bind(repo_id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(ja, 7);
    pushes::advance(&mut conn, repo_id, 3).await.unwrap();
    let ja: i64 = sqlx::query_scalar("SELECT journal_applied FROM repositories WHERE id=$1")
        .bind(repo_id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(ja, 7);
    drop(conn);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn applied_through() {
    let pool = pool().await;
    let (_org, _actor, repo_id) = fixture(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        pushes::applied_through(&mut conn, repo_id).await.unwrap(),
        0
    );
    pushes::advance(&mut conn, repo_id, 42).await.unwrap();
    assert_eq!(
        pushes::applied_through(&mut conn, repo_id).await.unwrap(),
        42
    );
    drop(conn);
    pool.close().await;
}

async fn replay_state(pool: &PgPool, storage: &tempfile::TempDir) -> AppState {
    let config = githearth_server::config::Config {
        database_url: std::env::var("GITHEARTH_TEST_DATABASE_URL").unwrap(),
        storage_root: storage.path().canonicalize().unwrap(),
        ..Default::default()
    };
    AppState::new(pool.clone(), config).await.unwrap()
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn replay_rejects_invalid_recovery_markers_after_journal_rotation() {
    let pool = pool().await;
    let storage = tempfile::tempdir().unwrap();
    let state = replay_state(&pool, &storage).await;

    for (remove_archive, reason) in [
        (false, "prepared sequence does not match the marker"),
        (true, "archived journal sequence 2 is missing"),
    ] {
        let (_, actor, repository) = fixture(&pool).await;
        let operation = Uuid::new_v4();
        let repo = state
            .storage
            .create(repository, operation, ObjectFormat::Sha1)
            .unwrap();
        let mut journal = Journal::open(&repo).unwrap();
        journal
            .append_prepared(operation, Some(actor), vec![], None)
            .unwrap();
        let commit = journal.append_marker(operation, Kind::Committed).unwrap();
        let retained = Uuid::new_v4();
        journal
            .append_prepared(retained, Some(actor), vec![], None)
            .unwrap();
        let applied = journal.append_marker(retained, Kind::Committed).unwrap();
        journal.rotate(0, commit).unwrap();
        let forged = journal
            .append_recovered_marker(operation, Kind::Aborted, commit)
            .unwrap();
        drop(journal);
        checkpoint_fixture(&pool, repository, &repo).await;
        if remove_archive {
            std::fs::remove_file(repo.join("githearth/journal.1")).unwrap();
        }
        let mut conn = pool.acquire().await.unwrap();
        pushes::advance(&mut conn, repository, applied)
            .await
            .unwrap();
        let error = pushes::replay(&state, repository).await.unwrap_err();
        assert!(matches!(error, pushes::ReplayError::Journal(_)), "{error}");
        assert!(error.to_string().contains(reason), "{error}");
        assert_eq!(
            pushes::applied_through(&mut conn, repository)
                .await
                .unwrap(),
            applied,
            "replay advanced past invalid outcome {forged}"
        );
    }
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn replay_checks_the_ref_of_a_pending_marker_for_an_archived_preparation() {
    let pool = pool().await;
    let storage = tempfile::tempdir().unwrap();
    let state = replay_state(&pool, &storage).await;
    let (_, actor, repository) = fixture(&pool).await;
    let operation = Uuid::new_v4();
    let repo = state
        .storage
        .create(repository, operation, ObjectFormat::Sha1)
        .unwrap();
    let _lock = state.storage.lock_repository(repository).await.unwrap();
    let reference = "refs/heads/main";
    let mut journal = Journal::open(&repo).unwrap();
    let prepared = journal
        .append_prepared(
            operation,
            Some(actor),
            vec![Update {
                old: sha1('a'),
                new: sha1('b'),
                reference: reference.into(),
            }],
            None,
        )
        .unwrap();
    journal
        .append_recovered_marker(operation, Kind::Committed, prepared)
        .unwrap();
    journal.rotate(0, prepared).unwrap();
    checkpoint_fixture(&pool, repository, &repo).await;
    std::fs::write(repo.join(reference), format!("{}\n", sha1('a'))).unwrap();
    let mut conn = pool.acquire().await.unwrap();
    pushes::advance(&mut conn, repository, prepared)
        .await
        .unwrap();

    let error = pushes::replay(&state, repository).await.unwrap_err();
    assert!(
        matches!(
            error,
            pushes::ReplayError::Diverged { sequence, .. } if sequence == prepared
        ),
        "{error}"
    );
    assert_eq!(
        pushes::applied_through(&mut conn, repository)
            .await
            .unwrap(),
        prepared
    );
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn replay_skips_missing_archives_for_applied_recovery_markers() {
    let pool = pool().await;
    let storage = tempfile::tempdir().unwrap();
    let state = replay_state(&pool, &storage).await;
    let (_, actor, repository) = fixture(&pool).await;
    let operation = Uuid::new_v4();
    let repo = state
        .storage
        .create(repository, operation, ObjectFormat::Sha1)
        .unwrap();
    let _lock = state.storage.lock_repository(repository).await.unwrap();
    let reference = "refs/heads/main";
    let prepared = Journal::open(&repo)
        .unwrap()
        .append_prepared(
            operation,
            Some(actor),
            vec![Update {
                old: sha1('0'),
                new: sha1('a'),
                reference: reference.into(),
            }],
            None,
        )
        .unwrap();
    std::fs::write(repo.join(reference), format!("{}\n", sha1('a'))).unwrap();
    checkpoint_fixture(&pool, repository, &repo).await;
    assert_eq!(
        pushes::replay(&state, repository).await.unwrap().committed,
        1
    );

    let mut journal = Journal::open(&repo).unwrap();
    let marker = journal.records_after(prepared).next().unwrap();
    assert_eq!(marker.kind, Kind::Committed);
    assert_eq!(marker.prepared_sequence, Some(prepared));
    let marker_sequence = marker.sequence;
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        pushes::applied_through(&mut conn, repository)
            .await
            .unwrap(),
        prepared
    );
    journal.rotate(0, prepared).unwrap();
    // The first replay appended the marker after reading the journal. A
    // second pass verifies it against the archive and advances the cursor.
    assert_eq!(
        pushes::replay(&state, repository).await.unwrap().committed,
        0
    );
    assert_eq!(
        pushes::applied_through(&mut conn, repository)
            .await
            .unwrap(),
        marker_sequence
    );
    std::fs::remove_file(repo.join(format!("githearth/journal.{prepared}"))).unwrap();

    let ordinary = Uuid::new_v4();
    let ordinary_prepared = journal
        .append_prepared(
            ordinary,
            Some(actor),
            vec![Update {
                old: sha1('a'),
                new: sha1('b'),
                reference: reference.into(),
            }],
            None,
        )
        .unwrap();
    std::fs::write(repo.join(reference), format!("{}\n", sha1('b'))).unwrap();
    let tail = journal.append_marker(ordinary, Kind::Committed).unwrap();
    drop(journal);
    checkpoint_fixture(&pool, repository, &repo).await;

    assert_eq!(
        pushes::replay(&state, repository).await.unwrap().committed,
        1
    );
    assert_eq!(
        pushes::applied_through(&mut conn, repository)
            .await
            .unwrap(),
        tail
    );
    let sequences: Vec<i64> = sqlx::query_scalar(
        "SELECT journal_sequence FROM repository_pushes WHERE repository_id=$1 ORDER BY journal_sequence",
    )
    .bind(repository)
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    assert_eq!(sequences, [prepared as i64, ordinary_prepared as i64]);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn sha256_oid_accepted() {
    let pool = pool().await;
    let (_org, actor, repo_id) = fixture(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    let record = Record {
        sequence: 1,
        operation: Uuid::new_v4(),
        kind: Kind::Prepared,
        prepared_sequence: None,
        actor: Some(actor),
        principal: None,
        origin: None,
        updates: vec![Update {
            old: sha256('a'),
            new: sha256('b'),
            reference: "refs/heads/main".into(),
        }],
    };
    assert!(
        pushes::apply_committed(&mut conn, repo_id, &record)
            .await
            .unwrap()
            .0
    );
    drop(conn);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn check_constraints_in_database() {
    let pool = pool().await;
    let (_org, actor, repo_id) = fixture(&pool).await;

    // journal_sequence must be > 0 via CHECK
    let err = sqlx::query(
        "INSERT INTO repository_pushes (repository_id,journal_sequence,operation_id,actor_id) VALUES ($1,0,$2,$3)",
    )
    .bind(repo_id)
    .bind(Uuid::new_v4())
    .bind(actor)
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(
        err.as_database_error()
            .is_some_and(|e| e.code().as_deref() == Some("23514")),
        "CHECK constraint failed"
    );

    // ref_name must start with refs/heads/ or refs/tags/
    let seq = 99;
    sqlx::query("INSERT INTO repository_pushes (repository_id,journal_sequence,operation_id,actor_id) VALUES ($1,$2,$3,$4)")
        .bind(repo_id)
        .bind(seq)
        .bind(Uuid::new_v4())
        .bind(actor)
        .execute(&pool)
        .await
        .unwrap();
    let err = sqlx::query(
        "INSERT INTO ref_updates (repository_id,journal_sequence,ref_name,old_oid,new_oid) VALUES ($1,$2,'badref',$3,$4)",
    )
    .bind(repo_id)
    .bind(seq)
    .bind(sha1('a'))
    .bind(sha1('b'))
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(
        err.as_database_error()
            .is_some_and(|e| e.code().as_deref() == Some("23514")),
        "ref_name CHECK failed"
    );

    // oid must be 40 or 64 hex chars
    let err = sqlx::query(
        "INSERT INTO ref_updates (repository_id,journal_sequence,ref_name,old_oid,new_oid) VALUES ($1,$2,'refs/heads/main','bad',$3)",
    )
    .bind(repo_id)
    .bind(seq)
    .bind(sha1('b'))
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(
        err.as_database_error()
            .is_some_and(|e| e.code().as_deref() == Some("23514")),
        "oid CHECK failed"
    );

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn opposite_fork_pushes_cancel_auto_merge_in_chain_order() {
    use std::time::Duration;

    let pool = pool().await;
    let mut tenants = [fixture(&pool).await, fixture(&pool).await];
    tenants.sort_unstable_by_key(|&(org, _, _)| org);
    let [(low_org, _, _), (high_org, _, _)] = tenants;
    let mut pulls = Vec::new();
    let mut pushes = Vec::new();
    for i in 0..tenants.len() {
        let (source_org, pusher, _) = tenants[i];
        let (_, enabler, target) = tenants[1 - i];
        let source = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO repositories
             (id, organization_id, name, created_by, operation_id, status, visibility, parent_repository_id)
             VALUES ($1, $2, 'fork', $3, $4, 'active', 'private', $5)",
        )
        .bind(source)
        .bind(source_org)
        .bind(pusher)
        .bind(Uuid::new_v4())
        .bind(target)
        .execute(&pool)
        .await
        .unwrap();
        let pull = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO pull_requests (id, repository_id, number, title, author_id,
                 source_repository_id, source_branch, target_branch)
             VALUES ($1, $2, 1, 'Fork pull', $3, $4, 'feature', 'main')",
        )
        .bind(pull)
        .bind(target)
        .bind(pusher)
        .bind(source)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO auto_merges (pull_request_id, method, source_oid, enabled_by)
             VALUES ($1, 'merge', $2, $3)",
        )
        .bind(pull)
        .bind(sha1('a'))
        .bind(enabler)
        .execute(&pool)
        .await
        .unwrap();
        // Materialize both chains before the test takes the lower lock.
        sqlx::query(
            "INSERT INTO audit_events (id, organization_id, actor_id, kind)
             VALUES ($1, $2, $3, 'test.fixture')",
        )
        .bind(Uuid::new_v4())
        .bind(source_org)
        .bind(pusher)
        .execute(&pool)
        .await
        .unwrap();
        pulls.push(pull);
        pushes.push((
            source,
            Record {
                sequence: 1,
                operation: Uuid::new_v4(),
                kind: Kind::Prepared,
                prepared_sequence: None,
                actor: Some(pusher),
                principal: None,
                origin: None,
                updates: vec![Update {
                    old: sha1('a'),
                    new: sha1('b'),
                    reference: "refs/heads/feature".into(),
                }],
            },
        ));
    }

    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT chain FROM audit_chain WHERE chain = $1 FOR UPDATE")
        .bind(low_org)
        .execute(&mut *gate)
        .await
        .unwrap();
    let mut running = Vec::new();
    for (repository, record) in pushes {
        let mut conn = pool.acquire().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        running.push(tokio::spawn(async move {
            pushes::apply_committed(&mut conn, repository, &record).await
        }));
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let waiting: bool =
                    sqlx::query_scalar("SELECT cardinality(pg_blocking_pids($1)) > 0")
                        .bind(pid)
                        .fetch_one(&pool)
                        .await
                        .unwrap();
                if waiting {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("replay is blocked on the lower audit chain");
    }

    sqlx::query("SELECT chain FROM audit_chain WHERE chain = $1 FOR UPDATE NOWAIT")
        .bind(high_org)
        .execute(&mut *gate)
        .await
        .expect("neither replay took the higher chain first");
    gate.commit().await.unwrap();
    for task in running {
        let (inserted, retargeted) = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("replay completed")
            .unwrap()
            .unwrap();
        assert!(inserted);
        assert!(retargeted.is_empty());
    }
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auto_merges WHERE pull_request_id = ANY($1)")
            .bind(&pulls)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
    for (org, _, _) in tenants {
        let events: Vec<String> = sqlx::query_scalar(
            "SELECT kind FROM audit_events WHERE organization_id = $1 AND kind <> 'test.fixture'
             ORDER BY kind",
        )
        .bind(org)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            events,
            ["pull_request.auto_merge_cancelled", "repository.pushed"]
        );
    }
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn legacy_journal_is_anchored_once_and_a_rotated_torn_frame_is_restored() {
    use sqlx::migrate::Migrate;
    use std::io::Write;

    let database = database::DisposableDatabase::fresh("journal_upgrade").await;
    let pool = PgPool::connect_with(database.options().clone())
        .await
        .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    conn.ensure_migrations_table().await.unwrap();
    for migration in MIGRATOR
        .iter()
        .take_while(|migration| migration.version < 70)
    {
        conn.apply(migration).await.unwrap();
    }
    drop(conn);
    let (_, actor, repository) = fixture(&pool).await;
    let storage = tempfile::tempdir().unwrap();
    let state = replay_state(&pool, &storage).await;
    let operation = Uuid::new_v4();
    let repo = state
        .storage
        .create(repository, operation, ObjectFormat::Sha1)
        .unwrap();
    let mut journal = Journal::open(&repo).unwrap();
    let main = "refs/heads/main";
    let prepared = journal
        .append_prepared(
            operation,
            Some(actor),
            vec![Update {
                old: sha1('0'),
                new: sha1('a'),
                reference: main.into(),
            }],
            None,
        )
        .unwrap();
    let marker = journal.append_marker(operation, Kind::Committed).unwrap();
    std::fs::write(repo.join(main), format!("{}\n", sha1('a'))).unwrap();
    {
        let mut conn = pool.acquire().await.unwrap();
        let record = journal.records_after(0).next().unwrap();
        pushes::apply_committed(&mut conn, repository, record)
            .await
            .unwrap();
        pushes::advance(&mut conn, repository, prepared)
            .await
            .unwrap();
    }
    let file = repo.join("githearth/journal");
    let original = std::fs::read(&file).unwrap();
    let duplicate = repo.join("githearth/journal.1");
    // Legacy rotation wrote directly to journal.1 before renaming the live
    // file. The archive is torn while the full preparation is still live.
    std::fs::write(&duplicate, &original[..20]).unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .unwrap()
        .write_all(&[2, 0])
        .unwrap();
    drop(journal);

    MIGRATOR.run(&pool).await.unwrap();
    let error = githearth_server::journal_auth::anchor_legacy_journals(&state, false)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("require an offline cutover"));
    let legacy_socket = storage
        .path()
        .canonicalize()
        .unwrap()
        .join("run/hook-legacy.sock");
    let legacy = tokio::net::UnixListener::bind(&legacy_socket).unwrap();
    let error = githearth_server::journal_auth::anchor_legacy_journals(&state, true)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("cannot fence legacy hook service")
    );
    drop(legacy);
    assert_eq!(std::fs::read(&duplicate).unwrap(), &original[..20]);

    let mut corrupt = original[..20].to_vec();
    corrupt[19] ^= 1;
    std::fs::write(&duplicate, corrupt).unwrap();
    let error = githearth_server::journal_auth::anchor_legacy_journals(&state, true)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("journal authentication failed"));
    std::fs::write(&duplicate, &original[..20]).unwrap();
    githearth_server::journal_auth::anchor_legacy_journals(&state, true)
        .await
        .unwrap();
    assert!(!duplicate.exists());
    assert_eq!(std::fs::read(&file).unwrap(), original);
    {
        let _guard = state.storage.lock_repository(repository).await.unwrap();
        assert_eq!(
            pushes::replay(&state, repository).await.unwrap().committed,
            0
        );
    }

    // Keep an applied prefix in an archive, and authenticate the live suffix
    // against that checkpoint after a simulated interrupted write.
    let mut journal = Journal::open(&repo).unwrap();
    let op2 = Uuid::new_v4();
    journal
        .append_prepared(
            op2,
            Some(actor),
            vec![Update {
                old: sha1('a'),
                new: sha1('b'),
                reference: main.into(),
            }],
            None,
        )
        .unwrap();
    std::fs::write(repo.join(main), format!("{}\n", sha1('b'))).unwrap();
    let tail = journal.append_marker(op2, Kind::Committed).unwrap();
    journal.rotate(0, marker).unwrap();
    drop(journal);
    checkpoint_fixture(&pool, repository, &repo).await;
    let original = std::fs::read(&file).unwrap();
    std::fs::write(&file, &original[..original.len() - 3]).unwrap();
    {
        let _guard = state.storage.lock_repository(repository).await.unwrap();
        assert_eq!(
            pushes::replay(&state, repository).await.unwrap().committed,
            1
        );
    }
    assert_eq!(std::fs::read(&file).unwrap(), original);
    assert_eq!(githearth_git::journal::verify(&repo).unwrap(), tail);

    // A full-size, CRC-valid replacement at the same position cannot be
    // repaired as a torn tail or accepted against the head digest.
    let image = Journal::inspect(&repo, false).unwrap();
    let last = image.live_frames().last().unwrap();
    let mut replacement = last.record().clone();
    replacement.operation = Uuid::new_v4();
    let replacement = githearth_git::journal::Frame::encode(replacement).unwrap();
    let mut rewritten = original[..original.len() - last.bytes().len()].to_vec();
    rewritten.extend_from_slice(replacement.bytes());
    assert_eq!(rewritten.len(), original.len());
    std::fs::write(&file, &rewritten).unwrap();
    assert_eq!(githearth_git::journal::verify(&repo).unwrap(), tail);
    {
        let _guard = state.storage.lock_repository(repository).await.unwrap();
        assert!(matches!(
            pushes::replay(&state, repository).await,
            Err(pushes::ReplayError::Journal(
                githearth_git::journal::JournalError::Unauthenticated { .. }
            ))
        ));
    }
    assert_eq!(std::fs::read(&file).unwrap(), rewritten);
    std::fs::write(&file, &original).unwrap();

    let op3 = Uuid::new_v4();
    Journal::open(&repo)
        .unwrap()
        .append_prepared(op3, Some(actor), vec![], None)
        .unwrap();
    githearth_server::journal_auth::anchor_legacy_journals(&state, false)
        .await
        .unwrap();
    {
        let _guard = state.storage.lock_repository(repository).await.unwrap();
        assert!(
            pushes::replay(&state, repository)
                .await
                .unwrap_err()
                .to_string()
                .contains("journal authentication failed")
        );
    }
    pool.close().await;
}
