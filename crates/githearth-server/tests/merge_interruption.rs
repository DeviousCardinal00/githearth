//! Protected-merge recovery across independent AppState instances and a restored database.

#[path = "support/database.rs"]
mod database;
#[path = "support/migrated_database.rs"]
mod migrated_database;

#[path = "support/journal.rs"]
mod journal_support;
use journal_support::checkpoint_fixture;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use githearth_git::journal::{self, Journal, Kind, Origin, Update};
use githearth_server::{
    AppState,
    backup::{RestoreOptions, run_backup, run_restore},
    config::Config,
    connect,
    merge::{MergeOutcome, execute_intent, fail_after_candidate},
    merge_worker, reconcile, router,
};
use http_body_util::BodyExt;
use migrated_database::TestDb;
use serde_json::{Value, json};
use sqlx::{ConnectOptions, PgPool, postgres::PgConnectOptions};
use std::{
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
    str::FromStr,
};
use tower::ServiceExt;
use uuid::Uuid;

async fn request(
    state: &AppState,
    token: &str,
    method: &str,
    path: &str,
    key: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json");
    if let Some(key) = key {
        req = req.header("idempotency-key", key);
    }
    let response = router(state.clone())
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = if status == StatusCode::NO_CONTENT {
        assert!(bytes.is_empty());
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, body)
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.test",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

async fn account(pool: &PgPool, name: &str) -> (Uuid, String) {
    let id: Uuid = sqlx::query_scalar("INSERT INTO accounts (id,username,password_hash) VALUES (gen_random_uuid(),$1,'unused') RETURNING id")
        .bind(name).fetch_one(pool).await.unwrap();
    let token = Uuid::new_v4().simple().to_string().repeat(2);
    sqlx::query("INSERT INTO sessions (token_hash,account_id,expires_at) VALUES (sha256($1::bytea),$2,now()+interval '1 hour')")
        .bind(&token).bind(id).execute(pool).await.unwrap();
    (id, token)
}

struct Fixture {
    db: TestDb,
    temp: tempfile::TempDir,
    state: AppState,
    config: Config,
    owner: Uuid,
    token: String,
    reviewer: String,
    repo: Uuid,
    pull: Uuid,
    head: String,
    target: String,
}

impl Fixture {
    const REPO: &str = "/api/v1/organizations/recovery/repositories/merge";
    const PULL: &str = "/api/v1/organizations/recovery/repositories/merge/pulls/1";

    async fn new(queue: bool) -> Self {
        let db = TestDb::new().await;
        let temp = tempfile::tempdir().unwrap();
        let key = temp.path().join("installation-key");
        githearth_server::secrets::generate_raw_key_file(&key).unwrap();
        let bind = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let config = Config {
            database_url: db.url.clone(),
            storage_root: temp.path().join("storage"),
            hook_program: PathBuf::from(env!("CARGO_BIN_EXE_githearth-server")),
            installation_key_file: key,
            backup_snapshot_mode: "fence".into(),
            bind,
            ssh_enabled: false,
            ..Config::default()
        };
        githearth_server::installation::migrate(&db.pool, &config, |_| Ok(()))
            .await
            .unwrap();
        let state = AppState::new(db.pool.clone(), config.clone())
            .await
            .unwrap();
        let (owner, token) = account(&db.pool, "owner").await;
        let (reviewer_id, reviewer) = account(&db.pool, "reviewer").await;
        let org: Uuid = sqlx::query_scalar("INSERT INTO organizations (id,slug,name) VALUES (gen_random_uuid(),'recovery','Recovery') RETURNING id")
            .fetch_one(&db.pool).await.unwrap();
        for (id, membership, grant) in [(owner, "owner", "owner"), (reviewer_id, "member", "write")]
        {
            sqlx::query(
                "INSERT INTO memberships (organization_id,account_id,role) VALUES ($1,$2,$3)",
            )
            .bind(org)
            .bind(id)
            .bind(membership)
            .execute(&db.pool)
            .await
            .unwrap();
            sqlx::query("INSERT INTO grants (id,role,subject_kind,subject_id,scope_kind,scope_id,granted_by) VALUES (gen_random_uuid(),$1,'account',$2,'organization',$3,$4)")
                .bind(grant).bind(id).bind(org).bind(owner).execute(&db.pool).await.unwrap();
        }
        let (code, repo) = request(
            &state,
            &token,
            "POST",
            "/api/v1/organizations/recovery/repositories",
            None,
            json!({"name":"merge"}),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{repo}");
        let repo = uuid(&repo["id"]);
        let work = temp.path().join("work");
        std::fs::create_dir(&work).unwrap();
        git(&work, &["init", "-b", "main"]);
        std::fs::write(work.join("base"), "base\n").unwrap();
        git(&work, &["add", "base"]);
        git(&work, &["commit", "-m", "base"]);
        let target = git(&work, &["rev-parse", "HEAD"]);
        git(&work, &["checkout", "-b", "feature"]);
        std::fs::write(work.join("feature"), "tested change\n").unwrap();
        git(&work, &["add", "feature"]);
        git(&work, &["commit", "-m", "feature"]);
        let head = git(&work, &["rev-parse", "HEAD"]);
        let bare = state.storage.repository_path(repo);
        git(
            &bare,
            &[
                "fetch",
                work.to_str().unwrap(),
                "refs/heads/main:refs/heads/main",
                "refs/heads/feature:refs/heads/feature",
            ],
        );
        let (code, pull) = request(&state, &token, "POST", &format!("{}/pulls", Self::REPO), None,
            json!({"title":"Recover this candidate","source_branch":"feature","target_branch":"main"})).await;
        assert_eq!(code, StatusCode::CREATED, "{pull}");
        let (code, rule) = request(
            &state,
            &token,
            "POST",
            &format!("{}/protection", Self::REPO),
            None,
            json!({"pattern":"main","require_pull_request":true,"require_merge_queue":queue,
                "required_approvals":1,"required_status_checks":["ci"]}),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{rule}");
        Self {
            db,
            temp,
            state,
            config,
            owner,
            token,
            reviewer,
            repo,
            pull: uuid(&pull["id"]),
            head,
            target,
        }
    }

    async fn restart(&mut self) {
        // A new pool, storage locks, router and admission socket use only durable state.
        self.state = AppState::new(connect(&self.config).await.unwrap(), self.config.clone())
            .await
            .unwrap();
    }

    fn bare(&self) -> PathBuf {
        self.state.storage.repository_path(self.repo)
    }

    fn tip(&self) -> String {
        git(&self.bare(), &["rev-parse", "refs/heads/main"])
    }

    async fn post(&self, suffix: &str, key: Option<&str>, body: Value) -> (StatusCode, Value) {
        request(
            &self.state,
            &self.token,
            "POST",
            &format!("{}{suffix}", Self::PULL),
            key,
            body,
        )
        .await
    }

    async fn prepare(&self) -> Value {
        let (code, body) = self.post("/merge_candidate", Some("preparation"), json!({
            "method":"merge", "expected_head_oid":self.head, "expected_target_oid":self.target
        })).await;
        assert_eq!(code, StatusCode::CREATED, "{body}");
        assert_ne!(oid(&body), self.head);
        assert_ne!(oid(&body), self.target);
        body
    }

    async fn review(&self, candidate: &Value) -> Value {
        let (code, body) = request(
            &self.state,
            &self.reviewer,
            "POST",
            &format!("{}/reviews", Self::PULL),
            Some("review"),
            json!({"candidate_id":candidate["id"],"commit_id":oid(candidate),"verdict":"approved"}),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{body}");
        body
    }

    async fn check(&self, candidate: &Value, status: &str, key: Option<&str>) -> Value {
        let (code, body) = request(
            &self.state,
            &self.token,
            "POST",
            &format!("{}/commits/{}/statuses", Self::REPO, oid(candidate)),
            key,
            json!({"candidate_id":candidate["id"],"context":"ci","state":status}),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{body}");
        body
    }

    async fn merge(&self) -> (StatusCode, Value) {
        self.post(
            "/merge",
            Some("merge"),
            json!({"method":"merge","expected_head_oid":self.head}),
        )
        .await
    }

    async fn admit(&self, candidate: &Value) -> Uuid {
        let (code, body) = self.merge().await;
        assert_eq!(code, StatusCode::CREATED, "{body}");
        assert_eq!(body["candidate_id"], candidate["id"]);
        assert_eq!(body["candidate_oid"], oid(candidate));
        uuid(&body["operation_id"])
    }

    async fn ready(&self) -> (Value, Uuid) {
        let candidate = self.prepare().await;
        self.review(&candidate).await;
        self.check(&candidate, "success", None).await;
        let operation = self.admit(&candidate).await;
        (candidate, operation)
    }

    async fn drain(&self) -> usize {
        merge_worker::run_once(&self.state, Some(self.repo))
            .await
            .unwrap()
    }

    async fn reconcile(&self) {
        reconcile::reconcile_once(&self.state, &mut Default::default())
            .await
            .unwrap();
    }

    async fn intent(&self, op: Uuid) -> (String, Option<Uuid>, Option<String>, Option<String>) {
        sqlx::query_as("SELECT state,candidate_id,candidate_oid,result_oid FROM merge_intents WHERE operation_id=$1")
            .bind(op).fetch_one(&self.state.pool).await.unwrap()
    }

    async fn count(&self, query: &str) -> i64 {
        sqlx::query_scalar(query)
            .fetch_one(&self.state.pool)
            .await
            .unwrap()
    }

    async fn tree(&self, candidate: &Value) -> Value {
        let (code, tree) = request(
            &self.state,
            &self.token,
            "GET",
            &format!("{}/tree/{}", Self::REPO, oid(candidate)),
            None,
            Value::Null,
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{tree}");
        assert_eq!(tree["id"], oid(candidate));
        tree
    }

    async fn assert_evidence(&self, candidate: &Value) {
        let (code, reviews) = request(
            &self.state,
            &self.token,
            "GET",
            &format!("{}/reviews", Self::PULL),
            None,
            Value::Null,
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{reviews}");
        let [review] = reviews["items"].as_array().unwrap().as_slice() else {
            panic!("{reviews}")
        };
        assert_eq!(review["candidate_id"], candidate["id"]);
        assert_eq!(review["commit_id"], oid(candidate));
        assert_eq!(review["verdict"], "approved");
        let checks: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT DISTINCT candidate_id,commit_id FROM commit_statuses WHERE repository_id=$1 AND context='ci' AND state='success'")
            .bind(self.repo).fetch_all(&self.state.pool).await.unwrap();
        assert_eq!(
            checks,
            [(uuid(&candidate["id"]), oid(candidate).to_owned())]
        );
    }

    async fn assert_published(&self, candidate: &Value, op: Uuid) {
        assert_eq!(self.tip(), oid(candidate));
        self.assert_evidence(candidate).await;
        assert_eq!(
            self.intent(op).await,
            (
                "merged".into(),
                Some(uuid(&candidate["id"])),
                Some(oid(candidate).into()),
                Some(oid(candidate).into())
            )
        );
        let (code, pull) = request(
            &self.state,
            &self.token,
            "GET",
            Self::PULL,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{pull}");
        assert_eq!(pull["state"], "merged");
        let updates: Vec<(String, String)> = sqlx::query_as(
            "SELECT old_oid,new_oid FROM ref_updates WHERE repository_id=$1 AND ref_name='refs/heads/main'")
            .bind(self.repo).fetch_all(&self.state.pool).await.unwrap();
        assert_eq!(updates, [(self.target.clone(), oid(candidate).to_owned())]);
        assert_eq!(
            self.count("SELECT count(*) FROM audit_events WHERE kind='pull_request.merged'")
                .await,
            1
        );
        assert_eq!(
            self.count("SELECT count(*) FROM outbox_events WHERE kind='pull_request.merged'")
                .await,
            1
        );
        let journal = Journal::open(&self.bare()).unwrap();
        let records: Vec<_> = journal
            .records_after(0)
            .filter(|r| r.origin == Some(Origin::Merge))
            .collect();
        let [prepared] = records.as_slice() else {
            panic!("{records:?}")
        };
        assert_eq!(prepared.operation, op);
        assert_eq!(prepared.updates[0].new, oid(candidate));
        assert_eq!(
            journal
                .records_after(0)
                .filter(|r| r.operation == op && r.kind == Kind::Committed)
                .count(),
            1
        );
        let cursor: i64 =
            sqlx::query_scalar("SELECT journal_applied FROM repositories WHERE id=$1")
                .bind(self.repo)
                .fetch_one(&self.state.pool)
                .await
                .unwrap();
        assert_eq!(cursor as u64, journal::verify(&self.bare()).unwrap());
    }

    async fn sql(&self, sql: &str) {
        sqlx::raw_sql(sql).execute(&self.state.pool).await.unwrap();
    }

    async fn finish(self) {
        drop(self.state);
        self.db.pool.close().await;
    }
}

fn uuid(value: &Value) -> Uuid {
    value.as_str().unwrap().parse().unwrap()
}

fn oid(candidate: &Value) -> &str {
    candidate["candidate_oid"].as_str().unwrap()
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn preparation_and_evidence_survive_restarts_after_successful_responses() {
    let mut f = Fixture::new(false).await;
    let candidate = f.prepare().await;
    let tree = f.tree(&candidate).await;
    f.restart().await;
    assert_eq!(f.prepare().await, candidate);
    let (code, preparations) = request(
        &f.state,
        &f.token,
        "GET",
        &format!("{}/merge_candidate", Fixture::PULL),
        None,
        Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{preparations}");
    assert_eq!(preparations, json!([candidate]));
    assert_eq!(f.tree(&candidate).await, tree);
    assert_eq!(f.merge().await.0, StatusCode::FORBIDDEN);
    assert_eq!(f.drain().await, 0);
    assert_eq!(f.tip(), f.target);
    let review = f.review(&candidate).await;
    assert_eq!(f.merge().await.0, StatusCode::FORBIDDEN);
    let check = f.check(&candidate, "success", Some("ci")).await;
    f.restart().await;
    assert_eq!(f.review(&candidate).await, review);
    assert_eq!(f.check(&candidate, "success", Some("ci")).await, check);
    assert_eq!(f.count("SELECT count(*) FROM commit_statuses").await, 1);
    f.assert_evidence(&candidate).await;
    assert_eq!(f.tip(), f.target);
    let operation = f.admit(&candidate).await;
    fail_after_candidate(operation);
    assert_eq!(f.drain().await, 1);
    assert_eq!(f.intent(operation).await.0, "executing");
    assert_eq!(f.tip(), f.target);
    f.restart().await;
    f.sql("UPDATE merge_intents SET lease_expires_at=now()")
        .await;
    assert_eq!(f.drain().await, 1);
    assert_eq!(f.admit(&candidate).await, operation);
    assert_eq!(f.drain().await, 0);
    f.assert_published(&candidate, operation).await;
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL and pg_dump/pg_restore"]
async fn published_candidate_is_reconciled_on_source_and_after_restore() {
    let mut f = Fixture::new(false).await;
    let (candidate, op) = f.ready().await;
    let tree = f.tree(&candidate).await;

    // Fail the metadata COMMIT after the real reference-transaction hook records
    // publication and the replay transaction has attempted all of its writes.
    f.sql(
        "CREATE FUNCTION interrupt_merge_commit() RETURNS trigger LANGUAGE plpgsql AS
           $$ BEGIN RAISE EXCEPTION 'interrupted merge metadata commit'; END $$;
           CREATE CONSTRAINT TRIGGER interrupt_merge_commit AFTER INSERT ON outbox_events
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.kind='pull_request.merged')
           EXECUTE FUNCTION interrupt_merge_commit();",
    )
    .await;
    assert_eq!(f.drain().await, 1);
    assert_eq!(f.tip(), oid(&candidate));
    assert_eq!(f.intent(op).await.0, "executing");
    assert_eq!(f.count("SELECT count(*) FROM ref_updates").await, 0);
    assert_eq!(
        f.count("SELECT count(*) FROM outbox_events WHERE kind='pull_request.merged'")
            .await,
        0
    );
    f.sql("DROP TRIGGER interrupt_merge_commit ON outbox_events; DROP FUNCTION interrupt_merge_commit();").await;

    let bare = f.bare();
    let mut journal = Journal::open(&bare).unwrap();
    let aborted = Uuid::new_v4();
    let aborted_sequence = journal
        .append_prepared(
            aborted,
            Some(f.owner),
            vec![Update {
                reference: "refs/heads/aborted".into(),
                old: f.target.clone(),
                new: f.head.clone(),
            }],
            None,
        )
        .unwrap();
    let other = Uuid::new_v4();
    journal
        .append_prepared(
            other,
            Some(f.owner),
            vec![Update {
                reference: "refs/heads/other".into(),
                old: "0".repeat(f.head.len()),
                new: f.head.clone(),
            }],
            None,
        )
        .unwrap();
    git(&bare, &["update-ref", "refs/heads/other", &f.head]);
    journal.append_marker(other, Kind::Committed).unwrap();
    journal.append_marker(aborted, Kind::Aborted).unwrap();
    drop(journal);
    checkpoint_fixture(&f.state.pool, f.repo, &bare).await;

    let archive = f.temp.path().join("recovery.backup");
    let passphrase = b"test backup passphrase";
    // The live ref digest agrees with the snapshot even when the abort lies.
    git(
        &bare,
        &["update-ref", "refs/heads/aborted", oid(&candidate)],
    );
    let Err(error) = run_backup(&f.config, None, passphrase, &archive).await else {
        panic!("backup accepted a contradictory late abort");
    };
    assert!(
        format!("{error:#}").contains(&format!("journal diverged at sequence {aborted_sequence}")),
        "{error:#}"
    );
    assert!(!archive.exists());
    git(&bare, &["update-ref", "refs/heads/aborted", &f.target]);

    // A later legitimate update supplies the abort's boundary value even
    // though the snapshot holds the new tip.
    let mut journal = Journal::open(&bare).unwrap();
    let follow_up = Uuid::new_v4();
    let follow_up_sequence = journal
        .append_prepared(
            follow_up,
            Some(f.owner),
            vec![Update {
                reference: "refs/heads/aborted".into(),
                old: f.target.clone(),
                new: f.head.clone(),
            }],
            None,
        )
        .unwrap();
    git(
        &bare,
        &["update-ref", "refs/heads/aborted", &f.head, &f.target],
    );
    journal.append_marker(follow_up, Kind::Committed).unwrap();
    drop(journal);
    checkpoint_fixture(&f.state.pool, f.repo, &bare).await;

    let source_checkpoint: (i64, Vec<u8>) = sqlx::query_as(
        "SELECT sequence, digest FROM repository_journal_heads WHERE repository_id = $1",
    )
    .bind(f.repo)
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    run_backup(&f.config, None, passphrase, &archive)
        .await
        .unwrap();
    f.restart().await;
    f.reconcile().await;
    f.reconcile().await;
    f.assert_published(&candidate, op).await;

    let destination = format!("githearth_restore_{}", Uuid::new_v4().simple());
    let database_url = PgConnectOptions::from_str(&f.db.url)
        .unwrap()
        .database(&destination)
        .to_url_lossy()
        .to_string();
    let config_path = f.temp.path().join("restored.toml");
    run_restore(&RestoreOptions {
        archive,
        passphrase: passphrase.to_vec(),
        database_url,
        config_path: config_path.clone(),
        storage_root: Some(f.temp.path().join("restored")),
        ssh_host_key_path: None,
        accept_shredded: false,
    })
    .await
    .unwrap();
    let config = Config::load(Some(&config_path)).unwrap();
    let restored = AppState::new(connect(&config).await.unwrap(), config)
        .await
        .unwrap();
    let source = std::mem::replace(&mut f.state, restored);
    assert_eq!(f.intent(op).await.0, "executing");
    assert_eq!(f.tip(), oid(&candidate));
    f.assert_evidence(&candidate).await;
    assert_eq!(f.tree(&candidate).await, tree);
    f.reconcile().await;
    f.reconcile().await;
    assert_eq!(f.drain().await, 0);
    assert_eq!(
        execute_intent(&f.state, op).await.unwrap(),
        MergeOutcome::AlreadyMerged {
            oid: oid(&candidate).into()
        }
    );
    f.assert_published(&candidate, op).await;
    let actual_checkpoint: (i64, Vec<u8>) = sqlx::query_as(
        "SELECT sequence, digest FROM repository_journal_heads WHERE repository_id = $1",
    )
    .bind(f.repo)
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(actual_checkpoint, source_checkpoint);
    Journal::open(&f.bare())
        .unwrap()
        .rotate(0, source_checkpoint.0 as u64)
        .unwrap();
    {
        let _guard = f.state.storage.lock_repository(f.repo).await.unwrap();
        githearth_server::pushes::replay(&f.state, f.repo)
            .await
            .unwrap();
    }
    assert_eq!(
        f.count("SELECT count(*) FROM ref_updates WHERE ref_name='refs/heads/other'")
            .await,
        1
    );
    let updates: Vec<i64> = sqlx::query_scalar(
        "SELECT journal_sequence FROM ref_updates WHERE ref_name='refs/heads/aborted'",
    )
    .fetch_all(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(updates, [follow_up_sequence as i64]);
    f.state.pool.close().await;
    sqlx::query(&format!("DROP DATABASE \"{destination}\" WITH (FORCE)"))
        .execute(&f.db.pool)
        .await
        .unwrap();
    f.state = source;
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL and pg_dump/pg_restore"]
async fn replay_and_backup_reject_contradictory_recovery_markers() {
    enum Case {
        GapBeforeAbort,
        GapAfterAbort,
        AdjacentFalseCommit,
    }

    const REF: &str = "refs/heads/history";
    for case in [
        Case::AdjacentFalseCommit,
        Case::GapBeforeAbort,
        Case::GapAfterAbort,
    ] {
        let f = Fixture::new(false).await;
        let bare = f.bare();
        let tree = git(&bare, &["rev-parse", "refs/heads/main^{tree}"]);
        let final_tip = git(&bare, &["commit-tree", &tree, "-m", "later tip"]);
        let mut journal = Journal::open(&bare).unwrap();
        let prepare = |journal: &mut Journal, reference: &str, old: &str, new: &str| {
            let operation = Uuid::new_v4();
            let sequence = journal
                .append_prepared(
                    operation,
                    Some(f.owner),
                    vec![Update {
                        reference: reference.into(),
                        old: old.into(),
                        new: new.into(),
                    }],
                    None,
                )
                .unwrap();
            (operation, sequence)
        };
        let (operation, _) = prepare(&mut journal, REF, &"0".repeat(40), &f.target);
        git(&bare, &["update-ref", REF, &f.target]);
        let applied = journal.append_marker(operation, Kind::Committed).unwrap();
        drop(journal);
        checkpoint_fixture(&f.state.pool, f.repo, &bare).await;
        f.reconcile().await;
        assert_eq!(
            f.count("SELECT journal_applied FROM repositories").await as u64,
            applied
        );

        let mut journal = Journal::open(&bare).unwrap();
        let sequence = match case {
            Case::AdjacentFalseCommit => {
                let (aborted, sequence) = prepare(&mut journal, REF, &f.target, &f.head);
                journal
                    .append_recovered_marker(aborted, Kind::Committed, sequence)
                    .unwrap();
                let (follow_up, _) = prepare(&mut journal, REF, &f.target, &final_tip);
                git(&bare, &["update-ref", REF, &final_tip, &f.target]);
                journal.append_marker(follow_up, Kind::Committed).unwrap();
                sequence
            }
            Case::GapBeforeAbort | Case::GapAfterAbort => {
                let (abort_old, follow_up_tip) = match case {
                    Case::GapBeforeAbort => (&f.head, &final_tip),
                    _ => (&f.target, &f.head),
                };
                let (aborted, sequence) = prepare(&mut journal, REF, abort_old, &"1".repeat(40));
                let (other, _) =
                    prepare(&mut journal, "refs/heads/other", &"0".repeat(40), &f.head);
                git(&bare, &["update-ref", "refs/heads/other", &f.head]);
                journal.append_marker(other, Kind::Committed).unwrap();
                journal.append_marker(aborted, Kind::Aborted).unwrap();
                let (follow_up, _) = prepare(&mut journal, REF, abort_old, follow_up_tip);
                journal.append_marker(follow_up, Kind::Committed).unwrap();
                if matches!(case, Case::GapAfterAbort) {
                    // A later committed update skips the preceding value.
                    let (later, _) = prepare(&mut journal, REF, &f.target, &final_tip);
                    journal.append_marker(later, Kind::Committed).unwrap();
                }
                git(&bare, &["update-ref", REF, &final_tip]);
                sequence
            }
        };
        drop(journal);
        checkpoint_fixture(&f.state.pool, f.repo, &bare).await;

        let guard = f.state.storage.repository_lock(f.repo).lock_owned().await;
        assert!(matches!(
            githearth_server::pushes::replay(&f.state, f.repo).await,
            Err(githearth_server::pushes::ReplayError::Diverged { sequence: rejected, .. })
                if rejected == sequence
        ));
        drop(guard);
        assert_eq!(
            f.count("SELECT journal_applied FROM repositories").await as u64,
            applied
        );
        assert_eq!(f.count("SELECT count(*) FROM ref_updates").await, 1);

        let archive = f.temp.path().join("gap.backup");
        let Err(error) = run_backup(&f.config, None, b"test passphrase", &archive).await else {
            panic!("backup accepted a gap in the retained ref history");
        };
        assert!(
            format!("{error:#}").contains(&format!("journal diverged at sequence {sequence}")),
            "{error:#}"
        );
        assert!(!archive.exists());
        f.finish().await;
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn interrupted_replay_reuses_a_recovered_marker_behind_another_record() {
    let mut f = Fixture::new(false).await;
    let (candidate, op) = f.ready().await;
    f.sql("UPDATE merge_intents SET state='executing'").await;

    // Model a missing committed marker with an unrelated, already journaled
    // ref transaction behind it. Recovery can only append markers at the tail.
    let bare = f.bare();
    let mut journal = Journal::open(&bare).unwrap();
    let prepared_sequence = journal
        .append_prepared(
            op,
            Some(f.owner),
            vec![Update {
                reference: "refs/heads/main".into(),
                old: f.target.clone(),
                new: oid(&candidate).into(),
            }],
            Some(Origin::Merge),
        )
        .unwrap();
    git(
        &bare,
        &["update-ref", "refs/heads/main", oid(&candidate), &f.target],
    );
    let other = Uuid::new_v4();
    journal
        .append_prepared(
            other,
            Some(f.owner),
            vec![Update {
                reference: "refs/heads/other".into(),
                old: "0".repeat(f.head.len()),
                new: f.head.clone(),
            }],
            None,
        )
        .unwrap();
    git(&bare, &["update-ref", "refs/heads/other", &f.head]);
    journal.append_marker(other, Kind::Committed).unwrap();
    drop(journal);
    checkpoint_fixture(&f.state.pool, f.repo, &bare).await;

    // The merge metadata commits, but the replay cursor cannot advance.
    f.sql(
        "CREATE FUNCTION interrupt_cursor() RETURNS trigger LANGUAGE plpgsql AS
           $$ BEGIN RAISE EXCEPTION 'interrupted journal cursor'; END $$;
           CREATE TRIGGER interrupt_cursor BEFORE UPDATE OF journal_applied ON repositories
           FOR EACH ROW EXECUTE FUNCTION interrupt_cursor();",
    )
    .await;
    let tail = journal::verify(&bare).unwrap();
    f.reconcile().await;
    assert_eq!(f.intent(op).await.0, "merged");
    assert_eq!(f.count("SELECT journal_applied FROM repositories").await, 0);
    assert_eq!(journal::verify(&bare).unwrap(), tail + 1);
    f.restart().await;
    f.reconcile().await;
    assert_eq!(
        journal::verify(&bare).unwrap(),
        tail + 1,
        "a retry must reuse the recovered marker"
    );
    assert_eq!(f.count("SELECT journal_applied FROM repositories").await, 0);
    assert_eq!(f.count("SELECT count(*) FROM ref_updates").await, 1);

    git(&bare, &["update-ref", "refs/heads/main", &f.head]);
    let guard = f.state.storage.repository_lock(f.repo).lock_owned().await;
    assert!(matches!(
        githearth_server::pushes::replay(&f.state, f.repo).await,
        Err(githearth_server::pushes::ReplayError::Diverged { sequence, .. })
            if sequence == prepared_sequence
    ));
    drop(guard);
    assert_eq!(f.count("SELECT journal_applied FROM repositories").await, 0);
    git(&bare, &["update-ref", "refs/heads/main", oid(&candidate)]);

    f.sql(
        "DROP TRIGGER interrupt_cursor ON repositories;
         CREATE TRIGGER interrupt_other BEFORE INSERT ON ref_updates
         FOR EACH ROW WHEN (NEW.ref_name='refs/heads/other')
         EXECUTE FUNCTION interrupt_cursor();",
    )
    .await;
    f.reconcile().await;
    assert_eq!(
        f.count("SELECT journal_applied FROM repositories").await as u64,
        prepared_sequence,
        "the cursor must stop at the merge preparation until the intervening transaction applies"
    );
    assert_eq!(f.count("SELECT count(*) FROM ref_updates").await, 1);
    f.sql("DROP TRIGGER interrupt_other ON ref_updates; DROP FUNCTION interrupt_cursor();")
        .await;
    f.reconcile().await;
    f.reconcile().await;
    assert_eq!(
        f.count("SELECT count(*) FROM ref_updates WHERE ref_name='refs/heads/other'")
            .await,
        1,
        "the late marker must never skip the intervening transaction"
    );
    f.assert_published(&candidate, op).await;
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn non_atomic_push_reuses_the_first_recovered_marker_across_cursor_failures() {
    let f = Fixture::new(false).await;
    let bare = f.bare();
    let mut journal = Journal::open(&bare).unwrap();
    let operation = Uuid::new_v4();
    let prepare = |journal: &mut Journal, reference: &str| {
        journal
            .append_prepared(
                operation,
                Some(f.owner),
                vec![Update {
                    reference: reference.into(),
                    old: "0".repeat(40),
                    new: f.head.clone(),
                }],
                None,
            )
            .unwrap()
    };
    let first = prepare(&mut journal, "refs/heads/first");
    let second = prepare(&mut journal, "refs/heads/second");
    git(&bare, &["update-ref", "refs/heads/first", &f.head]);
    git(&bare, &["update-ref", "refs/heads/second", &f.head]);
    let tail = journal.append_marker(operation, Kind::Committed).unwrap();
    drop(journal);
    checkpoint_fixture(&f.state.pool, f.repo, &bare).await;

    f.sql(
        "CREATE FUNCTION interrupt_cursor() RETURNS trigger LANGUAGE plpgsql AS
           $$ BEGIN RAISE EXCEPTION 'interrupted journal cursor'; END $$;
           CREATE TRIGGER interrupt_cursor BEFORE UPDATE OF journal_applied ON repositories
           FOR EACH ROW EXECUTE FUNCTION interrupt_cursor();",
    )
    .await;
    for _ in 0..4 {
        f.reconcile().await;
        assert_eq!(journal::verify(&bare).unwrap(), tail + 1);
        assert_eq!(f.count("SELECT journal_applied FROM repositories").await, 0);
        assert_eq!(f.count("SELECT count(*) FROM ref_updates").await, 1);
    }
    let journal = Journal::open(&bare).unwrap();
    let recovered = journal.records_after(tail).next().unwrap();
    assert_eq!(recovered.prepared_sequence, Some(first));
    assert_eq!(recovered.kind, Kind::Committed);
    drop(journal);

    f.sql("DROP TRIGGER interrupt_cursor ON repositories;")
        .await;
    f.reconcile().await;
    f.reconcile().await;
    assert_eq!(
        f.count("SELECT journal_applied FROM repositories").await as u64,
        tail + 1
    );
    let sequences: Vec<i64> =
        sqlx::query_scalar("SELECT journal_sequence FROM ref_updates ORDER BY journal_sequence")
            .fetch_all(&f.state.pool)
            .await
            .unwrap();
    assert_eq!(sequences, [first as i64, second as i64]);
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn auto_merge_recovers_the_trigger_and_rechecks_evidence_after_a_worker_stops() {
    let mut f = Fixture::new(true).await;
    let candidate = f.prepare().await;
    f.review(&candidate).await;
    let (code, body) = f.post("/auto_merge", None, json!({"method":"merge"})).await;
    assert_eq!(code, StatusCode::CREATED, "{body}");

    // Roll back the trigger-to-intent handoff after writing the intent. The
    // check itself has already committed and must remain a durable trigger.
    f.sql(
        "CREATE FUNCTION interrupt_queue_commit() RETURNS trigger LANGUAGE plpgsql AS
           $$ BEGIN RAISE EXCEPTION 'interrupted queue handoff'; END $$;
           CREATE CONSTRAINT TRIGGER interrupt_queue_commit AFTER INSERT ON merge_intents
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION interrupt_queue_commit();",
    )
    .await;
    f.check(&candidate, "success", Some("ci")).await;
    assert_eq!(f.count("SELECT count(*) FROM merge_intents").await, 0);
    assert_eq!(f.count("SELECT count(*) FROM auto_merge_triggers").await, 1);
    assert_eq!(f.tip(), f.target);
    f.sql("DROP TRIGGER interrupt_queue_commit ON merge_intents; DROP FUNCTION interrupt_queue_commit();").await;
    f.restart().await;
    f.assert_evidence(&candidate).await;

    // Reclaim the trigger using the already committed evidence. Stop this
    // worker during candidate persistence, after the handoff has committed.
    f.sql(
        "CREATE FUNCTION interrupt_worker() RETURNS trigger LANGUAGE plpgsql AS
           $$ BEGIN RAISE EXCEPTION 'interrupted worker'; END $$;
           CREATE TRIGGER interrupt_worker BEFORE UPDATE OF candidate_oid ON merge_intents
           FOR EACH ROW EXECUTE FUNCTION interrupt_worker();",
    )
    .await;
    f.sql("UPDATE auto_merge_triggers SET run_after=now()")
        .await;
    assert_eq!(f.drain().await, 1);
    assert_eq!(f.count("SELECT count(*) FROM auto_merge_triggers").await, 0);
    let op: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM merge_intents WHERE pull_request_id=$1")
            .bind(f.pull)
            .fetch_one(&f.state.pool)
            .await
            .unwrap();
    assert_eq!(
        f.intent(op).await,
        (
            "executing".into(),
            Some(uuid(&candidate["id"])),
            Some(oid(&candidate).into()),
            None
        )
    );
    assert_eq!(f.tip(), f.target);
    f.sql("DROP TRIGGER interrupt_worker ON merge_intents; DROP FUNCTION interrupt_worker();")
        .await;
    f.restart().await;
    f.check(&candidate, "failure", None).await;
    f.sql("UPDATE merge_intents SET lease_expires_at=now()")
        .await;
    assert_eq!(f.drain().await, 1);
    assert_eq!(f.intent(op).await.0, "stale");
    assert_eq!(f.tip(), f.target);
    assert_eq!(journal::verify(&f.bare()).unwrap(), 0);
    f.check(&candidate, "success", None).await;
    assert_eq!(f.drain().await, 1);
    assert_eq!(f.drain().await, 0);
    let merged: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM merge_intents WHERE state='merged'")
            .fetch_one(&f.state.pool)
            .await
            .unwrap();
    assert_ne!(merged, op);
    assert_eq!(f.count("SELECT count(*) FROM merge_intents").await, 2);
    assert_eq!(f.count("SELECT count(*) FROM auto_merge_triggers").await, 0);
    assert_eq!(f.count("SELECT count(*) FROM auto_merges").await, 0);
    assert_eq!(
        f.count("SELECT count(*) FROM audit_events WHERE kind='pull_request.auto_merge_completed'")
            .await,
        1
    );
    f.assert_published(&candidate, merged).await;
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL and pg_dump/pg_restore"]
async fn replay_and_backup_reject_a_checksum_valid_ref_cycle() {
    let f = Fixture::new(false).await;
    let bare = f.bare();
    assert_eq!(f.tip(), f.target);

    let mut journal = Journal::open(&bare).unwrap();
    for (old, new) in [(&f.target, &f.head), (&f.head, &f.target)] {
        let operation = Uuid::new_v4();
        let prepared = journal
            .append_prepared(
                operation,
                Some(f.owner),
                vec![Update {
                    reference: "refs/heads/main".into(),
                    old: old.clone(),
                    new: new.clone(),
                }],
                None,
            )
            .unwrap();
        journal
            .append_recovered_marker(operation, Kind::Committed, prepared)
            .unwrap();
    }
    drop(journal);
    assert_eq!(journal::verify(&bare).unwrap(), 4);
    assert_eq!(f.tip(), f.target);

    {
        let _guard = f.state.storage.lock_repository(f.repo).await.unwrap();
        let error = githearth_server::pushes::replay(&f.state, f.repo)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("journal authentication failed"),
            "{error}"
        );
    }
    assert_eq!(f.count("SELECT journal_applied FROM repositories").await, 0);
    assert_eq!(f.count("SELECT count(*) FROM ref_updates").await, 0);

    let archive = f.temp.path().join("forged-cycle.backup");
    let Err(error) = run_backup(&f.config, None, b"test passphrase", &archive).await else {
        panic!("backup accepted an unanchored ref cycle");
    };
    assert!(
        format!("{error:#}").contains("journal authentication failed"),
        "{error:#}"
    );
    assert!(!archive.exists());
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn checkpoint_failure_backs_off_and_retry_forces_synchronous_commit() {
    let mut f = Fixture::new(false).await;
    let (candidate, op) = f.ready().await;
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    f.sql(&format!(
        r#"ALTER DATABASE "{database}" SET synchronous_commit = off"#
    ))
    .await;
    f.restart().await;
    let default_commit: String = sqlx::query_scalar("SHOW synchronous_commit")
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(default_commit, "off");

    // Fail the checkpoint and refuse the previous worker's compensating
    // UPDATE, as PostgreSQL would during an outage that outlasts the hook.
    f.sql(
        "CREATE FUNCTION test_checkpoint_commit() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'checkpoint temporarily unavailable' USING ERRCODE = '58000'; END $$;
         CREATE CONSTRAINT TRIGGER test_checkpoint_commit AFTER UPDATE ON repository_journal_heads
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_checkpoint_commit();
         CREATE FUNCTION reject_refund() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'database still unavailable for refund' USING ERRCODE = '58000'; END $$;
         CREATE TRIGGER reject_refund BEFORE UPDATE OF lease_attempt ON merge_intents
         FOR EACH ROW WHEN (NEW.lease_attempt < OLD.lease_attempt) EXECUTE FUNCTION reject_refund();",
    )
    .await;
    for claim in 1..=6 {
        assert_eq!(f.drain().await, 1);
        let (state, attempt, failures, backed_off): (String, i32, i32, bool) = sqlx::query_as(
            "SELECT state, lease_attempt, chargeable_failures, lease_expires_at > now() + interval '10 seconds'
             FROM merge_intents WHERE operation_id = $1",
        )
        .bind(op)
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
        assert_eq!(
            (state.as_str(), attempt, failures, backed_off),
            ("executing", claim, 0, true)
        );
        assert_eq!(f.tip(), f.target);
        assert_eq!(
            f.count("SELECT count(*) FROM repository_quota_reservations")
                .await,
            0,
            "a failed checkpoint must release its unused reservation"
        );
        f.sql("UPDATE merge_intents SET lease_expires_at = now() - interval '1 second'")
            .await;
    }

    f.sql(
        "CREATE OR REPLACE FUNCTION test_checkpoint_commit() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF current_setting('synchronous_commit') <> 'on' THEN
                 RAISE EXCEPTION 'checkpoint commit is asynchronous';
             END IF;
             RETURN NEW;
         END $$;",
    )
    .await;
    assert_eq!(f.drain().await, 1);
    f.assert_published(&candidate, op).await;
    let default_commit: String = sqlx::query_scalar("SHOW synchronous_commit")
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(default_commit, "off");
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn lost_checkpoint_commit_reply_releases_guard_and_reconciles_before_retry() {
    use sqlx::postgres::PgSslMode;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    let f = Fixture::new(false).await;
    let (candidate, op) = f.ready().await;
    let direct = PgConnectOptions::from_str(&f.db.url).unwrap();
    let upstream = (direct.get_host().to_owned(), direct.get_port());
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxied = direct
        .host("127.0.0.1")
        .port(proxy.local_addr().unwrap().port())
        .ssl_mode(PgSslMode::Disable)
        .to_url_lossy()
        .to_string();
    let stall_commit = Arc::new(AtomicBool::new(false));
    let proxy_task = tokio::spawn({
        let stall_commit = stall_commit.clone();
        async move {
            while let Ok((client, _)) = proxy.accept().await {
                let Ok(server) = TcpStream::connect(&upstream).await else {
                    continue;
                };
                client.set_nodelay(true).unwrap();
                server.set_nodelay(true).unwrap();
                let stall_commit = stall_commit.clone();
                tokio::spawn(async move {
                    let (mut from_client, mut to_client) = client.into_split();
                    let (mut from_server, mut to_server) = server.into_split();
                    let replies = async {
                        let mut updated_head = false;
                        loop {
                            // PostgreSQL backend messages have a one-byte tag and
                            // a big-endian length including the length field.
                            let tag = from_server.read_u8().await?;
                            let len = from_server.read_u32().await?;
                            let mut body = vec![0; (len - 4) as usize];
                            from_server.read_exact(&mut body).await?;
                            if tag == b'C' {
                                // Admission inserts a reservation in its own
                                // transaction. Stall the checkpoint's head update.
                                if body == b"UPDATE 1\0" {
                                    updated_head = true;
                                } else if body == b"COMMIT\0" || body == b"ROLLBACK\0" {
                                    if body == b"COMMIT\0"
                                        && updated_head
                                        && stall_commit.swap(false, Ordering::SeqCst)
                                    {
                                        // The checkpoint committed. Withhold its
                                        // reply until the client closes the socket.
                                        return std::future::pending::<std::io::Result<()>>().await;
                                    }
                                    updated_head = false;
                                }
                            }
                            to_client.write_u8(tag).await?;
                            to_client.write_u32(len).await?;
                            to_client.write_all(&body).await?;
                        }
                    };
                    tokio::select! {
                        _ = tokio::io::copy(&mut from_client, &mut to_server) => {}
                        _ = replies => {}
                    }
                });
            }
        }
    });

    let config = Config {
        database_url: proxied,
        database_max_connections: 1,
        ..f.config.clone()
    };
    let pool = connect(&config).await.unwrap();
    let state = AppState::new(pool.clone(), config).await.unwrap();
    let guard = state.storage.lock_repository(f.repo).await.unwrap();
    stall_commit.store(true, Ordering::SeqCst);
    let retry_state = state.clone();
    let repository = f.repo;
    let actor = f.owner;
    let old = f.target.clone();
    let new = oid(&candidate).to_owned();
    let update = tokio::task::spawn_blocking(move || {
        githearth_server::journal_auth::update_ref_expected(
            &state,
            repository,
            "refs/heads/main",
            &new,
            &old,
            op,
            actor,
            Origin::Merge,
            // Git exits before the callback's database deadline, so finish()
            // must resolve an in-flight callback rather than an already-set error.
            Duration::from_secs(6),
            Arc::new(guard),
        )
    });
    let error = timeout(Duration::from_secs(15), update)
        .await
        .expect("hook stalled past the database deadline")
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(&error, githearth_server::pushes::ReplayError::Database(sqlx::Error::Io(io))
            if io.kind() == std::io::ErrorKind::TimedOut),
        "{error}; proxy stalled checkpoint commit: {}",
        !stall_commit.load(Ordering::SeqCst)
    );
    assert!(!stall_commit.load(Ordering::SeqCst));
    assert_eq!(f.tip(), f.target);
    assert_eq!(journal::verify(&f.bare()).unwrap(), 0);
    assert_eq!(
        f.count("SELECT sequence FROM repository_journal_heads")
            .await,
        1
    );

    {
        let _guard = timeout(
            Duration::from_secs(2),
            retry_state.storage.lock_repository(f.repo),
        )
        .await
        .expect("stalled hook retained the repository guard")
        .unwrap();
        let replay = githearth_server::pushes::replay(&retry_state, f.repo)
            .await
            .unwrap();
        assert_eq!(replay.aborted, 1);
    }
    assert_eq!(f.drain().await, 1);
    assert_eq!(f.tip(), oid(&candidate));
    assert_eq!(f.intent(op).await.0, "merged");
    let journal = Journal::inspect(&f.bare(), false).unwrap();
    let kinds: Vec<_> = journal.records_after(0).map(|record| record.kind).collect();
    assert_eq!(
        kinds,
        [
            Kind::Prepared,
            Kind::Aborted,
            Kind::Prepared,
            Kind::Committed
        ]
    );
    drop(retry_state);
    pool.close().await;
    proxy_task.abort();
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn required_status_cannot_starve_merge_checkpoint_with_one_pool_slot() {
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    let f = Fixture::new(false).await;
    let (candidate, op) = f.ready().await;
    let config = Config {
        database_max_connections: 1,
        database_timeout_seconds: 1,
        ..f.config.clone()
    };
    let pool = connect(&config).await.unwrap();
    let state = AppState::new(pool.clone(), config).await.unwrap();

    // Hold Git after the merge has fenced its evidence but before the
    // prepared hook can issue a checkpoint.
    let hook = f.config.storage_root.join("hooks/reference-transaction");
    let original = std::fs::read_to_string(&hook).unwrap();
    let marker = f.temp.path().join("prepared");
    let release = f.temp.path().join("release");
    std::fs::write(
        &hook,
        format!(
            "#!/bin/sh\nif [ \"$1\" = prepared ]; then\n  touch '{}'\n  while [ ! -e '{}' ]; do sleep 0.02; done\nfi\n{}",
            marker.display(),
            release.display(),
            original.strip_prefix("#!/bin/sh\n").unwrap(),
        ),
    )
    .unwrap();
    let repository = f.repo;
    let merge_state = state.clone();
    let merge =
        tokio::spawn(async move { merge_worker::run_once(&merge_state, Some(repository)).await });
    timeout(Duration::from_secs(10), async {
        while !marker.exists() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("merge never reached the prepared hook");

    let route = format!("{}/commits/{}/statuses", Fixture::REPO, oid(&candidate));
    let token = f.token.clone();
    let candidate_id = candidate["id"].clone();
    let status = tokio::spawn(async move {
        request(
            &state,
            &token,
            "POST",
            &route,
            None,
            json!({"candidate_id":candidate_id,"context":"ci","state":"failure"}),
        )
        .await
    });
    let status_waiting = timeout(Duration::from_secs(5), async {
        loop {
            if f.count(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
                 AND pid IN (SELECT pid FROM pg_stat_activity WHERE datname = current_database())",
            )
            .await
                > 0
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let idle = pool.num_idle();
    std::fs::write(release, "").unwrap();
    status_waiting.expect("required status never waited on the publication fence");

    assert_eq!(
        timeout(Duration::from_secs(10), merge)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        1
    );
    let (code, body) = timeout(Duration::from_secs(10), status)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        idle, 0,
        "the status writer must occupy the general pool slot"
    );
    assert!(
        matches!(code, StatusCode::CREATED | StatusCode::CONFLICT),
        "{code}: {body}"
    );
    assert_eq!(f.intent(op).await.0, "merged");
    assert_eq!(f.tip(), oid(&candidate));
    assert_eq!(journal::verify(&f.bare()).unwrap(), 2);
    pool.close().await;
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn retry_cleans_ref_lock_left_by_killed_prepared_transaction() {
    let f = Fixture::new(false).await;
    let (candidate, op) = f.ready().await;
    let hook = f.config.storage_root.join("hooks/reference-transaction");
    let original = std::fs::read_to_string(&hook).unwrap();
    let body = original.strip_prefix("#!/bin/sh\n").unwrap();
    let checkpoint = body.replace("exec ", "");
    std::fs::write(
        &hook,
        format!(
            "#!/bin/sh\nif [ \"$1\" = prepared ]; then\n  {checkpoint}  status=$?\n  if [ \"$status\" = 0 ]; then kill -KILL \"$PPID\"; fi\n  exit \"$status\"\nfi\n{body}"
        ),
    )
    .unwrap();

    assert_eq!(f.drain().await, 1);
    assert_eq!(f.intent(op).await.0, "executing");
    assert_eq!(f.tip(), f.target);
    let lock = f.bare().join("refs/heads/main.lock");
    let head_lock = f.bare().join("HEAD.lock");
    assert!(lock.is_file());
    assert_eq!(journal::verify(&f.bare()).unwrap(), 1);
    std::fs::write(hook, original).unwrap();
    f.sql("UPDATE merge_intents SET lease_expires_at = now() - interval '1 second'")
        .await;

    assert_eq!(f.drain().await, 1);
    assert!(!lock.exists());
    assert!(!head_lock.exists());
    assert_eq!(f.tip(), oid(&candidate));
    assert_eq!(f.intent(op).await.0, "merged");
    let journal = Journal::inspect(&f.bare(), false).unwrap();
    let kinds: Vec<_> = journal.records_after(0).map(|record| record.kind).collect();
    assert_eq!(
        kinds,
        [
            Kind::Prepared,
            Kind::Aborted,
            Kind::Prepared,
            Kind::Committed
        ]
    );
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL and pg_dump"]
async fn stopped_backup_authenticates_and_recovers_checkpointed_tail() {
    let f = Fixture::new(false).await;
    let (_candidate, _op) = f.ready().await;
    assert_eq!(f.drain().await, 1);
    let bare = f.bare();
    let path = bare.join("githearth/journal");
    let original = std::fs::read(&path).unwrap();
    let journal = Journal::inspect(&bare, false).unwrap();
    let prepared = &journal.live_frames()[0];
    let prefix_len = prepared.bytes().len();

    let mut forged = prepared.record().clone();
    forged.operation = Uuid::new_v4();
    let forged = journal::Frame::encode(forged).unwrap();
    std::fs::write(&path, forged.bytes()).unwrap();
    let archive = f.temp.path().join("forged-tail.backup");
    let error = run_backup(&f.config, None, b"test passphrase", &archive)
        .await
        .err()
        .expect("backup accepted a forged prefix");
    assert!(format!("{error:#}").contains("journal authentication failed"));
    assert_eq!(std::fs::read(&path).unwrap(), forged.bytes());
    assert!(!archive.exists());

    for (label, len) in [("absent", prefix_len), ("torn", original.len() - 1)] {
        std::fs::write(&path, &original[..len]).unwrap();
        let archive = f.temp.path().join(format!("{label}-tail.backup"));
        let report = run_backup(&f.config, None, b"test passphrase", &archive)
            .await
            .unwrap();
        assert_eq!(report.repositories, 1);
        assert!(archive.is_file());
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL and pg_dump"]
async fn deletes_repair_checkpointed_tail_before_format_five_backup() {
    for (reconcile_delete, already_trashed) in [(false, false), (true, false), (true, true)] {
        let f = Fixture::new(false).await;
        let (_candidate, _op) = f.ready().await;
        assert_eq!(f.drain().await, 1);
        assert_eq!(journal::verify(&f.bare()).unwrap(), 2);
        let journal_path = f.bare().join("githearth/journal");
        let prepared_len = Journal::inspect(&f.bare(), false).unwrap().live_frames()[0]
            .bytes()
            .len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&journal_path)
            .unwrap()
            .set_len(prepared_len as u64)
            .unwrap();
        assert_eq!(journal::verify(&f.bare()).unwrap(), 1);

        if reconcile_delete {
            f.sql("UPDATE repositories SET status = 'deleting', updated_at = now() - interval '1 day'").await;
            if already_trashed {
                f.state.storage.trash(f.repo).unwrap();
            }
            f.reconcile().await;
        } else {
            let (status, _) = request(
                &f.state,
                &f.token,
                "DELETE",
                Fixture::REPO,
                None,
                Value::Null,
            )
            .await;
            assert_eq!(status, StatusCode::NO_CONTENT);
        }
        assert_eq!(
            f.count("SELECT count(*) FROM repositories WHERE status = 'deleted'")
                .await,
            1
        );
        let trash = f.state.storage.find_trash(f.repo).unwrap().unwrap();
        assert_eq!(journal::verify(&trash.path).unwrap(), 2);
        let archive = f.temp.path().join("deleted.backup");
        let report = run_backup(&f.config, None, b"test passphrase", &archive)
            .await
            .unwrap();
        assert_eq!(report.repositories, 1);
        assert!(archive.is_file());
        f.finish().await;
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn trash_expiry_retains_journal_archives_and_checkpoint_prefixes() {
    let f = Fixture::new(false).await;
    let (_candidate, _op) = f.ready().await;
    assert_eq!(f.drain().await, 1);
    {
        let _guard = f.state.storage.lock_repository(f.repo).await.unwrap();
        Journal::open(&f.bare()).unwrap().rotate(0, 1).unwrap();
    }
    let (code, _) = request(
        &f.state,
        &f.token,
        "DELETE",
        Fixture::REPO,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::NO_CONTENT);
    let trash = f.state.storage.find_trash(f.repo).unwrap().unwrap();
    let age = trash.seconds - f.config.trash_retention_seconds - 2;
    let expired = trash
        .path
        .with_file_name(format!("{}.{age}.git", f.repo.simple()));
    std::fs::rename(&trash.path, &expired).unwrap();
    {
        // Interrupt expiry after moving the journal but before reclaiming Git.
        let _guard = f.state.storage.lock_repository(f.repo).await.unwrap();
        let entry = f.state.storage.find_trash(f.repo).unwrap().unwrap();
        f.state.storage.retain_trash_journal(&entry).unwrap();
        assert!(f.state.storage.find_trash(f.repo).unwrap().is_none());
        assert!(expired.join("objects").is_dir());
    }

    f.reconcile().await;
    assert!(!expired.exists());
    let evidence = f.state.storage.retained_journal(f.repo).unwrap().unwrap();
    assert!(evidence.join("githearth/journal.1").is_file());
    assert_eq!(journal::verify(&evidence).unwrap(), 2);
    assert_eq!(
        f.count("SELECT count(*) FROM repository_journal_prefixes")
            .await,
        2
    );
    f.finish().await;
}
