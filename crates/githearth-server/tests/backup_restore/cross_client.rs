//! Phase 10.2.b crosses Git HTTP, the edits and review APIs, and installation restore.

use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use std::os::unix::fs::{PermissionsExt, symlink};

const REPO: &str = "/api/v1/organizations/acme/repositories/widget";
const EDIT_KEY: &str = "cross-client-edit";
const MERGE_KEY: &str = "cross-client-merge";

struct Api<'a> {
    installation: &'a Installation,
    token: Option<&'a str>,
}

impl Api<'_> {
    fn get(&self, path: &str) -> Value {
        self.request("GET", path, None, None, 200)
    }

    fn post(&self, path: &str, body: Value, expected: u16) -> Value {
        self.request("POST", path, Some(&body.to_string()), None, expected)
    }

    fn post_keyed(&self, path: &str, body: &str, key: &str) -> Value {
        self.request("POST", path, Some(body), Some(key), 201)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        key: Option<&str>,
        expected: u16,
    ) -> Value {
        let headers = key.map(|key| [("Idempotency-Key", key)]);
        let (status, response) = http_with_headers(
            self.installation.http_port,
            method,
            path,
            self.token,
            body,
            headers.as_ref().map_or(&[], |headers| &headers[..]),
        );
        assert_eq!(status, expected, "{method} {path}: {response}");
        serde_json::from_str(&response).unwrap()
    }
}

fn oid(value: &Value) -> &str {
    value.as_str().expect("object ID")
}

fn git_text(work: &Path, args: &[&str]) -> String {
    stdout(&git_ok(args, work)).trim_end().to_owned()
}

fn resolve(client: &Path, revision: &str) -> String {
    git_text(client, &["rev-parse", revision])
}

fn assert_edit_tree(client: &Path, commit: &str, base: &str, expected_tree: &str) {
    assert_eq!(resolve(client, &format!("{commit}^")), base);
    assert_eq!(
        resolve(client, &format!("{commit}^{{tree}}")),
        expected_tree
    );
    let entries = git_text(
        client,
        &["ls-tree", "--format=%(objectmode) %(path)", commit],
    );
    assert_eq!(entries, "100644 guide.txt\n120000 launcher\n100755 run.sh");
}

fn fetch(client: &Path, installation: &Installation) {
    git_ok(
        &[
            "-c",
            "protocol.version=2",
            "fetch",
            &installation.url(),
            "refs/heads/main:refs/remotes/origin/main",
            "refs/heads/git-feature:refs/remotes/origin/git-feature",
        ],
        client,
    );
}

type RefUpdate = (Uuid, String, String, String);

fn ref_updates(installation: &Installation, repository: Uuid) -> Vec<RefUpdate> {
    runtime().block_on(async {
        let pool = sqlx::PgPool::connect(&installation.database.url)
            .await
            .unwrap();
        let rows = sqlx::query_as(
            "SELECT p.operation_id, u.ref_name, u.old_oid, u.new_oid
             FROM repository_pushes p JOIN ref_updates u USING (repository_id, journal_sequence)
             WHERE p.repository_id = $1 ORDER BY p.journal_sequence, u.ref_name",
        )
        .bind(repository)
        .fetch_all(&pool)
        .await
        .unwrap();
        pool.close().await;
        rows
    })
}

#[test]
fn cross_client_histories_and_candidate_evidence_survive_restore() {
    let mut source = Installation::new("cross");
    source.setup();
    // The merge-status polling loop can make up to 600 requests.
    source.append_config(
        "api_requests_per_account = 1000
api_requests_per_organization = 1000",
    );
    source.start();
    let repo = source.create_org_and_repo();
    let repository: Uuid = oid(&repo["id"]).parse().unwrap();
    let admin_token = source.login();
    let admin = Api {
        installation: &source,
        token: Some(&admin_token),
    };
    let reviewer_account = admin.post(
        "/api/v1/admin/accounts",
        json!({"username": "reviewer", "password": PASSWORD}),
        201,
    );
    admin.post(
        "/api/v1/organizations/acme/members",
        json!({"username": "reviewer", "role": "owner"}),
        201,
    );
    let reviewer_session = Api {
        installation: &source,
        token: None,
    }
    .post(
        "/api/v1/login",
        json!({"username": "reviewer", "password": PASSWORD}),
        200,
    );
    let reviewer = Api {
        installation: &source,
        token: Some(reviewer_session["token"].as_str().expect("login token")),
    };

    let writer = source.path.join("writer");
    prepare_work(&writer);
    let script = writer.join("run.sh");
    fs::write(&script, "#!/bin/sh\necho original\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(writer.join("obsolete.txt"), "obsolete\n").unwrap();
    symlink("run.sh", writer.join("shortcut")).unwrap();
    git_ok(&["add", "."], &writer);
    git_ok(&["commit", "-m", "Seed Git history"], &writer);
    git_ok(&["push", &source.url(), "main"], &writer);
    let base = resolve(&writer, "HEAD");

    // Build the expected tree independently in Git's index, then return to the
    // original tip so the later Git push and API edit diverge.
    let edited_script = "#!/bin/sh\necho edited\n";
    let guide = "Run the edited script.\n";
    fs::write(&script, edited_script).unwrap();
    fs::write(writer.join("guide.txt"), guide).unwrap();
    fs::remove_file(writer.join("obsolete.txt")).unwrap();
    fs::rename(writer.join("shortcut"), writer.join("launcher")).unwrap();
    git_ok(&["add", "-A"], &writer);
    let expected_tree = git_text(&writer, &["write-tree"]);
    git_ok(&["reset", "--hard", "HEAD"], &writer);

    let edit_path = format!("{REPO}/edits");
    let edit_body = json!({
        "base": base,
        "target_ref": "refs/heads/main",
        "expected_target": base,
        "message": "Edit the project through the API",
        "edits": [
            {"op": "modify", "path": "run.sh", "content": STANDARD.encode(edited_script)},
            {"op": "add", "path": "guide.txt", "content": STANDARD.encode(guide)},
            {"op": "rename", "from": "shortcut", "to": "launcher"},
            {"op": "delete", "path": "obsolete.txt"},
        ]
    })
    .to_string();
    let edit = admin.post_keyed(&edit_path, &edit_body, EDIT_KEY);
    let edit_oid = oid(&edit["commit"]);
    assert_eq!(edit["revision"], format!("git:sha1:{edit_oid}"));
    assert_eq!(edit["ref"], "refs/heads/main");
    let api_commit = admin.get(&format!("{REPO}/commit/{edit_oid}"));
    assert_eq!(api_commit["id"], edit_oid);
    assert_eq!(api_commit["parents"], json!([base]), "{api_commit}");

    let reader = source.path.join("reader");
    prepare_work(&reader);
    git_ok(&["fetch", &source.url(), "refs/heads/main"], &reader);
    assert_eq!(resolve(&reader, "FETCH_HEAD"), edit_oid);
    assert_edit_tree(&reader, edit_oid, &base, &expected_tree);

    admin.post(
        &format!("{REPO}/protection"),
        json!({
            "pattern": "main", "require_pull_request": true, "required_approvals": 1,
            "required_status_checks": ["ci"],
        }),
        201,
    );
    git_ok(&["switch", "-c", "git-feature"], &writer);
    fs::write(writer.join("git-feature.txt"), "Pushed by Git\n").unwrap();
    git_ok(&["add", "git-feature.txt"], &writer);
    git_ok(&["commit", "-m", "Publish the Git feature"], &writer);
    git_ok(&["push", &source.url(), "git-feature"], &writer);
    let git_head = resolve(&writer, "HEAD");
    let git_tree = resolve(&writer, "HEAD^{tree}");

    let pull = admin.post(
        &format!("{REPO}/pulls"),
        json!({
            "title": "Review a Git push", "source_branch": "git-feature", "target_branch": "main",
        }),
        201,
    );
    assert_eq!(pull["head_id"], git_head);
    assert_eq!(pull["base_id"], edit_oid);
    assert_eq!(pull["merge_candidate_required"], true);
    assert_ne!(pull["author_id"], reviewer_account["id"]);
    let pull_path = format!("{REPO}/pulls/{}", pull["number"]);
    let candidate = admin.post(
        &format!("{pull_path}/merge_candidate"),
        json!({
            "method": "merge", "expected_head_oid": git_head, "expected_target_oid": edit_oid,
        }),
        201,
    );
    let candidate_oid = oid(&candidate["candidate_oid"]);
    assert_eq!(candidate["source_oid"], git_head);
    assert_eq!(candidate["target_oid"], edit_oid);
    assert_ne!(candidate_oid, git_head);
    assert_ne!(candidate_oid, edit_oid);

    // The reviewer reads the prepared commit through the API before approving it.
    let inspected = reviewer.get(&format!("{REPO}/commit/{candidate_oid}"));
    assert_eq!(inspected["id"], candidate_oid);
    assert_eq!(
        inspected["parents"],
        json!([edit_oid, git_head]),
        "{inspected}"
    );
    let tree = reviewer.get(&format!("{REPO}/tree/{candidate_oid}"));
    let entries = tree["entries"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry["name"] == "git-feature.txt")
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry["name"] == "run.sh" && entry["mode"] == "100755")
    );

    let merge_path = format!("{pull_path}/merge");
    let merge_request = json!({"method": "merge", "expected_head_oid": git_head});
    let reviews_path = format!("{pull_path}/reviews");
    reviewer.post(
        &reviews_path,
        json!({"verdict": "approved", "commit_id": git_head, "candidate_id": candidate["id"]}),
        409,
    );

    let status_path = format!("{REPO}/commits/{candidate_oid}/statuses");
    let report_ci = |state: &str| {
        let status = admin.post(
            &status_path,
            json!({"context": "ci", "state": state, "candidate_id": candidate["id"]}),
            201,
        );
        assert_eq!(status["context"], "ci");
        assert_eq!(status["candidate_id"], candidate["id"]);
        assert_eq!(status["commit_id"], candidate_oid);
        assert_eq!(status["state"], state);
        status
    };
    let passed_before_review = report_ci("success");
    admin.post(&merge_path, merge_request.clone(), 403);

    // Supersede the passing check so the check gate is exercised with approval present.
    let pending = report_ci("pending");
    let review = reviewer.post(
        &reviews_path,
        json!({
            "verdict": "approved", "commit_id": candidate_oid, "candidate_id": candidate["id"],
            "body": "Reviewed the Git change on the prepared merge commit.",
        }),
        201,
    );
    assert_eq!(review["reviewer_id"], reviewer_account["id"]);
    assert_eq!(review["commit_id"], candidate_oid);
    assert_eq!(review["candidate_id"], candidate["id"]);
    assert_eq!(review["verdict"], "approved");
    admin.post(&merge_path, merge_request.clone(), 403);

    let status = report_ci("success");
    let merge_body = merge_request.to_string();
    let merge_receipt = admin.post_keyed(&merge_path, &merge_body, MERGE_KEY);

    let deadline = Instant::now() + Duration::from_secs(60);
    let merged = loop {
        let intent = admin.get(&merge_path);
        match intent["state"].as_str().unwrap() {
            "merged" => break intent,
            "queued" | "validating" | "executing" => {
                assert!(Instant::now() < deadline, "merge did not finish: {intent}");
                thread::sleep(Duration::from_millis(100));
            }
            _ => panic!("merge failed: {intent}"),
        }
    };
    assert_eq!(merged["result_oid"], candidate_oid);
    assert_eq!(merged["candidate_oid"], candidate_oid);
    assert_eq!(merged["candidate_id"], candidate["id"]);
    assert_eq!(merged["operation_id"], merge_receipt["operation_id"]);
    assert_eq!(merged["source_oid"], git_head);
    assert_eq!(merged["expected_target_oid"], edit_oid);

    fetch(&reader, &source);
    assert_eq!(resolve(&reader, "origin/main"), candidate_oid);
    assert_eq!(resolve(&reader, "origin/git-feature"), git_head);
    let published_tree = resolve(&reader, "origin/main^{tree}");
    let updates = ref_updates(&source, repository);
    assert_eq!(updates.len(), 4);
    assert_eq!(
        updates[1],
        (
            oid(&edit["operation_id"]).parse().unwrap(),
            "refs/heads/main".into(),
            base.clone(),
            edit_oid.into(),
        )
    );
    assert_eq!(updates[2].1, "refs/heads/git-feature");
    assert_eq!(updates[2].3, git_head);
    assert_eq!(
        updates[3],
        (
            oid(&merged["operation_id"]).parse().unwrap(),
            "refs/heads/main".into(),
            edit_oid.into(),
            candidate_oid.into(),
        )
    );

    let key = key_file(&source.path, "cross.key", "cross-client-passphrase");
    let archive = source.path.join("cross.ghbackup");
    source.maintenance("POST", githearth_server::maintenance::START_PATH);
    wait_drained(&source);
    let output = source.backup(&archive, &key);
    assert!(output.status.success(), "backup: {}", both(&output));
    source.stop();

    let mut restored = Installation::reserve("cross");
    let output = run(restore_command(
        &restored.config(),
        &archive,
        &restored.database.url,
        &restored.storage(),
        &restored.host_key(),
        Some(&key),
    ));
    assert!(output.status.success(), "restore: {}", both(&output));
    restored.http_port = source.http_port;
    restored.ssh_port = source.ssh_port;
    let code = recover_access(&restored.config());
    restored.start();
    redeem_admin(&restored, &code);

    let restored_reader = restored.path.join("reader");
    prepare_work(&restored_reader);
    let assert_restored_histories = || {
        fetch(&restored_reader, &restored);
        assert_eq!(resolve(&restored_reader, "origin/main"), candidate_oid);
        assert_eq!(
            resolve(&restored_reader, "origin/main^{tree}"),
            published_tree
        );
        assert_eq!(resolve(&restored_reader, "origin/main^1"), edit_oid);
        assert_eq!(resolve(&restored_reader, "origin/main^2"), git_head);
        assert_eq!(resolve(&restored_reader, "origin/git-feature"), git_head);
        assert_eq!(
            resolve(&restored_reader, "origin/git-feature^{tree}"),
            git_tree
        );
        assert_edit_tree(&restored_reader, edit_oid, &base, &expected_tree);
    };
    assert_restored_histories();

    let admin_token = restored.login();
    let admin = Api {
        installation: &restored,
        token: Some(&admin_token),
    };
    assert_eq!(admin.post_keyed(&edit_path, &edit_body, EDIT_KEY), edit);
    assert_eq!(
        admin.post_keyed(&merge_path, &merge_body, MERGE_KEY),
        merge_receipt
    );
    assert_restored_histories();
    assert_eq!(ref_updates(&restored, repository), updates);
    assert_eq!(admin.get(&pull_path)["state"], "merged");
    assert_eq!(admin.get(&reviews_path)["items"], json!([review]));
    assert_eq!(
        admin.get(&status_path),
        json!([status, pending, passed_before_review])
    );
    assert_eq!(admin.get(&merge_path), merged);
}
