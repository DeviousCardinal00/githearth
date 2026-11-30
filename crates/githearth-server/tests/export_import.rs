//! U30a: the export contract round-trips, and a round trip that cannot fail
//! is not evidence.
//!
//! The harness exports a real installation, imports it into a fresh
//! installation, exports that installation, and compares counts, checksums and
//! content. The seeded metadata is the ground truth: every record and field in
//! the export is parsed and compared against the source installation's database
//! rows, not merely against the second export. The source database is the
//! expected-value fixture; no acceptance assertion queries the imported
//! destination. Assertions read the two exports, the source rows and native
//! Git. The database is used to create the source installation, to read back
//! the expected metadata, and to reserve a fresh destination, as the backup
//! suite does.
//!
//! Deliberate failures damage one object's bytes, change a count in the
//! manifest, drop an object from the manifest (restating its part checksum),
//! alter one metadata field (restating the metadata part), and set an unknown
//! format version; every import must refuse before writing anything. Two more
//! cases damage the exported team name and swap the two grant ids, restating
//! the metadata part: a typed import cannot see either (the archive is
//! internally consistent), so the source-anchored harness must. A fork's parent
//! is checked in both UUID orders, because the export used to lose the parent
//! whose id sorted after its child's.

#[path = "support/database.rs"]
mod database;
use database::DisposableDatabase as Database;

use githearth_git::object_store::{FsObjectStore, ObjectKey, ObjectStore, TenantId};
use githearth_server::export::EXPORT_FORMAT_VERSION;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[path = "support/shutdown.rs"]
mod shutdown;

const PASSWORD: &str = "correct horse battery staple for export";

fn base_url() -> String {
    std::env::var("GITHEARTH_TEST_DATABASE_URL").expect(
        "set GITHEARTH_TEST_DATABASE_URL to a disposable PostgreSQL database; see docs/foundation.md",
    )
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn nonce() -> usize {
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Database commands take database-wide locks; do not run two at once.
static DB: Mutex<()> = Mutex::new(());

fn exclusive() -> std::sync::MutexGuard<'static, ()> {
    DB.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Database {
    fn new(label: &str) -> Self {
        let _one = exclusive();
        let name = Self::unique_name(&format!("githearth_u30a_{label}"));
        runtime().block_on(Self::create(&base_url(), name))
    }

    fn for_restore(label: &str) -> Self {
        let name = Self::unique_name(&format!("githearth_u30a_{label}"));
        Self::reserve(&base_url(), name)
    }

    fn exists_on_server(&self) -> bool {
        runtime().block_on(self.exists())
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn server() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_githearth-server"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("GITHEARTH_") {
            command.env_remove(name);
        }
    }
    command
}

fn run(mut command: Command) -> Output {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.output().unwrap()
}

fn run_with_stdin(mut command: Command, input: &[u8]) -> Output {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn both(output: &Output) -> String {
    format!(
        "{}\n{}",
        stdout(output),
        String::from_utf8_lossy(&output.stderr)
    )
}

struct Installation {
    path: PathBuf,
    database: Database,
    http_port: u16,
    ssh_port: u16,
    child: Option<Child>,
    log: PathBuf,
}

impl Installation {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("ghu30a-{}-{}-{label}", std::process::id(), nonce()));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let http_port = free_port();
        let mut ssh_port = free_port();
        while ssh_port == http_port {
            ssh_port = free_port();
        }
        Self {
            log: path.join("serve.log"),
            path,
            database: Database::new(label),
            http_port: http_port.max(1),
            ssh_port: ssh_port.max(1),
            child: None,
        }
    }

    fn config(&self) -> PathBuf {
        self.path.join("githearth/config.toml")
    }

    fn storage(&self) -> PathBuf {
        self.path.join("data/repositories")
    }

    fn host_key(&self) -> PathBuf {
        self.path.join("githearth/ssh_host_key")
    }

    fn setup(&self) {
        let _one = exclusive();
        let mut command = server();
        command.env("GITHEARTH_DATABASE_URL", &self.database.url);
        command.env("GITHEARTH_DATABASE_TIMEOUT_SECONDS", "5");
        command.args([
            "setup",
            "--config",
            self.config().to_str().unwrap(),
            "--storage-root",
            self.storage().to_str().unwrap(),
            "--http-port",
            &self.http_port.to_string(),
            "--ssh-port",
            &self.ssh_port.to_string(),
            "--ssh-host-key-path",
            self.host_key().to_str().unwrap(),
        ]);
        let output = run_with_stdin(command, PASSWORD.as_bytes());
        assert!(output.status.success(), "setup failed: {}", both(&output));
    }

    fn start(&mut self) {
        let log = fs::File::create(&self.log).unwrap();
        let err = log.try_clone().unwrap();
        let mut command = server();
        command
            .args(["--config", self.config().to_str().unwrap(), "serve"])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(err));
        let mut child = command.spawn().unwrap();
        assert!(
            wait_ready(&mut child, self.http_port),
            "serve never became ready: {}",
            fs::read_to_string(&self.log).unwrap_or_default()
        );
        self.child = Some(child);
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let status = shutdown::terminate(&mut child).unwrap();
            assert!(status.success(), "serve shut down with {status}");
        }
        wait_refused(self.http_port, self.ssh_port);
    }

    fn url(&self) -> String {
        let password = PASSWORD.replace(' ', "%20");
        format!(
            "http://admin:{password}@127.0.0.1:{}/acme/widget.git",
            self.http_port
        )
    }

    fn login(&self) -> String {
        let body = serde_json::json!({"username":"admin","password":PASSWORD}).to_string();
        let (status, body) = http(self.http_port, "POST", "/api/v1/login", None, Some(&body));
        assert_eq!(status, 200, "login: {body}");
        serde_json::from_str::<Value>(&body).unwrap()["token"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn http(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String) {
        http(self.http_port, method, path, token, body)
    }

    fn export(&self, archive: &Path) {
        let mut command = server();
        command
            .args(["--config", self.config().to_str().unwrap(), "export"])
            .arg("--archive")
            .arg(archive);
        let output = run(command);
        assert!(output.status.success(), "export: {}", both(&output));
    }
}

fn export_from_parts(database_url: &str, storage: &Path, archive: &Path) -> Output {
    let mut command = server();
    command.env("GITHEARTH_DATABASE_URL", database_url);
    command.args(["export", "--archive"]);
    command.arg(archive);
    command.arg("--storage-root").arg(storage);
    run(command)
}

fn import_export(archive: &Path, database_url: &str, storage: &Path) -> Output {
    let mut command = server();
    command.env("GITHEARTH_DATABASE_URL", database_url);
    command.args(["import", "--archive"]);
    command.arg(archive);
    command.arg("--storage-root").arg(storage);
    run(command)
}

impl Drop for Installation {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = shutdown::terminate(&mut child);
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn wait_ready(child: &mut Child, port: u16) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if http_status(port, "/health/ready") == Some(200) {
            return true;
        }
        if child.try_wait().unwrap().is_some() {
            return false;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn wait_refused(http_port: u16, ssh_port: u16) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let http = TcpStream::connect_timeout(
            &format!("127.0.0.1:{http_port}").parse().unwrap(),
            Duration::from_millis(200),
        );
        let ssh = TcpStream::connect_timeout(
            &format!("127.0.0.1:{ssh_port}").parse().unwrap(),
            Duration::from_millis(200),
        );
        if http.is_err() && ssh.is_err() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("listeners did not stop accepting connections");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn http_status(port: u16, path: &str) -> Option<u16> {
    let address: SocketAddr = format!("127.0.0.1:{port}").parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(500)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    response
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn http(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let address: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let body = body.unwrap_or("");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         Content-Length: {}\r\n",
        body.len()
    );
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if body.starts_with('{') {
        request.push_str("Content-Type: application/json\r\n");
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body.to_owned())
}

fn git(args: &[&str], directory: &Path) -> String {
    let output = Command::new("git")
        .args(args)
        .current_dir(directory)
        .env("GIT_AUTHOR_NAME", "Admin")
        .env("GIT_AUTHOR_EMAIL", "admin@example.test")
        .env("GIT_COMMITTER_NAME", "Admin")
        .env("GIT_COMMITTER_EMAIL", "admin@example.test")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {:?}: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn push_history(installation: &Installation) -> (String, String) {
    let work = installation.path.join("work");
    fs::create_dir(&work).unwrap();
    git(&["init", "-q", "-b", "main"], &work);
    fs::write(work.join("README.md"), "first export sample\n").unwrap();
    fs::write(work.join("data.txt"), "sampled content\n").unwrap();
    git(&["add", "."], &work);
    git(&["commit", "-q", "-m", "first commit"], &work);
    git(&["push", "-q", &installation.url(), "main"], &work);
    git(&["checkout", "-q", "-b", "feature"], &work);
    fs::write(work.join("feature.txt"), "feature content\n").unwrap();
    git(&["add", "."], &work);
    git(&["commit", "-q", "-m", "feature commit"], &work);
    git(&["push", "-q", &installation.url(), "feature"], &work);
    let head = git(&["rev-parse", "HEAD"], &work);
    (head, git(&["rev-parse", "HEAD~1"], &work))
}

fn seed_installation(installation: &mut Installation) -> Uuid {
    installation.setup();
    installation.start();
    let token = installation.login();
    let (status, body) = installation.http(
        "POST",
        "/api/v1/organizations",
        Some(&token),
        Some(r#"{"slug":"acme","name":"Acme"}"#),
    );
    assert_eq!(status, 201, "create organization: {body}");
    let organization: Value = serde_json::from_str(&body).unwrap();
    let organization_id = organization["id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    let (status, body) = installation.http(
        "POST",
        "/api/v1/organizations/acme/repositories",
        Some(&token),
        Some(r#"{"name":"widget","visibility":"private"}"#),
    );
    assert_eq!(status, 201, "create repository: {body}");

    let (commit, _parent) = push_history(installation);

    let (status, body) = installation.http(
        "POST",
        "/api/v1/organizations/acme/repositories/widget/issues",
        Some(&token),
        Some(r#"{"title":"Export issue","body":"Issue body travels in metadata.jsonl"}"#),
    );
    assert_eq!(status, 201, "create issue: {body}");

    let (status, body) = installation.http(
        "POST",
        "/api/v1/organizations/acme/repositories/widget/pulls",
        Some(&token),
        Some(
            r#"{"title":"Export pull","body":"Pull body","source_branch":"feature","target_branch":"main"}"#,
        ),
    );
    assert_eq!(status, 201, "create pull: {body}");
    let pull: Value = serde_json::from_str(&body).unwrap();
    let number = pull["number"].as_i64().unwrap();

    let review = serde_json::json!({
        "verdict": "commented",
        "commit_id": commit,
        "body": "A sampled review"
    });
    let (status, body) = installation.http(
        "POST",
        &format!("/api/v1/organizations/acme/repositories/widget/pulls/{number}/reviews"),
        Some(&token),
        Some(&review.to_string()),
    );
    assert_eq!(status, 201, "create review: {body}");

    let (status, body) = installation.http(
        "POST",
        "/api/v1/organizations/acme/teams",
        Some(&token),
        Some(r#"{"slug":"core","name":"Core"}"#),
    );
    assert_eq!(status, 201, "create team: {body}");
    let (status, body) = installation.http(
        "POST",
        "/api/v1/organizations/acme/teams/core/members",
        Some(&token),
        Some(r#"{"username":"admin"}"#),
    );
    assert_eq!(status, 201, "add team member: {body}");
    let (status, body) = installation.http(
        "POST",
        "/api/v1/organizations/acme/teams/core/grants",
        Some(&token),
        Some(r#"{"repository":"widget","role":"read"}"#),
    );
    assert_eq!(status, 201, "grant team: {body}");

    installation.stop();
    organization_id
}

fn add_object(installation: &Installation, tenant: Uuid) {
    let store = FsObjectStore::open(installation.storage().join("objects")).unwrap();
    let object = ObjectKey::parse("ci/artifacts/release.bin").unwrap();
    store
        .put(TenantId::new(tenant), &object, b"sampled object bytes\n")
        .unwrap();
}

fn create_repository(installation: &Installation, token: &str, name: &str) -> Uuid {
    let body = serde_json::json!({"name": name, "visibility": "private"}).to_string();
    let (status, body) = installation.http(
        "POST",
        "/api/v1/organizations/acme/repositories",
        Some(token),
        Some(&body),
    );
    assert_eq!(status, 201, "create repository {name}: {body}");
    serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// A fork's parent is one column, set at fork creation. The API assigns both
/// UUIDs, so to seed a chosen order the test names the parent after both ids
/// are known; the export reads the same column a real fork sets.
fn set_fork_parent(database_url: &str, child: Uuid, parent: Uuid) {
    let url = database_url.to_owned();
    runtime().block_on(async move {
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        sqlx::query("UPDATE repositories SET parent_repository_id = $1 WHERE id = $2")
            .bind(parent)
            .bind(child)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    });
}

fn manifest(archive: &Path) -> Value {
    serde_json::from_slice(&fs::read(archive.join("manifest.json")).unwrap()).unwrap()
}

fn write_manifest(archive: &Path, manifest: &Value) {
    fs::write(
        archive.join("manifest.json"),
        serde_json::to_vec_pretty(manifest).unwrap(),
    )
    .unwrap();
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// Import a damaged export and require the refusal, the diagnostic, and that
/// nothing was created. Returns the diagnostic line for the report.
fn refused(archive: &Path, label: &str, expected: &str) -> String {
    let destination = Installation::reserve_destination(label);
    let storage = destination.path.join("imported-storage");
    let output = import_export(archive, &destination.database.url, &storage);
    let message = both(&output);
    assert!(
        !output.status.success(),
        "{label}: the import must refuse: {message}"
    );
    assert!(
        message.contains(expected),
        "{label}: expected {expected:?} in the refusal: {message}"
    );
    assert!(
        !destination.database.exists_on_server(),
        "{label}: a refused import must not leave a database behind"
    );
    assert!(
        !storage.exists(),
        "{label}: a refused import must not publish storage"
    );
    assert!(
        fs::read_dir(&destination.path).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".imported-storage.import-")
        }),
        "{label}: a refused import must remove its staging tree"
    );
    message
        .lines()
        .find(|line| line.contains(expected))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// Assert one repository record names `parent`, in this export's metadata.
fn assert_parent(lines: &[String], child: Uuid, parent: Uuid) {
    let record = lines
        .iter()
        .find(|line| {
            line.contains("\"kind\":\"repository\"")
                && line.contains(&format!("\"id\":\"{child}\""))
        })
        .unwrap_or_else(|| panic!("no repository record for {child}"));
    assert!(
        record.contains(&format!("\"parent_repository_id\":\"{parent}\"")),
        "repository {child} must name parent {parent}: {record}"
    );
}

fn lines_without_header(path: &Path) -> Vec<String> {
    let text = fs::read_to_string(path).unwrap();
    let mut lines = text.lines();
    let header: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(header["format_version"], EXPORT_FORMAT_VERSION);
    lines
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

fn object_payload(archive: &Path) -> (String, Vec<u8>) {
    let text = fs::read_to_string(archive.join("objects.jsonl")).unwrap();
    let record: Value = serde_json::from_str(text.lines().nth(1).unwrap()).unwrap();
    let relative = record["path"].as_str().unwrap();
    let digest = record["sha256"].as_str().unwrap().to_owned();
    (digest, fs::read(archive.join(relative)).unwrap())
}

/// Every metadata kind and the query that renders the source installation's
/// rows as the export's JSON records. The timestamps use the exporter's exact
/// format so equality is field-for-field, not a normalized comparison.
const SOURCE_METADATA_QUERIES: [(&str, &str); 10] = [
    (
        "account",
        r#"SELECT to_jsonb(t)::text FROM (
             SELECT 'account'::text AS kind, id, username, email,
                    CASE WHEN email_verified_at IS NULL THEN NULL
                         ELSE to_char(email_verified_at AT TIME ZONE 'UTC',
                                      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
                    END AS email_verified_at,
                    is_admin, suspended,
                    to_char(created_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM accounts
           ) t"#,
    ),
    (
        "organization",
        r#"SELECT to_jsonb(t)::text FROM (
             SELECT 'organization'::text AS kind, id, slug, name, suspended,
                    EXISTS (SELECT 1 FROM organization_identity_policies p
                            WHERE p.organization_id = o.id AND p.policy = 'required') AS required_federation,
                    to_char(created_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM organizations o
           ) t"#,
    ),
    (
        "membership",
        r#"SELECT to_jsonb(t)::text FROM (
             SELECT 'membership'::text AS kind, organization_id, account_id, role
             FROM memberships
           ) t"#,
    ),
    (
        "team",
        r#"SELECT to_jsonb(t)::text FROM (
             SELECT 'team'::text AS kind, id, organization_id, parent_id, slug, name,
                    to_char(created_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM teams
           ) t"#,
    ),
    (
        "team_member",
        r#"SELECT to_jsonb(t)::text FROM (
             SELECT 'team_member'::text AS kind, team_id, account_id
             FROM team_members
           ) t"#,
    ),
    (
        "repository",
        r#"SELECT to_jsonb(t)::text FROM (
             SELECT 'repository'::text AS kind, id, organization_id, name, description,
                    visibility, archived, status, object_format, created_by,
                    parent_repository_id,
                    to_char(created_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at,
                    to_char(updated_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS updated_at
             FROM repositories
           ) t"#,
    ),
    (
        "grant",
        r#"SELECT to_jsonb(t)::text FROM (
             SELECT 'grant'::text AS kind, id, role, subject_kind, subject_id,
                    scope_kind, scope_id, repository_id,
                    CASE WHEN expires_at IS NULL THEN NULL
                         ELSE to_char(expires_at AT TIME ZONE 'UTC',
                                      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
                    END AS expires_at,
                    granted_by,
                    to_char(created_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM grants
           ) t"#,
    ),
    (
        "issue",
        r#"SELECT to_jsonb(t)::text FROM (
             SELECT 'issue'::text AS kind, id, repository_id, number, title, body,
                    author_id, state,
                    to_char(created_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at,
                    to_char(updated_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS updated_at,
                    CASE WHEN closed_at IS NULL THEN NULL
                         ELSE to_char(closed_at AT TIME ZONE 'UTC',
                                      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
                    END AS closed_at
             FROM issues
           ) t"#,
    ),
    (
        "pull_request",
        r#"SELECT to_jsonb(t)::text FROM (
             SELECT 'pull_request'::text AS kind, id, repository_id, number, title, body,
                    author_id, source_branch, target_branch, source_repository_id,
                    state, draft, closed_reason,
                    CASE WHEN merged_at IS NULL THEN NULL
                         ELSE to_char(merged_at AT TIME ZONE 'UTC',
                                      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
                    END AS merged_at,
                    merged_by,
                    to_char(created_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at,
                    to_char(updated_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS updated_at,
                    CASE WHEN closed_at IS NULL THEN NULL
                         ELSE to_char(closed_at AT TIME ZONE 'UTC',
                                      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
                    END AS closed_at
             FROM pull_requests
           ) t"#,
    ),
    (
        "pull_request_review",
        r#"SELECT to_jsonb(t)::text FROM (
             SELECT 'pull_request_review'::text AS kind, id, pull_request_id,
                    reviewer_id, verdict, commit_id, body,
                    to_char(created_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM pull_request_reviews
           ) t"#,
    ),
];

/// The source installation's metadata, read from its database, as the records
/// an export must carry. This is the harness's ground truth: comparing the two
/// exports only to each other accepts an exporter that loses or corrupts a
/// field in both.
fn expected_metadata(database_url: &str) -> BTreeMap<String, Vec<Value>> {
    let url = database_url.to_owned();
    runtime().block_on(async move {
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        let mut grouped = BTreeMap::new();
        for (kind, sql) in SOURCE_METADATA_QUERIES {
            let mut records: Vec<Value> = sqlx::query_scalar::<_, String>(sql)
                .fetch_all(&pool)
                .await
                .unwrap()
                .into_iter()
                .map(|text| serde_json::from_str(&text).unwrap())
                .collect();
            records.sort_by_key(record_sort_key);
            grouped.insert(kind.to_owned(), records);
        }
        pool.close().await;
        grouped
    })
}

/// The exporter's stable order within a kind: ids for entities, composite
/// identities for the join records, repository and number for issues and pulls.
fn record_sort_key(record: &Value) -> String {
    let field = |name: &str| record[name].as_str().unwrap_or_default().to_owned();
    match record["kind"].as_str().unwrap_or_default() {
        "membership" => format!("{}/{}", field("organization_id"), field("account_id")),
        "team_member" => format!("{}/{}", field("team_id"), field("account_id")),
        "issue" | "pull_request" => format!(
            "{}/{:010}",
            field("repository_id"),
            record["number"].as_i64().unwrap_or_default()
        ),
        _ => field("id"),
    }
}

fn metadata_by_kind(lines: &[String]) -> BTreeMap<String, Vec<Value>> {
    let mut grouped: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for line in lines {
        let record: Value = serde_json::from_str(line).unwrap();
        let kind = record["kind"].as_str().unwrap().to_owned();
        grouped.entry(kind).or_default().push(record);
    }
    for records in grouped.values_mut() {
        records.sort_by_key(record_sort_key);
    }
    grouped
}

/// Compare every record and field in `metadata.jsonl` against the source rows.
/// Returns the differing kinds and values instead of panicking so the
/// regression test can prove the harness fails for a wrong name or swapped id.
fn anchor_metadata(archive: &Path, expected: &BTreeMap<String, Vec<Value>>) -> Result<(), String> {
    let actual = metadata_by_kind(&lines_without_header(&archive.join("metadata.jsonl")));
    if &actual == expected {
        return Ok(());
    }
    let mut kinds: Vec<&str> = expected
        .keys()
        .chain(actual.keys())
        .map(String::as_str)
        .collect();
    kinds.sort_unstable();
    kinds.dedup();
    let mut differences = Vec::new();
    for kind in kinds {
        if expected.get(kind) != actual.get(kind) {
            differences.push(format!(
                "{kind}: source {:?}, export {:?}",
                expected.get(kind),
                actual.get(kind)
            ));
        }
    }
    Err(differences.join("\n"))
}

/// Rewrite `metadata.jsonl` through `mutate` and restate the metadata part's
/// checksum, byte and line counts, so only a content check can see the change.
fn rewrite_metadata(archive: &Path, mutate: impl FnOnce(&mut Vec<Value>)) {
    let path = archive.join("metadata.jsonl");
    let text = fs::read_to_string(&path).unwrap();
    let mut lines = text.lines();
    let header = lines.next().unwrap().to_owned();
    let mut records: Vec<Value> = lines
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    mutate(&mut records);
    let mut rewritten = header;
    for record in records {
        rewritten.push('\n');
        rewritten.push_str(&serde_json::to_string(&record).unwrap());
    }
    rewritten.push('\n');
    fs::write(&path, &rewritten).unwrap();
    let mut changed = manifest(archive);
    changed["metadata"]["bytes"] = Value::from(rewritten.len() as u64);
    changed["metadata"]["sha256"] = Value::from(sha256_hex(rewritten.as_bytes()));
    changed["metadata"]["lines"] =
        Value::from(rewritten.lines().filter(|line| !line.is_empty()).count() as u64);
    write_manifest(archive, &changed);
}

#[test]
fn inconsistent_export_relationships_are_rejected_before_import() {
    let mut source = Installation::new("relationships");
    seed_installation(&mut source);
    let pristine = source.path.join("pristine-export");
    source.export(&pristine);

    let missing = Value::from(Uuid::new_v4().to_string());
    let cases = [
        (
            "membership",
            "organization_id",
            "membership names organization",
        ),
        ("membership", "account_id", "membership names account"),
        ("team", "organization_id", "names organization"),
        ("team", "parent_id", "names parent"),
        ("team_member", "team_id", "team member names team"),
        ("team_member", "account_id", "team member names account"),
        ("repository", "organization_id", "names organization"),
        ("repository", "created_by", "names creator"),
        ("repository", "parent_repository_id", "names parent"),
        ("grant", "scope_id", "names scope"),
        ("grant", "granted_by", "names grantor"),
        (
            "grant",
            "subject_id",
            "names a team outside the scope organization",
        ),
        (
            "grant",
            "repository_id",
            "names a repository outside the scope organization",
        ),
        ("issue", "author_id", "names author"),
        ("pull_request", "source_repository_id", "names a repository"),
        ("pull_request", "author_id", "names author"),
        ("pull_request", "merged_by", "names merger"),
        (
            "pull_request_review",
            "pull_request_id",
            "names pull request",
        ),
        ("pull_request_review", "reviewer_id", "names reviewer"),
    ];
    for (index, (kind, field, expected)) in cases.into_iter().enumerate() {
        let label = format!("{kind}-{field}");
        let archive = source.path.join(&label);
        copy_tree(&pristine, &archive);
        rewrite_metadata(&archive, |records| {
            let record = records
                .iter_mut()
                .find(|record| {
                    record["kind"] == kind && (kind != "grant" || record["subject_kind"] == "team")
                })
                .unwrap();
            assert_ne!(record[field], missing);
            record[field] = missing.clone();
        });
        let diagnostic = refused(&archive, &format!("relationship-{index}"), expected);
        assert!(
            diagnostic.contains("export metadata is invalid:"),
            "{diagnostic}"
        );
    }

    for (kind, field) in [
        ("team", "parent_id"),
        ("repository", "parent_repository_id"),
    ] {
        let archive = source.path.join(format!("{kind}-parent-cycle"));
        copy_tree(&pristine, &archive);
        rewrite_metadata(&archive, |records| {
            let record = records
                .iter_mut()
                .find(|record| record["kind"] == kind)
                .unwrap();
            record[field] = record["id"].clone();
        });
        refused(&archive, kind, &format!("contains a {kind} parent cycle"));
    }

    for (index, (kind, expected)) in [
        ("account", "duplicate account"),
        ("organization", "duplicate organization"),
        ("membership", "duplicate membership"),
        ("team", "duplicate team"),
        ("repository", "duplicate repository"),
        ("grant", "duplicate grant"),
        ("issue", "duplicate issue number"),
        ("pull_request", "duplicate pull request number"),
        ("pull_request_review", "duplicate review"),
    ]
    .into_iter()
    .enumerate()
    {
        let archive = source.path.join(format!("duplicate-{kind}"));
        copy_tree(&pristine, &archive);
        rewrite_metadata(&archive, |records| {
            let mut duplicate = records
                .iter()
                .find(|record| record["kind"] == kind)
                .unwrap()
                .clone();
            if matches!(kind, "issue" | "pull_request") {
                duplicate["id"] = Value::from(Uuid::new_v4().to_string());
            }
            records.push(duplicate);
        });
        let mut changed = manifest(&archive);
        changed["counts"][kind] = Value::from(changed["counts"][kind].as_u64().unwrap() + 1);
        write_manifest(&archive, &changed);
        refused(&archive, &format!("duplicate-{index}"), expected);
    }

    let archive = source.path.join("unusable-timestamp");
    copy_tree(&pristine, &archive);
    rewrite_metadata(&archive, |records| {
        let account = records
            .iter_mut()
            .find(|record| record["kind"] == "account")
            .unwrap();
        account["created_at"] = Value::from("invalid timestamp");
    });
    refused(
        &archive,
        "bad-timestamp",
        "invalid input syntax for type timestamp",
    );

    let verify_relationship = |label: &str, expected: &str, change: fn(&mut Vec<Value>)| {
        let archive = source.path.join(label);
        copy_tree(&pristine, &archive);
        let mut counts = BTreeMap::new();
        rewrite_metadata(&archive, |records| {
            change(records);
            for record in records {
                *counts
                    .entry(record["kind"].as_str().unwrap().to_owned())
                    .or_insert(0u64) += 1;
            }
        });
        let mut updated = manifest(&archive);
        updated["counts"] = serde_json::to_value(counts).unwrap();
        write_manifest(&archive, &updated);
        refused(&archive, label, expected);
    };
    verify_relationship("no-member", "is not an organization member", |records| {
        records.retain(|record| record["kind"] != "membership");
    });
    verify_relationship(
        "cross-org-team",
        "its parent belong to different organizations",
        |records| {
            let mut organization = records
                .iter()
                .find(|record| record["kind"] == "organization")
                .unwrap()
                .clone();
            organization["id"] = Value::from(Uuid::new_v4().to_string());
            organization["slug"] = Value::from("another-org");
            let team = records
                .iter_mut()
                .find(|record| record["kind"] == "team")
                .unwrap();
            let mut parent = team.clone();
            parent["id"] = Value::from(Uuid::new_v4().to_string());
            parent["organization_id"] = organization["id"].clone();
            team["parent_id"] = parent["id"].clone();
            records.extend([organization, parent]);
        },
    );
    verify_relationship("missing-subject", "names account", |records| {
        let grant = records
            .iter_mut()
            .find(|record| record["kind"] == "grant")
            .unwrap();
        grant["subject_kind"] = Value::from("account");
        grant["subject_id"] = Value::from(Uuid::new_v4().to_string());
    });
    verify_relationship(
        "missing-scope",
        "subject is not a member of the organization",
        |records| {
            let mut account = records
                .iter()
                .find(|record| record["kind"] == "account")
                .unwrap()
                .clone();
            account["id"] = Value::from(Uuid::new_v4().to_string());
            account["username"] = Value::from("other-account");
            let grant = records
                .iter_mut()
                .find(|record| record["kind"] == "grant")
                .unwrap();
            grant["subject_kind"] = Value::from("account");
            grant["subject_id"] = account["id"].clone();
            records.push(account);
        },
    );
    verify_relationship("unknown-subject", "has subject kind", |records| {
        let grant = records
            .iter_mut()
            .find(|record| record["kind"] == "grant")
            .unwrap();
        grant["subject_kind"] = Value::from("obsolete-group");
    });
    verify_relationship(
        "scope-no-repo",
        "has an inconsistent scope and repository",
        |records| {
            let grant = records
                .iter_mut()
                .find(|record| record["kind"] == "grant")
                .unwrap();
            grant["scope_kind"] = Value::from("repository");
            grant["repository_id"] = Value::Null;
        },
    );
}

#[test]
fn import_preserves_appendable_logs_and_an_empty_sha256_repository() {
    let mut source = Installation::new("logs-and-sha256");
    source.setup();
    source.start();
    let token = source.login();
    let (status, body) = source.http(
        "POST",
        "/api/v1/organizations",
        Some(&token),
        Some(r#"{"slug":"acme","name":"Acme"}"#),
    );
    assert_eq!(status, 201, "{body}");
    let tenant = TenantId::new(
        serde_json::from_str::<Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap(),
    );
    let (status, body) = source.http(
        "POST",
        "/api/v1/organizations/acme/repositories",
        Some(&token),
        Some(r#"{"name":"empty","visibility":"private","object_format":"sha256"}"#),
    );
    assert_eq!(status, 201, "{body}");
    let repository = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    source.stop();

    let object_store = FsObjectStore::open(source.storage().join("objects")).unwrap();
    let running = ObjectKey::parse("logs/running").unwrap();
    let pending = ObjectKey::parse("logs/pending").unwrap();
    object_store.create_appendable(tenant, &running).unwrap();
    object_store
        .append(tenant, &running, b"first line\n")
        .unwrap();
    object_store.create_appendable(tenant, &pending).unwrap();

    let archive = source.path.join("export");
    fs::create_dir(&archive).unwrap();
    let exported = export_from_parts(&source.database.url, &source.storage(), &archive);
    assert!(exported.status.success(), "{}", both(&exported));
    let archived = manifest(&archive);
    assert_eq!(archived["git"][0]["refs"], 0);
    assert_eq!(archived["objects"]["records"], 2);

    let destination = Installation::reserve_destination("relative-logs");
    let storage = destination.path.join("imported-storage");
    fs::create_dir(&storage).unwrap();
    let mut command = server();
    command
        .current_dir(&destination.path)
        .env("GITHEARTH_DATABASE_URL", &destination.database.url);
    command
        .args(["import", "--archive"])
        .arg(&archive)
        .args(["--storage-root", "imported-storage"]);
    let output = run(command);
    assert!(output.status.success(), "{}", both(&output));
    let bare = githearth_git::layout::Storage::open_existing(&storage)
        .unwrap()
        .repository_path(repository);
    assert_eq!(
        git(&["rev-parse", "--show-object-format"], &bare).trim(),
        "sha256"
    );
    assert!(git(&["for-each-ref"], &bare).is_empty());

    let imported = FsObjectStore::open_existing(storage.join("objects")).unwrap();
    for (key, previous) in [(&running, &b"first line\n"[..]), (&pending, &b""[..])] {
        assert!(imported.stat(tenant, key).unwrap().appendable);
        assert_eq!(imported.get(tenant, key, None).unwrap(), previous);
        imported.append(tenant, key, b"after import\n").unwrap();
        assert_eq!(
            imported.get(tenant, key, None).unwrap(),
            [previous, b"after import\n"].concat()
        );
    }
}

#[test]
fn export_cleans_up_a_failed_snapshot_and_preserves_an_occupied_destination() {
    let mut source = Installation::new("export-refusal");
    let tenant = seed_installation(&mut source);
    add_object(&source, tenant);
    let storage_root = source.storage();
    let archive = source.path.join("export");
    fs::create_dir(&archive).unwrap();
    let sentinel = archive.join("existing.txt");
    fs::write(&sentinel, b"existing archive contents").unwrap();
    let output = export_from_parts(&source.database.url, &storage_root, &archive);
    assert!(!output.status.success());
    assert!(both(&output).contains("is not empty; export needs a new directory"));
    assert_eq!(fs::read(&sentinel).unwrap(), b"existing archive contents");
    fs::remove_file(&sentinel).unwrap();

    let refused = |expected: &str| {
        let output = export_from_parts(&source.database.url, &storage_root, &archive);
        assert!(!output.status.success(), "export succeeded with {expected}");
        assert!(both(&output).contains(expected), "{}", both(&output));
        assert!(!archive.exists());
        assert!(
            fs::read_dir(&source.path).unwrap().all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".export.export-")
            }),
            "export left a partial snapshot"
        );
    };

    let objects = storage_root.join("objects");
    let moved = source.path.join("moved-objects");
    fs::rename(&objects, &moved).unwrap();
    refused("is missing; an installation has one after first start");
    fs::rename(moved, &objects).unwrap();

    let store = FsObjectStore::open_existing(objects).unwrap();
    let object = ObjectKey::parse("ci/artifacts/release.bin").unwrap();
    let payload = store.data_path(TenantId::new(tenant), &object);
    let original = fs::read(&payload).unwrap();
    let mut damaged = original.clone();
    damaged[0] ^= 1;
    fs::write(&payload, damaged).unwrap();
    refused("failed integrity verification");
    fs::write(payload, original).unwrap();

    let storage = githearth_git::layout::Storage::open_existing(&storage_root).unwrap();
    let scan = storage.scan().unwrap();
    assert_eq!(scan.repositories.len(), 1);
    let bare = storage.repository_path(scan.repositories[0]);
    let moved = source.path.join("moved-repository");
    fs::rename(&bare, &moved).unwrap();
    refused("is active but its Git directory");
    fs::create_dir(&bare).unwrap();
    refused("cannot export repository");
    fs::remove_dir(&bare).unwrap();
    fs::rename(moved, bare).unwrap();

    let mut retry = server();
    retry
        .current_dir(&source.path)
        .env("GITHEARTH_DATABASE_URL", &source.database.url);
    retry
        .args(["export", "--archive", "export", "--storage-root"])
        .arg(storage_root);
    let output = run(retry);
    assert!(output.status.success(), "export retry: {}", both(&output));
    assert_eq!(manifest(&archive)["objects"]["records"], 1);
    assert_eq!(manifest(&archive)["git"].as_array().unwrap().len(), 1);
}

/// U30a: export, import into a fresh installation, export again, and compare
/// counts, checksums, every metadata field against the source database, and
/// sampled bytes and Git content.
#[test]
#[ignore = "requires PostgreSQL and git; run with --include-ignored"]
fn export_import_round_trip_agrees_on_counts_checksums_and_content() {
    let mut source = Installation::new("roundtrip");
    let tenant = seed_installation(&mut source);
    add_object(&source, tenant);

    let first = source.path.join("first-export");
    source.export(&first);

    let destination = Installation::reserve_destination("roundtrip-dest");
    let imported_storage = destination.path.join("imported-storage");
    let output = import_export(&first, &destination.database.url, &imported_storage);
    assert!(output.status.success(), "import: {}", both(&output));

    let second = destination.path.join("second-export");
    let output = export_from_parts(&destination.database.url, &imported_storage, &second);
    assert!(output.status.success(), "re-export: {}", both(&output));

    let first_manifest = manifest(&first);
    let second_manifest = manifest(&second);
    assert_eq!(first_manifest["format"], "githearth-export");
    assert_eq!(first_manifest["format_version"], EXPORT_FORMAT_VERSION);
    assert_eq!(first_manifest["installation_mode"], "hybrid");
    assert_eq!(second_manifest["installation_mode"], "hybrid");
    assert_eq!(
        fs::read_to_string(imported_storage.join(".githearth-installation-mode")).unwrap(),
        "hybrid\n"
    );
    assert_eq!(
        first_manifest["counts"], second_manifest["counts"],
        "metadata counts must match"
    );
    assert_eq!(
        first_manifest["objects"]["records"], second_manifest["objects"]["records"],
        "object counts must match"
    );
    assert_eq!(
        first_manifest["objects"]["payload_bytes"], second_manifest["objects"]["payload_bytes"],
        "object payload total must match"
    );
    assert_eq!(
        lines_without_header(&first.join("objects.jsonl")),
        lines_without_header(&second.join("objects.jsonl")),
        "every object's tenant, key, size and checksum must match"
    );
    assert_eq!(
        first_manifest["git"], second_manifest["git"],
        "repository refs checksums and HEADs must match"
    );

    let first_lines = lines_without_header(&first.join("metadata.jsonl"));
    let second_lines = lines_without_header(&second.join("metadata.jsonl"));
    assert_eq!(
        first_lines, second_lines,
        "every metadata record must agree between the two exports"
    );

    // Anchor the metadata to the source installation: comparing the two exports
    // to each other alone would accept an exporter that dropped a kind, changed
    // a value or swapped two ids, because both exports would lose it
    // identically. The expected records are read back from the source database.
    let counts = first_manifest["counts"]
        .as_object()
        .expect("the manifest has counts");
    for (kind, expected) in [
        ("account", 1u64),
        ("organization", 1),
        ("membership", 1),
        ("team", 1),
        ("team_member", 1),
        ("repository", 1),
        // The creator's owner grant on the organization, plus the team's read
        // grant on the repository.
        ("grant", 2),
        ("issue", 1),
        ("pull_request", 1),
        ("pull_request_review", 1),
    ] {
        assert_eq!(
            counts.get(kind).and_then(Value::as_u64),
            Some(expected),
            "the seed creates exactly {expected} {kind} record(s)"
        );
    }
    assert_eq!(
        counts.len(),
        10,
        "the export carries exactly the ten covered kinds: {counts:?}"
    );

    let expected = expected_metadata(&source.database.url);
    anchor_metadata(&first, &expected).unwrap_or_else(|differences| {
        panic!("the export does not match the source database:\n{differences}")
    });
    anchor_metadata(&second, &expected).unwrap_or_else(|differences| {
        panic!("the re-export does not match the source database:\n{differences}")
    });

    // The manifest's omitted set is part of the contract; assert the classes
    // the review found unrecorded are now named.
    assert_eq!(
        first_manifest["excluded"], second_manifest["excluded"],
        "the omitted set is stable across a round trip"
    );
    let excluded = first_manifest["excluded"]
        .as_array()
        .expect("excluded is a list")
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    for phrase in [
        "invitations",
        "review requests",
        "redirects",
        "auto-merge",
        "notification preferences",
    ] {
        assert!(
            excluded.contains(phrase),
            "excluded[] must record {phrase:?}: {excluded}"
        );
    }

    let (first_digest, first_bytes) = object_payload(&first);
    let (second_digest, second_bytes) = object_payload(&second);
    assert_eq!(first_digest, second_digest);
    assert_eq!(first_bytes, second_bytes, "sampled object bytes must agree");
    assert_eq!(first_bytes, b"sampled object bytes\n");

    // Native Git: the exported bare repository is the history. Compare the
    // refs checksum already above, plus a sampled commit and file.
    let git_part = first_manifest["git"]
        .as_array()
        .unwrap()
        .iter()
        .find(|part| part["refs"].as_u64().unwrap_or(0) >= 2)
        .expect("the seeded repository has main and feature");
    let repository = git_part["repository"].as_str().unwrap();
    let first_git = first.join(format!("git/{repository}.git"));
    let second_git = second.join(format!("git/{repository}.git"));
    let first_head = Command::new("git")
        .args(["--git-dir"])
        .arg(&first_git)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let second_head = Command::new("git")
        .args(["--git-dir"])
        .arg(&second_git)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert_eq!(first_head.stdout, second_head.stdout);
    let readme = Command::new("git")
        .args(["--git-dir"])
        .arg(&second_git)
        .args(["show", "HEAD:README.md"])
        .output()
        .unwrap();
    assert!(readme.status.success());
    assert_eq!(readme.stdout, b"first export sample\n");

    // The imported installation is not a byte copy of the configuration or of
    // any secret: password hashes were not exported.
    assert!(
        !fs::read_to_string(first.join("metadata.jsonl"))
            .unwrap()
            .contains("password_hash")
    );
}

/// The deliberate failures: damaged bytes, a count disagreement, an object
/// dropped from the manifest, and one altered metadata field. Each must make
/// the import refuse before it writes anything.
#[test]
#[ignore = "requires PostgreSQL and git; run with --include-ignored"]
fn deliberate_failures_are_refused_before_writing() {
    let mut source = Installation::new("deliberate");
    let tenant = seed_installation(&mut source);
    add_object(&source, tenant);

    let pristine = source.path.join("pristine-export");
    source.export(&pristine);

    // 1. Alter one sampled object's bytes.
    let archive = source.path.join("case-bytes");
    copy_tree(&pristine, &archive);
    let (_, payload) = object_payload(&archive);
    assert_eq!(payload, b"sampled object bytes\n");
    let mut bytes = payload;
    bytes[0] ^= 0xff;
    let text = fs::read_to_string(archive.join("objects.jsonl")).unwrap();
    let record: Value = serde_json::from_str(text.lines().nth(1).unwrap()).unwrap();
    fs::write(archive.join(record["path"].as_str().unwrap()), &bytes).unwrap();
    let failure = refused(&archive, "case-bytes-dest", "failed verification");
    println!("case bytes: {failure}");

    // 2. Change a count in the metadata's manifest.
    let archive = source.path.join("case-count");
    copy_tree(&pristine, &archive);
    let mut changed = manifest(&archive);
    assert_eq!(changed["counts"]["issue"], 1);
    changed["counts"]["issue"] = Value::from(2);
    write_manifest(&archive, &changed);
    let failure = refused(
        &archive,
        "case-count-dest",
        "metadata counts do not match its manifest",
    );
    println!("case count: {failure}");

    // 3. Delete the object record from objects.jsonl, leave the payload, and
    // restate the part checksum and counts so only the exact-set check can
    // catch it.
    let archive = source.path.join("case-manifest");
    copy_tree(&pristine, &archive);
    let objects_path = archive.join("objects.jsonl");
    let text = fs::read_to_string(&objects_path).unwrap();
    let header = text.lines().next().unwrap().to_owned();
    let trimmed = format!("{header}\n");
    fs::write(&objects_path, &trimmed).unwrap();
    let mut changed = manifest(&archive);
    changed["objects"]["records"] = Value::from(0);
    changed["objects"]["payload_bytes"] = Value::from(0);
    changed["objects"]["bytes"] = Value::from(trimmed.len() as u64);
    changed["objects"]["sha256"] = Value::from(sha256_hex(trimmed.as_bytes()));
    write_manifest(&archive, &changed);
    let failure = refused(
        &archive,
        "case-manifest-dest",
        "object payloads are not exactly the manifest",
    );
    println!("case manifest: {failure}");

    // 4. Alter one metadata field (the issue's repository) and restate the
    // metadata part, so the checksum cannot catch it and the reference check
    // must.
    let archive = source.path.join("case-field");
    copy_tree(&pristine, &archive);
    let metadata_path = archive.join("metadata.jsonl");
    let text = fs::read_to_string(&metadata_path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let issue = lines
        .iter_mut()
        .find(|line| line.contains("\"kind\":\"issue\""))
        .expect("the seeded issue is exported");
    let record: Value = serde_json::from_str(issue).unwrap();
    let repository_id = record["repository_id"].as_str().unwrap().to_owned();
    *issue = issue.replace(&repository_id, &Uuid::new_v4().to_string());
    let rewritten = format!("{}\n", lines.join("\n"));
    fs::write(&metadata_path, &rewritten).unwrap();
    let mut changed = manifest(&archive);
    changed["metadata"]["bytes"] = Value::from(rewritten.len() as u64);
    changed["metadata"]["sha256"] = Value::from(sha256_hex(rewritten.as_bytes()));
    write_manifest(&archive, &changed);
    let failure = refused(&archive, "case-field-dest", "names repository");
    println!("case field: {failure}");

    let git_manifest_case = |label: &str, expected: &str, edit: fn(&mut Value)| {
        let archive = source.path.join(label);
        copy_tree(&pristine, &archive);
        let mut changed = manifest(&archive);
        edit(&mut changed);
        write_manifest(&archive, &changed);
        refused(&archive, label, expected);
    };
    git_manifest_case("duplicate-git", "repeats Git history", |manifest| {
        let history = manifest["git"][0].clone();
        manifest["git"].as_array_mut().unwrap().push(history);
    });
    git_manifest_case("unlisted-repo", "but no repository record", |manifest| {
        manifest["git"][0]["repository"] = Value::from(Uuid::new_v4().to_string());
    });
    git_manifest_case(
        "missing-git",
        "has no Git history in the export",
        |manifest| {
            manifest["git"].as_array_mut().unwrap().clear();
        },
    );
    git_manifest_case(
        "ref-count",
        "does not match the manifest's refs checksum",
        |manifest| {
            let refs = manifest["git"][0]["refs"].as_u64().unwrap();
            manifest["git"][0]["refs"] = Value::from(refs + 1);
        },
    );
    git_manifest_case(
        "wrong-head",
        "does not match the manifest's refs checksum",
        |manifest| {
            manifest["git"][0]["head"] = Value::from("refs/heads/unexpected");
        },
    );
    git_manifest_case(
        "renamed-git",
        "names \"git/renamed-repository.git\", expected",
        |manifest| {
            manifest["git"][0]["path"] = Value::from("git/renamed-repository.git");
        },
    );

    let archive = source.path.join("lost-git-part");
    copy_tree(&pristine, &archive);
    let history_path = manifest(&archive)["git"][0]["path"]
        .as_str()
        .unwrap()
        .to_owned();
    fs::remove_dir_all(archive.join(&history_path)).unwrap();
    refused(
        &archive,
        "lost-git-part",
        &format!("{history_path} but it is missing"),
    );

    let archive = source.path.join("extra-git");
    copy_tree(&pristine, &archive);
    fs::create_dir(archive.join("git/unlisted.git")).unwrap();
    refused(
        &archive,
        "extra-git",
        "Git directories are not exactly the manifest",
    );

    let archive = source.path.join("short-object");
    copy_tree(&pristine, &archive);
    let text = fs::read_to_string(archive.join("objects.jsonl")).unwrap();
    let first: Value = serde_json::from_str(text.lines().nth(1).unwrap()).unwrap();
    let payload = archive.join(first["path"].as_str().unwrap());
    fs::write(&payload, b"truncated").unwrap();
    refused(
        &archive,
        "short-object",
        "bytes in the export, the manifest says",
    );

    let archive = source.path.join("renamed-object");
    copy_tree(&pristine, &archive);
    let original_path = first["path"].as_str().unwrap();
    let renamed_path = Path::new(original_path).with_file_name("renamed.bin");
    fs::rename(archive.join(original_path), archive.join(&renamed_path)).unwrap();
    let mut renamed = first.clone();
    renamed["path"] = Value::from(renamed_path.to_str().unwrap());
    let rewritten = format!("{}\n{}\n", text.lines().next().unwrap(), renamed);
    fs::write(archive.join("objects.jsonl"), &rewritten).unwrap();
    let mut changed = manifest(&archive);
    changed["objects"]["sha256"] = Value::from(sha256_hex(rewritten.as_bytes()));
    changed["objects"]["bytes"] = Value::from(rewritten.len() as u64);
    write_manifest(&archive, &changed);
    let error = refused(&archive, "renamed-object", "names path");
    assert!(error.contains(original_path), "{error}");

    let archive = source.path.join("duplicate-object");
    copy_tree(&pristine, &archive);
    let duplicate = format!("{text}{}\n", serde_json::to_string(&first).unwrap());
    fs::write(archive.join("objects.jsonl"), &duplicate).unwrap();
    let mut changed = manifest(&archive);
    changed["objects"]["sha256"] = Value::from(sha256_hex(duplicate.as_bytes()));
    changed["objects"]["bytes"] = Value::from(duplicate.len() as u64);
    write_manifest(&archive, &changed);
    refused(&archive, "duplicate-object", "object manifest repeats");
}

/// The review's two injections: a wrong team name and two swapped grant ids,
/// each with the metadata part restated so the checksum cannot see it. The
/// typed import accepts both (the archive is internally consistent), so the
/// source-anchored harness must fail; this test proves the assertions do.
#[test]
#[ignore = "requires PostgreSQL and git; run with --include-ignored"]
fn the_harness_refuses_a_wrong_name_and_a_swapped_grant_id() {
    let mut source = Installation::new("anchors");
    seed_installation(&mut source);
    let pristine = source.path.join("pristine-export");
    source.export(&pristine);
    let expected = expected_metadata(&source.database.url);
    anchor_metadata(&pristine, &expected).expect("the pristine export matches the source");

    let archive = source.path.join("case-team-name");
    copy_tree(&pristine, &archive);
    rewrite_metadata(&archive, |records| {
        let team = records
            .iter_mut()
            .find(|record| record["kind"] == "team")
            .expect("the seeded team is exported");
        assert_eq!(team["name"], "Core");
        team["name"] = Value::from("Kore");
    });
    let differences =
        anchor_metadata(&archive, &expected).expect_err("a wrong team name must fail the harness");
    assert!(differences.contains("team"), "{differences}");
    assert!(differences.contains("Kore"), "{differences}");
    println!("wrong team name: {differences}");

    let archive = source.path.join("case-swapped-grant");
    copy_tree(&pristine, &archive);
    rewrite_metadata(&archive, |records| {
        let ids: Vec<String> = records
            .iter()
            .filter(|record| record["kind"] == "grant")
            .map(|record| record["id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ids.len(), 2, "the seed creates two grants");
        for record in records
            .iter_mut()
            .filter(|record| record["kind"] == "grant")
        {
            let id = record["id"].as_str().unwrap().to_owned();
            let other = if id == ids[0] { &ids[1] } else { &ids[0] };
            record["id"] = Value::from(other.clone());
        }
    });
    let differences = anchor_metadata(&archive, &expected)
        .expect_err("swapping two grant ids must fail the harness");
    assert!(differences.contains("grant"), "{differences}");
    println!("swapped grant ids: {differences}");
}

/// B1: a fork's parent must survive export and import whichever UUID sorts
/// first, because the export query orders by id.
#[test]
#[ignore = "requires PostgreSQL and git; run with --include-ignored"]
fn a_fork_parent_survives_in_both_uuid_orders() {
    let mut source = Installation::new("fork-order");
    source.setup();
    source.start();
    let token = source.login();
    let (status, body) = source.http(
        "POST",
        "/api/v1/organizations",
        Some(&token),
        Some(r#"{"slug":"acme","name":"Acme"}"#),
    );
    assert_eq!(status, 201, "create organization: {body}");
    let first = create_repository(&source, &token, "first");
    let second = create_repository(&source, &token, "second");
    let third = create_repository(&source, &token, "third");
    let fourth = create_repository(&source, &token, "fourth");
    source.stop();

    // Both orders, deterministically: parent > child and parent < child.
    let (parent_after_child, child_before_parent) = if first > second {
        (first, second)
    } else {
        (second, first)
    };
    let (parent_before_child, child_after_parent) = if third < fourth {
        (third, fourth)
    } else {
        (fourth, third)
    };
    set_fork_parent(
        &source.database.url,
        child_before_parent,
        parent_after_child,
    );
    set_fork_parent(
        &source.database.url,
        child_after_parent,
        parent_before_child,
    );

    let archive = source.path.join("fork-export");
    source.export(&archive);
    let first_lines = lines_without_header(&archive.join("metadata.jsonl"));
    assert_parent(&first_lines, child_before_parent, parent_after_child);
    assert_parent(&first_lines, child_after_parent, parent_before_child);

    let destination = Installation::reserve_destination("fork-order-dest");
    let storage = destination.path.join("imported-storage");
    let output = import_export(&archive, &destination.database.url, &storage);
    assert!(output.status.success(), "import: {}", both(&output));
    let reexported = destination.path.join("fork-reexport");
    let output = export_from_parts(&destination.database.url, &storage, &reexported);
    assert!(output.status.success(), "re-export: {}", both(&output));
    let second_lines = lines_without_header(&reexported.join("metadata.jsonl"));
    assert_parent(&second_lines, child_before_parent, parent_after_child);
    assert_parent(&second_lines, child_after_parent, parent_before_child);
}

/// An unknown version and a non-empty destination are both refused; the second
/// run over a successful import proves the command is refusable, not idempotent.
#[test]
#[ignore = "requires PostgreSQL and git; run with --include-ignored"]
fn unknown_versions_and_non_empty_destinations_are_refused() {
    let mut source = Installation::new("refusals");
    source.setup();
    source.start();
    let token = source.login();
    let (status, body) = source.http(
        "POST",
        "/api/v1/organizations",
        Some(&token),
        Some(r#"{"slug":"acme","name":"Acme"}"#),
    );
    assert_eq!(status, 201, "create organization: {body}");
    source.stop();

    let archive = source.path.join("refusals-export");
    source.export(&archive);

    // A non-empty destination storage is refused and left untouched, and no
    // database is created.
    let non_empty = Installation::reserve_destination("non-empty-dest");
    let occupied = non_empty.path.join("imported-storage");
    fs::create_dir_all(&occupied).unwrap();
    let marker = occupied.join("keep.txt");
    fs::write(&marker, "do not touch\n").unwrap();
    let output = import_export(&archive, &non_empty.database.url, &occupied);
    assert!(
        !output.status.success(),
        "a non-empty storage root must not import: {}",
        both(&output)
    );
    assert!(
        both(&output).contains("is not empty"),
        "the refusal names the destination storage: {}",
        both(&output)
    );
    assert!(!non_empty.database.exists_on_server());
    assert_eq!(fs::read_to_string(&marker).unwrap(), "do not touch\n");

    // Unknown version: bump the manifest only. The reader must refuse it
    // before the metadata header could disagree.
    let mut changed = manifest(&archive);
    let unsupported_version = EXPORT_FORMAT_VERSION + 1;
    changed["format_version"] = Value::from(unsupported_version);
    fs::write(
        archive.join("manifest.json"),
        serde_json::to_vec_pretty(&changed).unwrap(),
    )
    .unwrap();
    let destination = Installation::reserve_destination("version-dest");
    let storage = destination.path.join("imported-storage");
    let output = import_export(&archive, &destination.database.url, &storage);
    assert!(!output.status.success(), "{}", both(&output));
    assert!(
        both(&output).contains(&format!(
            "unsupported export format version {unsupported_version}"
        )),
        "{}",
        both(&output)
    );
    assert!(!destination.database.exists_on_server());
    assert!(!storage.exists());

    changed["format_version"] = Value::from(EXPORT_FORMAT_VERSION);
    changed["installation_mode"] = Value::from("scion_only");
    fs::write(
        archive.join("manifest.json"),
        serde_json::to_vec_pretty(&changed).unwrap(),
    )
    .unwrap();
    let output = import_export(&archive, &destination.database.url, &storage);
    assert!(!output.status.success(), "{}", both(&output));
    assert!(both(&output).contains("incompatible installation mode or history part"));
    assert!(!destination.database.exists_on_server());
    assert!(!storage.exists());

    rewrite_metadata(&archive, |records| {
        for record in records
            .iter_mut()
            .filter(|record| record["kind"] == "organization")
        {
            record
                .as_object_mut()
                .unwrap()
                .remove("required_federation");
        }
    });
    changed = manifest(&archive);
    // Both earlier versions still import, including v1's implicit Hybrid mode.
    for version in [2, 1] {
        changed["format_version"] = Value::from(version);
        changed["installation_mode"] = Value::from("hybrid");
        if version == 1 {
            changed.as_object_mut().unwrap().remove("installation_mode");
        }
        for (part, name) in [("metadata", "metadata.jsonl"), ("objects", "objects.jsonl")] {
            let path = archive.join(name);
            let original = fs::read_to_string(&path).unwrap();
            let (header, records) = original.split_once('\n').unwrap();
            let mut header: Value = serde_json::from_str(header).unwrap();
            header["format_version"] = Value::from(version);
            let legacy = format!("{header}\n{records}");
            fs::write(&path, &legacy).unwrap();
            changed[part]["bytes"] = Value::from(legacy.len());
            changed[part]["sha256"] = Value::from(sha256_hex(legacy.as_bytes()));
        }
        write_manifest(&archive, &changed);
        let destination = Installation::reserve_destination(&format!("legacy-v{version}"));
        let storage = destination.path.join("imported-storage");
        let output = import_export(&archive, &destination.database.url, &storage);
        assert!(
            output.status.success(),
            "version {version} import: {}",
            both(&output)
        );
        assert_eq!(
            fs::read_to_string(storage.join(".githearth-installation-mode")).unwrap(),
            "hybrid\n"
        );
        let output = import_export(&archive, &destination.database.url, &storage);
        assert!(!output.status.success(), "a re-run must be refused");
        assert!(
            both(&output).contains("already exists"),
            "the refusal names the destination database: {}",
            both(&output)
        );
    }
}

impl Installation {
    fn reserve_destination(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("ghu30a-{}-{}-{label}", std::process::id(), nonce()));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            log: path.join("serve.log"),
            path,
            database: Database::for_restore(label),
            http_port: 1,
            ssh_port: 1,
            child: None,
        }
    }
}

#[test]
#[ignore = "requires PostgreSQL, Git and ssh-keygen"]
fn native_git_interchange_preserves_signed_objects_and_tree_modes() {
    let mut source = Installation::new("git-fidelity");
    seed_installation(&mut source);
    let work = source.path.join("work");
    let key = source.path.join("signing-key");
    let output = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", both(&output));
    let signers = source.path.join("allowed-signers");
    fs::write(
        &signers,
        format!(
            "admin@example.test {}",
            fs::read_to_string(key.with_extension("pub")).unwrap()
        ),
    )
    .unwrap();
    git(&["config", "gpg.format", "ssh"], &work);
    git(&["config", "user.signingkey", key.to_str().unwrap()], &work);

    let second_parent = git(&["rev-parse", "feature"], &work);
    git(&["checkout", "main"], &work);
    fs::write(work.join("payload.bin"), b"\0\xff\r\n\x80").unwrap();
    fs::set_permissions(work.join("payload.bin"), fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("payload.bin", work.join("pointer")).unwrap();
    fs::write(
        work.join(".gitmodules"),
        "[submodule \"lib\"]\n\tpath = vendor/lib\n\turl = https://example.test/lib.git\n",
    )
    .unwrap();
    git(&["add", "payload.bin", "pointer", ".gitmodules"], &work);
    git(
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{second_parent},vendor/lib"),
        ],
        &work,
    );
    git(
        &["commit", "-q", "-m", "add binary, symlink and gitlink"],
        &work,
    );
    let first_parent = git(&["rev-parse", "HEAD"], &work);
    git(
        &["merge", "--no-ff", "-S", "-m", "signed merge", "feature"],
        &work,
    );
    git(&["tag", "-s", "-m", "signed release", "v1"], &work);
    let merge = git(&["rev-parse", "HEAD"], &work);
    let tag = git(&["rev-parse", "refs/tags/v1"], &work);
    // Seed the native Git refs directly. This fixture qualifies the portable
    // mirror and fetch path independently of push admission and journaling.
    let storage = githearth_git::layout::Storage::open_existing(source.storage()).unwrap();
    let repositories = storage.scan().unwrap().repositories;
    assert_eq!(repositories.len(), 1);
    let bare = storage.repository_path(repositories[0]);
    git(
        &[
            "-c",
            "core.hooksPath=/dev/null",
            "--git-dir",
            bare.to_str().unwrap(),
            "fetch",
            "--update-head-ok",
            "--no-tags",
            work.to_str().unwrap(),
            "+refs/heads/main:refs/heads/main",
            "+refs/tags/v1:refs/tags/v1",
        ],
        &work,
    );

    let archive = source.path.join("git-fidelity-export");
    source.export(&archive);
    let destination = Installation::reserve_destination("git-fidelity-dest");
    let storage = destination.path.join("imported-storage");
    let output = run({
        let mut command = server();
        command
            .env("GITHEARTH_DATABASE_URL", &destination.database.url)
            .arg("import")
            .arg("--installation-mode")
            .arg("scion_only")
            .arg("--archive")
            .arg(&archive)
            .arg("--storage-root")
            .arg(&storage);
        command
    });
    assert!(!output.status.success());
    for reason in [
        "Git object IDs",
        "commit and tag signatures",
        "symlinks",
        "submodule entries",
    ] {
        assert!(both(&output).contains(reason), "{}", both(&output));
    }
    assert!(!destination.database.exists_on_server());
    assert!(!storage.exists());

    let output = import_export(&archive, &destination.database.url, &storage);
    assert!(output.status.success(), "{}", both(&output));
    let part = &manifest(&archive)["git"][0];
    let repository: Uuid = part["repository"].as_str().unwrap().parse().unwrap();
    let exported = archive.join(part["path"].as_str().unwrap());
    let imported = githearth_git::layout::Storage::open_existing(&storage)
        .unwrap()
        .repository_path(repository);
    let object = |directory: &Path, args: &[&str]| {
        let output = Command::new("git")
            .arg("--git-dir")
            .arg(directory)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {}", both(&output));
        output.stdout
    };
    let signers = format!("gpg.ssh.allowedSignersFile={}", signers.display());
    for repo in [&exported, &imported] {
        assert_eq!(
            object(repo, &["rev-parse", "refs/heads/main"]),
            format!("{merge}\n").as_bytes()
        );
        assert_eq!(
            object(repo, &["rev-parse", "refs/tags/v1"]),
            format!("{tag}\n").as_bytes()
        );
        assert_eq!(
            object(repo, &["show", "-s", "--format=%P", &merge]),
            format!("{first_parent} {second_parent}\n").as_bytes()
        );
        assert_eq!(
            object(repo, &["cat-file", "blob", "refs/heads/main:payload.bin"]),
            b"\0\xff\r\n\x80"
        );
        assert_eq!(
            object(repo, &["cat-file", "blob", "refs/heads/main:pointer"]),
            b"payload.bin"
        );
        let entries = String::from_utf8(object(repo, &["ls-tree", "-r", &merge])).unwrap();
        assert!(
            entries
                .lines()
                .any(|line| line.starts_with("100755 blob ") && line.ends_with("\tpayload.bin")),
            "{entries}"
        );
        assert!(
            entries
                .lines()
                .any(|line| line.starts_with("120000 blob ") && line.ends_with("\tpointer")),
            "{entries}"
        );
        assert!(
            entries
                .lines()
                .any(|line| line == format!("160000 commit {second_parent}\tvendor/lib")),
            "{entries}"
        );
        assert_eq!(
            object(repo, &["cat-file", "blob", "refs/heads/main:.gitmodules"]),
            fs::read(work.join(".gitmodules")).unwrap()
        );
        object(repo, &["-c", &signers, "verify-commit", &merge]);
        object(repo, &["-c", &signers, "verify-tag", &tag]);
    }
    for (kind, oid) in [("commit", &merge), ("tag", &tag)] {
        let original = Command::new("git")
            .current_dir(&work)
            .args(["cat-file", kind, oid])
            .output()
            .unwrap();
        assert!(original.status.success(), "{}", both(&original));
        assert_eq!(object(&exported, &["cat-file", kind, oid]), original.stdout);
        assert_eq!(object(&imported, &["cat-file", kind, oid]), original.stdout);
    }
}
