//! Real process contract tests for the server binary; database cases opt in with --ignored.
#[path = "support/database.rs"]
mod database;
use database::DisposableDatabase;

use githearth_server::{AppState, config::Config, maintenance};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::{fs::PermissionsExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use uuid::Uuid;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn nonce() -> usize {
    COUNTER.fetch_add(1, Ordering::Relaxed)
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
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

fn temp_file(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "githearth-server-{}-{}-{name}",
        std::process::id(),
        nonce()
    ))
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn execute(url: &str, statement: &str) {
    runtime().block_on(async {
        let pool = sqlx::PgPool::connect(url).await.unwrap();
        sqlx::query(statement).execute(&pool).await.unwrap();
        pool.close().await;
    });
}

fn execute_scalar(url: &str, statement: &str) -> String {
    runtime().block_on(async {
        let pool = sqlx::PgPool::connect(url).await.unwrap();
        let row: (i64,) = sqlx::query_as(statement).fetch_one(&pool).await.unwrap();
        pool.close().await;
        format!("{}", row.0)
    })
}

// SQLx takes its migration advisory lock per database, even with a custom search path.
// Keep each CLI fixture on a separate database so other test processes cannot block it.
struct Database {
    database: DisposableDatabase,
    storage: StorageGuard,
}
impl Database {
    fn new() -> Self {
        Self {
            database: runtime().block_on(DisposableDatabase::fresh("gh_bin")),
            storage: StorageGuard::new(),
        }
    }
    fn url(&self) -> &str {
        &self.database.url
    }
    fn execute(&self, statement: &str) {
        execute(&self.database.url, statement);
    }
}

struct StorageGuard {
    directory: tempfile::TempDir,
}
impl StorageGuard {
    fn new() -> Self {
        // The server binds a Unix hook socket under this directory.
        Self {
            directory: tempfile::tempdir_in("/tmp").unwrap(),
        }
    }
    fn path(&self) -> &Path {
        self.directory.path()
    }
    fn env(&self) -> (&'static str, &str) {
        ("GITHEARTH_STORAGE_ROOT", self.path().to_str().unwrap())
    }
}

struct ChildGuard {
    child: Child,
}
impl ChildGuard {
    fn new(mut command: Command) -> Self {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Self {
            child: command.spawn().unwrap(),
        }
    }
    fn pid(&self) -> u32 {
        self.child.id()
    }
    fn wait_for_exit(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    fn stderr(&mut self) -> String {
        let mut text = String::new();
        if let Some(mut handle) = self.child.stderr.take() {
            let _ = handle.read_to_string(&mut text);
        }
        text
    }
    fn stdout(&mut self) -> String {
        let mut text = String::new();
        if let Some(mut handle) = self.child.stdout.take() {
            let _ = handle.read_to_string(&mut text);
        }
        text
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn http_status(port: u16, path: &str) -> Option<u16> {
    let address: SocketAddr = format!("127.0.0.1:{port}").parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(1)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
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

fn wait_for_health(server: &mut ChildGuard, port: u16, path: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if http_status(port, path) == Some(200) {
            return;
        }
        if let Some(status) = server.child.try_wait().unwrap() {
            panic!("server exited with {status}: {}", server.stderr());
        }
        assert!(Instant::now() < deadline, "timed out waiting for {path}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn send_signal(pid: u32, signal: &str) {
    let status = Command::new("kill")
        .args([format!("-{signal}"), pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

fn migrate(database: &Database) -> Output {
    let mut command = server();
    command.env("GITHEARTH_DATABASE_URL", database.url());
    command.env(database.storage.env().0, database.storage.env().1);
    command.arg("migrate");
    run(command)
}

fn bootstrap(database: &Database, username: &str, password: &[u8]) -> Output {
    let mut command = server();
    command.env("GITHEARTH_DATABASE_URL", database.url());
    command.env(database.storage.env().0, database.storage.env().1);
    command.args(["bootstrap-admin", "--username", username]);
    run_with_stdin(command, password)
}

fn graceful_signal(signal: &str) {
    let database = Database::new();
    let storage = &database.storage;
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));

    let port = free_port();
    let mut command = server();
    command.env("GITHEARTH_DATABASE_URL", database.url());
    command.env("GITHEARTH_BIND", format!("127.0.0.1:{port}"));
    command.env("GITHEARTH_METRICS_ENABLED", "true");
    command.env(storage.env().0, storage.env().1);
    command.arg("serve");
    let mut server = ChildGuard::new(command);

    wait_for_health(&mut server, port, "/health/live");
    wait_for_health(&mut server, port, "/health/ready");
    wait_for_health(&mut server, port, "/metrics");
    send_signal(server.pid(), signal);
    let status = server
        .wait_for_exit(Duration::from_secs(10))
        .expect("server did not exit within 10s of the signal");
    let logs = server.stdout();
    assert!(status.success(), "server exited with {status}: {logs}");
    assert!(logs.contains("HTTP server listening"), "{logs}");
    assert!(logs.contains("metrics endpoint enabled"), "{logs}");
}

#[test]
fn help_prints_usage() {
    let mut command = server();
    command.arg("--help");
    let output = run(command);
    assert!(output.status.success(), "{}", stderr(&output));
    let help = stdout(&output);
    assert!(help.contains("Experimental GitHearth foundation server"));
    assert!(help.contains("Usage: githearth-server"));
    assert!(help.contains("bootstrap-admin"));
}

#[test]
fn missing_or_unknown_commands_fail() {
    for args in [vec![], vec!["frobnicate"]] {
        let mut command = server();
        command.args(args);
        let output = run(command);
        assert!(!output.status.success());
        assert_eq!(output.status.code(), Some(2));
        let message = stderr(&output);
        assert!(message.contains("Usage: githearth-server"), "{message}");
    }
}

#[test]
fn missing_configuration_is_rejected() {
    let mut command = server();
    command.arg("migrate");
    let output = run(command);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr(&output), "database_url must be a PostgreSQL URL\n");
    assert!(output.stdout.is_empty());
}

#[test]
fn unreadable_configuration_is_rejected() {
    let path = temp_file("missing.toml");
    let mut command = server();
    command.args(["--config", path.to_str().unwrap(), "migrate"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(1));
    let message = stderr(&output);
    assert!(
        message.contains("cannot read configuration file"),
        "{message}"
    );
}

#[test]
fn invalid_configuration_is_redacted() {
    let secret = "configuration-secret-must-not-appear";
    let path = temp_file("invalid.toml");
    fs::write(
        &path,
        format!(
            "database_url = \"postgres://user:{secret}@localhost/test\"\nunknown_setting = true\n"
        ),
    )
    .unwrap();
    let mut command = server();
    command.args(["--config", path.to_str().unwrap(), "migrate"]);
    let output = run(command);
    fs::remove_file(&path).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "invalid TOML configuration: check field names and types\n"
    );
    assert!(!stderr(&output).contains(secret));
}

#[test]
fn invalid_environment_value_is_rejected() {
    let mut command = server();
    command.env("GITHEARTH_DATABASE_URL", "postgres://localhost/test");
    command.env("GITHEARTH_BIND", "not-an-address");
    command.arg("migrate");
    let output = run(command);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr(&output), "invalid GITHEARTH_BIND\n");
}

#[test]
fn secrets_keygen_creates_private_files_without_a_database_and_never_overwrites() {
    let root = tempfile::tempdir().unwrap();
    for (method, expected) in [
        ("raw", "installation key written:"),
        ("passphrase", "passphrase key descriptor written:"),
    ] {
        let path = root.path().join(method);
        let keygen = || {
            let mut command = server();
            command.args(["secrets", "keygen", "--output"]).arg(&path);
            if method == "passphrase" {
                command.arg("--passphrase");
            }
            run(command)
        };
        let output = keygen();
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(stdout(&output).starts_with(expected));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let contents = fs::read_to_string(&path).unwrap();
        let key: toml::Table = toml::from_str(&contents).unwrap();
        assert_eq!(key["method"].as_str(), Some(method));
        assert_eq!(key.contains_key("key"), method == "raw");
        assert_eq!(key.contains_key("salt"), method == "passphrase");

        let output = keygen();
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr(&output).contains("cannot create"));
        assert!(stdout(&output).is_empty());
        assert_eq!(fs::read_to_string(&path).unwrap(), contents);
    }
}

#[test]
fn backup_restore_and_export_import_require_an_explicit_destination_database() {
    let directory = tempfile::tempdir().unwrap();
    let archive = directory.path().join("archive");
    let storage = directory.path().join("distinct-destination");
    let config = directory.path().join("config.toml");
    for (action, url) in [("restore", None), ("import", Some("  "))] {
        let mut command = server();
        command
            .arg("--config")
            .arg(&config)
            .arg(action)
            .arg("--archive")
            .arg(&archive)
            .arg("--storage-root")
            .arg(&storage);
        if let Some(url) = url {
            command.env("GITHEARTH_DATABASE_URL", url);
        }
        let output = if action == "restore" {
            command.arg("--key-stdin");
            run_with_stdin(command, b"fixture backup passphrase\n")
        } else {
            run(command)
        };
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(
            stderr(&output),
            "GITHEARTH_DATABASE_URL must name the fresh destination database; it is never accepted as an argument\n"
        );
        assert!(stdout(&output).is_empty());
        assert!(!storage.exists());
        assert!(!config.exists());
    }
}

#[test]
fn backup_applies_environment_overrides_without_exposing_its_key() {
    let directory = tempfile::tempdir().unwrap();
    let storage = directory.path().join("storage");
    let default_output = directory.path().join("configuration-default-output");
    let blocked = directory.path().join("occupied");
    let override_output = blocked.join("backup-output");
    let config = directory.path().join("config.toml");
    let private_key = directory.path().join("operator-key");
    let secret = b"fixture passphrase not for command output\n";
    fs::create_dir(&storage).unwrap();
    fs::write(&private_key, secret).unwrap();
    fs::set_permissions(&private_key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&blocked, b"existing unrelated file").unwrap();
    fs::write(
        &config,
        format!(
            "database_url = \"postgres://unused@127.0.0.1:1/unused\"\nstorage_root = {storage:?}\nbackup_directory = {default_output:?}\nbackup_snapshot_mode = \"auto\"\n"
        ),
    )
    .unwrap();

    let public_key_path = storage.join("unsafe-key-location");
    for (snapshot_mode, key_path, expected) in [
        (
            "invalid",
            &private_key,
            "backup_snapshot_mode must be \"auto\" or \"fence\"",
        ),
        ("fence", &public_key_path, "the backup key"),
        ("fence", &private_key, "cannot create the backup directory"),
    ] {
        let mut command = server();
        command
            .arg("--config")
            .arg(&config)
            .env("GITHEARTH_BACKUP_DIRECTORY", &override_output)
            .env("GITHEARTH_BACKUP_KEY_FILE", key_path)
            .env("GITHEARTH_BACKUP_SNAPSHOT_MODE", snapshot_mode)
            .arg("backup");
        let output = run(command);
        assert_eq!(output.status.code(), Some(1));
        let error = stderr(&output);
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains(std::str::from_utf8(secret).unwrap().trim()));
        assert!(stdout(&output).is_empty());
        assert!(!default_output.exists());
        assert!(!override_output.exists());
        assert_eq!(fs::read(&blocked).unwrap(), b"existing unrelated file");
    }
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn maintenance_reports_unavailable_control_state_without_changing_it() {
    let database = Database::new();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));
    let storage = &database.storage;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bind = listener.local_addr().unwrap();
    let token_path = storage
        .path()
        .join("run")
        .join(maintenance::CONTROL_TOKEN_FILE);
    let command = |action| {
        let mut command = server();
        command
            .env("GITHEARTH_DATABASE_URL", database.url())
            .env("GITHEARTH_BIND", bind.to_string())
            .env(storage.env().0, storage.env().1)
            .args(["maintenance", action]);
        run(command)
    };
    let absent = command("status");
    assert_eq!(absent.status.code(), Some(1));
    let error = stderr(&absent);
    assert!(
        error.contains("cannot read the maintenance control token"),
        "{error}"
    );
    assert!(
        error.contains("the server may not have started on this storage root"),
        "{error}"
    );
    assert!(!token_path.exists());
    assert!(stdout(&absent).is_empty());

    fs::create_dir_all(token_path.parent().unwrap()).unwrap();
    let token = maintenance::write_control_token(&token_path).unwrap();
    drop(listener);
    let stopped = command("stop");
    assert_eq!(stopped.status.code(), Some(1));
    let error = stderr(&stopped);
    assert!(
        error.contains(&format!("cannot connect to {bind}")),
        "{error}"
    );
    assert!(!error.contains(&token));
    assert!(stdout(&stopped).is_empty());
    assert!(
        fs::read_to_string(token_path).unwrap() == token,
        "maintenance kept the existing token"
    );
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn secrets_commands_report_and_complete_a_partially_locked_rotation() {
    let database = Database::new();
    let root = tempfile::tempdir().unwrap();
    let retired = root.path().join("retired.toml");
    let current = root.path().join("current.toml");
    let storage = database.storage.path();
    for key in [&retired, &current] {
        githearth_server::secrets::generate_raw_key_file(key).unwrap();
    }
    let migrate_out = migrate(&database);
    assert!(migrate_out.status.success(), "{}", stderr(&migrate_out));
    database.execute(
        "INSERT INTO audit_ip_keys (id, key) VALUES
            (gen_random_uuid(), decode(repeat('01',32), 'hex')),
            (gen_random_uuid(), decode(repeat('02',32), 'hex'))",
    );
    let command = |args: &[&str], key: &std::path::Path, previous: bool| {
        let mut command = server();
        command
            .args(args)
            .env("GITHEARTH_DATABASE_URL", database.url())
            .env("GITHEARTH_INSTALLATION_KEY_FILE", key)
            .env("GITHEARTH_STORAGE_ROOT", storage);
        if previous {
            command.env("GITHEARTH_INSTALLATION_KEY_PREVIOUS_FILE", &retired);
        }
        run(command)
    };

    let legacy = command(&["secrets", "status"], &retired, false);
    assert_eq!(legacy.status.code(), Some(1));
    assert!(stdout(&legacy).contains("2 plaintext audit IP key(s) still need `migrate`"));
    let legacy_doctor = command(&["doctor"], &retired, false);
    assert_eq!(legacy_doctor.status.code(), Some(1));
    assert!(
        stdout(&legacy_doctor)
            .contains("fail installation key: 2 plaintext audit IP key(s) remain")
    );
    let migrated = command(&["migrate"], &retired, false);
    assert!(migrated.status.success(), "{}", stderr(&migrated));
    assert!(stdout(&migrated).contains("encrypted 2 existing plaintext audit IP key(s)"));
    assert_eq!(
        execute_scalar(
            database.url(),
            "SELECT count(*) FROM audit_ip_keys WHERE key IS NOT NULL"
        ),
        "0"
    );

    let unknown = command(&["secrets", "status"], &current, false);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(stdout(&unknown).contains("is not configured; no key can unwrap it"));
    let wrong_key = command(&["doctor"], &current, false);
    assert_eq!(wrong_key.status.code(), Some(1));
    assert!(
        stdout(&wrong_key)
            .contains("fail installation key: data keys wrapped by unconfigured key id(s)")
    );
    let prepared = command(&["secrets", "status"], &current, true);
    assert_eq!(prepared.status.code(), Some(1));
    assert!(stderr(&prepared).contains("rotation is not complete"));
    let prepared_doctor = command(&["doctor"], &current, true);
    assert!(
        prepared_doctor.status.success(),
        "{}",
        stdout(&prepared_doctor)
    );
    assert!(stdout(&prepared_doctor).contains("rotation incomplete; keep the previous key"));

    runtime().block_on(async {
        let pool = sqlx::PgPool::connect(database.url()).await.unwrap();
        let mut transaction = pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM secret_data_keys ORDER BY id LIMIT 1 FOR UPDATE")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();

        let partial = command(&["secrets", "rotate", "--batch", "1"], &current, true);
        assert_eq!(partial.status.code(), Some(1), "{}", stderr(&partial));
        assert!(stdout(&partial).contains("re-wrapped 1 data key(s) under key id"));
        assert!(stderr(&partial).contains("1 data key(s) still use a retired key"));
        transaction.rollback().await.unwrap();
        pool.close().await;
    });

    let rotated = command(&["secrets", "rotate"], &current, true);
    assert!(rotated.status.success(), "{}", stderr(&rotated));
    assert!(stdout(&rotated).ends_with("rotation complete\n"));
    let status = command(&["secrets", "status"], &current, false);
    assert!(status.status.success(), "{}", stderr(&status));
    assert!(stdout(&status).contains("2 data key(s), 2 secret(s)"));
    assert!(stdout(&status).ends_with("rotation complete\n"));

    // A configuration carried through a previous release can still name the
    // retired file. An explicit empty override lets the operator take that
    // file offline after a successful rotation without editing the config.
    let config = root.path().join("operator.toml");
    fs::write(
        &config,
        toml::to_string(&Config {
            database_url: database.url().to_owned(),
            storage_root: storage.to_path_buf(),
            installation_key_file: current,
            installation_key_previous_file: retired.clone(),
            ..Config::default()
        })
        .unwrap(),
    )
    .unwrap();
    fs::remove_file(&retired).unwrap();
    let status_with_file = || {
        let mut command = server();
        command
            .arg("--config")
            .arg(&config)
            .args(["secrets", "status"]);
        command
    };
    let stale_config = run(status_with_file());
    assert_eq!(stale_config.status.code(), Some(1));
    let mut repaired = status_with_file();
    repaired.env("GITHEARTH_INSTALLATION_KEY_PREVIOUS_FILE", "");
    let output = run(repaired);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).ends_with("rotation complete\n"));
}

#[test]
fn invalid_database_url_is_rejected_without_echoing_credentials() {
    let mut command = server();
    command.env(
        "GITHEARTH_DATABASE_URL",
        "postgres://user:supersecret@127.0.0.1:notaport/db",
    );
    command.arg("migrate");
    let output = run(command);
    assert_eq!(output.status.code(), Some(1));
    let message = stderr(&output);
    assert!(
        message.contains("invalid PostgreSQL connection URL"),
        "{message}"
    );
    assert!(!message.contains("supersecret"));
}

#[test]
fn unreachable_database_is_reported() {
    let mut command = server();
    command.env(
        "GITHEARTH_DATABASE_URL",
        "postgres://user:supersecret@127.0.0.1:1/db",
    );
    command.env("GITHEARTH_DATABASE_TIMEOUT_SECONDS", "1");
    command.arg("migrate");
    let output = run(command);
    assert_eq!(output.status.code(), Some(1));
    let message = stderr(&output);
    assert!(
        message
            .contains("cannot connect to PostgreSQL; check database availability and credentials"),
        "{message}"
    );
    assert!(!message.contains("supersecret"));
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn migrate_is_idempotent() {
    let database = Database::new();
    for _ in 0..2 {
        let output = migrate(&database);
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(stdout(&output).contains("schema migrated"));
    }
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn migrate_reports_failure() {
    let database = Database::new();
    database.execute("CREATE TABLE accounts (id integer)");
    let output = migrate(&database);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "migration failed; inspect database availability and migration history\n"
    );
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn bootstrap_admin_validates_and_refuses_duplicates() {
    let database = Database::new();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));

    let output = bootstrap(&database, "operator", b"correct horse battery staple\r\n");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("administrator created"));

    let output = bootstrap(&database, "other-operator", b"another secure password");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("an administrator already exists"),
        "{}",
        stderr(&output)
    );

    let output = bootstrap(&database, "Bad", b"another secure password");
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("username must"));

    let output = bootstrap(&database, "valid-name", b"short");
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("password must"));

    let output = bootstrap(&database, "valid-name", &[b'a'; 1026]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr(&output), "password input exceeds limit\n");

    let output = bootstrap(&database, "valid-name", &[0xff, 0xfe]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr(&output), "cannot read password from stdin\n");
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn reset_admin_prints_a_single_use_credential_and_takes_no_password() {
    let database = Database::new();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));
    let boot = bootstrap(&database, "breakglass", b"correct horse battery staple");
    assert!(boot.status.success(), "{}", stderr(&boot));

    for (name, expected) in [
        ("Bad", "username must"),
        ("missing-admin", "no account named"),
    ] {
        let mut command = server();
        command.env("GITHEARTH_DATABASE_URL", database.url());
        command.env(database.storage.env().0, database.storage.env().1);
        command.args(["reset-admin", "--username", name]);
        let rejected = run(command);
        assert_eq!(rejected.status.code(), Some(1));
        assert!(stdout(&rejected).is_empty());
        assert!(
            stderr(&rejected).contains(expected),
            "{}",
            stderr(&rejected)
        );
    }

    let run_reset = || {
        let mut command = server();
        command.env("GITHEARTH_DATABASE_URL", database.url());
        command.env(database.storage.env().0, database.storage.env().1);
        command.args(["reset-admin", "--username", "breakglass"]);
        // stdin is /dev/null: the command must not wait for or accept a password.
        run(command)
    };
    let output = run_reset();
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    let code = text
        .lines()
        .find_map(|line| line.strip_prefix("single-use credential (shown once): "))
        .unwrap_or_else(|| panic!("no credential on stdout: {text}"))
        .trim()
        .to_owned();
    assert_eq!(code.len(), 64);
    assert!(code.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(text.contains("redeem before:"), "{text}");

    let (live, must_change, hash_len, stored): (i64, bool, i32, String) =
        runtime().block_on(async {
            let pool = sqlx::PgPool::connect(database.url()).await.unwrap();
            let row = sqlx::query_as(
                "SELECT (SELECT count(*) FROM password_reset_tokens WHERE used_at IS NULL), \
             (SELECT must_change_password FROM accounts WHERE username = 'breakglass'), \
             (SELECT length(password_hash) FROM accounts WHERE username = 'breakglass'), \
             (SELECT encode(token_hash, 'hex') FROM password_reset_tokens \
                WHERE used_at IS NULL LIMIT 1)",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            pool.close().await;
            row
        });
    assert_eq!(live, 1, "exactly one live credential");
    assert!(must_change, "the account must set a new password");
    assert!(hash_len > 20, "the stored value is a hash, not the code");
    assert_ne!(stored, code, "the plaintext code is never stored");

    // A second run retires the first, so an old printout stops working.
    let second = run_reset();
    assert!(second.status.success(), "{}", stderr(&second));
    let second_text = stdout(&second);
    assert!(
        !second_text.contains(&code),
        "the old code is not printed again"
    );
    let (live, used): (i64, i64) = runtime().block_on(async {
        let pool = sqlx::PgPool::connect(database.url()).await.unwrap();
        let row = sqlx::query_as(
            "SELECT (SELECT count(*) FROM password_reset_tokens WHERE used_at IS NULL), \
             (SELECT count(*) FROM password_reset_tokens WHERE used_at IS NOT NULL)",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        pool.close().await;
        row
    });
    assert_eq!((live, used), (1, 1), "the first credential is retired");
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn bootstrap_admin_reports_missing_schema() {
    let database = Database::new();
    let output = bootstrap(&database, "operator", b"correct horse battery staple");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "database has no installation identity; run migrate with its original storage root\n"
    );
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn reset_admin_reports_missing_schema_without_a_credential() {
    let database = Database::new();
    let mut command = server();
    command.env("GITHEARTH_DATABASE_URL", database.url());
    command.env(database.storage.env().0, database.storage.env().1);
    command.args(["reset-admin", "--username", "operator"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert_eq!(
        stderr(&output),
        "database has no installation identity; run migrate with its original storage root\n"
    );
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn maintenance_cli_waits_for_admitted_writes_and_reports_timeout() {
    use maintenance::Phase;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

    let database = Database::new();
    let storage = &database.storage;
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));

    runtime().block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = Config {
            bind: listener.local_addr().unwrap(),
            database_url: database.url().to_owned(),
            storage_root: storage.path().to_owned(),
            ..Config::default()
        };
        let pool = githearth_server::connect(&config).await.unwrap();
        let state = AppState::new(pool.clone(), config.clone()).await.unwrap();
        let fence = state.maintenance.clone();
        let app = githearth_server::router(state);
        let token = maintenance::control_token(&config).unwrap();
        for (method, path) in [
            ("GET", maintenance::STATUS_PATH),
            ("POST", maintenance::START_PATH),
            ("POST", maintenance::STOP_PATH),
        ] {
            use axum::{body::Body, extract::ConnectInfo, http::Request};
            use tower::ServiceExt;

            for (source, authorization, expected) in [
                ("192.0.2.1:43210", Some(token.as_str()), 404),
                ("127.0.0.1:43210", None, 401),
                ("127.0.0.1:43210", Some("incorrect-token"), 401),
            ] {
                let source: SocketAddr = source.parse().unwrap();
                let mut request = Request::builder().method(method).uri(path);
                if let Some(token) = authorization {
                    request = request.header("authorization", format!("Bearer {token}"));
                }
                let response = app
                    .clone()
                    .oneshot(
                        request
                            .extension(ConnectInfo(source))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.status().as_u16(),
                    expected,
                    "{method} {path} from {source}"
                );
                assert_eq!(fence.phase(), Phase::Active);
            }
        }
        let serving = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let maintenance_command = |action, timeout: u64| {
            let mut command = tokio::process::Command::from(server());
            command
                .env("GITHEARTH_DATABASE_URL", database.url())
                .env("GITHEARTH_BIND", config.bind.to_string())
                .env(
                    "GITHEARTH_MAINTENANCE_DRAIN_TIMEOUT_SECONDS",
                    timeout.to_string(),
                )
                .env(storage.env().0, storage.env().1)
                .args(["maintenance", action])
                .stdin(Stdio::null())
                .kill_on_drop(true);
            command
        };

        let out = maintenance_command("status", 5).output().await.unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stdout(&out), "maintenance: Active (in_flight 0)\n");

        let permit = fence.admit_write().unwrap();
        let mut start = maintenance_command("start", 5)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut start_stdout = BufReader::new(start.stdout.take().unwrap());
        let mut output = String::new();
        tokio::time::timeout(Duration::from_secs(5), start_stdout.read_line(&mut output))
            .await
            .expect("maintenance start did not report draining")
            .unwrap();
        assert!(
            output.contains("draining (1 write(s) in flight)"),
            "{output}"
        );
        assert_eq!(fence.phase(), Phase::Draining);
        assert!(fence.admit_write().is_none(), "new writes must be refused");
        assert!(
            start.try_wait().unwrap().is_none(),
            "start must wait for the admitted write"
        );
        drop(permit);
        start_stdout.read_to_string(&mut output).await.unwrap();
        let out = start.wait_with_output().await.unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(output.ends_with("maintenance: Drained (in_flight 0); backup may proceed\n"));

        let out = maintenance_command("stop", 5).output().await.unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            "maintenance: Active; writes are accepted again\n"
        );
        let permit = fence.admit_write().unwrap();
        let out = maintenance_command("start", 1).output().await.unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            stderr(&out),
            "maintenance did not drain within 1s: 1 write(s) still in flight\n"
        );
        assert_eq!(fence.phase(), Phase::Draining);
        drop(permit);
        assert_eq!(fence.phase(), Phase::Drained);

        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
        pool.close().await;
    });
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn serve_stops_gracefully_on_sigterm() {
    graceful_signal("TERM");
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn serve_stops_gracefully_on_sigint() {
    graceful_signal("INT");
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn serve_stops_on_sigterm_while_waiting_for_tenant_quota() {
    use githearth_server::config::InstallationMode;
    use rustix::fs::{FlockOperation, flock};

    for (mode, command_name) in [
        (InstallationMode::ScionOnly, "serve-scion-preview"),
        (InstallationMode::Hybrid, "serve"),
    ] {
        let database = Database::new();
        let storage = &database.storage;
        if mode == InstallationMode::ScionOnly {
            fs::write(
                storage.path().join(".githearth-installation-mode"),
                "scion_only\n",
            )
            .unwrap();
        }
        let config = Config {
            installation_mode: mode,
            storage_root: storage.path().canonicalize().unwrap(),
            database_url: database.url().to_owned(),
            bind: "127.0.0.1:0".parse().unwrap(),
            ..Config::default()
        };
        let config_path = storage.path().join("server.toml");
        fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();
        let mut migration = server();
        migration.arg("--config").arg(&config_path).arg("migrate");
        let migrated = run(migration);
        assert!(migrated.status.success(), "{}", stderr(&migrated));

        let tenant = Uuid::new_v4().simple();
        let objects = storage.path().join("objects");
        let locks = objects.join("locks");
        fs::create_dir_all(objects.join("data").join(tenant.to_string())).unwrap();
        fs::create_dir_all(&locks).unwrap();
        let quota = fs::File::create(locks.join(format!("quota-{tenant}"))).unwrap();
        flock(&quota, FlockOperation::LockExclusive).unwrap();

        let mut command = server();
        command.arg("--config").arg(&config_path).arg(command_name);
        let mut child = ChildGuard::new(command);
        // Reconciliation takes the gate before waiting for the held quota lock.
        let gate = locks.join(format!("gate-{tenant}"));
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Ok(gate) = fs::File::open(&gate) {
                match flock(&gate, FlockOperation::NonBlockingLockExclusive) {
                    Err(rustix::io::Errno::WOULDBLOCK) => break,
                    result => result.unwrap(),
                }
            }
            if let Some(status) = child.child.try_wait().unwrap() {
                panic!("{command_name} exited with {status}: {}", child.stderr());
            }
            assert!(
                Instant::now() < deadline,
                "{command_name} never took the gate"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        send_signal(child.pid(), "TERM");
        let status = child
            .wait_for_exit(Duration::from_secs(3))
            .unwrap_or_else(|| panic!("{command_name} did not exit while the quota lock was held"));
        assert_eq!(
            status.signal(),
            Some(rustix::process::Signal::TERM.as_raw()),
            "{command_name} exited with {status}: {}",
            child.stderr()
        );
        flock(
            fs::File::open(gate).unwrap(),
            FlockOperation::NonBlockingLockExclusive,
        )
        .unwrap();
        drop(quota);
    }
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn serve_stops_on_sigterm_during_pull_request_base_backfill() {
    use rustix::fs::{Mode, OFlags, open};
    use rustix::io::Errno;

    let database = Database::new();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));
    let repository = Uuid::new_v4();
    database.execute(&format!(
        "WITH owner AS (
            INSERT INTO accounts (id, username, password_hash)
            VALUES (gen_random_uuid(), 'owner', 'unused') RETURNING id
         ), org AS (
            INSERT INTO organizations (id, slug, name)
            VALUES (gen_random_uuid(), 'acme', 'Acme') RETURNING id
         ), repo AS (
            INSERT INTO repositories (id, organization_id, name, status, operation_id, created_by)
            SELECT '{repository}', org.id, 'widget', 'active', gen_random_uuid(), owner.id
            FROM org, owner RETURNING id
         )
         INSERT INTO pull_requests (id, repository_id, source_repository_id, number, title,
                                    author_id, source_branch, target_branch)
         SELECT gen_random_uuid(), repo.id, repo.id, 1, 'Backfill', owner.id, 'feature', 'main'
         FROM repo, owner",
    ));

    let storage = &database.storage;
    let repo = githearth_git::layout::Storage::open(storage.path())
        .unwrap()
        .repository_path(repository);
    let init = Command::new("git")
        .args(["init", "--bare"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(init.status.success(), "{}", stderr(&init));
    let config = repo.join("config");
    let original_config = repo.join("config.original");
    fs::rename(&config, &original_config).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(&config)
            .status()
            .unwrap()
            .success()
    );

    let mut command = server();
    command
        .arg("serve")
        .env("GITHEARTH_DATABASE_URL", database.url())
        .env("GITHEARTH_BIND", "127.0.0.1:0")
        .env(storage.env().0, storage.env().1);
    let mut child = ChildGuard::new(command);
    let deadline = Instant::now() + Duration::from_secs(15);
    // The writer can open only once Git opens its config for reading.
    let writer = loop {
        match open(&config, OFlags::WRONLY | OFlags::NONBLOCK, Mode::empty()) {
            Ok(writer) => break writer,
            Err(Errno::NXIO) => (),
            Err(error) => panic!("opening Git config FIFO: {error}"),
        }
        if let Some(status) = child.child.try_wait().unwrap() {
            panic!("serve exited with {status}: {}", child.stderr());
        }
        assert!(Instant::now() < deadline, "Git backfill did not start");
        std::thread::sleep(Duration::from_millis(20));
    };
    // Git stays blocked on the already-open FIFO until the writer closes.
    // Restore the path so Git can finish if it reopens the config afterward.
    fs::rename(&original_config, &config).unwrap();
    send_signal(child.pid(), "TERM");
    let status = child
        .wait_for_exit(Duration::from_secs(3))
        .expect("serve did not exit while Git was stalled");
    drop(writer);
    assert_eq!(
        status.signal(),
        Some(rustix::process::Signal::TERM.as_raw())
    );
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn serve_reports_bind_failure() {
    let database = Database::new();
    let storage = &database.storage;
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut command = server();
    command.env("GITHEARTH_DATABASE_URL", database.url());
    command.env("GITHEARTH_BIND", format!("127.0.0.1:{port}"));
    command.env(storage.env().0, storage.env().1);
    command.arg("serve");
    let output = run(command);
    assert_eq!(output.status.code(), Some(1));
    let message = stderr(&output);
    assert!(message.contains("cannot bind HTTP listener"), "{message}");
    drop(listener);
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn serve_refuses_a_missing_or_invalid_host_key_before_listening() {
    let database = Database::new();
    let storage = &database.storage;
    let keys = tempfile::tempdir().unwrap();
    let missing = keys.path().join("missing.key");
    let invalid = keys.path().join("invalid.key");
    fs::write(&invalid, "not an OpenSSH private key").unwrap();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));

    for (key, diagnosis) in [
        (missing, "cannot read SSH host key"),
        (invalid, "invalid SSH host key"),
    ] {
        let mut command = server();
        command
            .arg("serve")
            .env("GITHEARTH_DATABASE_URL", database.url())
            .env("GITHEARTH_BIND", format!("127.0.0.1:{}", free_port()))
            .env("GITHEARTH_SSH_ENABLED", "true")
            .env("GITHEARTH_SSH_BIND", "127.0.0.1:0")
            .env("GITHEARTH_SSH_HOST_KEY_PATH", key)
            .env(storage.env().0, storage.env().1);
        let mut child = ChildGuard::new(command);
        let status = child
            .wait_for_exit(Duration::from_secs(10))
            .expect("serve did not reject an unusable SSH host key");
        assert_eq!(status.code(), Some(1));
        let error = child.stderr();
        assert!(error.contains(diagnosis), "{error}");
        assert!(!child.stdout().contains("HTTP server listening"));
    }
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn serve_recovers_from_an_unreadable_smtp_credential_without_echoing_it() {
    use std::os::unix::fs::PermissionsExt;

    let database = Database::new();
    let storage = &database.storage;
    let files = tempfile::tempdir().unwrap();
    let damaged = files.path().join("smtp-password");
    fs::write(&damaged, b"fixture-private\xff\n").unwrap();
    fs::set_permissions(&damaged, fs::Permissions::from_mode(0o600)).unwrap();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));
    let port = free_port();
    let command = |credential_path: &std::path::Path| {
        let mut command = server();
        command
            .arg("serve")
            .env("GITHEARTH_DATABASE_URL", database.url())
            .env("GITHEARTH_BIND", format!("127.0.0.1:{port}"))
            .env(storage.env().0, storage.env().1)
            .env("GITHEARTH_SMTP_HOST", "localhost")
            .env("GITHEARTH_SMTP_TLS", "starttls")
            .env("GITHEARTH_SMTP_FROM", "forge@example.test")
            .env("GITHEARTH_SMTP_USERNAME", "operator")
            .env("GITHEARTH_SMTP_PASSWORD_FILE", credential_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    };
    let spawn = |path: &std::path::Path, input: &[u8]| {
        let mut child = command(path).spawn().unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        ChildGuard { child }
    };
    let stdin = std::path::Path::new("-");
    for (path, input, diagnostic) in [
        (
            damaged.as_path(),
            &b""[..],
            "cannot read the SMTP credential file",
        ),
        (
            stdin,
            &b"fixture-private\xff\n"[..],
            "cannot read the SMTP credential from stdin",
        ),
    ] {
        let mut child = spawn(path, input);
        let status = child
            .wait_for_exit(Duration::from_secs(10))
            .expect("serve must exit when its SMTP credential is unreadable");
        assert_eq!(status.code(), Some(1));
        let error = child.stderr();
        assert!(error.contains(diagnostic), "{error}");
        assert!(!error.contains("fixture-private"));
        assert!(!child.stdout().contains("HTTP server listening"));
    }

    let mut healthy = spawn(stdin, b"fixture-private\r\n");
    wait_for_health(&mut healthy, port, "/health/ready");
    healthy.child.kill().unwrap();
    healthy.child.wait().unwrap();
    assert!(!healthy.stderr().contains("fixture-private"));
    assert!(!healthy.stdout().contains("fixture-private"));
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn serve_needs_a_key_to_encrypt_legacy_audit_material_before_becoming_ready() {
    let database = Database::new();
    let storage = &database.storage;
    let key_dir = tempfile::tempdir().unwrap();
    let key = key_dir.path().join("installation.key");
    githearth_server::secrets::generate_raw_key_file(&key).unwrap();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));
    database.execute(
        "INSERT INTO audit_ip_keys (id, key)
         VALUES (gen_random_uuid(), decode(repeat('03',32), 'hex'))",
    );
    let port = free_port();
    let command = |with_key| {
        let mut command = server();
        command
            .arg("serve")
            .env("GITHEARTH_DATABASE_URL", database.url())
            .env("GITHEARTH_BIND", format!("127.0.0.1:{port}"))
            .env(storage.env().0, storage.env().1);
        if with_key {
            command.env("GITHEARTH_INSTALLATION_KEY_FILE", &key);
        }
        ChildGuard::new(command)
    };
    let mut rejected = command(false);
    let status = rejected
        .wait_for_exit(Duration::from_secs(10))
        .expect("serve did not refuse unreadable audit material");
    assert_eq!(status.code(), Some(1));
    assert!(
        rejected.stderr().contains(
            "an installation key is required to encrypt existing plaintext audit IP keys"
        )
    );
    assert_eq!(
        execute_scalar(
            database.url(),
            "SELECT count(*) FROM audit_ip_keys WHERE key IS NOT NULL"
        ),
        "1"
    );

    let mut serving = command(true);
    wait_for_health(&mut serving, port, "/health/ready");
    assert_eq!(
        execute_scalar(
            database.url(),
            "SELECT count(*) FROM audit_ip_keys WHERE key IS NULL AND secret_id IS NOT NULL"
        ),
        "1"
    );
    send_signal(serving.pid(), "TERM");
    let stopped = serving.wait_for_exit(Duration::from_secs(10)).unwrap();
    assert!(stopped.success());
    let log = serving.stdout();
    assert!(
        log.contains("encrypted existing plaintext audit IP keys"),
        "{log}"
    );
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn startup_reports_failed_background_registration_and_retries_after_repair() {
    let database = Database::new();
    let storage = &database.storage;
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));
    database.execute("ALTER TABLE pinned_commits RENAME TO unavailable_pinned_commits");
    database.execute("ALTER TABLE outbox_consumers RENAME TO unavailable_outbox_consumers");

    let serve_once = || {
        let port = free_port();
        let mut command = server();
        command
            .env("GITHEARTH_DATABASE_URL", database.url())
            .env("GITHEARTH_BIND", format!("127.0.0.1:{port}"))
            .env(storage.env().0, storage.env().1)
            .arg("serve");
        let mut running = ChildGuard::new(command);
        wait_for_health(&mut running, port, "/health/ready");
        send_signal(running.pid(), "TERM");
        assert!(
            running
                .wait_for_exit(Duration::from_secs(10))
                .unwrap()
                .success()
        );
        running.stdout()
    };

    let degraded = serve_once();
    for (message, table) in [
        (
            "pull-request base pin backfill failed; will retry",
            "pinned_commits",
        ),
        (
            "outbox consumer registration failed; will retry",
            "outbox_consumers",
        ),
    ] {
        assert!(degraded.contains(message), "{degraded}");
        assert!(degraded.contains(table), "{degraded}");
    }

    database.execute("ALTER TABLE unavailable_pinned_commits RENAME TO pinned_commits");
    database.execute("ALTER TABLE unavailable_outbox_consumers RENAME TO outbox_consumers");
    let repaired = serve_once();
    assert!(
        !repaired.contains("pull-request base pin backfill failed"),
        "{repaired}"
    );
    assert!(
        !repaired.contains("outbox consumer registration failed"),
        "{repaired}"
    );
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn repository_operator_commands_refuse_a_storage_root_that_is_a_file() {
    let database = Database::new();
    let root = tempfile::tempdir().unwrap();
    let occupied = root.path().join("storage");
    fs::write(&occupied, b"keep this unrelated file").unwrap();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));
    for args in [
        &[
            "housekeeping",
            "--repository",
            "11111111-1111-4111-8111-111111111111",
        ][..],
        &[
            "repository",
            "restore",
            "--organization",
            "team",
            "--name",
            "repo",
            "--actor",
            "operator",
        ][..],
    ] {
        let mut command = server();
        command
            .env("GITHEARTH_DATABASE_URL", database.url())
            .env("GITHEARTH_STORAGE_ROOT", &occupied)
            .args(args);
        let output = run(command);
        assert_eq!(output.status.code(), Some(1));
        assert!(
            stderr(&output).contains("cannot open storage"),
            "{}",
            stderr(&output)
        );
        assert!(stdout(&output).is_empty());
        assert_eq!(fs::read(&occupied).unwrap(), b"keep this unrelated file");
    }
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn audit_prune_ips_rejects_invalid_days() {
    let database = Database::new();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));

    let mut command = server();
    command.env("GITHEARTH_DATABASE_URL", database.url());
    command.args(["audit", "prune-ips", "--older-than", "0"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("invalid value '0'"),
        "{}",
        stderr(&output)
    );

    let mut command2 = server();
    command2.env("GITHEARTH_DATABASE_URL", database.url());
    command2.args(["audit", "prune-ips", "--older-than", "-5"]);
    let output2 = run(command2);
    assert_eq!(output2.status.code(), Some(2), "{}", stderr(&output2));
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn audit_prune_ips_dry_run_counts_rows() {
    let database = Database::new();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));

    let mut command = server();
    command.env("GITHEARTH_DATABASE_URL", database.url());
    command.env(database.storage.env().0, database.storage.env().1);
    command.args(["audit", "prune-ips", "--older-than", "1", "--dry-run"]);
    let output = run(command);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("DRY RUN:"), "{out}");
    assert!(out.contains("clear"), "{out}");
    assert!(out.contains("legacy"), "{out}");
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn audit_rotate_ip_key_creates_key() {
    let database = Database::new();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));

    let key_path = temp_file("rotate-installation.key");
    githearth_server::secrets::generate_raw_key_file(&key_path).unwrap();
    let rotate = |key: Option<&std::path::Path>, dry_run: bool| {
        let mut command = server();
        command.env("GITHEARTH_DATABASE_URL", database.url());
        command.env(database.storage.env().0, database.storage.env().1);
        if let Some(key) = key {
            command.env("GITHEARTH_INSTALLATION_KEY_FILE", key);
        }
        command.args(["audit", "rotate-ip-key"]);
        if dry_run {
            command.arg("--dry-run");
        }
        run(command)
    };
    let no_key = rotate(None, true);
    assert_eq!(no_key.status.code(), Some(1));
    assert!(stderr(&no_key).contains("audit rotate-ip-key needs installation_key_file"));

    let preview = rotate(Some(&key_path), true);
    assert!(preview.status.success(), "{}", stderr(&preview));
    assert!(stdout(&preview).contains("DRY RUN: would create new key (id:"));
    assert_eq!(
        execute_scalar(database.url(), "SELECT count(*) FROM audit_ip_keys"),
        "0"
    );
    let output = rotate(Some(&key_path), false);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("created new key"),
        "{}",
        stdout(&output)
    );
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn audit_drop_ip_keys_dry_run_counts_keys() {
    let database = Database::new();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));

    // Insert two keys: a newer one (not a candidate) and an old one.
    let old_key_id = Uuid::new_v4();
    database.execute(&format!(
        "INSERT INTO audit_ip_keys (id, key, created_at) \
         VALUES ('{old_key_id}', decode(repeat('01',32),'hex'), \
         clock_timestamp() - '3 years'::interval)"
    ));
    // A newer key so the old one isn't the newest.
    database.execute(
        "INSERT INTO audit_ip_keys (id, key) \
         VALUES (gen_random_uuid(), decode(repeat('02',32),'hex'))",
    );

    let pre_count: i64 = execute_scalar(database.url(), "SELECT COUNT(*) FROM audit_ip_keys")
        .parse()
        .unwrap();
    assert_eq!(pre_count, 2);

    let mut command = server();
    command.env("GITHEARTH_DATABASE_URL", database.url());
    command.env(database.storage.env().0, database.storage.env().1);
    command.args(["audit", "drop-ip-keys", "--older-than", "1", "--dry-run"]);
    let output = run(command);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("DRY RUN:"), "{out}");
    assert!(
        out.contains(&format!("{old_key_id}")),
        "output must list the old key id: {out}"
    );

    let post_count: i64 = execute_scalar(database.url(), "SELECT COUNT(*) FROM audit_ip_keys")
        .parse()
        .unwrap();
    assert_eq!(post_count, pre_count, "dry-run must not delete keys");
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn audit_drop_ip_keys_deletes_old_non_newest_key() {
    let database = Database::new();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));

    // Old key (candidate) + newer key (not candidate, keeps old key from being newest).
    let old_key_id = Uuid::new_v4();
    let new_key_id = Uuid::new_v4();
    database.execute(&format!(
        "INSERT INTO audit_ip_keys (id, key, created_at) \
         VALUES ('{old_key_id}', decode(repeat('01',32),'hex'), \
         clock_timestamp() - '3 years'::interval)"
    ));
    database.execute(&format!(
        "INSERT INTO audit_ip_keys (id, key) \
         VALUES ('{new_key_id}', decode(repeat('02',32),'hex'))"
    ));

    let mut command = server();
    command.env("GITHEARTH_DATABASE_URL", database.url());
    command.env(database.storage.env().0, database.storage.env().1);
    command.args(["audit", "drop-ip-keys", "--older-than", "1"]);
    let output = run(command);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("dropped:"), "{out}");
    assert!(
        out.contains(&format!("{old_key_id}")),
        "must print old key id: {out}"
    );

    // Old key is gone, newest key remains.
    let old_exists: i64 = execute_scalar(
        database.url(),
        &format!("SELECT COUNT(*) FROM audit_ip_keys WHERE id = '{old_key_id}'"),
    )
    .parse()
    .unwrap();
    assert_eq!(old_exists, 0, "old key must be deleted");
    let new_exists: i64 = execute_scalar(
        database.url(),
        &format!("SELECT COUNT(*) FROM audit_ip_keys WHERE id = '{new_key_id}'"),
    )
    .parse()
    .unwrap();
    assert_eq!(new_exists, 1, "newest key must still exist");
}

#[test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
fn audit_cli_prunes_aged_addresses_and_removes_unused_wrapped_keys() {
    let database = Database::new();
    let migrated = migrate(&database);
    assert!(migrated.status.success(), "{}", stderr(&migrated));
    let root = tempfile::tempdir().unwrap();
    let key_path = root.path().join("installation.key");
    githearth_server::secrets::generate_raw_key_file(&key_path).unwrap();
    let actor = Uuid::new_v4();
    let used = Uuid::new_v4();
    let unused = Uuid::new_v4();
    let current = Uuid::new_v4();
    database.execute(&format!(
        "INSERT INTO accounts (id, username, password_hash) VALUES ('{actor}', 'audit-fixture', 'unused')"
    ));
    database.execute(&format!(
        "INSERT INTO audit_ip_keys (id, key, created_at) VALUES
             ('{used}', decode(repeat('01',32), 'hex'), now() - interval '2 years'),
             ('{unused}', decode(repeat('02',32), 'hex'), now() - interval '3 years'),
             ('{current}', decode(repeat('03',32), 'hex'), now())"
    ));
    database.execute(&format!(
        "INSERT INTO audit_events (id, actor_id, kind, client_ip, client_ip_key_id, client_ip_digest, created_at)
         VALUES (gen_random_uuid(), '{actor}', 'audit.fixture.digested', '192.0.2.8', '{used}',
                 decode(repeat('a1',32), 'hex'), now() - interval '2 years'),
                (gen_random_uuid(), '{actor}', 'audit.fixture.legacy', '192.0.2.9', NULL,
                 NULL, now() - interval '2 years')"
    ));
    let operator = |args: &[&str]| {
        let mut command = server();
        command
            .env("GITHEARTH_DATABASE_URL", database.url())
            .env(database.storage.env().0, database.storage.env().1)
            .env("GITHEARTH_INSTALLATION_KEY_FILE", &key_path)
            .args(args);
        let output = run(command);
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        stdout(&output)
    };
    assert!(operator(&["migrate"]).contains("encrypted 3 existing plaintext audit IP key(s)"));
    assert_eq!(
        execute_scalar(database.url(), "SELECT count(*) FROM secret_data_keys"),
        "3"
    );

    let dropped = operator(&["audit", "drop-ip-keys", "--older-than", "365"]);
    assert!(dropped.contains(&format!("  {unused}")), "{dropped}");
    assert!(
        dropped.contains(&format!("skipped key still in use (id: {used})")),
        "{dropped}"
    );
    assert_eq!(
        execute_scalar(database.url(), "SELECT count(*) FROM secret_data_keys"),
        "2"
    );

    let pruned = operator(&["audit", "prune-ips", "--older-than", "365"]);
    assert!(
        pruned.contains("cleared 1 row(s), 1 legacy row(s) still have raw IPs without digests"),
        "{pruned}"
    );
    assert_eq!(
        execute_scalar(
            database.url(),
            "SELECT count(*) FROM audit_events WHERE
                (kind = 'audit.fixture.digested' AND client_ip IS NULL AND client_ip_digest IS NOT NULL)
                OR (kind = 'audit.fixture.legacy' AND host(client_ip) = '192.0.2.9')",
        ),
        "2"
    );

    let dropped = operator(&["audit", "drop-ip-keys", "--older-than", "365"]);
    assert!(dropped.contains(&format!("  {used}")), "{dropped}");
    assert!(!dropped.contains(&current.to_string()), "{dropped}");
    assert_eq!(
        execute_scalar(database.url(), "SELECT count(*) FROM stored_secrets"),
        "1"
    );
    assert_eq!(
        execute_scalar(database.url(), "SELECT count(*) FROM secret_data_keys"),
        "1"
    );

    runtime().block_on(async {
        let pool = sqlx::PgPool::connect(database.url()).await.unwrap();
        let mut tx = pool.begin().await.unwrap();
        assert!(
            githearth_server::audit::verify(&mut tx, None)
                .await
                .unwrap()
                .ok
        );
        tx.rollback().await.unwrap();
        pool.close().await;
    });
}
