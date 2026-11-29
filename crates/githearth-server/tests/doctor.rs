//! Doctor CLI integration tests; DB cases use --ignored.
use std::{
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

#[path = "support/database.rs"]
mod database;
#[path = "support/migrated_database.rs"]
mod migrated_database;
use migrated_database::TestDb;

async fn bind(db: &TestDb, storage_root: &std::path::Path) {
    let config = githearth_server::config::Config {
        storage_root: storage_root.to_path_buf(),
        ..Default::default()
    };
    githearth_server::installation::migrate(&db.pool, &config, |_| Ok(()))
        .await
        .unwrap();
}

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

fn run(mut command: Command) -> std::process::Output {
    command.stdin(Stdio::null()).stdout(Stdio::piped());
    command.output().unwrap()
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

fn temp_file(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "githearth-doctor-{}-{}-{name}",
        std::process::id(),
        nonce()
    ))
}

fn self_storage_root() -> PathBuf {
    std::env::temp_dir().join(format!(
        "githearth-doctor-storage-{}-{}",
        std::process::id(),
        nonce()
    ))
}

fn write_config(path: &std::path::Path, database_url: &str, storage_root: &str) {
    let content = format!("database_url = \"{database_url}\"\nstorage_root = \"{storage_root}\"\n");
    std::fs::write(path, content).unwrap();
}

#[test]
fn doctor_help() {
    let mut command = server();
    command.args(["doctor", "--help"]);
    let output = run(command);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("Run read-only preflight checks"), "{out}");
}

#[test]
fn doctor_with_missing_storage_root_warns_but_fails_from_unreachable_db() {
    let mut command = server();
    let root = self_storage_root();
    let path = temp_file("ok.toml");
    write_config(
        &path,
        "postgres://unused:unused@127.0.0.1:1/db",
        root.to_str().unwrap(),
    );
    command.args(["--config", path.to_str().unwrap(), "doctor"]);
    let output = run(command);
    let out = stdout(&output);
    assert!(
        out.contains("does not exist; run setup or migrate to create it"),
        "{out}"
    );
    // Database is unreachable -> fail database; schema/lifecycle skipped
    assert!(!output.status.success());
    // Check for skip lines
    assert!(out.contains("skip schema: database unavailable"), "{out}");
    assert!(
        out.contains("skip lifecycle: database unavailable"),
        "{out}"
    );
    assert!(out.contains("skipped"), "{out}");
    // Summary must not leak password
    assert!(!out.contains("unused"));
    let _ = fs::remove_file(&path);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn doctor_with_fresh_database_reports_all_ok() {
    let db = TestDb::new().await;
    let root = self_storage_root();
    fs::create_dir_all(&root).unwrap();
    bind(&db, &root).await;
    let config_path = temp_file("doctor-fresh.toml");
    let config_content = format!(
        "database_url = \"{}\"\nstorage_root = \"{}\"\ndatabase_timeout_seconds = 5\n",
        db.url,
        root.to_str().unwrap()
    );
    std::fs::write(&config_path, config_content).unwrap();

    let mut command = server();
    command.args(["--config", config_path.to_str().unwrap(), "doctor"]);
    command.env_remove("GITHEARTH_DATABASE_URL");
    command.env_remove("GITHEARTH_STORAGE_ROOT");
    command.env("GITHEARTH_TRUSTED_PROXIES", " 127.0.0.1/32, , ::1 ");
    let output = run(command);
    let out = stdout(&output);
    assert!(
        output.status.success(),
        "stdout: {out}\nstderr: {}",
        stderr(&output)
    );
    assert!(out.contains("ok   git:"), "{out}");
    assert!(out.contains("ok   storage:"), "{out}");
    assert!(out.contains("ok   database:"), "{out}");
    assert!(out.contains("ok   schema:"), "{out}");
    assert!(
        out.contains("ok   installation identity: database and storage match"),
        "{out}"
    );
    assert!(
        out.contains("ok   limits: per-address budgets trust 2 proxy address(es)"),
        "{out}"
    );
    assert!(
        out.contains("ok   lifecycle: no stuck repositories"),
        "{out}"
    );
    assert!(out.contains("0 failed"), "{out}");
    let _ = fs::remove_file(&config_path);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn doctor_refuses_swapped_same_profile_roots() {
    let first = TestDb::new().await;
    let second = TestDb::new().await;
    let first_root = tempfile::tempdir().unwrap();
    let second_root = tempfile::tempdir().unwrap();
    bind(&first, first_root.path()).await;
    bind(&second, second_root.path()).await;

    for (db, other_root) in [(&first, &second_root), (&second, &first_root)] {
        let marker = other_root.path().join(".githearth-storage-id");
        let original = fs::read(&marker).unwrap();
        let mut command = server();
        command
            .env("GITHEARTH_DATABASE_URL", &db.url)
            .env("GITHEARTH_STORAGE_ROOT", other_root.path())
            .arg("doctor");
        let output = run(command);
        let report = stdout(&output);
        assert_eq!(output.status.code(), Some(1), "{report}");
        assert!(report.contains("ok   schema:"), "{report}");
        assert!(
            report.contains(
                "fail installation identity: database and storage installation identities differ"
            ),
            "{report}"
        );
        assert_eq!(fs::read(&marker).unwrap(), original);
    }
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn doctor_reports_an_untraversable_storage_path_without_writing() {
    let db = TestDb::new().await;
    let directory = tempfile::tempdir().unwrap();
    let blocker = directory.path().join("existing-file");
    let storage = blocker.join("storage");
    fs::write(&blocker, b"keep this file").unwrap();
    let mut command = server();
    command
        .env("GITHEARTH_DATABASE_URL", &db.url)
        .env("GITHEARTH_STORAGE_ROOT", &storage)
        .arg("doctor");
    let output = run(command);
    assert_eq!(output.status.code(), Some(1));
    let report = stdout(&output);
    for component in ["", "repositories", "tmp", "trash", "orphans"] {
        let path = if component.is_empty() {
            storage.clone()
        } else {
            storage.join(component)
        };
        assert!(
            report.contains(&format!(
                "fail storage: {}: Not a directory",
                path.display()
            )),
            "{report}"
        );
    }
    assert!(report.contains("ok   database: connected"), "{report}");
    assert_eq!(fs::read(&blocker).unwrap(), b"keep this file");
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn doctor_reports_specific_checks_when_database_tables_are_unavailable() {
    let db = TestDb::new().await;
    let root = tempfile::tempdir().unwrap();
    sqlx::raw_sql(
        "ALTER TABLE jobs RENAME TO unavailable_jobs;
         ALTER TABLE outbox_deliveries RENAME TO unavailable_deliveries;
         ALTER TABLE repository_housekeeping RENAME TO unavailable_housekeeping;
         ALTER TABLE stored_secrets RENAME TO unavailable_secrets;
         ALTER TABLE repositories RENAME TO unavailable_repositories;",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    let mut command = server();
    command
        .env("GITHEARTH_DATABASE_URL", &db.url)
        .env("GITHEARTH_STORAGE_ROOT", root.path())
        .arg("doctor");
    let output = run(command);
    assert_eq!(output.status.code(), Some(1));
    let report = stdout(&output);
    assert!(report.contains("ok   database: connected"), "{report}");
    for diagnostic in [
        "fail lifecycle: cannot query repositories",
        "fail jobs: cannot query jobs",
        "fail outbox: cannot query outbox deliveries",
        "fail housekeeping: cannot query housekeeping results",
        "fail installation key: cannot count wrapped data keys",
    ] {
        assert!(report.contains(diagnostic), "{report}");
    }
    assert_eq!(
        stderr(&output),
        "doctor reported failures; see output above\n"
    );

    let tables_unavailable: (bool, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT to_regclass('jobs') IS NULL, to_regclass('outbox_deliveries') IS NULL,
                to_regclass('repository_housekeeping') IS NULL, to_regclass('repositories') IS NULL,
                to_regclass('stored_secrets') IS NULL",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(tables_unavailable, (true, true, true, true, true));
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn doctor_names_a_missing_installation_key_and_misplaced_storage_file() {
    let db = TestDb::new().await;
    let root = tempfile::tempdir().unwrap();
    let storage = root.path().join("forge");
    fs::create_dir(&storage).unwrap();
    let occupied = storage.join("repositories");
    fs::write(&occupied, b"unrelated file").unwrap();
    let missing_key = root.path().join("installation.key");
    let mut command = server();
    command
        .env("GITHEARTH_DATABASE_URL", &db.url)
        .env("GITHEARTH_STORAGE_ROOT", &storage)
        .env("GITHEARTH_INSTALLATION_KEY_FILE", &missing_key)
        .env("GITHEARTH_SMTP_FROM", "stray@example.test")
        .arg("doctor");
    let output = run(command);
    assert_eq!(output.status.code(), Some(1));
    let report = stdout(&output);
    assert!(report.contains("fail installation key:"), "{report}");
    assert!(
        report.contains(&missing_key.display().to_string()),
        "{report}"
    );
    assert!(
        report.contains(&format!(
            "fail storage: {} is not a directory",
            occupied.display()
        )),
        "{report}"
    );
    assert!(
        report.contains("warn email: smtp_host is empty, so delivery is disabled"),
        "{report}"
    );
    assert_eq!(fs::read(occupied).unwrap(), b"unrelated file");
    assert!(!missing_key.exists());
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn doctor_distinguishes_expired_legacy_tokens_from_a_database_without_them() {
    let db = TestDb::new().await;
    let root = tempfile::tempdir().unwrap();
    bind(&db, root.path()).await;
    sqlx::raw_sql(
        "WITH operator AS (
             INSERT INTO accounts (id, username, password_hash)
             VALUES (gen_random_uuid(), 'legacy-owner', 'unused') RETURNING id
         )
         INSERT INTO access_tokens
             (id, account_id, subject_kind, name, token_hash, scopes, expires_at, legacy, legacy_deadline)
         SELECT gen_random_uuid(), id, 'account', 'legacy-token', decode(repeat('01',32),'hex'),
             ARRAY['repo:read'], clock_timestamp() + interval '1 hour', true, '2020-01-01T00:00:00Z'
         FROM operator;",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let doctor = || {
        let mut command = server();
        command
            .env("GITHEARTH_DATABASE_URL", &db.url)
            .env("GITHEARTH_STORAGE_ROOT", root.path())
            .arg("doctor");
        let output = run(command);
        assert!(output.status.success(), "{}", stderr(&output));
        stdout(&output)
    };
    let report = doctor();
    assert!(report.contains("ok   tokens: no legacy tokens remain; the last enforced cutoff was 2020-01-01T00:00:00Z"), "{report}");
    sqlx::query("UPDATE access_tokens SET revoked_at = clock_timestamp() WHERE legacy")
        .execute(&db.pool)
        .await
        .unwrap();
    let report = doctor();
    assert!(
        report.contains("ok   tokens: no legacy tokens;"),
        "{report}"
    );
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn doctor_checks_smtp_modes_without_consuming_its_stdin_credential() {
    let db = TestDb::new().await;
    let root = tempfile::tempdir().unwrap();
    bind(&db, root.path()).await;
    let run_doctor = |tls: &str, port: &str, credential: Option<&str>| {
        let mut command = server();
        command
            .env("GITHEARTH_DATABASE_URL", &db.url)
            .env("GITHEARTH_STORAGE_ROOT", root.path())
            .env("GITHEARTH_SMTP_HOST", "relay.invalid")
            .env("GITHEARTH_SMTP_FROM", "ops@example.test")
            .env("GITHEARTH_SMTP_TLS", tls)
            .env("GITHEARTH_SMTP_PORT", port)
            .env("GITHEARTH_EMAIL_DNS_CHECK_ENABLED", "false")
            .arg("doctor");
        if let Some(path) = credential {
            command.env("GITHEARTH_SMTP_PASSWORD_FILE", path);
        }
        run(command)
    };

    for (tls, port, expected) in [
        ("none", "25", "ok   email: relay.invalid:25 none"),
        ("implicit", "465", "ok   email: relay.invalid:465 implicit"),
        (
            "starttls",
            "465",
            "warn email: smtp_tls = \"starttls\" is configured on port 465",
        ),
    ] {
        let output = run_doctor(tls, port, None);
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(stdout(&output).contains(expected), "{}", stdout(&output));
    }
    let stdin = run_doctor("starttls", "587", Some("-"));
    assert!(stdin.status.success(), "{}", stderr(&stdin));
    let report = stdout(&stdin);
    assert!(
        report.contains("warn email: the credential is read from stdin at start-up"),
        "{report}"
    );
    assert!(
        report.contains("doctor cannot verify it without consuming it"),
        "{report}"
    );
    let file = tempfile::NamedTempFile::new().unwrap();
    let empty = run_doctor("starttls", "587", Some(file.path().to_str().unwrap()));
    assert_eq!(empty.status.code(), Some(1));
    let report = stdout(&empty);
    assert!(
        report.contains(&format!(
            "fail email: credential file {} is empty",
            file.path().display()
        )),
        "{report}"
    );
    let credentials = tempfile::tempdir().unwrap();
    let unreadable = run_doctor(
        "starttls",
        "587",
        Some(credentials.path().to_str().unwrap()),
    );
    assert_eq!(unreadable.status.code(), Some(1));
    let report = stdout(&unreadable);
    assert!(
        report.contains(&format!(
            "fail email: credential file {} is not readable",
            credentials.path().display()
        )),
        "{report}"
    );

    let file_config = root.path().join("relay.toml");
    fs::write(
        &file_config,
        "smtp_host = \"relay.invalid\"\nsmtp_from = \"ops@example.test\"\nsmtp_username = \"relay-operator\"\nsmtp_password_file = \"/unused\"\nemail_dns_check_enabled = false\n",
    )
    .unwrap();
    let mut command = server();
    command
        .arg("--config")
        .arg(file_config)
        .env("GITHEARTH_DATABASE_URL", &db.url)
        .env("GITHEARTH_STORAGE_ROOT", root.path())
        .env("GITHEARTH_SMTP_USERNAME", "")
        .env("GITHEARTH_SMTP_PASSWORD_FILE", "")
        .arg("doctor");
    let unconfigured_auth = run(command);
    assert!(
        unconfigured_auth.status.success(),
        "{}",
        stderr(&unconfigured_auth)
    );
    let report = stdout(&unconfigured_auth);
    assert!(
        report.contains("no credential configured (unauthenticated relay)"),
        "{report}"
    );
    assert!(!report.contains("relay-operator"), "{report}");

    let invalid = run_doctor("unknown", "587", None);
    assert_eq!(invalid.status.code(), Some(1));
    assert_eq!(stderr(&invalid), "invalid GITHEARTH_SMTP_TLS\n");
}

#[test]
fn doctor_unreachable_database_sanitized() {
    let root = self_storage_root();
    let config_path = temp_file("doctor-bad-db.toml");
    write_config(
        &config_path,
        "postgres://user:supersecret@127.0.0.1:1/db",
        root.to_str().unwrap(),
    );
    let mut command = server();
    command.env("GITHEARTH_DATABASE_TIMEOUT_SECONDS", "1");
    command.args(["--config", config_path.to_str().unwrap(), "doctor"]);
    let output = run(command);
    assert!(!output.status.success());
    let out = stdout(&output);
    assert!(
        out.contains("cannot connect to PostgreSQL; check database availability and credentials"),
        "{out}"
    );
    assert!(!out.contains("supersecret"), "{out}");
    assert!(!out.contains("127.0.0.1:1"), "{out}");
    let _ = fs::remove_file(&config_path);
}

#[test]
fn doctor_with_invalid_config_fails_with_exit_code_1() {
    let config_path = temp_file("doctor-invalid-config.toml");
    std::fs::write(
        &config_path,
        "database_url = \"postgres://localhost/test\"\nunknown_field = true\n",
    )
    .unwrap();
    let mut command = server();
    command.args(["--config", config_path.to_str().unwrap(), "doctor"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(
        err.contains("invalid TOML configuration: check field names and types"),
        "{err}"
    );
    let _ = fs::remove_file(&config_path);
}

#[test]
fn doctor_missing_config_reports_error() {
    let mut command = server();
    command.arg("doctor");
    let output = run(command);
    assert!(!output.status.success());
    assert_eq!(stderr(&output), "database_url must be a PostgreSQL URL\n");
}
