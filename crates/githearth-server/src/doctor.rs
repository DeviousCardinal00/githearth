use crate::config::{Config, InstallationMode, SmtpTls};
use sqlx::PgPool;
use std::path::Path;
use uuid::Uuid;

pub enum Status {
    Ok,
    Warn,
    Fail,
    Skip,
}

const OK: &str = "ok  ";
const WARN: &str = "warn";
const FAIL: &str = "fail";
const SKIP: &str = "skip";

pub struct Check {
    pub status: Status,
    pub name: String,
    pub detail: String,
}

impl Check {
    fn ok(name: &str, detail: impl std::fmt::Display) -> Self {
        let s = format!("{OK} {name}: {detail}");
        Self {
            status: Status::Ok,
            name: name.into(),
            detail: s,
        }
    }
    fn warn(name: &str, detail: impl std::fmt::Display) -> Self {
        let s = format!("{WARN} {name}: {detail}");
        Self {
            status: Status::Warn,
            name: name.into(),
            detail: s,
        }
    }
    fn fail(name: &str, detail: impl std::fmt::Display) -> Self {
        let s = format!("{FAIL} {name}: {detail}");
        Self {
            status: Status::Fail,
            name: name.into(),
            detail: s,
        }
    }
    fn skip(name: &str, reason: &str) -> Self {
        let s = format!("{SKIP} {name}: {reason}");
        Self {
            status: Status::Skip,
            name: name.into(),
            detail: s,
        }
    }
}

/// Counts the legacy two-scope tokens still accepted before the enforced
/// cutoff (U27). Nothing is changed; the operator revokes or replaces them.
/// This is where an operator reads the date and the remaining count, so it
/// prints the instant the server actually enforces rather than recomputing one.
async fn legacy_tokens_check(pool: &PgPool, config: &Config) -> Check {
    let row: Result<(i64, Option<String>), _> = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE legacy_deadline > clock_timestamp()), \
                to_char(max(legacy_deadline) FILTER (WHERE revoked_at IS NULL) \
                        AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
         FROM access_tokens WHERE legacy AND revoked_at IS NULL",
    )
    .fetch_one(pool)
    .await;
    match row {
        Ok((0, Some(end))) => Check::ok(
            "tokens",
            format_args!("no legacy tokens remain; the last enforced cutoff was {end}"),
        ),
        Ok((0, None)) => Check::ok(
            "tokens",
            format_args!(
                "no legacy tokens; legacy repo:read/repo:write tokens are refused from \
                 the UTC midnight after {}",
                config.legacy_token_deprecation_date
            ),
        ),
        Ok((n, Some(end))) => Check::warn(
            "tokens",
            format_args!(
                "{n} legacy repo:read/repo:write token(s) remain; no legacy token is \
                 accepted at or after {end}"
            ),
        ),
        Ok((n, None)) => Check::warn(
            "tokens",
            format_args!(
                "{n} legacy repo:read/repo:write token(s) remain; refused from the UTC \
                 midnight after {}",
                config.legacy_token_deprecation_date
            ),
        ),
        Err(e) => Check::fail("tokens", e),
    }
}

pub async fn report(config: &Config) -> Vec<Check> {
    let mut checks = Vec::new();

    let hybrid = config.installation_mode == InstallationMode::Hybrid;
    if hybrid {
        check_git(&mut checks);
    }

    check_storage(config, &mut checks);

    check_disk(config, &mut checks);

    if hybrid {
        check_email(config, &mut checks);
        check_email_dns(config, &crate::dns::SystemResolver, &mut checks);
    }

    check_limits(config, &mut checks);

    match db_connect(config).await {
        Ok(pool) => {
            checks.push(Check::ok("database", "connected"));
            match schema_check(&pool).await {
                Ok(detail) => {
                    checks.push(Check::ok("schema", detail));
                    checks.push(match crate::installation::verify(&pool, config).await {
                        Ok(()) => Check::ok("installation identity", "database and storage match"),
                        Err(error) => Check::fail("installation identity", error),
                    });
                }
                Err(detail) => {
                    checks.push(Check::fail("schema", detail));
                    checks.push(Check::skip(
                        "installation identity",
                        "schema validation failed",
                    ));
                }
            }
            checks.push(legacy_tokens_check(&pool, config).await);
            checks.push(installation_key_check(config, &pool).await);
            if hybrid {
                checks.push(
                    match lifecycle_check(&pool, config.reconcile_grace_seconds).await {
                        Ok(0) => Check::ok("lifecycle", "no stuck repositories"),
                        Ok(n) => Check::warn(
                            "lifecycle",
                            format_args!("reconciler will retry {} repo(s)", n),
                        ),
                        Err(d) => Check::fail("lifecycle", d),
                    },
                );
                // Kinds the outbox relay owns. `jobs` and `outbox` are separate
                // checks because a dead delivery is an outbox problem with its own
                // command (`jobs requeue`), not a stuck runner.
                let outbox_kinds = vec![crate::notifications::OUTBOX_JOB_KIND.to_string()];
                checks.push(jobs_check(&pool, config.job_timeout_seconds, &outbox_kinds).await);
                checks.push(outbox_check(&pool).await);
                checks.push(housekeeping_check(&pool, config).await);
                // Only reported when it has something to report: a clean install
                // has no skipped request. So `doctor` runs fifteen checks there
                // and sixteen on an install whose base backfill warned, which is
                // what `docs/operations/install.md` documents.
                if let Some(check) = base_backfill_check(&pool).await {
                    checks.push(check);
                }
            }
            pool.close().await;
        }
        Err(e) => {
            checks.push(Check::fail("database", e));
            let skip = |name| Check::skip(name, "database unavailable");
            checks.extend(
                [
                    "schema",
                    "installation identity",
                    "tokens",
                    "installation key",
                ]
                .map(skip),
            );
            if hybrid {
                checks.extend(["lifecycle", "jobs", "outbox", "housekeeping"].map(skip));
            }
        }
    }

    checks
}

/// The installation key is the operator's half of the envelope. Doctor reports
/// its id and rotation state, never key material. A failure here is the same
/// failure `serve` and `migrate` refuse to start with.
async fn installation_key_check(config: &Config, pool: &PgPool) -> Check {
    let keys = match crate::secrets::InstallationKeySet::from_config(config) {
        Ok(keys) => keys,
        Err(error) => return Check::fail("installation key", format_args!("{error:#}")),
    };
    let report = match crate::secrets::status_with_data_keys(
        pool,
        keys.as_ref(),
        Some(&config.data_key_directory()),
    )
    .await
    {
        Ok(report) => report,
        Err(error) => return Check::fail("installation key", format_args!("{error:#}")),
    };
    if report.legacy_plaintext > 0 {
        return Check::fail(
            "installation key",
            format_args!(
                "{} plaintext audit IP key(s) remain; run `githearth-server migrate` with the \
                 installation key",
                report.legacy_plaintext
            ),
        );
    }
    if !report.unknown_key_ids.is_empty() {
        return Check::fail(
            "installation key",
            format_args!(
                "data keys wrapped by unconfigured key id(s): {}",
                report.unknown_key_ids.join(", ")
            ),
        );
    }
    if !report.unreadable_key_ids.is_empty() {
        return Check::fail(
            "installation key",
            format_args!(
                "data keys under configured key id(s) cannot be unwrapped (damaged wrapper): {}",
                report.unreadable_key_ids.join(", ")
            ),
        );
    }
    if !report.missing_owner_key_ids.is_empty() {
        return Check::fail(
            "installation key",
            format_args!(
                "owner data key(s) are missing from {} without a shred record: {}; restore them \
                 or record the deletion (shredded keys are unreadable by design)",
                config.data_key_directory().display(),
                report
                    .missing_owner_key_ids
                    .iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
    match (&report.current_key_id, report.rotation_complete) {
        (Some(id), true) => Check::ok(
            "installation key",
            format_args!(
                "{id}, {} secret(s), {} shredded owner key(s), rotation complete",
                report.keys.iter().map(|k| k.secrets).sum::<i64>()
                    + report.owner_keys.iter().map(|k| k.secrets).sum::<i64>(),
                report.shredded_owner_keys
            ),
        ),
        (Some(id), false) => Check::warn(
            "installation key",
            format_args!(
                "{id}, rotation incomplete; keep the previous key and run `secrets rotate`"
            ),
        ),
        (None, _) if report.keys.is_empty() => Check::warn(
            "installation key",
            "not configured; required before the first secret is written",
        ),
        (None, _) => Check::fail(
            "installation key",
            "stored secrets exist but installation_key_file is not configured",
        ),
    }
}

fn check_git(checks: &mut Vec<Check>) {
    match githearth_git::layout::check_git_version() {
        Ok(version) => {
            checks.push(Check::ok(
                "git",
                format!("{}.{}", version.major, version.minor),
            ));
        }
        Err(e) => {
            checks.push(Check::fail("git", &e));
        }
    }
}

fn check_storage(config: &Config, checks: &mut Vec<Check>) {
    use std::os::unix::fs::PermissionsExt;
    let root = &config.storage_root;
    let shown = root.display();
    checks.push(match std::fs::symlink_metadata(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Check::warn(
            "storage",
            format_args!("{shown} does not exist; run setup or migrate to create it"),
        ),
        Err(e) => Check::fail("storage", format_args!("{shown}: {e}")),
        Ok(m) if m.file_type().is_symlink() => {
            Check::fail("storage", format_args!("{shown} is a symlink"))
        }
        Ok(m) if !m.is_dir() => Check::fail("storage", format_args!("{shown} is not a directory")),
        Ok(m) if m.permissions().mode() & 0o002 != 0 => {
            Check::fail("storage", format_args!("{shown} is world-writable"))
        }
        Ok(_) => {
            if let Err(error) = config.check_storage_mode() {
                Check::fail("storage", error)
            } else {
                match rustix::fs::access(root, rustix::fs::Access::WRITE_OK) {
                    Ok(()) => Check::ok("storage", format_args!("{shown} writable")),
                    Err(_) => Check::fail(
                        "storage",
                        format_args!("{shown} not writable by this process"),
                    ),
                }
            }
        }
    });

    // serve creates these subdirectories; when the root exists, check each that also exists.
    let subdirectories: &[&str] = match config.installation_mode {
        InstallationMode::Hybrid => &["repositories", "tmp", "trash", "orphans"],
        InstallationMode::ScionOnly => &[crate::changesets::ROOT_DIR],
    };
    for sub in subdirectories {
        let subpath = root.join(sub);
        let shown = subpath.display();
        let check = match std::fs::symlink_metadata(&subpath) {
            // Missing subdirectories are created by serve.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => Check::fail("storage", format_args!("{shown}: {e}")),
            Ok(m) if m.file_type().is_symlink() => {
                Check::fail("storage", format_args!("{shown} is a symlink"))
            }
            Ok(m) if !m.is_dir() => {
                Check::fail("storage", format_args!("{shown} is not a directory"))
            }
            Ok(_) => match rustix::fs::access(&subpath, rustix::fs::Access::WRITE_OK) {
                Ok(()) => continue,
                Err(_) => Check::fail(
                    "storage",
                    format_args!("{shown} not writable by this process"),
                ),
            },
        };
        checks.push(check);
    }
}

/// Returns `(warn, free_bytes)`. Uses f_frsize as the unit; falls back to
/// f_bsize only when f_frsize is 0.  `push_limit` is `git_push_limit_bytes`.
fn disk_status(frsize: u64, bsize: u64, bavail: u64, blocks: u64, push_limit: u64) -> (bool, u64) {
    let unit = if frsize == 0 { bsize } else { frsize };
    let free = bavail * unit;
    let total = blocks * unit;
    let warn = free * 10 < total || free < 2 * push_limit;
    (warn, free)
}

fn check_disk(config: &Config, checks: &mut Vec<Check>) {
    let path = config
        .storage_root
        .ancestors()
        .find(|p| p.exists())
        .unwrap_or(Path::new("."));
    #[cfg(target_os = "linux")]
    if config.installation_mode == crate::config::InstallationMode::ScionOnly
        && rustix::fs::statfs(path).is_ok_and(|stat| stat.f_type == rustix::fs::NFS_SUPER_MAGIC)
    {
        checks.push(Check::warn(
            "storage",
            format_args!(
                "{} is on NFS. Run Scion writers on one host only.",
                path.display()
            ),
        ));
    }
    checks.push(match rustix::fs::statvfs(path) {
        Ok(stat) => {
            let (warn, free) = disk_status(
                stat.f_frsize,
                stat.f_bsize,
                stat.f_bavail,
                stat.f_blocks,
                match config.installation_mode {
                    InstallationMode::Hybrid => config.git_push_limit_bytes as u64,
                    InstallationMode::ScionOnly => config.body_limit_bytes as u64,
                },
            );
            let free_gib = format!("{:.2} GiB free", free as f64 / f64::from(1u32 << 30));
            if warn {
                Check::warn("disk", free_gib)
            } else {
                Check::ok("disk", free_gib)
            }
        }
        Err(e) => Check::fail("disk", format_args!("{}: {e}", path.display())),
    });
}

fn tls_name(tls: SmtpTls) -> &'static str {
    match tls {
        SmtpTls::Starttls => "starttls",
        SmtpTls::Implicit => "implicit",
        SmtpTls::None => "none",
    }
}

/// The conventional pairing is implicit TLS on 465 and STARTTLS (or a
/// cleartext loopback relay) everywhere else. It is a warning, not a refusal:
/// a relay on a non-standard port is unusual, not unusable.
fn tls_port_mismatch(tls: SmtpTls, port: u16) -> Option<String> {
    match tls {
        SmtpTls::Implicit if port != 465 => Some(format!(
            "smtp_tls = \"implicit\" is configured on port {port}; port 465 is the usual implicit-TLS port"
        )),
        SmtpTls::Starttls | SmtpTls::None if port == 465 => Some(format!(
            "smtp_tls = \"{}\" is configured on port 465, which expects implicit TLS",
            tls_name(tls)
        )),
        _ => None,
    }
}

/// Reports whether SMTP is configured without opening a socket or sending
/// mail. A mail relay is optional, so an installation with no `smtp_host` is
/// `ok`; when one is set, an unusable sender or credential is a failure
/// (start-up reads the same file) and a TLS/port mismatch is a warning.
fn check_email(config: &Config, checks: &mut Vec<Check>) {
    if config.smtp_host.is_empty() {
        let stray = !config.smtp_from.trim().is_empty()
            || config.smtp_username.is_some()
            || config.smtp_password_file.is_some();
        if stray {
            checks.push(Check::warn(
                "email",
                "smtp_host is empty, so delivery is disabled; smtp_from and the credential are ignored",
            ));
        } else {
            checks.push(Check::ok(
                "email",
                "not configured (smtp_host is empty); no mail is sent",
            ));
        }
        return;
    }

    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    if config.smtp_from.trim().is_empty() {
        problems.push("smtp_from is empty".to_owned());
    } else if !crate::invitations::valid_email(&config.smtp_from) {
        problems.push(format!(
            "smtp_from {:?} is not a valid email address",
            config.smtp_from
        ));
    }
    if config.smtp_username.is_some() && config.smtp_password_file.is_none() {
        problems.push("smtp_username is set but smtp_password_file is not".to_owned());
    }

    let credential = match config.smtp_password_file.as_deref() {
        None => "no credential configured (unauthenticated relay)".to_owned(),
        Some(path) if path.as_os_str() == "-" => {
            warnings.push(
                "the credential is read from stdin at start-up; doctor cannot verify it without consuming it"
                    .to_owned(),
            );
            "credential from stdin".to_owned()
        }
        Some(path) => match std::fs::File::open(path) {
            Ok(mut file) => {
                use std::io::Read;
                let mut byte = [0u8; 1];
                match file.read(&mut byte) {
                    Ok(0) => {
                        problems.push(format!("credential file {} is empty", path.display()));
                        format!("credential file {} is empty", path.display())
                    }
                    Ok(_) => format!("credential file {} is readable", path.display()),
                    Err(error) => {
                        problems.push(format!(
                            "credential file {} is not readable: {error}",
                            path.display()
                        ));
                        format!("credential file {} is not readable", path.display())
                    }
                }
            }
            Err(error) => {
                problems.push(format!(
                    "credential file {} is not readable: {error}",
                    path.display()
                ));
                format!("credential file {} is not readable", path.display())
            }
        },
    };

    if let Some(mismatch) = tls_port_mismatch(config.smtp_tls, config.smtp_port) {
        warnings.push(mismatch);
    }

    let summary = format!(
        "{}:{} {}, smtp_from {}, {}",
        config.smtp_host,
        config.smtp_port,
        tls_name(config.smtp_tls),
        if config.smtp_from.trim().is_empty() {
            "missing"
        } else {
            "set"
        },
        credential
    );
    if !problems.is_empty() {
        checks.push(Check::fail(
            "email",
            format!("{}; {}", problems.join("; "), summary),
        ));
    } else if !warnings.is_empty() {
        checks.push(Check::warn(
            "email",
            format!("{}; {}", warnings.join("; "), summary),
        ));
    } else {
        checks.push(Check::ok("email", summary));
    }
}

fn has_record(records: &[String], prefix: &str) -> bool {
    records
        .iter()
        .any(|record| record.trim().to_ascii_lowercase().starts_with(prefix))
}

/// The public-host baseline (ADR 0014 §5, case U30b): a configured relay must
/// name a bounce address, and the sending domain must publish SPF, DKIM and
/// DMARC. It is one check so the documented doctor count stays stable; a
/// resolver outage is a warning, but a resolved answer without the record is a
/// failure, because that is a policy decision an operator can fix before
/// enabling sign-up.
fn check_email_dns(
    config: &Config,
    resolver: &dyn crate::dns::TxtResolver,
    checks: &mut Vec<Check>,
) {
    const NAME: &str = "email DNS";
    if config.smtp_host.is_empty() {
        checks.push(Check::ok(
            NAME,
            "not configured; no SPF, DKIM or DMARC record is required until SMTP is enabled",
        ));
        return;
    }
    if !config.email_dns_check_enabled {
        checks.push(Check::ok(
            NAME,
            "disabled by configuration; enable email_dns_check_enabled before sign-up",
        ));
        return;
    }
    let domain = config
        .smtp_from
        .rsplit_once('@')
        .map(|(_, domain)| domain.trim().to_ascii_lowercase())
        .filter(|domain| !domain.is_empty());
    let Some(domain) = domain else {
        checks.push(Check::fail(
            NAME,
            "smtp_from has no domain, so SPF, DKIM and DMARC cannot be checked",
        ));
        return;
    };

    let mut problems = Vec::new();
    let mut unresolved = Vec::new();
    let spf_name = domain.clone();
    match resolver.txt(&spf_name) {
        Ok(records) if has_record(&records, "v=spf1") => {}
        Ok(_) => problems.push(format!("{spf_name} has no SPF (v=spf1) TXT record")),
        Err(error) => unresolved.push(format!("SPF {spf_name}: {error}")),
    }
    let dmarc_name = format!("_dmarc.{domain}");
    match resolver.txt(&dmarc_name) {
        Ok(records) if has_record(&records, "v=dmarc1") => {}
        Ok(_) => problems.push(format!("{dmarc_name} has no DMARC (v=DMARC1) TXT record")),
        Err(error) => unresolved.push(format!("DMARC {dmarc_name}: {error}")),
    }
    let dkim_name = format!("{}._domainkey.{domain}", config.smtp_dkim_selector);
    match resolver.txt(&dkim_name) {
        Ok(records) if has_record(&records, "v=dkim1") => {}
        Ok(_) => problems.push(format!("{dkim_name} has no DKIM (v=DKIM1) TXT record")),
        Err(error) => unresolved.push(format!("DKIM {dkim_name}: {error}")),
    }
    if config.smtp_bounce_address.trim().is_empty() {
        problems.push("smtp_bounce_address is empty; bounces fall back to smtp_from".to_owned());
    }
    if config.abuse_contact.trim().is_empty() {
        problems.push("abuse_contact is empty; publish one before sign-up".to_owned());
    }

    if !problems.is_empty() {
        checks.push(Check::fail(NAME, problems.join("; ")));
    } else if !unresolved.is_empty() {
        checks.push(Check::warn(
            NAME,
            format!(
                "cannot resolve the sending domain from this host; check again from the mail host: {}",
                unresolved.join("; ")
            ),
        ));
    } else {
        checks.push(Check::ok(
            NAME,
            format!(
                "SPF, DKIM ({}) and DMARC present for {domain}; bounce address set",
                config.smtp_dkim_selector
            ),
        ));
    }
}

/// The trusted-proxy prerequisite for the per-address budgets (ADR 0014 §5).
/// Limits are always on, so the real question is whether this installation
/// sits behind a reverse proxy: a loopback `public_url` is the documented
/// local profile and reads the connection peer directly, while any other
/// public URL is expected to be TLS-terminated by a proxy. With no trusted
/// proxy the budgets silently collapse to the proxy's one address.
fn check_limits(config: &Config, checks: &mut Vec<Check>) {
    const NAME: &str = "limits";
    if !config.trusted_proxies.is_empty() {
        checks.push(Check::ok(
            NAME,
            format_args!(
                "per-address budgets trust {} proxy address(es) for client address resolution",
                config.trusted_proxies.len()
            ),
        ));
        return;
    }
    if public_url_is_loopback(&config.public_url) {
        checks.push(Check::ok(
            NAME,
            "per-address budgets use the connection peer; no reverse proxy is configured",
        ));
    } else {
        checks.push(Check::warn(
            NAME,
            "trusted_proxies is empty while public_url is not loopback: behind a reverse \
             proxy every per-address budget shares the proxy's address",
        ));
    }
}

/// Whether `public_url` names a loopback host (`localhost`, `127.0.0.0/8`,
/// `::1`). A parse failure is not loopback, so it warns rather than assuming
/// the safer direct-connection shape.
fn public_url_is_loopback(public_url: &str) -> bool {
    let Some((_, rest)) = public_url.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let host = if let Some(unbracketed) = authority.strip_prefix('[') {
        unbracketed.split(']').next().unwrap_or(unbracketed)
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

async fn db_connect(config: &Config) -> anyhow::Result<PgPool> {
    let mut c = config.clone();
    c.database_max_connections = 1;
    c.database_timeout_seconds = c.database_timeout_seconds.min(5);
    c.validate_setup()?;
    crate::connect_validated(&c).await
}

pub async fn schema_check(pool: &PgPool) -> Result<String, String> {
    let table_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = '_sqlx_migrations')",
    )
    .fetch_one(pool)
    .await
    .map_err(|_| "cannot read migration history".to_string())?;

    if !table_exists {
        return Err("database not initialized; run migrate".to_string());
    }

    let rows: Vec<(i64, bool, Vec<u8>)> =
        sqlx::query_as("SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await
            .map_err(|_| "cannot read migration history".to_string())?;

    let migrations: Vec<_> = crate::MIGRATOR.iter().collect();

    for (version, success, _) in &rows {
        if !success {
            return Err(format!("migration {version} failed"));
        }
    }

    let binary_versions: std::collections::BTreeSet<i64> =
        migrations.iter().map(|m| m.version).collect();
    for (version, _, _) in &rows {
        if !binary_versions.contains(version) {
            return Err(format!(
                "database schema is newer than this binary (version {version})"
            ));
        }
    }

    let applied_versions: std::collections::BTreeSet<i64> =
        rows.iter().map(|(v, _, _)| *v).collect();
    let pending = migrations
        .iter()
        .filter(|m| !applied_versions.contains(&m.version))
        .count();
    if pending > 0 {
        return Err(format!(
            "{pending} pending migrations; run `githearth-server migrate`"
        ));
    }

    let checksum_map: std::collections::BTreeMap<i64, &[u8]> =
        rows.iter().map(|(v, _, c)| (*v, c.as_slice())).collect();
    for m in &migrations {
        if let Some(applied_checksum) = checksum_map.get(&m.version)
            && *applied_checksum != m.checksum.as_ref()
        {
            return Err(format!(
                "migration {} was changed after it was applied",
                m.version
            ));
        }
    }

    let latest = applied_versions.last().copied().unwrap_or(0);
    Ok(format!("latest v{latest}"))
}

async fn lifecycle_check(pool: &PgPool, grace_seconds: u64) -> Result<i64, String> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM repositories \
         WHERE status IN ('creating','deleting') \
         AND updated_at < now() - make_interval(secs => $1)",
    )
    .bind(grace_seconds as f64)
    .fetch_one(pool)
    .await
    .map_err(|_| "cannot query repositories".to_string())
}

/// Read-only: dead jobs and late pending jobs warn; a running job whose lease
/// expired long ago fails, because recovery would have reset it (ADR 0006).
async fn jobs_check(pool: &PgPool, timeout_seconds: u64, outbox_kinds: &[String]) -> Check {
    // Outbox delivery jobs are queued by the relay behind each consumer's
    // registration position and retry budget: a new consumer's backlog and a
    // delivery waiting out a backoff are both late on purpose, so they are not
    // "late" here. Their dead state is reported by `outbox_check` instead.
    let counts: Result<(i64, i64, i64), _> = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE state = 'dead' AND NOT (kind = ANY($2))), \
         count(*) FILTER (WHERE state = 'pending' AND not_before < now() - interval '60 seconds' \
                            AND NOT (kind = ANY($2))), \
         count(*) FILTER (WHERE state = 'running' AND lease_expires_at < now() - make_interval(secs => $1)) \
         FROM jobs WHERE kind <> 'ci.workflow'",
    )
    .bind((2 * timeout_seconds) as f64)
    .bind(outbox_kinds)
    .fetch_one(pool)
    .await;
    match counts {
        Err(_) => Check::fail("jobs", "cannot query jobs"),
        Ok((_, _, stuck)) if stuck > 0 => Check::fail(
            "jobs",
            format_args!("{stuck} running job(s) with an expired lease; the runner is not running"),
        ),
        Ok((dead, _, _)) if dead > 0 => Check::warn("jobs", format_args!("{dead} dead job(s)")),
        Ok((_, late, _)) if late > 0 => Check::warn(
            "jobs",
            format_args!("{late} pending job(s) more than 60 s late"),
        ),
        Ok(_) => Check::ok("jobs", "no dead, late or stuck jobs"),
    }
}

/// Warns when active repositories are overdue for maintenance or the last run
/// failed. Read-only, like every doctor check (ADR 0013).
async fn housekeeping_check(pool: &PgPool, config: &Config) -> Check {
    if !config.housekeeping_enabled {
        return Check::ok("housekeeping", "disabled by configuration");
    }
    // Two intervals of slack: a run is only late if the scheduler itself has
    // stopped, not because a large repository is still in progress.
    let overdue_after = (config.housekeeping_interval_seconds as i64) * 2;
    let counts: Result<(i64, i64), _> = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE h.last_run_at IS NULL \
                 OR h.last_run_at < now() - make_interval(secs => $1)), \
                count(*) FILTER (WHERE h.last_outcome IN ('failed', 'deferred')) \
         FROM repositories r LEFT JOIN repository_housekeeping h ON h.repository_id = r.id \
         WHERE r.status = 'active' AND NOT r.archived",
    )
    .bind(overdue_after as f64)
    .fetch_one(pool)
    .await;
    match counts {
        Err(_) => Check::fail("housekeeping", "cannot query housekeeping results"),
        Ok((overdue, _)) if overdue > 0 => Check::warn(
            "housekeeping",
            format_args!("{overdue} active repo(s) overdue for maintenance"),
        ),
        Ok((_, troubled)) if troubled > 0 => Check::warn(
            "housekeeping",
            format_args!("{troubled} repo(s) with a failed or deferred run"),
        ),
        Ok(_) => Check::ok("housekeeping", "repositories are up to date"),
    }
}

/// Outbox fan-out (ADR 0006, revised for M4.1). A `dead` delivery exhausted its
/// consumer's budget and `jobs requeue` recovers it, so it warns. A consumer
/// with no handler (`job_kind` NULL) holds deliveries that nothing will ever
/// enqueue; `outbox::register` refuses to create one, so this covers only a
/// database an older release or a hand edit left behind, and it warns by name.
/// Otherwise the check reports its counts and passes. `pending` is counted:
/// a backlog that does not move is a stalled relay, and filtering it out made
/// the check print `0 pending` over exactly that fault. Pending does not warn
/// by itself: a new consumer's first delivery and a retry waiting out its
/// backoff are pending by design.
async fn outbox_check(pool: &PgPool) -> Check {
    let counts: Result<(i64, i64, i64, i64), _> = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE state = 'dead'), \
                count(*) FILTER (WHERE state = 'pending'), \
                count(*) FILTER (WHERE state = 'delivering'), \
                count(*) FILTER (WHERE state = 'delivered') \
         FROM outbox_deliveries",
    )
    .fetch_one(pool)
    .await;
    let consumers: Result<i64, _> = sqlx::query_scalar(
        "SELECT count(*) FROM outbox_consumers c WHERE c.job_kind IS NULL \
           AND EXISTS (SELECT 1 FROM outbox_deliveries d WHERE d.consumer_id = c.id \
                        AND d.state <> 'delivered')",
    )
    .fetch_one(pool)
    .await;
    match (counts, consumers) {
        (Err(_), _) | (_, Err(_)) => Check::fail("outbox", "cannot query outbox deliveries"),
        (Ok((dead, _, _, _)), _) if dead > 0 => Check::warn(
            "outbox",
            format_args!("{dead} dead delivery(ies); run `githearth-server jobs requeue`"),
        ),
        (Ok(_), Ok(consumers)) if consumers > 0 => Check::warn(
            "outbox",
            format_args!("{consumers} consumer(s) without a handler; deliveries stay pending"),
        ),
        (Ok((_, pending, delivering, delivered)), Ok(_)) => Check::ok(
            "outbox",
            format_args!(
                "{pending} pending, {delivering} delivering, {delivered} delivered delivery(ies)"
            ),
        ),
    }
}

/// Pull requests whose base pin the start-up backfill could not write because
/// their target branch was deleted before it ran (migration `0047`). A warning
/// naming the requests, not a count: the operator has to rescue each base
/// before the next prune. Read-only, like every doctor check.
async fn base_backfill_check(pool: &PgPool) -> Option<Check> {
    let skips: Result<Vec<(Uuid, i32, String, String)>, _> = sqlx::query_as(
        "SELECT s.repository_id, pr.number, s.state, s.target_branch \
         FROM pull_request_base_backfill_skips s \
         JOIN pull_requests pr ON pr.id = s.pull_request_id \
         ORDER BY s.repository_id, pr.number",
    )
    .fetch_all(pool)
    .await;
    match skips {
        Err(_) => Some(Check::fail(
            "base backfill",
            "cannot query the skipped pull requests",
        )),
        Ok(skips) if skips.is_empty() => None,
        Ok(skips) => {
            let listed: Vec<String> = skips
                .iter()
                .take(10)
                .map(|(repository_id, number, state, branch)| {
                    format!("repository {repository_id} #PR-{number} ({state}, target {branch})")
                })
                .collect();
            let more = if skips.len() > listed.len() {
                format!(" and {} more", skips.len() - listed.len())
            } else {
                String::new()
            };
            Some(Check::warn(
                "base backfill",
                format_args!(
                    "{} request(s) have no base pin and cannot be reconstructed \
                     (target branch deleted): {}{more}",
                    skips.len(),
                    listed.join("; ")
                ),
            ))
        }
    }
}

pub async fn run(config: &Config) -> i32 {
    let mode = config.installation_mode;
    let (profile, services) = match mode {
        InstallationMode::Hybrid => ("Hybrid", "PostgreSQL, Git >= 2.40"),
        InstallationMode::ScionOnly => ("Scion only", "PostgreSQL"),
    };
    let mut protocols = crate::capabilities::transports(mode, config.ssh_enabled).join(", ");
    if mode == InstallationMode::Hybrid {
        protocols.push_str(", git-source-api-v1");
    }
    println!("profile: {profile} ({})", mode.as_str());
    println!("required services and tools: {services}");
    println!("supported protocols: {protocols}");
    let workflow_scheduling = if mode.supports_workflow_scheduling() {
        "supported"
    } else {
        "unavailable"
    };
    println!("workflow scheduling: {workflow_scheduling}");
    let checks = report(config).await;
    let mut failed = 0usize;
    let mut warnings = 0usize;
    let mut skipped = 0usize;
    for check in &checks {
        println!("{}", check.detail);
        match check.status {
            Status::Fail => failed += 1,
            Status::Warn => warnings += 1,
            Status::Skip => skipped += 1,
            _ => {}
        }
    }
    let summary = format!(
        "{} checks, {} failed, {} warnings, {} skipped",
        checks.len(),
        failed,
        warnings,
        skipped
    );
    println!("{summary}");
    if failed > 0 { 1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use sqlx::ConnectOptions;
    use std::str::FromStr;
    use uuid::Uuid;

    fn test_config(storage_root: &std::path::Path) -> Config {
        Config {
            database_url: "postgres://localhost/test".to_string(),
            storage_root: storage_root.to_path_buf(),
            ..Config::default()
        }
    }

    fn temp_dir(prefix: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()))
    }

    // ---- disk_status pure-fn tests ----

    #[test]
    fn disk_status_normal() {
        let (warn, free) = disk_status(4096, 0, 1_000_000, 1_000_000, 1_073_741_824);
        assert!(!warn);
        assert_eq!(free, 1_000_000 * 4096);
    }

    #[test]
    fn disk_status_frsize_zero_falls_back_to_bsize() {
        let (warn, free) = disk_status(0, 4096, 1_000_000, 1_000_000, 0);
        assert!(!warn);
        assert_eq!(free, 1_000_000 * 4096);
    }

    #[test]
    fn disk_status_frsize_differs_from_bsize() {
        let frsize = 1_048_576; // 1 MiB
        let bsize = 4096;
        let (warn, free) = disk_status(frsize, bsize, 10_000, 100_000, 1_073_741_824);
        assert!(!warn);
        assert_eq!(free, 10_000 * frsize);
    }

    #[test]
    fn disk_status_below_10_percent_warns() {
        // total=100*block, free=9*block → ~9.0% → warn
        let (warn, _free) = disk_status(4096, 0, 9, 100, 0);
        assert!(warn);
    }

    #[test]
    fn disk_status_below_2x_push_limit_warns() {
        // plenty of free percent, but free < 2 * push_limit
        let push_limit = 100_000;
        let (warn, _free) = disk_status(4096, 0, 20, 1, push_limit); // 20*4096 = 81920 < 200_000
        assert!(warn);
    }

    // ---- SMTP TLS/port tests ----

    #[test]
    fn tls_port_pairing_warns_only_on_a_mismatch() {
        assert!(tls_port_mismatch(SmtpTls::Implicit, 465).is_none());
        assert!(tls_port_mismatch(SmtpTls::Starttls, 587).is_none());
        assert!(tls_port_mismatch(SmtpTls::Starttls, 25).is_none());
        assert!(tls_port_mismatch(SmtpTls::None, 25).is_none());
        assert!(tls_port_mismatch(SmtpTls::Implicit, 587).is_some());
        assert!(tls_port_mismatch(SmtpTls::Starttls, 465).is_some());
        assert!(tls_port_mismatch(SmtpTls::None, 465).is_some());
    }

    #[test]
    fn email_check_reports_configured_unreadable_and_mismatched() {
        let dir = temp_dir("doctor-email");
        std::fs::create_dir_all(&dir).unwrap();
        let credential = dir.join("smtp-password");
        std::fs::write(&credential, "secret\n").unwrap();

        let mut config = test_config(&dir.join("storage"));
        let mut checks = Vec::new();
        check_email(&config, &mut checks);
        assert!(matches!(checks[0].status, Status::Ok));
        assert!(checks[0].detail.contains("not configured"));

        config.smtp_host = "smtp.example.com".into();
        config.smtp_from = "githearth@example.com".into();
        config.smtp_username = Some("githearth".into());
        config.smtp_password_file = Some(credential.clone());
        let mut checks = Vec::new();
        check_email(&config, &mut checks);
        assert!(
            matches!(checks[0].status, Status::Ok),
            "{}",
            checks[0].detail
        );
        assert!(checks[0].detail.contains("credential file"));
        assert!(checks[0].detail.contains("readable"));

        config.smtp_password_file = Some(dir.join("missing"));
        let mut checks = Vec::new();
        check_email(&config, &mut checks);
        assert!(
            matches!(checks[0].status, Status::Fail),
            "{}",
            checks[0].detail
        );
        assert!(checks[0].detail.contains("not readable"));

        config.smtp_password_file = Some(credential);
        config.smtp_tls = SmtpTls::Implicit;
        config.smtp_port = 587;
        let mut checks = Vec::new();
        check_email(&config, &mut checks);
        assert!(
            matches!(checks[0].status, Status::Warn),
            "{}",
            checks[0].detail
        );
        assert!(checks[0].detail.contains("port 465"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct FakeResolver {
        records: std::collections::HashMap<String, Vec<String>>,
    }

    impl crate::dns::TxtResolver for FakeResolver {
        fn txt(&self, name: &str) -> Result<Vec<String>, String> {
            Ok(self.records.get(name).cloned().unwrap_or_default())
        }
    }

    fn dns_config(storage: &std::path::Path) -> Config {
        Config {
            smtp_host: "smtp.example.com".into(),
            smtp_from: "githearth@example.com".into(),
            smtp_bounce_address: "bounces@example.com".into(),
            abuse_contact: "abuse@example.com".into(),
            storage_root: storage.to_path_buf(),
            ..Config::default()
        }
    }

    fn records() -> FakeResolver {
        FakeResolver {
            records: std::collections::HashMap::from([
                ("example.com".to_owned(), vec!["v=spf1 -all".to_owned()]),
                (
                    "_dmarc.example.com".to_owned(),
                    vec!["v=DMARC1; p=reject".to_owned()],
                ),
                (
                    "default._domainkey.example.com".to_owned(),
                    vec!["v=DKIM1; k=rsa; p=abc".to_owned()],
                ),
            ]),
        }
    }

    #[test]
    fn email_dns_reports_a_missing_record_and_bounce_setting() {
        let dir = temp_dir("doctor-dns");
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = dns_config(&dir);
        let mut checks = Vec::new();
        check_email_dns(&config, &records(), &mut checks);
        assert!(
            matches!(checks[0].status, Status::Ok),
            "{}",
            checks[0].detail
        );

        config.smtp_bounce_address.clear();
        let mut checks = Vec::new();
        check_email_dns(&config, &records(), &mut checks);
        assert!(matches!(checks[0].status, Status::Fail));
        assert!(checks[0].detail.contains("smtp_bounce_address"));

        config.smtp_bounce_address = "bounces@example.com".into();
        let missing = FakeResolver {
            records: std::collections::HashMap::from([(
                "example.com".to_owned(),
                vec!["v=spf1 -all".to_owned()],
            )]),
        };
        let mut checks = Vec::new();
        check_email_dns(&config, &missing, &mut checks);
        assert!(matches!(checks[0].status, Status::Fail));
        assert!(checks[0].detail.contains("DMARC"));
        assert!(checks[0].detail.contains("DKIM"));

        // A resolver failure is a warning, not a false "missing record".
        struct Down;
        impl crate::dns::TxtResolver for Down {
            fn txt(&self, _name: &str) -> Result<Vec<String>, String> {
                Err("no nameserver answered".into())
            }
        }
        let mut checks = Vec::new();
        check_email_dns(&config, &Down, &mut checks);
        assert!(matches!(checks[0].status, Status::Warn));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The common failure: a typo in `smtp_from`'s domain resolves to
    /// NXDOMAIN. `parse_response` turns that into an empty answer, so the
    /// missing-record branch fails `doctor` rather than warning about an
    /// outage. The resolver double returns `Ok(vec![])`, which is exactly what
    /// the NXDOMAIN path produces.
    #[test]
    fn nxdomain_is_a_missing_record_not_an_outage() {
        let dir = temp_dir("doctor-nxdomain");
        std::fs::create_dir_all(&dir).unwrap();
        let config = dns_config(&dir);
        struct Nxdomain;
        impl crate::dns::TxtResolver for Nxdomain {
            fn txt(&self, _name: &str) -> Result<Vec<String>, String> {
                Ok(Vec::new())
            }
        }
        let mut checks = Vec::new();
        check_email_dns(&config, &Nxdomain, &mut checks);
        assert!(
            matches!(checks[0].status, Status::Fail),
            "a nonexistent sending domain is a missing record, not a warning: {}",
            checks[0].detail
        );
        assert!(checks[0].detail.contains("SPF"));
        assert!(checks[0].detail.contains("DMARC"));
        assert!(checks[0].detail.contains("DKIM"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn limits_check_warns_when_a_public_host_trusts_no_proxy() {
        let dir = temp_dir("doctor-limits");
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = test_config(&dir);
        // The clean local profile: loopback public URL, no proxy.
        let mut checks = Vec::new();
        check_limits(&config, &mut checks);
        assert!(
            matches!(checks[0].status, Status::Ok),
            "{}",
            checks[0].detail
        );

        // A public URL is the documented reverse-proxy deployment; without a
        // trusted proxy the per-address budgets collapse.
        config.public_url = "https://forge.example.com".into();
        let mut checks = Vec::new();
        check_limits(&config, &mut checks);
        assert!(matches!(checks[0].status, Status::Warn));
        assert!(checks[0].detail.contains("trusted_proxies"));

        config.trusted_proxies = vec!["127.0.0.1".into()];
        let mut checks = Vec::new();
        check_limits(&config, &mut checks);
        assert!(matches!(checks[0].status, Status::Ok));
        assert!(checks[0].detail.contains("1 proxy"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loopback_public_urls_are_recognised() {
        assert!(public_url_is_loopback("http://127.0.0.1:8080"));
        assert!(public_url_is_loopback("http://localhost:8080/"));
        assert!(public_url_is_loopback("http://[::1]:8080"));
        assert!(!public_url_is_loopback("https://forge.example.com"));
        assert!(!public_url_is_loopback("http://10.0.0.5:8080"));
    }

    // ---- storage tests ----

    #[test]
    fn storage_missing_warns() {
        let dir = temp_dir("doctor-storage-missing");
        let config = test_config(&dir);
        let mut checks = Vec::new();
        check_storage(&config, &mut checks);
        assert!(
            matches!(checks[0].status, Status::Warn),
            "{:?}",
            checks[0].detail
        );
        assert!(
            checks[0]
                .detail
                .contains("does not exist; run setup or migrate to create it")
        );
    }

    #[test]
    fn storage_file_not_dir() {
        let dir = temp_dir("doctor-storage-file");
        std::fs::write(&dir, "not a dir").unwrap();
        let config = test_config(&dir);
        let mut checks = Vec::new();
        check_storage(&config, &mut checks);
        assert!(
            matches!(checks[0].status, Status::Fail),
            "{:?}",
            checks[0].detail
        );
        assert!(checks[0].detail.contains("is not a directory"));
        let _ = std::fs::remove_file(&dir);
    }

    #[test]
    fn storage_symlink_fails() {
        let dir = temp_dir("doctor-storage-symlink");
        let target = temp_dir("doctor-storage-symlink-target");
        std::fs::create_dir_all(&target).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, &dir).unwrap();
            let config = test_config(&dir);
            let mut checks = Vec::new();
            check_storage(&config, &mut checks);
            assert!(matches!(checks[0].status, Status::Fail));
            assert!(checks[0].detail.contains("is a symlink"));
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&target);
    }

    #[test]
    fn storage_world_writable_fails() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = temp_dir("doctor-storage-ww");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
            let config = test_config(&dir);
            let mut checks = Vec::new();
            check_storage(&config, &mut checks);
            assert!(
                matches!(checks[0].status, Status::Fail),
                "{:?}",
                checks[0].detail
            );
            assert!(checks[0].detail.contains("world-writable"));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn storage_good_ok() {
        let dir = temp_dir("doctor-storage-ok");
        std::fs::create_dir_all(&dir).unwrap();
        let config = test_config(&dir);
        let mut checks = Vec::new();
        check_storage(&config, &mut checks);
        assert!(
            matches!(checks[0].status, Status::Ok),
            "{:?}",
            checks[0].detail
        );
        assert!(checks[0].detail.contains("writable"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn storage_not_writable_fails() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("doctor-storage-ro");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let mut checks = Vec::new();
        check_storage(&test_config(&dir), &mut checks);
        if !rustix::process::geteuid().is_root() {
            assert!(
                checks[0].detail.contains("not writable by this process"),
                "{}",
                checks[0].detail
            );
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn storage_subdir_symlink_fails() {
        let dir = temp_dir("doctor-subdir-symlink");
        std::fs::create_dir_all(&dir).unwrap();
        let sub = dir.join("repositories");
        let target = temp_dir("doctor-subdir-symlink-target");
        std::fs::create_dir_all(&target).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, &sub).unwrap();
            let mut checks = Vec::new();
            check_storage(&test_config(&dir), &mut checks);
            let fail = checks
                .iter()
                .find(|c| c.detail.contains("repositories") && c.detail.contains("symlink"));
            assert!(
                fail.is_some(),
                "{:?}",
                checks.iter().map(|c| &c.detail).collect::<Vec<_>>()
            );
            // A dangling symlink is still reported, not skipped as missing.
            std::os::unix::fs::symlink(dir.join("gone"), dir.join("trash")).unwrap();
            let mut checks = Vec::new();
            check_storage(&test_config(&dir), &mut checks);
            assert!(
                checks
                    .iter()
                    .any(|c| c.detail.contains("trash is a symlink"))
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&target);
    }

    #[test]
    fn storage_subdir_missing_is_ok() {
        let dir = temp_dir("doctor-subdir-missing");
        std::fs::create_dir_all(&dir).unwrap();
        let config = test_config(&dir);
        let mut checks = Vec::new();
        check_storage(&config, &mut checks);
        for c in &checks {
            let d = &c.detail;
            assert!(!d.contains("repositories") || d.contains("writable"), "{d}");
            assert!(!d.contains("/tmp ") || d.contains("writable"), "{d}");
            assert!(!d.contains("/trash ") || d.contains("writable"), "{d}");
            assert!(!d.contains("/orphans ") || d.contains("writable"), "{d}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn storage_subdir_good() {
        let dir = temp_dir("doctor-subdir-ok");
        std::fs::create_dir_all(&dir).unwrap();
        for sub in ["repositories", "tmp", "trash", "orphans"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let mut checks = Vec::new();
        check_storage(&test_config(&dir), &mut checks);
        // root ok, no subdir fails
        assert_eq!(checks.len(), 1);
        assert!(matches!(checks[0].status, Status::Ok));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- git ----

    #[test]
    fn git_version_check() {
        let mut checks = Vec::new();
        check_git(&mut checks);
        assert!(matches!(checks[0].status, Status::Ok));
        assert!(checks[0].detail.contains("ok   git: "));
    }

    // ---- disk integration test ----

    #[test]
    fn disk_check_ok() {
        let dir = temp_dir("doctor-disk-ok");
        std::fs::create_dir_all(&dir).unwrap();
        let config = test_config(&dir);
        let mut checks = Vec::new();
        check_disk(&config, &mut checks);
        assert!(matches!(checks[0].status, Status::Ok) || matches!(checks[0].status, Status::Warn));
        assert!(checks[0].detail.contains("GiB free"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disk_of_missing_root_uses_nearest_existing_ancestor() {
        for root in [
            temp_dir("doctor-disk-missing").join("a/b"),
            "relative-missing/x".into(),
        ] {
            let mut checks = Vec::new();
            check_disk(&test_config(&root), &mut checks);
            assert!(
                checks[0].detail.contains("GiB free"),
                "{}",
                checks[0].detail
            );
        }
    }

    #[test]
    fn disk_warns_when_push_limit_exceeds_free_space() {
        let config = Config {
            git_push_limit_bytes: usize::MAX / 4,
            ..test_config(&std::env::temp_dir())
        };
        let mut checks = Vec::new();
        check_disk(&config, &mut checks);
        assert!(
            matches!(checks[0].status, Status::Warn),
            "{}",
            checks[0].detail
        );
    }

    // ---- DB tests ----

    async fn db_pool() -> (sqlx::PgPool, String) {
        let base =
            std::env::var("GITHEARTH_TEST_DATABASE_URL").expect("set GITHEARTH_TEST_DATABASE_URL");
        let schema = format!("doctor_test_{}", Uuid::new_v4().simple());
        let options = sqlx::postgres::PgConnectOptions::from_str(&base)
            .unwrap()
            .disable_statement_logging();
        let schema_clone = schema.clone();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .after_connect(move |conn, _| {
                let s = schema_clone.clone();
                Box::pin(async move {
                    sqlx::query(&format!("SET search_path TO {s}"))
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .connect_with(options)
            .await
            .unwrap();
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&pool)
            .await
            .unwrap();
        crate::MIGRATOR.run(&pool).await.unwrap();
        (pool, schema)
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn schema_fresh_migrated_ok() {
        let (pool, _schema) = db_pool().await;
        let result = schema_check(&pool).await;
        assert!(result.is_ok(), "{:?}", result);
        assert!(result.unwrap().starts_with("latest v"));
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn schema_not_initialized() {
        let base =
            std::env::var("GITHEARTH_TEST_DATABASE_URL").expect("set GITHEARTH_TEST_DATABASE_URL");
        let schema = format!("doctor_empty_{}", Uuid::new_v4().simple());
        let options = sqlx::postgres::PgConnectOptions::from_str(&base)
            .unwrap()
            .disable_statement_logging();
        let schema_clone = schema.clone();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .after_connect(move |conn, _| {
                let s = schema_clone.clone();
                Box::pin(async move {
                    sqlx::query(&format!("SET search_path TO {s}"))
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .connect_with(options)
            .await
            .unwrap();
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&pool)
            .await
            .unwrap();
        let result = schema_check(&pool).await;
        assert!(result.is_err(), "{:?}", result);
        assert_eq!(result.unwrap_err(), "database not initialized; run migrate");
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn schema_newer_than_binary() {
        let (pool, _schema) = db_pool().await;
        sqlx::query("INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum, execution_time) VALUES (99999, 'future', now(), true, $1, 0)")
            .bind(vec![0u8; 32])
            .execute(&pool)
            .await
            .unwrap();
        let result = schema_check(&pool).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("newer than this binary"));
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn schema_checksum_mismatch() {
        let (pool, _schema) = db_pool().await;
        sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = (SELECT max(version) FROM _sqlx_migrations)")
            .bind(vec![0u8; 32])
            .execute(&pool)
            .await
            .unwrap();
        let result = schema_check(&pool).await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .contains("was changed after it was applied")
        );
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn schema_migration_failed_row() {
        let (pool, _schema) = db_pool().await;
        sqlx::query("INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum, execution_time) VALUES (99998, 'failed', now(), false, $1, 0)")
            .bind(vec![0u8; 32])
            .execute(&pool)
            .await
            .unwrap();
        let result = schema_check(&pool).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("failed"));
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn schemapending_migrations() {
        let (pool, _schema) = db_pool().await;
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = (SELECT max(version) FROM _sqlx_migrations)")
            .execute(&pool)
            .await
            .unwrap();
        let result = schema_check(&pool).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("pending migrations"));
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn lifecycle_no_stuck() {
        let (pool, _schema) = db_pool().await;
        let result = lifecycle_check(&pool, 300).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 0);
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn lifecycle_stuck_deleting() {
        let (pool, _schema) = db_pool().await;
        let account_id = Uuid::new_v4();
        let org_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO accounts (id, username, password_hash) VALUES ($1, 'test', 'hash')",
        )
        .bind(account_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO organizations (id, slug, name) VALUES ($1, 'org', 'Org')")
            .bind(org_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO repositories (id, organization_id, name, created_by, operation_id, status, visibility, description, updated_at) \
             VALUES ($1, $2, 'repo', $3, $4, 'deleting', 'private', '', now() - interval '10 minutes')",
        )
        .bind(Uuid::new_v4())
        .bind(org_id)
        .bind(account_id)
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
        let result = lifecycle_check(&pool, 300).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 1);
        pool.close().await;
    }

    #[tokio::test]
    async fn database_unreachable_fails_and_skips_schema_lifecycle() {
        let dir = temp_dir("doctor-db-down");
        std::fs::create_dir_all(&dir).unwrap();
        let config = Config {
            database_url: "postgres://user:supersecret@127.0.0.1:1/db".to_string(),
            database_timeout_seconds: 1,
            storage_root: dir.clone(),
            ..Config::default()
        };
        let lines: Vec<String> = report(&config)
            .await
            .into_iter()
            .map(|c| c.detail)
            .collect();
        assert!(lines.contains(&"fail database: cannot connect to PostgreSQL; check database availability and credentials".to_string()), "{lines:?}");
        assert!(
            lines.contains(&"skip schema: database unavailable".to_string()),
            "{lines:?}"
        );
        assert!(
            lines.contains(&"skip lifecycle: database unavailable".to_string()),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .all(|l| !l.contains("supersecret") && !l.contains("127.0.0.1:1"))
        );
        let code = run(&config).await;
        assert_eq!(
            code, 1,
            "exit code should be 1 for failed database; but database fails, schema/lifecycle skip, failed count = 1"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
