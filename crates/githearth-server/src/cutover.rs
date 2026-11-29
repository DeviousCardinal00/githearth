//! A single-host, whole-installation handoff. PostgreSQL and the storage root
//! stay in place; only the authoritative source backend changes.

mod git;

use crate::{
    changesets::{cutover as native, operations},
    config::{Config, InstallationMode as Mode},
    maintenance::{self, Fence, Phase},
};
use anyhow::{Context, Result, bail, ensure};
use githearth_git::layout::Storage;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::Duration,
};
use uuid::Uuid;

const FENCE: &str = ".githearth-cutover-fence";
const LEASE: &str = ".githearth-cutover-lease";
const COMMAND: &str = ".githearth-cutover-command";
const SERVER: &str = ".githearth-server-lease";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    DryRun,
    CatchUp,
    Fence,
    Switch,
    Reverse,
}

#[derive(Serialize)]
pub struct Report {
    version: u32,
    action: Action,
    authority: Mode,
    late_write_handling: &'static str,
    metadata: Option<Value>,
    metadata_matches: Option<bool>,
    postgres_lsn: Option<String>,
    scion_revisions_sha256: Option<String>,
    repositories: Vec<RepositoryReport>,
}

#[derive(Default, Serialize)]
struct RepositoryReport {
    repository: Uuid,
    journal_position: u64,
    git_refs: BTreeMap<String, String>,
    scion_refs: BTreeMap<String, String>,
    revisions: BTreeMap<String, String>,
    signed_git_objects: BTreeMap<String, String>,
    native_signed_objects: bool,
    historical_links_without_revision: Vec<String>,
    imported: usize,
    replayed_operations: BTreeMap<Uuid, String>,
    replayed_revisions: BTreeMap<String, String>,
}

fn lock(root: &Path, name: &str, exclusive: bool) -> Result<File> {
    use rustix::fs::{FlockOperation, flock};
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(root.join(name))?;
    ensure!(
        file.metadata()?.is_file(),
        "installation lease must be a regular file"
    );
    let operation = if exclusive {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::NonBlockingLockShared
    };
    flock(&file, operation).context(
        "installation is busy; stop its service and finish other commands before retrying",
    )?;
    Ok(file)
}

/// Take a shared lease before inspecting the mode marker. Mode transitions
/// require the exclusive lease, including when the old daemon restarts.
pub fn command_lease(config: &Config) -> Result<File> {
    let lease = lock(&config.storage_root, LEASE, false)?;
    config
        .installation_mode
        .check_storage(&config.storage_root)?;
    Ok(lease)
}

pub fn serve_lease(config: &Config) -> Result<(File, File)> {
    fs::create_dir_all(&config.storage_root)?;
    let lease = command_lease(config)?;
    let server = lock(&config.storage_root, SERVER, true)
        .context("another server already owns this installation")?;
    Ok((lease, server))
}

pub(crate) fn fenced(config: &Config) -> Result<bool> {
    match fs::read_to_string(config.storage_root.join(FENCE)) {
        Ok(value) => match value.as_str() {
            "hybrid\n" | "scion_only\n" => {
                Ok(value.trim_end() == config.installation_mode.as_str())
            }
            _ => bail!("invalid cutover fence file"),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub fn require_unfenced(config: &Config) -> Result<()> {
    ensure!(!fenced(config)?, "cutover fence is armed");
    Ok(())
}

fn durable_replace(root: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(root)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(root.join(name))?;
    File::open(root)?.sync_all()?;
    Ok(())
}

async fn arm(config: &Config) -> Result<Fence> {
    let value = format!("{}\n", config.installation_mode.as_str());
    durable_replace(&config.storage_root, FENCE, value.as_bytes())?;
    if let Ok(_server) = lock(&config.storage_root, SERVER, true)
        && let Ok(proof @ Fence::NotRunning { .. }) = maintenance::prove(config).await
    {
        return Ok(proof);
    }
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(config.maintenance_drain_timeout_seconds);
    // A server may be starting and replacing its token. Re-read it until
    // the authenticated endpoint and its fence both become available.
    loop {
        if let Ok(token) = maintenance::control_token(config)
            && let Ok(status) = maintenance::request_start(config.bind, &token).await
            && status.phase == Phase::Drained
        {
            return maintenance::prove(config).await;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "cutover fence did not drain"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub async fn run(config: &Config, action: Action) -> Result<Report> {
    let root = &config.storage_root;
    ensure!(
        root.is_absolute() && root.canonicalize()? == *root,
        "cutover requires the canonical absolute storage root in both configurations"
    );
    let _command = lock(root, COMMAND, true)?;
    let mode = config.installation_mode;
    let mut report = Report {
        version: 1,
        action,
        authority: mode,
        late_write_handling: "source remains authoritative",
        metadata: None,
        metadata_matches: None,
        postgres_lsn: None,
        scion_revisions_sha256: None,
        repositories: Vec::new(),
    };
    if action == Action::Fence {
        let _lease = command_lease(config)?;
        let fence = arm(config).await?;
        report.late_write_handling = match fence {
            Fence::NotRunning { .. } => "listeners stopped; next startup remains fenced",
            _ => "drained; HTTP and SSH writes are refused",
        };
        return Ok(report);
    }

    let _lease = lock(root, LEASE, true)?;
    mode.check_storage(root)?;
    ensure!(
        matches!(maintenance::prove(config).await?, Fence::NotRunning { .. }),
        "stop the entire source service after draining it"
    );
    ensure!(
        if action == Action::Reverse {
            mode == Mode::ScionOnly
        } else {
            mode == Mode::Hybrid
        },
        "action does not match the authoritative installation mode"
    );
    if matches!(action, Action::Switch | Action::Reverse) {
        ensure!(
            fenced(config)?,
            "run cutover fence before changing authority"
        );
        report.late_write_handling =
            "source fenced and stopped; previous mode refused at startup after handoff";
    }
    let pool = match mode {
        Mode::Hybrid => crate::connect(config).await?,
        Mode::ScionOnly => crate::connect_scion_preview(config).await?,
    };
    crate::doctor::schema_check(&pool)
        .await
        .map_err(|error| anyhow::anyhow!("database schema does not match: {error}"))?;
    if action == Action::Reverse {
        reverse(config, &pool, &mut report).await?;
    } else {
        forward(config, &pool, &mut report).await?;
    }

    if matches!(action, Action::Switch | Action::Reverse) {
        report.authority = if action == Action::Switch {
            Mode::ScionOnly
        } else {
            Mode::Hybrid
        };
        let filename = if action == Action::Switch {
            ".githearth-cutover-switch.json"
        } else {
            ".githearth-cutover-reverse.json"
        };
        durable_replace(root, filename, &serde_json::to_vec_pretty(&report)?)?;
        let marker = format!("{}\n", report.authority.as_str());
        durable_replace(root, Mode::STORAGE_MARKER, marker.as_bytes())?;
    }
    Ok(report)
}

async fn metadata(conn: &mut PgConnection) -> Result<Value> {
    Ok(sqlx::query_scalar(
        "SELECT jsonb_build_object(
            'organizations', (SELECT COALESCE(jsonb_agg(id ORDER BY id), '[]') FROM organizations),
            'repositories', (SELECT COALESCE(jsonb_agg(jsonb_build_array(
                id, organization_id, parent_repository_id, status) ORDER BY id), '[]') FROM repositories),
            'pull_requests', (SELECT COALESCE(jsonb_agg(jsonb_build_array(
                id, source_repository_id, source_branch, repository_id, target_branch)
                ORDER BY id), '[]') FROM pull_requests),
            'reviews', (SELECT COALESCE(jsonb_agg(jsonb_build_array(
                id, pull_request_id, commit_id) ORDER BY id), '[]') FROM pull_request_reviews),
            'review_comments', (SELECT COALESCE(jsonb_agg(jsonb_build_array(
                id, pull_request_id, commit_id, side, in_reply_to) ORDER BY id), '[]') FROM pull_request_comments),
            'pins', (SELECT COALESCE(jsonb_agg(jsonb_build_array(
                id, repository_id, commit_oid, pull_request_id, base_of_pull_request_id, review_comment_id)
                ORDER BY id), '[]') FROM pinned_commits)
        )",
    )
    .fetch_one(conn)
    .await?)
}

async fn wal_position(conn: &mut PgConnection) -> Result<String> {
    Ok(sqlx::query_scalar("SELECT pg_current_wal_lsn()::text")
        .fetch_one(conn)
        .await?)
}

async fn repository_rows(conn: &mut PgConnection) -> Result<Vec<(Uuid, String, Uuid)>> {
    Ok(
        sqlx::query_as("SELECT id, status, created_by FROM repositories ORDER BY id")
            .fetch_all(conn)
            .await?,
    )
}

fn portable_branch(name: &str) -> bool {
    crate::changesets::valid_ref(name)
        && name.len() <= 250
        && !name.contains("..")
        && !name.ends_with('.')
        && name
            .split('/')
            .all(|part| !part.starts_with('.') && !part.to_ascii_lowercase().ends_with(".lock"))
}

pub(crate) async fn check_new_scion_branch(
    conn: &mut PgConnection,
    repository: Uuid,
    name: &str,
) -> crate::ApiResult<()> {
    let unavailable: bool = sqlx::query_scalar(
        r#"SELECT EXISTS (SELECT 1 FROM cutover_site WHERE NOT $3 OR EXISTS (
           SELECT 1 FROM scion_refs WHERE repository_id = $1 AND (
             lower(name COLLATE "C") = $2
             OR starts_with(lower(name COLLATE "C"), $2 || '/')
             OR starts_with($2, lower(name COLLATE "C") || '/')
           )
         ))"#,
    )
    .bind(repository)
    .bind(name.to_ascii_lowercase())
    .bind(portable_branch(name))
    .fetch_one(conn)
    .await?;
    if unavailable {
        return Err(crate::ApiError(
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "branch cannot be replayed to Hybrid",
        ));
    }
    Ok(())
}

async fn mapping(conn: &mut PgConnection, repository: Uuid) -> Result<BTreeMap<String, String>> {
    Ok(sqlx::query_as(
        "SELECT git_oid, scion_revision FROM cutover_revisions WHERE repository_id = $1",
    )
    .bind(repository)
    .fetch_all(conn)
    .await?
    .into_iter()
    .collect())
}

async fn remember(
    conn: &mut PgConnection,
    repository: Uuid,
    oid: &str,
    revision: &str,
) -> Result<()> {
    sqlx::query("INSERT INTO cutover_revisions VALUES ($1, $2, $3)")
        .bind(repository)
        .bind(oid)
        .bind(revision)
        .execute(conn)
        .await?;
    Ok(())
}

async fn related_commits(
    conn: &mut PgConnection,
    repository: Uuid,
) -> Result<BTreeMap<String, bool>> {
    Ok(sqlx::query_as(
        "SELECT oid, bool_or(required) FROM (
           SELECT commit_oid AS oid, retain_until IS NULL OR retain_until > statement_timestamp() AS required
           FROM pinned_commits WHERE repository_id = $1
           UNION ALL
           SELECT r.commit_id, false FROM pull_request_reviews r
           JOIN pull_requests p ON p.id = r.pull_request_id WHERE p.source_repository_id = $1
           UNION ALL
           SELECT c.commit_id, false FROM pull_request_comments c
           JOIN pull_requests p ON p.id = c.pull_request_id
           WHERE c.commit_id IS NOT NULL AND
           CASE WHEN c.side = 'old' THEN p.repository_id ELSE p.source_repository_id END = $1
         ) links GROUP BY oid",
    ).bind(repository).fetch_all(conn).await?.into_iter().collect())
}

async fn forward(config: &Config, pool: &PgPool, report: &mut Report) -> Result<()> {
    let root = &config.storage_root;
    let storage = Storage::open_existing(root)?;
    let scratch = (report.action == Action::DryRun)
        .then(native::scratch)
        .transpose()?;
    let scratch_path = scratch
        .as_ref()
        .map(|dir| dir.path().canonicalize())
        .transpose()?;
    let payload_root = scratch_path.as_deref().unwrap_or(root);
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL idle_in_transaction_session_timeout = 0;")
        .execute(&mut *tx)
        .await?;
    let before = metadata(&mut tx).await?;
    if scratch.is_some() {
        let existing = operations::inventory(&mut tx).await?;
        operations::verify_objects(root, &existing)?;
    }
    report.postgres_lsn = Some(wal_position(&mut tx).await?);
    let positions = crate::backup::repository_positions(config, &mut tx).await?;
    for position in positions {
        let repository = position.id;
        ensure!(
            matches!(position.status.as_str(), "active" | "deleted"),
            "repository {repository} has unsettled lifecycle status {}",
            position.status
        );
        let mut item = RepositoryReport {
            repository,
            journal_position: position.journal_position,
            ..Default::default()
        };
        let active = position.status == "active";
        let path = if active {
            Some(storage.read_path(repository)?)
        } else {
            storage.find_trash(repository)?.map(|entry| entry.path)
        };
        let links = related_commits(&mut tx, repository).await?;
        if let Some(path) = path {
            if active {
                ensure!(
                    position.journal_applied == position.journal_position,
                    "repository {repository} has unapplied journal records; reconcile and retry"
                );
            }
            ensure!(
                githearth_git::layout::detect_object_format(&path)?.as_str()
                    == position.object_format,
                "Git object format mismatch for repository {repository}"
            );
            let repo = git::Repository::new(&path);
            repo.verify()?;
            let refs = repo.refs()?;
            if active && position.journal_position > 0 {
                crate::backup::verify_journaled_refs(&position, &path, &refs)?;
            }
            item.git_refs = refs
                .into_iter()
                .map(|(name, oid)| (name, oid.to_string()))
                .collect();
            import_repository(&mut tx, payload_root, &repo, links, &mut item).await?;
            if report.action != Action::DryRun {
                repo.retain(
                    item.revisions
                        .iter()
                        .map(|(oid, revision)| (revision.as_str(), oid.as_str())),
                )?;
            }
            if active {
                update_scion_refs(&mut tx, &item).await?;
            }
        } else {
            for (oid, required) in links {
                ensure!(
                    !required,
                    "repository {repository} is missing live pinned Git commit {oid}"
                );
                item.historical_links_without_revision.push(oid);
            }
        }
        report.repositories.push(item);
    }
    report.metadata_matches = Some(metadata(&mut tx).await? == before);
    ensure!(
        report.metadata_matches == Some(true),
        "forge metadata changed during projection"
    );
    report.metadata = Some(before);

    let inventory = operations::inventory(&mut tx).await?;
    report.scion_revisions_sha256 = Some(inventory.revisions_sha256.clone());
    if report.action == Action::DryRun {
        tx.rollback().await?;
    } else {
        operations::verify_objects(root, &inventory)?;
        if report.action == Action::Switch {
            sqlx::query("INSERT INTO cutover_site DEFAULT VALUES ON CONFLICT DO NOTHING")
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("SET LOCAL synchronous_commit = on")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok(())
}

async fn import_repository(
    conn: &mut PgConnection,
    root: &Path,
    repo: &git::Repository<'_>,
    links: BTreeMap<String, bool>,
    item: &mut RepositoryReport,
) -> Result<()> {
    let mut tips = BTreeSet::new();
    for (name, oid) in &item.git_refs {
        if let Some(commit) = repo.peel(oid, &mut item.signed_git_objects)? {
            tips.insert(commit);
        } else {
            ensure!(!name.starts_with("refs/heads/"), "non-commit branch {name}");
        }
    }
    for (oid, required) in links {
        if repo.has_commit(&oid)? {
            tips.insert(oid);
        } else {
            ensure!(
                !required,
                "repository {} is missing live pinned Git commit {oid}",
                item.repository
            );
            item.historical_links_without_revision.push(oid);
        }
    }
    let mut revisions = mapping(conn, item.repository).await?;
    tips.extend(revisions.keys().cloned());
    let payloads = native::Payloads::open(root, item.repository)?;
    let mut blobs = BTreeMap::new();
    for oid in repo.ancestry(&tips)? {
        let commit = repo.commit(&oid)?;
        if let Some(digest) = commit.signature_digest {
            item.signed_git_objects.insert(oid.clone(), digest);
        }
        if !revisions.contains_key(&oid) {
            let parents = commit
                .parents
                .iter()
                .map(|parent| {
                    revisions
                        .get(parent)
                        .cloned()
                        .context("missing converted parent")
                })
                .collect::<Result<Vec<_>>>()?;
            let files = repo.snapshot(&oid, &payloads, &mut blobs)?;
            let revision = native::import(
                conn,
                item.repository,
                &oid,
                &parents,
                &commit.message,
                files,
            )
            .await?;
            remember(conn, item.repository, &oid, &revision).await?;
            revisions.insert(oid, revision);
            item.imported += 1;
        }
    }
    let mut portable_names = BTreeSet::new();
    for (name, oid) in &item.git_refs {
        if name.starts_with("refs/heads/") {
            let lower = name.to_ascii_lowercase();
            ensure!(
                portable_branch(name) && portable_names.insert(lower),
                "Git branch {name} cannot be replayed portably"
            );
            item.scion_refs.insert(
                name.clone(),
                revisions.get(oid).context("unmapped Git branch")?.clone(),
            );
        }
    }
    for name in &portable_names {
        for (separator, _) in name.match_indices('/') {
            ensure!(
                !portable_names.contains(&name[..separator]),
                "Git branch {name} conflicts with a branch that matches its prefix"
            );
        }
    }
    item.revisions = revisions;
    Ok(())
}

async fn update_scion_refs(conn: &mut PgConnection, item: &RepositoryReport) -> Result<()> {
    sqlx::query("DELETE FROM scion_refs WHERE repository_id = $1")
        .bind(item.repository)
        .execute(&mut *conn)
        .await?;
    for (name, revision) in &item.scion_refs {
        sqlx::query("INSERT INTO scion_refs VALUES ($1, $2, $3)")
            .bind(item.repository)
            .bind(name)
            .bind(revision)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

#[derive(Deserialize)]
struct SwitchEvidence {
    repositories: Vec<SignedEvidence>,
}

#[derive(Deserialize)]
struct SignedEvidence {
    repository: Uuid,
    signed_git_objects: BTreeMap<String, String>,
}

async fn reverse(config: &Config, pool: &PgPool, report: &mut Report) -> Result<()> {
    let storage = std::sync::Arc::new(Storage::open_existing(&config.storage_root)?);
    let mut conn = pool.acquire().await?;
    let retained: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM cutover_site)")
        .fetch_one(&mut *conn)
        .await?;
    ensure!(
        retained,
        "this Scion installation has no retained Hybrid source"
    );
    let before = metadata(&mut conn).await?;
    let mut evidence: SwitchEvidence = serde_json::from_slice(
        &fs::read(config.storage_root.join(".githearth-cutover-switch.json"))
            .context("the switch report is required for reversal")?,
    )?;
    let mut signed: BTreeMap<_, _> = evidence
        .repositories
        .drain(..)
        .map(|repo| (repo.repository, repo.signed_git_objects))
        .collect();
    report.postgres_lsn = Some(wal_position(&mut conn).await?);
    let inventory = operations::inventory(&mut conn).await?;
    report.scion_revisions_sha256 = Some(inventory.revisions_sha256.clone());
    operations::verify_objects(&config.storage_root, &inventory)?;
    let rows = repository_rows(&mut conn).await?;
    drop(conn);

    for (repository, status, actor) in rows {
        let mut item = RepositoryReport {
            repository,
            ..Default::default()
        };
        let mut conn = pool.acquire().await?;
        let mut files = replay_plan(&mut conn, &mut item).await?;
        let active = status == "active";
        ensure!(
            active || status == "deleted",
            "repository {repository} is in transition"
        );
        let live_path = storage.repository_path(repository);
        let path = if active || live_path.exists() {
            Some(storage.read_path(repository)?)
        } else {
            storage.find_trash(repository)?.map(|entry| entry.path)
        };
        item.signed_git_objects = signed.remove(&repository).unwrap_or_default();
        if let Some(path) = path {
            let repo = git::Repository::new(&path);
            for (oid, expected) in &item.signed_git_objects {
                ensure!(
                    repo.object_digest(oid)? == *expected,
                    "retained signed Git object {oid} differs in repository {repository}"
                );
            }
            let existing: BTreeMap<_, _> = mapping(&mut conn, repository)
                .await?
                .into_iter()
                .map(|(git, scion)| (scion, git))
                .collect();
            let payloads = native::Payloads::open(&config.storage_root, repository)?;
            write_revisions(&mut conn, &repo, &payloads, &mut files, existing, &mut item).await?;
            drop(conn);
            if active {
                replay_branches(config, pool, &storage, &path, actor, &mut item).await?;
            } else if live_path.exists() {
                // Reflect Scion's tombstone in Hybrid's restore location.
                storage.trash(repository)?;
            }
            repo_verify_after_replay(&storage, repository, active)?;
        } else {
            let has_writes: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM scion_operations WHERE repository_id = $1)",
            )
            .bind(repository)
            .fetch_one(&mut *conn)
            .await?;
            ensure!(
                !has_writes && item.signed_git_objects.is_empty(),
                "retained Git repository {repository} is missing"
            );
        }
        report.repositories.push(item);
    }

    let mut conn = pool.acquire().await?;
    report.metadata_matches = Some(metadata(&mut conn).await? == before);
    ensure!(
        report.metadata_matches == Some(true),
        "forge relationships changed during reversal"
    );
    report.metadata = Some(before);
    Ok(())
}

type ReplayPlan = BTreeMap<String, native::ReplayManifest>;

async fn replay_plan(conn: &mut PgConnection, item: &mut RepositoryReport) -> Result<ReplayPlan> {
    let repository = item.repository;
    item.scion_refs =
        sqlx::query_as("SELECT name, revision FROM scion_refs WHERE repository_id = $1")
            .bind(repository)
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .collect();
    let rows: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT revision, manifest FROM scion_changesets WHERE repository_id = $1")
            .bind(repository)
            .fetch_all(&mut *conn)
            .await?;
    rows.into_iter()
        .map(|(id, bytes)| {
            let manifest = native::decode(repository, &id, &bytes)?;
            Ok((id, manifest))
        })
        .collect()
}

async fn write_revisions(
    conn: &mut PgConnection,
    repo: &git::Repository<'_>,
    payloads: &native::Payloads,
    plan: &mut ReplayPlan,
    mut existing: BTreeMap<String, String>,
    item: &mut RepositoryReport,
) -> Result<()> {
    let repository = item.repository;
    let receipts: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT operation_id, revision FROM scion_operations WHERE repository_id = $1",
    )
    .bind(repository)
    .fetch_all(&mut *conn)
    .await?;
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut waiting = BTreeMap::new();
    let mut ready = Vec::new();
    for (revision, manifest) in plan.iter() {
        if existing.contains_key(revision) {
            continue;
        }
        let mut remaining = 0;
        for parent in &manifest.parents {
            if !existing.contains_key(parent) {
                children
                    .entry(parent.clone())
                    .or_default()
                    .push(revision.clone());
                remaining += 1;
            }
        }
        if remaining == 0 {
            ready.push(revision.clone());
        }
        waiting.insert(revision.clone(), remaining);
    }
    let mut blobs = BTreeMap::new();
    while let Some(revision) = ready.pop() {
        let manifest = plan
            .remove(&revision)
            .context("missing Scion replay manifest")?;
        let parents: Vec<_> = manifest
            .parents
            .iter()
            .map(|id| existing[id].clone())
            .collect();
        let snapshot = native::replay_files(conn, repository, &revision, &manifest).await?;
        let oid = repo.replay_commit(
            &revision,
            &parents,
            &manifest.message,
            snapshot,
            payloads,
            &mut blobs,
        )?;
        repo.retain([(revision.as_str(), oid.as_str())])?;
        remember(conn, repository, &oid, &revision).await?;
        existing.insert(revision.clone(), oid);
        waiting.remove(&revision);
        for child in children.remove(&revision).unwrap_or_default() {
            let count = waiting
                .get_mut(&child)
                .context("missing Scion dependency")?;
            *count -= 1;
            if *count == 0 {
                ready.push(child);
            }
        }
    }
    ensure!(
        waiting.is_empty(),
        "Scion replay has missing or cyclic parents"
    );
    for (operation, revision) in receipts {
        let oid = existing
            .get(&revision)
            .context("Scion receipt has no replayed commit")?;
        ensure!(
            repo.has_commit(oid)?,
            "replayed Git commit {oid} is missing"
        );
        repo.retain([(revision.as_str(), oid.as_str())])?;
        item.replayed_operations.insert(operation, revision.clone());
        item.replayed_revisions.insert(revision, oid.clone());
    }
    item.revisions = existing
        .into_iter()
        .map(|(scion, git)| (git, scion))
        .collect();
    Ok(())
}

fn repo_verify_after_replay(storage: &Storage, id: Uuid, active: bool) -> Result<()> {
    let path = if active {
        storage.read_path(id)?
    } else {
        storage
            .find_trash(id)?
            .context("retained Git trash disappeared")?
            .path
    };
    git::Repository::new(&path).verify()
}

async fn replay_branches(
    config: &Config,
    pool: &PgPool,
    storage: &std::sync::Arc<Storage>,
    path: &Path,
    actor: Uuid,
    item: &mut RepositoryReport,
) -> Result<()> {
    use githearth_git::journal::{self, Journal, Kind, Update};

    let repository = item.repository;
    // Finish any prepared update left by an interrupted reversal. Either its
    // CAS took effect or it did not; ordinary Git journal replay decides.
    crate::pushes::replay_metadata(pool, storage, config, repository).await?;
    let repo = git::Repository::new(path);
    let before = repo.refs()?;
    let by_scion: BTreeMap<_, _> = item
        .revisions
        .iter()
        .map(|(git, scion)| (scion, git))
        .collect();
    for (name, revision) in &item.scion_refs {
        let new = by_scion
            .get(revision)
            .context("Scion branch has no replayed commit")?;
        let old = before
            .get(name)
            .map(ToString::to_string)
            .unwrap_or_else(|| "0".repeat(new.len()));
        if *new == &old {
            continue;
        }
        // Scion v1 can create and advance branches. It has no ref-delete API.
        let operation = Uuid::new_v4();
        let mut journal = Journal::open(path)?;
        journal.append_prepared(
            operation,
            Some(actor),
            vec![Update {
                old: old.clone(),
                new: (*new).clone(),
                reference: name.clone(),
            }],
            None,
        )?;
        repo.update(name, &old, new)?;
        crate::testseam::hold("CUTOVER_REVERSE_REF").await;
        journal.append_marker(operation, Kind::Committed)?;
    }
    crate::pushes::replay_metadata(pool, storage, config, repository).await?;
    let after = repo.refs()?;
    for (name, revision) in &item.scion_refs {
        ensure!(
            after.get(name).map(ToString::to_string).as_ref() == by_scion.get(revision).copied(),
            "Git ref {name} does not match the final Scion position"
        );
    }
    item.git_refs = after
        .into_iter()
        .map(|(name, oid)| (name, oid.to_string()))
        .collect();
    item.journal_position = journal::verify(path)?;
    Ok(())
}
