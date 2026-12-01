//! A single-host, whole-installation handoff. PostgreSQL and the storage root
//! stay in place; only the authoritative source backend changes.

mod git;

pub(crate) use git::validate_edit;

use crate::{
    changesets::{cutover as native, operations},
    config::{Config, InstallationMode as Mode},
    installation::{self, CutoverBinding, CutoverSource},
    maintenance::{self, Fence, Phase},
};
use anyhow::{Context, Result, bail, ensure};
use futures_util::TryStreamExt;
use githearth_git::{
    journal::{self, Kind, Principal, Record, Update},
    layout::{Storage, StorageOptions},
    merge::Identity,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;

const FENCE: &str = ".githearth-cutover-fence";
const COMMAND: &str = ".githearth-cutover-command";
const AUTHORITY: &str = ".githearth-cutover-authority.lock";
const SERVER: &str = ".githearth-server-lease";
const SWITCH_REPORT: &str = ".githearth-cutover-switch.json";
const REVERSE_RECOVERY: &str = "reverse replay could not be verified; see fenced-backup recovery under Recovering a 0083 reversal in docs/operations/scion-cutover.md";
pub(crate) const REVERSE_REPORT: &str = ".githearth-cutover-reverse.json";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    DryRun,
    CatchUp,
    Fence,
    Switch,
    Reverse,
}

#[derive(Deserialize, Serialize)]
pub struct Report {
    version: u32,
    action: Action,
    authority: Mode,
    late_write_handling: String,
    metadata: Option<Value>,
    metadata_matches: Option<bool>,
    postgres_lsn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replay_baseline: Option<i64>,
    scion_revisions_sha256: Option<String>,
    repositories: Vec<RepositoryReport>,
}

#[derive(Default, Deserialize, Serialize)]
struct RepositoryReport {
    repository: Uuid,
    journal_position: u64,
    metadata_only: bool,
    trash_expired: bool,
    git_refs: BTreeMap<String, String>,
    scion_refs: BTreeMap<String, String>,
    revisions: BTreeMap<String, String>,
    signed_git_objects: BTreeMap<String, String>,
    native_signed_objects: bool,
    anchors: Vec<AnchorReport>,
    historical_links_without_revision: Vec<String>,
    imported: usize,
    replayed_operations: BTreeMap<Uuid, String>,
    replayed_revisions: BTreeMap<String, String>,
}

#[derive(Deserialize, Serialize, sqlx::FromRow)]
struct AnchorReport {
    kind: String,
    id: Uuid,
    git_oid: String,
    #[serde(skip)]
    required: bool,
    #[sqlx(default)]
    scion_revision: Option<String>,
}

fn exclusive_file_lock(root: &Path, name: &str) -> Result<File> {
    storage_lock(root, name, true)
}

fn storage_lock(root: &Path, name: &str, exclusive: bool) -> Result<File> {
    use rustix::fs::{FlockOperation, Mode, OFlags, flock, open, openat};
    let directory = open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    // The served and side repositories share this lease. Keep the file in
    // place and open it writable so Linux NFS can take an exclusive flock.
    let file = File::from(openat(
        &directory,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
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

fn authority_lock(root: &Path, exclusive: bool) -> Result<File> {
    storage_lock(root, AUTHORITY, exclusive)
}

fn inherit_lease<const N: usize>(files: [File; N]) -> Result<Arc<[File]>> {
    // Each server/CLI process owns one installation. Its subprocesses keep
    // the same flock descriptions through exec, including Git hooks and other
    // descendants that can finish an admitted write after the parent dies.
    // Never explicitly unlock: the kernel releases each flock on last close.
    for file in &files {
        rustix::io::fcntl_setfd(file, rustix::io::FdFlags::empty())?;
    }
    Ok(Arc::from(files))
}

async fn verified_authority_lock(config: &Config, pool: &PgPool) -> Result<File> {
    // Verify before creating a lease file and again under the lease.
    installation::verify(pool, config).await?;
    let lease = authority_lock(&config.storage_root, false)?;
    installation::verify(pool, config).await?;
    Ok(lease)
}

/// Keep the verified profile and mode stable while the command runs.
pub async fn command_lease(config: &Config, pool: &PgPool) -> Result<Arc<[File]>> {
    inherit_lease([verified_authority_lock(config, pool).await?])
}

pub async fn mutation_lease(config: &Config, pool: &PgPool) -> Result<Arc<[File]>> {
    let lease = command_lease(config, pool).await?;
    require_unfenced(config)?;
    Ok(lease)
}

/// Setup and migration can be preparing an unbound root. Serialize with
/// cutover when the authority lease already exists.
pub(crate) fn binding_lease(config: &Config) -> Result<Option<Arc<[File]>>> {
    match config.storage_root.join(AUTHORITY).symlink_metadata() {
        Ok(_) => Ok(Some(inherit_lease([authority_lock(
            &config.storage_root,
            false,
        )?])?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub async fn serve_lease(config: &Config, pool: &PgPool) -> Result<Arc<[File]>> {
    let authority = verified_authority_lock(config, pool).await?;
    let server = exclusive_file_lock(&config.storage_root, SERVER)
        .context("another server or its Git subprocess still owns this installation")?;
    inherit_lease([authority, server])
}

pub fn fenced(config: &Config) -> Result<bool> {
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
    if let Ok(_server) = exclusive_file_lock(&config.storage_root, SERVER)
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
    let mode = config.installation_mode;
    let mut report = Report {
        version: 1,
        action,
        authority: mode,
        late_write_handling: "source remains authoritative".into(),
        metadata: None,
        metadata_matches: None,
        postgres_lsn: None,
        replay_baseline: None,
        scion_revisions_sha256: None,
        repositories: Vec::new(),
    };
    if action == Action::Fence {
        let pool = crate::connect_operations(config).await?;
        let _lease = command_lease(config, &pool).await?;
        let _command = exclusive_file_lock(root, COMMAND)?;
        let fence = arm(config).await?;
        report.late_write_handling = match fence {
            Fence::NotRunning { .. } => "listeners stopped; next startup remains fenced",
            _ => "drained; HTTP and SSH writes are refused",
        }
        .into();
        return Ok(report);
    }

    let _lease = inherit_lease([authority_lock(root, true)?])?;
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
    let transition = match action {
        Action::Switch => Some((Mode::ScionOnly, SWITCH_REPORT)),
        Action::Reverse => Some((Mode::Hybrid, REVERSE_REPORT)),
        _ => None,
    };
    if transition.is_some() {
        report.late_write_handling =
            "source fenced and stopped; previous mode refused at startup after handoff".into();
    }
    let pool = crate::connect_operations(config).await?;
    crate::doctor::schema_check(&pool)
        .await
        .map_err(|error| anyhow::anyhow!("database schema does not match: {error}"))?;
    if action == Action::DryRun {
        installation::verify(&pool, config).await?;
        crate::erasure::require_storage_erasure_complete(&mut *pool.acquire().await?).await?;
        forward(config, &pool, &mut report).await?;
        return Ok(report);
    }
    let mut binding = CutoverBinding::lock(&pool, config).await?;
    let source = binding
        .verify_source(config, transition.map(|(mode, _)| mode))
        .await?;
    crate::erasure::require_storage_erasure_complete(&mut *pool.acquire().await?).await?;
    let legacy_switch = matches!(source, CutoverSource::UnmarkedLegacySwitch);
    if matches!(source, CutoverSource::Committed { .. })
        || (legacy_switch && action == Action::Switch)
    {
        let (target, filename) = transition.context("cutover transition is missing")?;
        match fs::read(root.join(filename)) {
            Ok(bytes) => {
                let report: Report = serde_json::from_slice(&bytes)?;
                ensure!(
                    report.action == action && report.authority == target,
                    "invalid report for the committed cutover transition"
                );
                let unmarked =
                    legacy_switch || matches!(source, CutoverSource::Committed { unmarked: true });
                if unmarked {
                    binding.verify_legacy_ref_state(config).await?;
                }
                publish_mode(config, &mut binding, target, unmarked).await?;
                return Ok(report);
            }
            Err(error) if legacy_switch && error.kind() == std::io::ErrorKind::NotFound => {
                // The legacy DB commit preceded report publication. Rebuild
                // the report from the fenced Hybrid source.
            }
            Err(error) => return Err(error.into()),
        }
    }
    if legacy_switch {
        binding.verify_legacy_ref_state(config).await?;
    }
    if transition.is_some() && !legacy_switch {
        ensure!(
            fenced(config)?,
            "run cutover fence before changing authority"
        );
    }
    if action == Action::Switch {
        let storage = Arc::new(Storage::open_with(
            root,
            StorageOptions {
                hooks_path: root.join("hooks"),
                max_input_size: config.git_push_limit_bytes,
            },
        )?);
        crate::reconcile::recover_pending_hybrid(&pool, &storage).await?;
        replay_hybrid_journals(config, &pool).await?;
    }
    if action == Action::Reverse {
        reverse(config, &pool, &mut report, legacy_switch)
            .await
            .context(REVERSE_RECOVERY)?;
    } else {
        forward(config, &pool, &mut report).await?;
    }

    if let Some((target, filename)) = transition {
        report.authority = target;
        // Persist the report before committing the profile. Between that
        // commit and marker publication both configurations fail startup.
        // A retry can finish publication without redoing projection or replay.
        durable_replace(root, filename, &serde_json::to_vec_pretty(&report)?)?;
        if !(legacy_switch && action == Action::Switch) {
            binding.change_profile(mode, target).await?;
            crate::testseam::hold("CUTOVER_PROFILE_COMMITTED").await;
        }
        if legacy_switch {
            binding.verify_legacy_ref_state(config).await?;
        }
        publish_mode(config, &mut binding, target, legacy_switch).await?;
    }
    Ok(report)
}

async fn publish_mode(
    config: &Config,
    binding: &mut CutoverBinding,
    mode: Mode,
    unmarked: bool,
) -> Result<()> {
    if unmarked && mode == Mode::Hybrid {
        // A direct reversal can inherit the legacy switch's Hybrid fence.
        // Fence Scion before publishing Hybrid, as in a normal reversal.
        durable_replace(&config.storage_root, FENCE, b"scion_only\n")?;
    }
    let marker = format!("{}\n", mode.as_str());
    durable_replace(
        &config.storage_root,
        Mode::STORAGE_MARKER,
        marker.as_bytes(),
    )?;
    crate::testseam::hold("CUTOVER_MODE_PUBLISHED").await;
    binding
        .finish_transition(
            &Config {
                installation_mode: mode,
                ..config.clone()
            },
            config.installation_mode,
        )
        .await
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
                id, pull_request_id, commit_id, candidate_id) ORDER BY id), '[]') FROM pull_request_reviews),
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

async fn repository_rows(conn: &mut PgConnection) -> Result<Vec<(Uuid, String)>> {
    Ok(
        sqlx::query_as("SELECT id, status FROM repositories ORDER BY id")
            .fetch_all(conn)
            .await?,
    )
}

/// Recovery applies already-admitted Git transactions without reopening
/// writer admission. Call only while holding exclusive installation or server
/// ownership, before reading the final positions or starting listeners.
#[doc(hidden)]
pub async fn recover_hybrid_journals(config: &Config, pool: &PgPool) -> Result<()> {
    installation::verify(pool, config).await?;
    replay_hybrid_journals(config, pool).await
}

async fn replay_hybrid_journals(config: &Config, pool: &PgPool) -> Result<()> {
    let storage = Storage::open_existing(&config.storage_root)?;
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT r.id, r.status FROM repositories r
         JOIN repository_journal_heads h ON h.repository_id = r.id
         JOIN organizations o ON o.id = r.organization_id
         WHERE NOT h.erased AND o.deleted_at IS NULL ORDER BY r.id",
    )
    .fetch_all(pool)
    .await?;
    let checkpoints = crate::journal_auth::checkpoint_pool(pool);
    for (repository, status) in rows {
        if matches!(status.as_str(), "active" | "deleted")
            && let Some(path) = crate::backup::repository_git_path(&storage, repository, &status)?
        {
            let (replayed, _) = crate::pushes::replay_metadata_at(
                pool,
                &checkpoints,
                path.clone(),
                config,
                repository,
            )
            .await
            .with_context(|| format!("recover Git journal for repository {repository}"))?;
            if replayed.committed > 0 || replayed.aborted > 0 {
                // Replay may have appended outcome markers beyond its initial
                // read. Apply them before recording the switch position.
                crate::pushes::replay_metadata_at(pool, &checkpoints, path, config, repository)
                    .await
                    .with_context(|| {
                        format!("finish Git journal recovery for repository {repository}")
                    })?;
            }
        }
    }
    Ok(())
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
    root: &File,
    conn: &mut PgConnection,
    repository: Uuid,
    name: &str,
) -> crate::ApiResult<()> {
    let unavailable = crate::ApiError(
        axum::http::StatusCode::UNPROCESSABLE_ENTITY,
        "branch cannot be replayed to Hybrid",
    );
    if !portable_branch(name)
        || crate::changesets::git_ref_directory_conflict(root, repository, name)
            .map_err(crate::changesets::storage_error)?
    {
        return Err(unavailable);
    }
    let mut existing =
        sqlx::query_scalar::<_, String>("SELECT name FROM scion_refs WHERE repository_id = $1")
            .bind(repository)
            .fetch(conn);
    while let Some(other) = existing.try_next().await? {
        if branch_paths_conflict(name, &other) {
            return Err(unavailable);
        }
    }
    Ok(())
}

fn branch_paths_conflict(name: &str, other: &str) -> bool {
    // Portable branch names are ASCII. A case-only difference in the first
    // differing component aliases a file or directory on a case-insensitive filesystem.
    for (component, existing) in name.split('/').zip(other.split('/')) {
        if component != existing {
            return component.eq_ignore_ascii_case(existing);
        }
    }
    // One ref would occupy a directory required by the other, or both are equal.
    true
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

async fn anchors(conn: &mut PgConnection, repository: Uuid) -> Result<Vec<AnchorReport>> {
    // A review keeps its candidate ID even after the prepared candidate is replaced.
    Ok(sqlx::query_as(
        "SELECT kind, id, git_oid, required FROM (
           SELECT 'pin' AS kind, id, commit_oid AS git_oid,
                  retain_until IS NULL OR retain_until > statement_timestamp() AS required
           FROM pinned_commits WHERE repository_id = $1
           UNION ALL
           SELECT 'review', r.id, r.commit_id, false FROM pull_request_reviews r
           JOIN pull_requests p ON p.id = r.pull_request_id
           WHERE CASE WHEN r.candidate_id IS NOT NULL THEN p.repository_id
                      ELSE p.source_repository_id END = $1
           UNION ALL
           SELECT 'review_comment', c.id, c.commit_id, false FROM pull_request_comments c
           JOIN pull_requests p ON p.id = c.pull_request_id
           WHERE c.commit_id IS NOT NULL AND
           CASE WHEN c.side = 'old' THEN p.repository_id ELSE p.source_repository_id END = $1
         ) links ORDER BY kind, id",
    )
    .bind(repository)
    .fetch_all(conn)
    .await?)
}

fn report_anchors(
    mut anchors: Vec<AnchorReport>,
    revisions: &BTreeMap<String, String>,
) -> (Vec<AnchorReport>, Vec<String>) {
    let mut missing = BTreeSet::new();
    for anchor in &mut anchors {
        anchor.scion_revision = revisions.get(&anchor.git_oid).cloned();
        if anchor.scion_revision.is_none() {
            missing.insert(anchor.git_oid.clone());
        }
    }
    (anchors, missing.into_iter().collect())
}

fn failed_without_storage(storage: &Storage, repository: Uuid, status: &str) -> Result<bool> {
    match status {
        "active" | "deleted" => Ok(false),
        "failed" => {
            let live = storage.repository_path(repository);
            let live_exists = match fs::symlink_metadata(live) {
                Ok(_) => true,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => return Err(error.into()),
            };
            ensure!(
                !live_exists && storage.find_trash(repository)?.is_none(),
                "failed repository {repository} still has retained Git storage"
            );
            Ok(true)
        }
        _ => bail!("repository {repository} has unsettled lifecycle status {status}"),
    }
}

fn anchors_match(report: &Report) -> bool {
    report
        .repositories
        .iter()
        .all(|item| item.historical_links_without_revision.is_empty())
}

// The exclusive cutover lease covers both the served and side repositories.
fn clean_side_locks(storage: &Storage, side: &Path) -> Result<()> {
    storage.remove_stale_locks_at(side)?;
    match fs::remove_file(side.join("config.lock")) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn prepare_side_repository(
    storage: &Storage,
    path: &Path,
    format: githearth_git::layout::ObjectFormat,
) -> Result<PathBuf> {
    if let Some(side) = githearth_git::layout::existing_cutover_path(path)? {
        // A previous in-place init may have left an incomplete repository.
        clean_side_locks(storage, &side)?;
        git::Repository::new(&side).init(format)?;
        return Ok(side);
    }

    let staged = path.join(".githearth-cutover-init");
    match fs::remove_dir_all(&staged) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    fs::create_dir(&staged)?;
    git::Repository::new(&staged).init(format)?;
    let side = githearth_git::layout::cutover_path(path);
    fs::rename(staged, &side)?;
    Ok(side)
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
    let mut tx = if scratch.is_some() {
        pool.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?
    } else {
        pool.begin().await?
    };
    sqlx::query("SET LOCAL idle_in_transaction_session_timeout = 0;")
        .execute(&mut *tx)
        .await?;
    let before = metadata(&mut tx).await?;
    if scratch.is_some() {
        let existing = operations::inventory(&mut tx).await?;
        operations::verify_objects(root, &existing)?;
    }
    report.postgres_lsn = Some(wal_position(&mut tx).await?);
    let positions = crate::backup::repository_positions(config, &mut tx, false).await?;
    let mut projected = BTreeSet::new();
    for position in positions {
        let repository = position.id;
        let failed = failed_without_storage(&storage, repository, &position.status)?;
        let mut item = RepositoryReport {
            repository,
            journal_position: position.journal_position,
            ..Default::default()
        };
        let anchors = anchors(&mut tx, repository).await?;
        let mut links = BTreeMap::new();
        for anchor in &anchors {
            *links.entry(anchor.git_oid.clone()).or_default() |= anchor.required;
        }
        let path = if failed {
            None
        } else {
            crate::backup::repository_git_path(&storage, repository, &position.status)?
        };
        if let Some(path) = path {
            if report.action != Action::DryRun {
                // The exclusive cutover lease rules out any surviving Git writer.
                storage.remove_stale_locks_at(&path)?;
                storage.prune_empty_ref_dirs_at(&path)?;
            }
            ensure!(
                position.journal_applied == position.journal_position,
                "repository {repository} has unapplied journal records; reconcile and retry"
            );
            let format = githearth_git::layout::detect_object_format(&path)?;
            ensure!(
                format.as_str() == position.object_format,
                "Git object format mismatch for repository {repository}"
            );
            let repo = git::Repository::new(&path);
            repo.verify()?;
            let side_path = if scratch.is_some() {
                githearth_git::layout::existing_cutover_path(&path)?
            } else {
                Some(prepare_side_repository(&storage, &path, format)?)
            };
            let side = side_path.as_deref().map(git::Repository::new);
            let projection = side.as_ref().map(|side| side.projection(&repo));
            let refs = repo.refs()?;
            let journal = crate::journal_auth::verify_snapshot(
                &path,
                repository,
                position
                    .journal_checkpoint
                    .context("missing journal checkpoint")?,
            )?;
            if position.journal_position > 0 {
                crate::backup::verify_journaled_refs(&position, &journal, &refs)?;
            }
            item.git_refs = refs
                .into_iter()
                .map(|(name, oid)| (name, oid.to_string()))
                .collect();
            import_repository(
                &mut tx,
                payload_root,
                &repo,
                projection.as_ref().unwrap_or(&repo),
                links,
                &mut item,
                scratch.as_ref().map(|_| &mut projected),
            )
            .await?;
            if let Some(side) = side.filter(|_| scratch.is_none()) {
                let signed_tags = item
                    .signed_git_objects
                    .keys()
                    .filter(|oid| !item.revisions.contains_key(*oid))
                    .map(String::as_str);
                let other_objects =
                    other_ref_tips(&item.git_refs, &item.revisions, &item.signed_git_objects);
                side.copy_from(
                    &repo,
                    item.revisions
                        .keys()
                        .map(String::as_str)
                        .chain(signed_tags.clone())
                        .chain(other_objects.iter().copied()),
                    None,
                )?;
                side.retain(
                    item.revisions
                        .iter()
                        .map(|(oid, revision)| (revision.as_str(), oid.as_str())),
                    signed_tags,
                    other_objects,
                )?;
                side.verify()?;
                side.sync()?;
                update_scion_refs(&mut tx, &item).await?;
            }
        } else {
            item.metadata_only = true;
            item.trash_expired = !failed;
            if !failed {
                item.revisions = mapping(&mut tx, repository).await?;
            }
            for (oid, required) in links {
                ensure!(
                    !required || item.revisions.contains_key(&oid),
                    "repository {repository} is missing live pinned Git commit {oid}"
                );
            }
        }
        (item.anchors, item.historical_links_without_revision) =
            report_anchors(anchors, &item.revisions);
        report.repositories.push(item);
    }
    ensure!(
        metadata(&mut tx).await? == before,
        "forge metadata changed during projection"
    );
    report.metadata_matches = Some(anchors_match(report));
    report.metadata = Some(before);

    if scratch.is_some() {
        let existing = sqlx::query_as::<_, (Uuid, String)>(
            "SELECT repository_id, revision FROM scion_changesets",
        )
        .fetch_all(&mut *tx)
        .await?;
        projected.extend(existing);
        let mut digest = Sha256::new();
        for (repository, revision) in projected {
            operations::hash_revision(&mut digest, repository, &revision);
        }
        report.scion_revisions_sha256 = Some(hex::encode(digest.finalize()));
        tx.commit().await?;
    } else {
        let inventory = operations::inventory(&mut tx).await?;
        report.scion_revisions_sha256 = Some(inventory.revisions_sha256.clone());
        operations::verify_objects(root, &inventory)?;
        if report.action == Action::Switch {
            report.replay_baseline = Some(
                sqlx::query_scalar(
                    "INSERT INTO cutover_site (replay_baseline)
                 SELECT COALESCE(max(publication_sequence), 0) FROM scion_operations
                 ON CONFLICT (singleton) DO UPDATE SET replay_baseline = EXCLUDED.replay_baseline
                 RETURNING replay_baseline",
                )
                .fetch_one(&mut *tx)
                .await?,
            );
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
    served: &git::Repository<'_>,
    projection_repo: &git::Repository<'_>,
    links: BTreeMap<String, bool>,
    item: &mut RepositoryReport,
    mut projection: Option<&mut BTreeSet<(Uuid, String)>>,
) -> Result<()> {
    let mut projected_files =
        BTreeMap::<String, BTreeMap<String, crate::changesets::FileEntry>>::new();
    let mut tips = BTreeSet::new();
    for (name, oid) in &item.git_refs {
        if let Some(commit) = served.peel(oid, &mut item.signed_git_objects)? {
            tips.insert(commit);
        } else {
            ensure!(!name.starts_with("refs/heads/"), "non-commit branch {name}");
        }
    }
    for (oid, required) in links {
        let source = if required { served } else { projection_repo };
        if source.has_commit(&oid)? {
            tips.insert(oid);
        } else {
            ensure!(
                !required,
                "repository {} is missing live pinned Git commit {oid}",
                item.repository
            );
        }
    }
    let mut revisions = mapping(conn, item.repository).await?;
    tips.extend(revisions.keys().cloned());
    let payloads = native::Payloads::open(root, item.repository)?;
    let mut blobs = BTreeMap::new();
    for oid in projection_repo.ancestry(&tips)? {
        let commit = projection_repo.commit(&oid)?;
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
            let files = projection_repo.snapshot(&oid, &payloads, &mut blobs)?;
            let base = match parents.first() {
                Some(parent) => match projected_files.get(parent) {
                    Some(files) => files.clone(),
                    None => native::files(conn, item.repository, parent).await?,
                },
                None => BTreeMap::new(),
            };
            let (revision, manifest) = native::import_manifest(
                item.repository,
                &oid,
                &parents,
                &commit.message,
                base,
                &files,
            )?;
            if let Some(projection) = projection.as_deref_mut() {
                projected_files.insert(revision.clone(), files);
                projection.insert((item.repository, revision.clone()));
            } else {
                native::persist_import(conn, item.repository, &revision, manifest, &parents, files)
                    .await?;
                remember(conn, item.repository, &oid, &revision).await?;
            }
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
struct TransitionEvidence {
    action: Action,
    authority: Mode,
    postgres_lsn: Option<String>,
    replay_baseline: Option<i64>,
    repositories: Vec<RecoveryEvidence>,
}

impl TransitionEvidence {
    fn read(root: &Path, name: &str, action: Action, authority: Mode) -> Result<Option<Self>> {
        let bytes = match fs::read(root.join(name)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("cannot read {name}")),
        };
        let report: Self =
            serde_json::from_slice(&bytes).with_context(|| format!("invalid {name}"))?;
        ensure!(
            report.action == action && report.authority == authority,
            "invalid {name}"
        );
        let mut ids = BTreeSet::new();
        ensure!(
            report
                .repositories
                .iter()
                .all(|repo| ids.insert(repo.repository)),
            "{name} contains duplicate repositories"
        );
        Ok(Some(report))
    }
}

fn other_ref_tips<'a>(
    refs: &'a BTreeMap<String, String>,
    revisions: &BTreeMap<String, String>,
    signed: &BTreeMap<String, String>,
) -> BTreeSet<&'a str> {
    refs.values()
        .filter(|oid| !revisions.contains_key(*oid) && !signed.contains_key(*oid))
        .map(String::as_str)
        .collect()
}

#[derive(Default, Deserialize)]
pub(crate) struct RecoveryEvidence {
    repository: Uuid,
    pub(crate) metadata_only: bool,
    revisions: BTreeMap<String, String>,
    signed_git_objects: BTreeMap<String, String>,
    git_refs: BTreeMap<String, String>,
    scion_refs: BTreeMap<String, String>,
    journal_position: u64,
    #[serde(default)]
    replayed_operations: BTreeMap<Uuid, String>,
    #[serde(default)]
    replayed_revisions: BTreeMap<String, String>,
}

impl RecoveryEvidence {
    pub(crate) fn verify(
        &self,
        path: &Path,
        database_revisions: &BTreeMap<String, String>,
    ) -> Result<()> {
        let mut revisions = self.revisions.clone();
        for (oid, revision) in database_revisions {
            let previous = revisions.insert(oid.clone(), revision.clone());
            ensure!(
                previous.is_none_or(|previous| previous == *revision),
                "switch and database mappings disagree for Git commit {oid}"
            );
        }
        git::verify_recovery_store(
            path,
            &revisions,
            &self.signed_git_objects,
            other_ref_tips(&self.git_refs, &revisions, &self.signed_git_objects),
        )
    }
}

pub(crate) fn switch_evidence(root: &Path) -> Result<Option<BTreeMap<Uuid, RecoveryEvidence>>> {
    Ok(
        TransitionEvidence::read(root, SWITCH_REPORT, Action::Switch, Mode::ScionOnly)?.map(
            |report| {
                report
                    .repositories
                    .into_iter()
                    .map(|repo| (repo.repository, repo))
                    .collect()
            },
        ),
    )
}

fn git_branch_revisions(
    refs: &BTreeMap<String, String>,
    revisions: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    refs.iter()
        .filter(|(name, _)| name.starts_with("refs/heads/"))
        .map(|(name, oid)| {
            let revision = revisions.get(oid).with_context(|| {
                format!("branch {name} at Git commit {oid} has no Scion mapping")
            })?;
            Ok((name.clone(), revision.clone()))
        })
        .collect()
}

async fn scion_refs_at(
    conn: &mut PgConnection,
    id: Uuid,
    switch_baseline: Option<i64>,
) -> Result<BTreeMap<String, String>> {
    let mut refs: BTreeMap<_, _> =
        sqlx::query_as("SELECT name, revision FROM scion_refs WHERE repository_id = $1")
            .bind(id)
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .collect();
    if let Some(baseline) = switch_baseline {
        rewind_scion_refs(conn, id, baseline, None, &mut refs).await?;
    }
    Ok(refs)
}

async fn rewind_scion_refs(
    conn: &mut PgConnection,
    id: Uuid,
    baseline: i64,
    through: Option<i64>,
    refs: &mut BTreeMap<String, String>,
) -> Result<()> {
    // The first publication on each branch records the Git-side tip at
    // the switch, including branches that did not exist then.
    let previous: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT DISTINCT ON (ref_name) ref_name, previous_revision
         FROM scion_operations
         WHERE repository_id = $1 AND publication_sequence > $2 AND ref_name IS NOT NULL
            AND ($3::bigint IS NULL OR publication_sequence <= $3)
         ORDER BY ref_name, publication_sequence",
    )
    .bind(id)
    .bind(baseline)
    .bind(through)
    .fetch_all(conn)
    .await?;
    for (name, revision) in previous {
        if let Some(revision) = revision {
            refs.insert(name, revision);
        } else {
            refs.remove(&name);
        }
    }
    Ok(())
}

struct ReverseMappings<'a> {
    expected: &'a BTreeMap<String, String>,
    recorded: &'a BTreeMap<String, String>,
    side: &'a git::Repository<'a>,
}

impl ReverseMappings<'_> {
    fn resolve(&self, revision: &str) -> Result<&str> {
        let oid = self
            .expected
            .get(revision)
            .with_context(|| format!("no derived Git commit for Scion revision {revision}"))?;
        if !self.recorded.contains_key(oid) {
            // 0083 synced the side store and retention refs before journaling.
            let retained = self
                .side
                .retained_commit(revision)?
                .with_context(|| format!("no durable Git mapping for Scion revision {revision}"))?;
            ensure!(
                retained == *oid,
                "retained Git commit for Scion revision {revision} differs from deterministic replay (expected {oid}, found {retained})"
            );
        }
        Ok(oid)
    }
}

/// Prove the whole reverse suffix, including updates already covered by the
/// cursor. The switch checkpoint predates every reverse prepare.
async fn verify_reverse_journal(
    conn: &mut PgConnection,
    checkpoint: &RecoveryEvidence,
    applied: u64,
    records: &[Record],
    publications: &[PendingPublication],
    mappings: &ReverseMappings<'_>,
    served: &git::Repository<'_>,
) -> Result<BTreeMap<String, String>> {
    let head = records.last().map_or(0, |record| record.sequence);
    let start = records.partition_point(|record| record.sequence <= checkpoint.journal_position);
    let suffix = &records[start..];
    let refs = served.ref_oids()?;
    ensure!(
        checkpoint.journal_position <= applied
            && applied <= head
            && suffix
                .iter()
                .zip(checkpoint.journal_position + 1..)
                .all(|(record, sequence)| record.sequence == sequence),
        "reverse journal head {head} or database cursor {applied} disagrees with the switch checkpoint"
    );
    let mut planned = publications
        .iter()
        .filter_map(|publication| Some((publication.ref_name.as_deref()?, publication)))
        .peekable();
    let mut records = suffix.iter();
    let mut tips = checkpoint.git_refs.clone();
    let mut committed = BTreeMap::new();
    let mut operations = BTreeSet::new();
    while let Some(prepared) = records.next() {
        let &(name, next) = planned
            .peek()
            .context("reverse journal exceeds the durable Scion replay plan")?;
        let new = mappings.resolve(&next.revision)?;
        let old = next
            .previous_revision
            .as_deref()
            .map(|revision| mappings.resolve(revision))
            .transpose()?;
        let [update] = prepared.updates.as_slice() else {
            bail!("reverse journal preparation must update one branch");
        };
        ensure!(
            prepared.kind == Kind::Prepared
                && prepared.prepared_sequence.is_none()
                && prepared.origin.is_none()
                && prepared.operation.get_version() == Some(uuid::Version::Random)
                && operations.insert(prepared.operation)
                && prepared.actor == Some(next.actor_id)
                && prepared.principal == next.principal()?
                && update.reference == name
                && update.new == new
                && match old {
                    Some(old) => update.old == old,
                    None =>
                        update.old.len() == new.len() && update.old.bytes().all(|byte| byte == b'0'),
                }
                && tips.get(name).map(String::as_str) == old
                && served.has_commit(new)?,
            "reverse journal preparation does not match the next recorded Scion publication (expected Git commit {new} for {name})"
        );
        if let Some(old) = old {
            ensure!(
                served.is_ancestor(old, new)?,
                "reverse Git update for {name} does not descend from {old}"
            );
        }
        let took_effect = if let Some(marker) = records.next() {
            ensure!(
                marker.operation == prepared.operation
                    && (marker.prepared_sequence == Some(prepared.sequence)
                        || (marker.prepared_sequence.is_none() && marker.kind == Kind::Committed))
                    && matches!(marker.kind, Kind::Committed | Kind::Aborted)
                    && marker.actor.is_none()
                    && marker.principal.is_none()
                    && marker.origin.is_none()
                    && marker.updates.is_empty(),
                "invalid reverse journal outcome marker"
            );
            // Recovery may have appended a sequence-bound marker after
            // its initial read, then advanced the cursor only to the prepare.
            ensure!(
                applied != prepared.sequence || marker.prepared_sequence == Some(applied),
                "reverse journal cursor stops before the outcome marker"
            );
            marker.kind == Kind::Committed
        } else {
            let tip = refs.get(name).map(String::as_str);
            ensure!(
                prepared.sequence > applied && (tip == Some(new) || tip == old),
                "served ref {name} or journal cursor disagrees with the prepared reverse update"
            );
            tip == Some(new)
        };
        if took_effect {
            tips.insert(name.to_owned(), new.to_owned());
            committed.insert(
                prepared.sequence as i64,
                (prepared.operation, next.actor_id, update),
            );
            planned.next();
        }
    }

    // A receipt and its ref update are written together. The cursor may lag
    // that transaction, but it must never advance past a missing receipt.
    let receipts = sqlx::query_as::<
        _,
        (
            i64,
            Uuid,
            Uuid,
            Option<String>,
            Option<String>,
            Option<String>,
        ),
    >(
        "SELECT p.journal_sequence, p.operation_id, p.actor_id, u.ref_name, u.old_oid, u.new_oid
         FROM repository_pushes p LEFT JOIN ref_updates u USING (repository_id, journal_sequence)
         WHERE p.repository_id = $1 AND (p.journal_sequence > $2 OR p.operation_id = ANY($3))",
    )
    .bind(checkpoint.repository)
    .bind(checkpoint.journal_position as i64)
    .bind(operations.into_iter().collect::<Vec<_>>())
    .fetch_all(conn)
    .await?;
    let mut seen = BTreeSet::new();
    for (sequence, operation, actor, name, old, new) in receipts {
        ensure!(
            seen.insert(sequence)
                && committed.get(&sequence).is_some_and(|&(op, id, update)| {
                    op == operation
                        && id == actor
                        && name.as_ref() == Some(&update.reference)
                        && old.as_ref() == Some(&update.old)
                        && new.as_ref() == Some(&update.new)
                }),
            "reverse journal disagrees with PostgreSQL push receipts or ref updates"
        );
    }
    ensure!(
        committed
            .keys()
            .filter(|&&sequence| sequence <= applied as i64)
            .all(|sequence| seen.contains(sequence)),
        "reverse journal cursor is ahead of PostgreSQL push receipts"
    );
    for (name, oid) in &tips {
        ensure!(
            refs.get(name) == Some(oid),
            "served ref {name} differs from the proven reverse Git tip {oid}"
        );
    }
    ensure!(
        refs.len() == tips.len(),
        "served Git contains refs outside the switch checkpoint and reverse journal"
    );
    Ok(tips)
}

#[derive(sqlx::FromRow)]
struct RecordedRefUpdate {
    ref_name: String,
    new_oid: String,
    journal_sequence: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LegacyRefState {
    Current,
    PendingSwitch,
    PendingReverse,
}

/// Reports written by 0083 predate the explicit baseline. Every operation
/// named by a reversal was published after its switch, so the position just
/// before its first replay is an equivalent rewind point for that handoff.
async fn first_replayed_publication(
    conn: &mut PgConnection,
    reverse: &TransitionEvidence,
) -> Result<Option<i64>> {
    let mut first = None;
    for repo in &reverse.repositories {
        if repo.replayed_operations.is_empty() {
            continue;
        }
        if organization_erased(conn, repo.repository).await? {
            continue;
        }
        let ids: Vec<_> = repo.replayed_operations.keys().copied().collect();
        let publications: Vec<(Uuid, String, i64)> = sqlx::query_as(
            "SELECT operation_id, revision, publication_sequence FROM scion_operations
             WHERE repository_id = $1 AND operation_id = ANY($2)",
        )
        .bind(repo.repository)
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?;
        ensure!(
            publications.len() == ids.len()
                && publications.iter().all(|(id, revision, _)| {
                    repo.replayed_operations.get(id) == Some(revision)
                }),
            "reverse report contains unknown Scion publications for repository {}; see 0083 recovery in docs/operations/scion-cutover.md",
            repo.repository
        );
        for (_, _, sequence) in publications {
            first = Some(first.map_or(sequence, |current: i64| current.min(sequence)));
        }
    }
    Ok(first)
}

/// A 0083 report and mode marker could reach disk before the reverse
/// transactions (mappings, receipts and journal cursor) reached durable WAL.
async fn reverse_report_ahead(
    conn: &mut PgConnection,
    report: &TransitionEvidence,
) -> Result<bool> {
    for repo in &report.repositories {
        let revisions: Vec<_> = repo.replayed_operations.values().cloned().collect();
        let ahead: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM repositories WHERE id = $1 AND journal_applied < $2)
                OR EXISTS (SELECT 1 FROM unnest($3::text[]) AS replay(revision)
                           WHERE NOT EXISTS (SELECT 1 FROM cutover_revisions
                                             WHERE repository_id = $1 AND scion_revision = replay.revision))",
        )
        .bind(repo.repository)
        .bind(repo.journal_position as i64)
        .bind(revisions)
        .fetch_one(&mut *conn)
        .await?;
        if ahead {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn verify_replayed_report(
    conn: &mut PgConnection,
    report: &RecoveryEvidence,
    publications: &[PendingPublication],
    head: u64,
    refs: &BTreeMap<String, String>,
    mappings: &ReverseMappings<'_>,
) -> Result<()> {
    let id = report.repository;
    let publications: BTreeMap<_, _> = publications
        .iter()
        .map(|publication| (publication.operation_id, publication.revision.clone()))
        .collect();
    ensure!(
        !report.metadata_only
            && report.journal_position == head
            && report.git_refs == *refs
            && report.scion_refs == scion_refs_at(conn, id, None).await?
            && publications == report.replayed_operations,
        "reverse report disagrees with the Scion publications or served Git state for repository {id}"
    );
    let published: BTreeSet<_> = publications.values().map(String::as_str).collect();
    let reported: BTreeSet<_> = report.revisions.values().map(String::as_str).collect();
    ensure!(
        published.is_subset(&reported)
            && git_branch_revisions(refs, &report.revisions)? == report.scion_refs,
        "reverse report does not contain the Git mappings for the Scion publications and branch tips in repository {id}"
    );
    let expected: BTreeMap<_, _> = published
        .iter()
        .map(|&revision| Ok((revision.to_owned(), mappings.resolve(revision)?.to_owned())))
        .collect::<Result<_>>()?;
    ensure!(
        report.replayed_revisions == expected,
        "reverse report replayed revisions differ from deterministic Git commits for repository {id}"
    );
    for (oid, revision) in &report.revisions {
        ensure!(
            (mappings.recorded.get(oid) == Some(revision) || published.contains(revision.as_str()))
                && *oid == mappings.resolve(revision)?,
            "reverse report disagrees with the Git mapping for Scion revision {revision}"
        );
    }
    Ok(())
}

async fn organization_erased(conn: &mut PgConnection, repository: Uuid) -> Result<bool> {
    // The legacy source schema may predate organization erasure.
    Ok(sqlx::query_scalar(
        "SELECT (to_jsonb(o)->>'erasure_completed_at') IS NOT NULL
         FROM repositories r JOIN organizations o ON o.id = r.organization_id
         WHERE r.id = $1",
    )
    .bind(repository)
    .fetch_optional(conn)
    .await?
    .unwrap_or(false))
}

/// Verify the persisted ref state before any legacy identity is published.
/// A projection records every branch, a transition also records unjournaled
/// tags, and push receipts record the current tips of subsequently changed refs.
pub(crate) async fn verify_legacy_ref_state(
    conn: &mut PgConnection,
    config: &Config,
    has_journal: bool,
    has_projection: bool,
) -> Result<LegacyRefState> {
    let root = &config.storage_root;
    let switch = TransitionEvidence::read(root, SWITCH_REPORT, Action::Switch, Mode::ScionOnly)?;
    let reverse = TransitionEvidence::read(root, REVERSE_REPORT, Action::Reverse, Mode::Hybrid)?;
    let baseline: Option<i64> = if has_projection {
        sqlx::query_scalar("SELECT replay_baseline FROM cutover_site")
            .fetch_optional(&mut *conn)
            .await?
    } else {
        None
    };
    ensure!(
        baseline.is_some() || (switch.is_none() && reverse.is_none()),
        "cutover reports have no database switch baseline"
    );

    // Both reports can survive a subsequent handoff. Only the latest is a
    // checkpoint for the current Git refs. With no WAL advance between the
    // reports, the published mode resolves the ordering.
    let reversed = match (&switch, &reverse) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(switch), Some(reverse)) => {
            let ordering: i32 = sqlx::query_scalar(
                "SELECT CASE WHEN $1::pg_lsn > $2::pg_lsn THEN 1
                             WHEN $1::pg_lsn < $2::pg_lsn THEN -1 ELSE 0 END",
            )
            .bind(
                reverse
                    .postgres_lsn
                    .as_deref()
                    .context("reverse report has no WAL position")?,
            )
            .bind(
                switch
                    .postgres_lsn
                    .as_deref()
                    .context("switch report has no WAL position")?,
            )
            .fetch_one(&mut *conn)
            .await?;
            ordering > 0 || (ordering == 0 && config.installation_mode == Mode::Hybrid)
        }
    };
    if let Some(baseline) = baseline.filter(|_| !reversed)
        && let Some(recorded) = switch.as_ref().and_then(|report| report.replay_baseline)
    {
        ensure!(
            recorded == baseline,
            "switch report has a different replay baseline"
        );
    }
    let mut state = LegacyRefState::Current;
    let mut historical_baseline = baseline;
    if let (true, Some(reverse), Some(baseline)) = (reversed, &reverse, baseline) {
        let first_replayed = first_replayed_publication(conn, reverse).await?;
        let switch_report_baseline = switch.as_ref().and_then(|report| report.replay_baseline);
        if let (Some(switch), Some(reverse)) = (switch_report_baseline, reverse.replay_baseline) {
            ensure!(
                switch == reverse,
                "switch and reverse reports name different handoffs"
            );
        }
        if let Some(recorded) = reverse
            .replay_baseline
            .or(switch_report_baseline)
            .or_else(|| {
                first_replayed
                    .filter(|first| *first <= baseline)
                    .map(|first| first - 1)
            })
        {
            ensure!(
                recorded <= baseline && first_replayed.is_none_or(|first| first > recorded),
                "reverse report has an inconsistent replay baseline"
            );
            if recorded < baseline {
                ensure!(
                    config.installation_mode == Mode::Hybrid && fenced(config)?,
                    "the newer switch baseline requires the fenced Hybrid source"
                );
                historical_baseline = Some(recorded);
                state = LegacyRefState::PendingSwitch;
            }
        }
    }
    let replaying_report =
        if let (true, Some(report), LegacyRefState::Current) = (reversed, &reverse, state) {
            reverse_report_ahead(conn, report).await?
        } else {
            false
        };
    if replaying_report {
        ensure!(
            config.installation_mode == Mode::ScionOnly && fenced(config)?,
            "run migrate with the fenced scion_only configuration to recover the 0083 reverse"
        );
        ensure!(
            switch.is_some(),
            "the reverse report requires its original switch report"
        );
        state = LegacyRefState::PendingReverse;
    }
    let switch_baseline = baseline.filter(|_| !reversed || replaying_report);
    let has_switch_checkpoint = switch_baseline.is_some() && switch.is_some();
    let report_inventory = |report: Option<TransitionEvidence>| -> BTreeMap<_, _> {
        report
            .into_iter()
            .flat_map(|report| report.repositories)
            .map(|repo| (repo.repository, repo))
            .collect()
    };
    let (mut reports, historical_switch, mut completed_reverse) = if replaying_report {
        (
            report_inventory(switch),
            BTreeMap::new(),
            report_inventory(reverse),
        )
    } else if reversed {
        (
            report_inventory(reverse),
            report_inventory(switch),
            BTreeMap::new(),
        )
    } else {
        (report_inventory(switch), BTreeMap::new(), BTreeMap::new())
    };
    let pending_switch = state == LegacyRefState::PendingSwitch;

    if config.installation_mode == Mode::ScionOnly && baseline.is_none() {
        // A native preview stores its refs only in PostgreSQL.
        return Ok(state);
    }

    let storage = Storage::open_root(root, Default::default())?;
    let has_trash = root.join("trash").try_exists()?;
    for (id, status) in repository_rows(conn).await? {
        let evidence = reports.remove(&id);
        let completed = completed_reverse.remove(&id);
        // Older schemas have no journal-head table or erased flag.
        // Completed erasure is durable proof that an old report may name
        // storage that was intentionally removed.
        if organization_erased(conn, id).await? {
            continue;
        }
        ensure!(
            !replaying_report || completed.is_some(),
            "reverse report is missing repository {id}"
        );
        let path = if storage.repository_path(id).try_exists()? {
            Some(storage.read_path(id)?)
        } else if has_trash {
            storage.find_trash(id)?.map(|entry| entry.path)
        } else {
            None
        };
        let (applied, last_push): (i64, i64) = if has_journal {
            sqlx::query_as(
                "SELECT journal_applied, COALESCE(
                    (SELECT max(journal_sequence) FROM repository_pushes WHERE repository_id = $1), 0)
                 FROM repositories WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&mut *conn)
            .await?
        } else {
            (0, 0)
        };
        let Some(path) = path else {
            ensure!(
                completed.as_ref().is_none_or(|report| {
                    report.metadata_only
                        && report.git_refs.is_empty()
                        && report.replayed_operations.is_empty()
                }),
                "reverse report requires the retained Git repository {id}"
            );
            ensure!(
                status == "deleted" || (status != "active" && applied == 0 && last_push == 0),
                "repository {id} is missing its recorded Git storage"
            );
            continue;
        };
        ensure!(
            !has_switch_checkpoint || evidence.as_ref().is_some_and(|item| !item.metadata_only),
            "switch report is missing the ref inventory for Git repository {id}"
        );
        let mut legacy_journal = journal::Journal::inspect(&path, false)?;
        legacy_journal.use_verified_archive(legacy_journal.all_archived_frames()?);
        let records: Vec<_> = legacy_journal.records_after(0).cloned().collect();
        let head = records.last().map_or(0, |record| record.sequence);
        let pending_reverse = head > applied as u64
            && config.installation_mode == Mode::ScionOnly
            && switch_baseline.is_some()
            && evidence
                .as_ref()
                .is_some_and(|item| item.journal_position <= applied as u64)
            && fenced(config)?;
        ensure!(
            (head == applied as u64 || pending_reverse) && last_push <= head as i64,
            "repository {id} has journal head {head}, but the database records head {applied} and latest push {last_push}"
        );
        let revisions = if has_projection {
            mapping(conn, id).await?
        } else {
            BTreeMap::new()
        };
        let projected = if has_projection {
            scion_refs_at(conn, id, switch_baseline).await?
        } else {
            BTreeMap::new()
        };

        let repo = git::Repository::new(&path);
        let refs: BTreeMap<_, _> = repo
            .refs()?
            .into_iter()
            .map(|(name, oid)| (name, oid.to_string()))
            .collect();
        let transition = switch_baseline.is_some()
            || pending_switch
            || evidence.as_ref().is_some_and(|item| !item.metadata_only);
        let updates: Vec<RecordedRefUpdate> = if has_journal {
            sqlx::query_as(
                "SELECT DISTINCT ON (ref_name) ref_name, new_oid, journal_sequence
                 FROM ref_updates WHERE repository_id = $1
                    AND journal_sequence <= $2
                 ORDER BY ref_name, journal_sequence DESC",
            )
            .bind(id)
            .bind(applied)
            .fetch_all(&mut *conn)
            .await?
        } else {
            Vec::new()
        };

        let mut expected = BTreeMap::new();
        let mut reverse_tips = None;
        if let Some(evidence) = &evidence {
            ensure!(
                evidence
                    .revisions
                    .iter()
                    .all(|(oid, revision)| revisions.get(oid) == Some(revision)),
                "cutover report contains Git mappings missing from the database for repository {id}"
            );
            ensure!(
                evidence.journal_position <= head
                    && (!evidence.metadata_only || evidence.git_refs.is_empty()),
                "cutover report has an inconsistent journal position or ref inventory for repository {id}"
            );
            ensure!(
                git_branch_revisions(&evidence.git_refs, &revisions)? == evidence.scion_refs,
                "cutover report Git and Scion branches disagree for repository {id}"
            );
            if let Some(baseline) = switch_baseline {
                ensure!(
                    evidence.scion_refs == projected,
                    "switch report disagrees with the database projected refs for repository {id}"
                );
                let publications = pending_publications(conn, id, baseline).await?;
                verify_switch_mappings(evidence, &revisions, &publications)?;
                if evidence.journal_position < head
                    || completed.is_some()
                    || revisions.len() > evidence.revisions.len()
                {
                    ensure!(
                        config.installation_mode == Mode::ScionOnly,
                        "switch report disagrees with the database journal head for repository {id}"
                    );
                    let proof = async {
                        let side = githearth_git::layout::existing_cutover_path(&path)?
                            .with_context(|| {
                                format!("missing cutover store for repository {id}")
                            })?;
                        let side = git::Repository::new(&side);
                        let scratch = tempfile::tempdir()?;
                        let derived = git::Repository::new(scratch.path());
                        derived.init(githearth_git::layout::detect_object_format(&path)?)?;
                        let expected = derive_reverse_revisions(
                            conn,
                            root,
                            id,
                            &derived,
                            &revisions,
                            &publications,
                        )
                        .await?;
                        let mappings = ReverseMappings {
                            expected: &expected,
                            recorded: &revisions,
                            side: &side,
                        };
                        let tips = verify_reverse_journal(
                            conn,
                            evidence,
                            applied as u64,
                            &records,
                            &publications,
                            &mappings,
                            &repo,
                        )
                        .await?;
                        if let Some(completed) = &completed {
                            verify_replayed_report(
                                conn,
                                completed,
                                &publications,
                                head,
                                &refs,
                                &mappings,
                            )
                            .await?;
                        }
                        Ok::<_, anyhow::Error>(tips)
                    }
                    .await
                    .with_context(|| format!("repository {id}: {REVERSE_RECOVERY}"))?;
                    reverse_tips = Some(proof);
                    if pending_reverse {
                        state = LegacyRefState::PendingReverse;
                    }
                }
            } else if config.installation_mode == Mode::ScionOnly {
                ensure!(
                    evidence.scion_refs == projected && evidence.journal_position == head,
                    "reverse report disagrees with the database projected refs or journal head for repository {id}"
                );
            }
            expected.clone_from(&evidence.git_refs);
            if switch_baseline.is_none() {
                expected.retain(|name, _| !name.starts_with("refs/heads/"));
            }
        }
        if switch_baseline.is_none() || evidence.is_none() {
            let by_revision: BTreeMap<_, _> = revisions
                .iter()
                .map(|(oid, revision)| (revision, oid))
                .collect();
            for (name, revision) in projected {
                let oid = by_revision.get(&revision).with_context(|| {
                    format!("projected ref {name} at Scion revision {revision} has no Git mapping")
                })?;
                expected.insert(name, (*oid).clone());
            }
        }

        let historical = historical_switch.get(&id);
        if let (Some(switched), Some(reversed), Some(historical_baseline)) =
            (historical, &evidence, historical_baseline)
        {
            let mut at_switch = reversed.scion_refs.clone();
            rewind_scion_refs(
                conn,
                id,
                historical_baseline,
                baseline.filter(|b| *b > historical_baseline),
                &mut at_switch,
            )
            .await?;
            ensure!(
                switched.journal_position <= reversed.journal_position
                    && at_switch == switched.scion_refs
                    && git_branch_revisions(&switched.git_refs, &revisions)? == at_switch,
                "historical switch report does not match the database reverse replay for repository {id}"
            );
        }

        let has_projection_state = !revisions.is_empty() || transition;
        if has_projection_state {
            let side = githearth_git::layout::existing_cutover_path(&path)?
                .with_context(|| format!("missing cutover store for repository {id}"))?;
            let no_evidence = RecoveryEvidence::default();
            let recovery = historical.or(evidence.as_ref()).unwrap_or(&no_evidence);
            recovery.verify(&side, &revisions)?;
        }

        if let Some(tips) = reverse_tips {
            expected = tips;
        } else {
            for update in updates {
                let name = update.ref_name;
                let tip =
                    (!update.new_oid.bytes().all(|byte| byte == b'0')).then_some(update.new_oid);
                ensure!(
                    refs.get(&name) == tip.as_ref(),
                    "served ref {name} in repository {id} differs from the database at journal sequence {}",
                    update.journal_sequence
                );
                if switch_baseline.is_none() && !(pending_switch && name.starts_with("refs/heads/"))
                {
                    if let Some(tip) = tip {
                        expected.insert(name, tip);
                    } else {
                        expected.remove(&name);
                    }
                }
            }
        }

        for (name, oid) in &expected {
            ensure!(
                refs.get(name) == Some(oid),
                "served ref {name} in repository {id} differs from recorded Git tip {oid}"
            );
        }
        for name in refs.keys() {
            if evidence.is_some() || (has_projection_state && name.starts_with("refs/heads/")) {
                ensure!(
                    expected.contains_key(name),
                    "unexpected served ref {name} in repository {id}"
                );
            }
        }
        if switch_baseline.is_some() || pending_switch {
            repo.verify()?;
            for anchor in anchors(conn, id)
                .await?
                .into_iter()
                .filter(|anchor| anchor.required)
            {
                ensure!(
                    repo.has_commit(&anchor.git_oid)?,
                    "repository {id} is missing live pinned Git commit {}",
                    anchor.git_oid
                );
            }
        }
    }
    ensure!(
        reports.is_empty() && completed_reverse.is_empty(),
        "cutover report contains unknown repositories"
    );
    Ok(state)
}

#[derive(sqlx::FromRow)]
struct PendingPublication {
    operation_id: Uuid,
    revision: String,
    ref_name: Option<String>,
    previous_revision: Option<String>,
    actor_kind: String,
    actor_id: Uuid,
    run_account_id: Option<Uuid>,
}

impl PendingPublication {
    fn principal(&self) -> Result<Option<Principal>> {
        publication_principal(&self.actor_kind, self.run_account_id)
    }
}

fn publication_principal(kind: &str, run_account_id: Option<Uuid>) -> Result<Option<Principal>> {
    match kind {
        "account" => Ok(None),
        "service_account" => Ok(Some(Principal::ServiceAccount)),
        "run" => Ok(Some(Principal::Run {
            account: run_account_id.context("Scion publication has no run account")?,
        })),
        kind => bail!("unknown Scion publication principal {kind}"),
    }
}

struct RepositoryReplay {
    path: PathBuf,
    trash_after_replay: bool,
    publications: Vec<PendingPublication>,
    new_revisions: BTreeMap<String, String>,
}

async fn reverse(
    config: &Config,
    pool: &PgPool,
    report: &mut Report,
    legacy_switch: bool,
) -> Result<()> {
    let storage = Storage::open_existing(&config.storage_root)?;
    let mut conn = pool.acquire().await?;
    let baseline: i64 = sqlx::query_scalar("SELECT replay_baseline FROM cutover_site")
        .fetch_optional(&mut *conn)
        .await?
        .context("this Scion installation has no retained Hybrid source")?;
    report.replay_baseline = Some(baseline);
    let before = metadata(&mut conn).await?;
    let mut evidence = match switch_evidence(&config.storage_root)? {
        Some(evidence) => evidence,
        // Migration verified that the source never admitted Scion writes.
        None if legacy_switch => BTreeMap::new(),
        None => bail!("the switch report is required for reversal"),
    };
    report.postgres_lsn = Some(wal_position(&mut conn).await?);
    let inventory = operations::inventory(&mut conn).await?;
    report.scion_revisions_sha256 = Some(inventory.revisions_sha256.clone());
    operations::verify_objects(&config.storage_root, &inventory)?;
    let rows = repository_rows(&mut conn).await?;
    drop(conn);

    let mut verified = Vec::new();
    for (repository, status) in rows {
        let head =
            crate::journal_auth::read_head(&mut *pool.acquire().await?, repository, false).await?;
        if head.erased {
            ensure!(
                status == "deleted"
                    && crate::backup::repository_git_path(&storage, repository, &status)?.is_none()
                    && storage.retained_journal(repository)?.is_none(),
                "repository {repository} has invalid storage or status after journal erasure"
            );
            evidence.remove(&repository);
            verified.push((
                RepositoryReport {
                    repository,
                    metadata_only: true,
                    trash_expired: true,
                    ..Default::default()
                },
                None,
            ));
            continue;
        }
        let failed = failed_without_storage(&storage, repository, &status)?;
        let mut item = RepositoryReport {
            repository,
            ..Default::default()
        };
        let mut conn = pool.acquire().await?;
        let anchors = anchors(&mut conn, repository).await?;
        let checkpoint = evidence.remove(&repository);
        if let Some(checkpoint) = &checkpoint {
            item.signed_git_objects
                .clone_from(&checkpoint.signed_git_objects);
        }
        let publications = pending_publications(&mut conn, repository, baseline).await?;
        let active = status == "active";
        let live_path = storage.repository_path(repository);
        let path = if failed {
            None
        } else if active || live_path.exists() {
            Some(storage.read_path(repository)?)
        } else {
            storage.find_trash(repository)?.map(|entry| entry.path)
        };
        let mut anchor_revisions = BTreeMap::new();
        let replay = if let Some(path) = path {
            item.scion_refs = scion_refs_at(&mut conn, repository, None).await?;
            // The exclusive cutover lease rules out any surviving Git writer.
            storage.remove_stale_locks_at(&path)?;
            storage.prune_empty_ref_dirs_at(&path)?;
            git::Repository::new(&path).verify()?;
            let side_path = githearth_git::layout::existing_cutover_path(&path)?
                .with_context(|| format!("missing cutover store for repository {repository}"))?;
            clean_side_locks(&storage, &side_path)?;
            let repo = git::Repository::new(&side_path);
            for (oid, expected) in &item.signed_git_objects {
                ensure!(
                    repo.object_digest(oid)? == *expected,
                    "retained signed Git object {oid} differs in repository {repository}"
                );
            }
            let revisions = mapping(&mut conn, repository).await?;
            let anchor_oids: BTreeSet<_> = anchors.iter().map(|anchor| &anchor.git_oid).collect();
            for oid in anchor_oids {
                if let Some(revision) = revisions.get(oid)
                    && repo.has_commit(oid)?
                {
                    anchor_revisions.insert(oid.clone(), revision.clone());
                }
            }
            if let Some(checkpoint) = &checkpoint {
                verify_switch_mappings(checkpoint, &revisions, &publications)?;
            } else {
                ensure!(
                    publications.is_empty(),
                    "the switch checkpoint is required for reverse replay"
                );
            }
            let expected = derive_reverse_revisions(
                &mut conn,
                &config.storage_root,
                repository,
                &repo,
                &revisions,
                &publications,
            )
            .await?;
            if let Some(checkpoint) = &checkpoint {
                let served = git::Repository::new(&path);
                let records =
                    crate::journal_auth::inspect_recovery_records(&path, repository, &head)?;
                let applied = sqlx::query_scalar::<_, i64>(
                    "SELECT journal_applied FROM repositories WHERE id = $1",
                )
                .bind(repository)
                .fetch_one(&mut *conn)
                .await?;
                verify_reverse_journal(
                    &mut conn,
                    checkpoint,
                    applied as u64,
                    &records,
                    &publications,
                    &ReverseMappings {
                        expected: &expected,
                        recorded: &revisions,
                        side: &repo,
                    },
                    &served,
                )
                .await?;
            }
            let new_revisions =
                finish_revisions(&repo, expected, &revisions, &publications, &mut item)?;
            Some(RepositoryReplay {
                path,
                trash_after_replay: !active && live_path.exists(),
                publications,
                new_revisions,
            })
        } else {
            ensure!(
                publications.is_empty() && item.signed_git_objects.is_empty(),
                "retained Git repository {repository} is missing"
            );
            ensure!(
                !failed || !anchors.iter().any(|anchor| anchor.required),
                "failed repository {repository} has live Git pins"
            );
            item.metadata_only = true;
            item.trash_expired = !failed;
            None
        };
        (item.anchors, item.historical_links_without_revision) =
            report_anchors(anchors, &anchor_revisions);
        verified.push((item, replay));
    }

    for (mut item, replay) in verified {
        if let Some(replay) = replay {
            if !replay.new_revisions.is_empty() {
                let mut tx = pool.begin().await?;
                for (revision, oid) in replay.new_revisions {
                    remember(&mut tx, item.repository, &oid, &revision).await?;
                }
                tx.commit().await?;
            }
            replay_branches(config, pool, &replay.path, &replay.publications, &mut item).await?;
            if replay.trash_after_replay {
                // Reflect Scion's tombstone in Hybrid's restore location.
                storage.trash(item.repository)?;
            }
        }
        report.repositories.push(item);
    }

    let mut conn = pool.acquire().await?;
    ensure!(
        metadata(&mut conn).await? == before,
        "forge relationships changed during reversal"
    );
    report.metadata_matches = Some(anchors_match(report));
    report.metadata = Some(before);
    Ok(())
}

type ReplayPlan = BTreeMap<String, (native::ReplayManifest, Identity)>;

async fn pending_publications(
    conn: &mut PgConnection,
    repository: Uuid,
    baseline: i64,
) -> Result<Vec<PendingPublication>> {
    Ok(sqlx::query_as::<_, PendingPublication>(
        "SELECT operation_id, revision, ref_name, previous_revision, actor_kind, actor_id, run_account_id
         FROM scion_operations WHERE repository_id = $1 AND publication_sequence > $2
         ORDER BY publication_sequence",
    )
    .bind(repository)
    .bind(baseline)
    .fetch_all(conn)
    .await?)
}

fn verify_switch_mappings(
    checkpoint: &RecoveryEvidence,
    recorded: &BTreeMap<String, String>,
    publications: &[PendingPublication],
) -> Result<()> {
    let published: BTreeSet<_> = publications
        .iter()
        .map(|publication| &publication.revision)
        .collect();
    ensure!(
        checkpoint
            .revisions
            .iter()
            .all(|(oid, revision)| recorded.get(oid) == Some(revision)),
        "cutover report contains Git mappings missing from the database for repository {}",
        checkpoint.repository
    );
    ensure!(
        recorded.iter().all(|(oid, revision)| {
            checkpoint.revisions.contains_key(oid) || published.contains(revision)
        }),
        "switch report is missing database Git mappings for repository {}",
        checkpoint.repository
    );
    Ok(())
}

async fn replay_plan(conn: &mut PgConnection, repository: Uuid) -> Result<ReplayPlan> {
    let rows = sqlx::query_as::<_, (String, Vec<u8>, Option<String>, Option<String>, i64)>(
        "SELECT revision, manifest, publication_name, publication_email,
                floor(extract(epoch FROM created_at))::bigint
         FROM scion_changesets WHERE repository_id = $1",
    )
    .bind(repository)
    .fetch_all(&mut *conn)
    .await?;
    rows.into_iter()
        .map(|(id, bytes, name, email, time)| {
            let manifest = native::decode(repository, &id, &bytes)?;
            let (name, email) = name
                .zip(email)
                .unwrap_or_else(|| manifest.legacy_identity());
            Ok((
                id,
                (
                    manifest,
                    Identity {
                        name,
                        email,
                        time,
                        offset: "+0000".into(),
                    },
                ),
            ))
        })
        .collect()
}

async fn derive_reverse_revisions(
    conn: &mut PgConnection,
    root: &Path,
    repository: Uuid,
    repo: &git::Repository<'_>,
    recorded: &BTreeMap<String, String>,
    publications: &[PendingPublication],
) -> Result<BTreeMap<String, String>> {
    let published: BTreeSet<_> = publications
        .iter()
        .map(|publication| &publication.revision)
        .collect();
    // The switch durably recorded the original Git commits. Re-derive every
    // later publication, including any previously recorded after a failed reverse.
    let mut existing: BTreeMap<_, _> = recorded
        .iter()
        .filter(|(_, revision)| !published.contains(revision))
        .map(|(oid, revision)| (revision.clone(), oid.clone()))
        .collect();
    let mut plan = replay_plan(conn, repository).await?;
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut waiting = BTreeMap::new();
    let mut ready = Vec::new();
    for (revision, (manifest, _)) in &plan {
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
    let payloads = (!ready.is_empty())
        .then(|| native::replay_payloads(root, repository))
        .transpose()?;
    while let Some(revision) = ready.pop() {
        let (manifest, identity) = plan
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
            (&manifest.message, &identity),
            snapshot,
            |digest| {
                payloads.as_ref().context("missing Scion payload reader")?(digest).map(Cow::Owned)
            },
            &mut blobs,
        )?;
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
    for (oid, revision) in recorded {
        ensure!(
            existing.get(revision) == Some(oid),
            "recorded Git commit {oid} for Scion revision {revision} differs from deterministic replay"
        );
    }
    Ok(existing)
}

fn finish_revisions(
    repo: &git::Repository<'_>,
    existing: BTreeMap<String, String>,
    recorded: &BTreeMap<String, String>,
    publications: &[PendingPublication],
    item: &mut RepositoryReport,
) -> Result<BTreeMap<String, String>> {
    let repository = item.repository;
    for publication in publications {
        let revision = &publication.revision;
        let oid = existing
            .get(revision)
            .context("Scion receipt has no replayed commit")?;
        ensure!(
            repo.has_commit(oid)?,
            "replayed Git commit {oid} is missing"
        );
        item.replayed_operations
            .insert(publication.operation_id, revision.clone());
        item.replayed_revisions
            .insert(revision.clone(), oid.clone());
    }
    repo.retain(
        existing
            .iter()
            .map(|(revision, oid)| (revision.as_str(), oid.as_str())),
        [],
        [],
    )?;
    repo.verify()
        .with_context(|| format!("validate replayed Git objects for repository {repository}"))?;
    repo.sync()?;
    let new_revisions = existing
        .iter()
        .filter(|(_, oid)| !recorded.contains_key(*oid))
        .map(|(revision, oid)| (revision.clone(), oid.clone()))
        .collect();
    item.revisions = existing
        .into_iter()
        .map(|(scion, git)| (git, scion))
        .collect();
    Ok(new_revisions)
}

async fn replay_branches(
    config: &Config,
    pool: &PgPool,
    path: &Path,
    publications: &[PendingPublication],
    item: &mut RepositoryReport,
) -> Result<()> {
    let checkpoints = crate::journal_auth::checkpoint_pool(pool);
    let repository = item.repository;
    let repo = git::Repository::new(path);
    // Sync packs from a previous attempt before reusing them or replaying metadata.
    repo.sync_existing_packs()?;
    // Finish any prepared update left by an interrupted reversal. Either its
    // CAS took effect or it did not; ordinary Git journal replay decides.
    crate::pushes::replay_metadata_at(pool, &checkpoints, path.to_owned(), config, repository)
        .await?;
    crate::testseam::hold("CUTOVER_REVERSE_RECOVERED").await;
    let side_path = githearth_git::layout::cutover_path(path);
    let side = git::Repository::new(&side_path);
    let mut tips: BTreeMap<_, _> = repo
        .refs()?
        .into_iter()
        .map(|(name, oid)| (name, oid.to_string()))
        .collect();
    let by_scion: BTreeMap<_, _> = item
        .revisions
        .iter()
        .map(|(git, scion)| (scion.as_str(), git))
        .collect();
    let branch_updates = publications
        .iter()
        .enumerate()
        .filter_map(|(index, publication)| {
            publication
                .ref_name
                .as_deref()
                .map(|name| (index, name, publication))
        });
    let mut replayed_through = BTreeMap::new();
    // Journal recovery applied all completed updates. The retained Git tip
    // identifies the already-published prefix on each branch after a retry.
    for (index, name, publication) in branch_updates.clone() {
        if let Some(tip) = tips.get(name)
            && item.revisions.get(tip) == Some(&publication.revision)
        {
            replayed_through.insert(name, index);
        }
    }
    for (index, name, publication) in branch_updates {
        if replayed_through
            .get(name)
            .is_some_and(|through| index <= *through)
        {
            continue;
        }
        let new = by_scion
            .get(publication.revision.as_str())
            .context("Scion branch update has no replayed commit")?;
        let current = tips.get(name);
        let old = match &publication.previous_revision {
            Some(revision) => {
                let old = by_scion
                    .get(revision.as_str())
                    .context("previous Scion tip has no replayed commit")?;
                ensure!(
                    current == Some(*old),
                    "Git ref {name} does not match the previous Scion tip"
                );
                old.to_string()
            }
            None => {
                ensure!(current.is_none(), "Git ref {name} already exists");
                "0".repeat(new.len())
            }
        };
        let principal = publication.principal()?;
        // Only a named publication's reachable closure belongs in served Git.
        repo.copy_from(&side, [new.as_str()], current.map(String::as_str))?;
        let operation = Uuid::new_v4();
        let prepared = crate::journal_auth::append_checkpointed_record(
            &checkpoints,
            path.to_owned(),
            repository,
            Record {
                sequence: 0,
                operation,
                kind: Kind::Prepared,
                prepared_sequence: None,
                actor: Some(publication.actor_id),
                principal,
                origin: None,
                updates: vec![Update {
                    old: old.clone(),
                    new: (*new).clone(),
                    reference: name.to_owned(),
                }],
            },
        )
        .await?;
        crate::testseam::hold("CUTOVER_REVERSE_PREPARED").await;
        repo.update(name, &old, new)?;
        crate::testseam::hold("CUTOVER_REVERSE_REF").await;
        crate::journal_auth::append_checkpointed_record(
            &checkpoints,
            path.to_owned(),
            repository,
            Record {
                sequence: 0,
                operation,
                kind: Kind::Committed,
                prepared_sequence: Some(prepared),
                actor: None,
                principal: None,
                origin: None,
                updates: Vec::new(),
            },
        )
        .await?;
        crate::testseam::hold("CUTOVER_REVERSE_COMMITTED").await;
        tips.insert(name.to_owned(), (*new).clone());
    }
    crate::pushes::replay_metadata_at(pool, &checkpoints, path.to_owned(), config, repository)
        .await?;
    let after = repo.refs()?;
    for (name, revision) in &item.scion_refs {
        ensure!(
            after.get(name).map(ToString::to_string).as_ref()
                == by_scion.get(revision.as_str()).copied(),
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
