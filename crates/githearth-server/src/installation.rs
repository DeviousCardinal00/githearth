//! Binds a database and storage tree before either can be used by a server.
use crate::{
    MIGRATOR,
    changesets::operations as scion,
    config::{Config, InstallationMode},
    cutover::LegacyRefState,
};
use anyhow::{Context, Result, bail, ensure};
use sqlx::{Connection, PgConnection, PgPool};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};
use uuid::Uuid;

const MARKER: &str = ".githearth-storage-id";
pub(crate) const STORAGE_LOCK: &str = ".githearth-installation.lock";
const DATABASE_LOCK: i64 = 0x4748_5052_4f46_494c;
pub const RESUME_UNMARKED_SWITCH: &str = "resume cutover with `cutover switch` using the hybrid configuration or `cutover reverse` using the scion_only configuration";
#[derive(sqlx::FromRow)]
pub(crate) struct Identity {
    profile: String,
    storage_id: Uuid,
    pending_root: Option<String>,
    cutover_source: Option<String>,
    legacy_cutover_pending: Option<String>,
    has_legacy_cutover_pending: bool,
}

async fn has_table(conn: &mut PgConnection, table: &str) -> Result<bool> {
    sqlx::query_scalar(
        "SELECT to_regclass(format('%I.%I', current_schema(), $1::text)) IS NOT NULL",
    )
    .bind(table)
    .fetch_one(conn)
    .await
    .context("cannot inspect installation schema")
}

pub(crate) async fn database_identity(conn: &mut PgConnection) -> Result<Option<Identity>> {
    if !has_table(conn, "installation_identity").await? {
        return Ok(None);
    }
    // Older archives and installations may still have the 0079 table shape.
    sqlx::query_as(
        "SELECT profile, storage_id, pending_root, to_jsonb(i)->>'cutover_source' AS cutover_source,
                to_jsonb(i)->>'legacy_cutover_pending' AS legacy_cutover_pending,
                to_jsonb(i) ? 'legacy_cutover_pending' AS has_legacy_cutover_pending
         FROM installation_identity i",
    )
    .fetch_optional(conn)
    .await
    .context("cannot read database installation identity")
}

fn storage_identity(directory: &File) -> Result<Option<Uuid>> {
    use rustix::fs::{Mode, OFlags, openat};
    let file = match openat(
        directory,
        MARKER,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error).context("cannot open storage identity marker"),
    };
    ensure!(
        file.metadata()?.is_file(),
        "storage identity marker must be a regular file"
    );
    let mut text = String::new();
    file.take(38).read_to_string(&mut text)?;
    let id = text
        .strip_suffix('\n')
        .context("invalid storage identity marker")?;
    ensure!(id.len() == 36, "invalid storage identity marker");
    Ok(Some(
        Uuid::parse_str(id).context("invalid storage identity marker")?,
    ))
}

fn open_root(config: &Config) -> Result<Option<File>> {
    let root = &config.storage_root;
    let opened = if config.installation_mode == InstallationMode::ScionOnly {
        crate::changesets::open_storage_root(root)
    } else {
        use rustix::fs::{Mode, OFlags, open};
        open(
            root,
            OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(std::io::Error::from)
    };
    match opened {
        Ok(directory) => Ok(Some(directory)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("cannot open storage {}", root.display())),
    }
}

pub(crate) fn lock_storage(directory: &File) -> Result<File> {
    use rustix::fs::{Mode, OFlags, openat};

    // Exclusive flock on Linux NFS requires a writable descriptor. Keep the
    // file in place so every caller locks the same inode.
    let lock = File::from(
        openat(
            directory,
            STORAGE_LOCK,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .context("cannot open installation storage lock")?,
    );
    ensure!(
        lock.metadata()?.is_file(),
        "installation storage lock must be a regular file"
    );
    lock.lock().context("cannot lock installation storage")?;
    Ok(lock)
}

async fn lock_storage_for_binding(directory: &File) -> Result<File> {
    let directory = directory.try_clone()?;
    tokio::task::spawn_blocking(move || lock_storage(&directory)).await?
}

fn check_profile(config: &Config, found: &str) -> Result<()> {
    ensure!(
        found == config.installation_mode.as_str(),
        "database records installation mode {found}, but configuration requires {}; use a matching \
         database and storage root, or follow the installation conversion path",
        config.installation_mode.as_str()
    );
    Ok(())
}

fn root_fingerprint(directory: &File, root: &Path) -> Result<String> {
    let metadata = directory.metadata()?;
    Ok(format!(
        "{}:{}:{}",
        metadata.dev(),
        metadata.ino(),
        root.canonicalize()?.display()
    ))
}

#[derive(Clone, Copy)]
enum Binding {
    Verify,
    Migrate,
    ConfirmScionPreview,
    Archive,
}

fn storage_subdirectory(root: &Path, name: &str) -> Result<bool> {
    let path = root.join(name);
    match path.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() => Ok(true),
        Ok(_) => bail!("{} must be a real directory", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("cannot inspect {}", path.display())),
    }
}

struct LegacyRepository {
    status: String,
    pending_org_erasure: bool,
}

fn git_repository_inventory(
    root: &Path,
    repositories: &BTreeMap<Uuid, LegacyRepository>,
    allow_deleted_live: bool,
) -> Result<()> {
    let mut live = BTreeSet::new();
    let has_live = storage_subdirectory(root, "repositories")?;
    let has_trash = storage_subdirectory(root, "trash")?;
    if has_live || has_trash {
        let storage = githearth_git::layout::Storage::open_root(root, Default::default())?;
        if has_live {
            let scan = storage.scan()?;
            ensure!(
                scan.malformed.is_empty(),
                "invalid legacy Git repository layout"
            );
            for id in scan.repositories {
                ensure!(live.insert(id), "duplicate Git storage repository {id}");
                storage
                    .read_path(id)
                    .context("invalid legacy Git repository path")?;
                // Organization erasure commits tombstones before the
                // reconciler removes the repositories from disk.
                ensure!(
                    repositories.get(&id).is_some_and(|repo| allow_deleted_live
                        || repo.status != "deleted"
                        || repo.pending_org_erasure),
                    "Git storage contains repository {id} without a live database row; use the original storage and database"
                );
            }
        }
        if has_trash {
            for entry in storage.list_trash()? {
                let id = entry.repository;
                ensure!(
                    repositories.contains_key(&id),
                    "Git trash contains repository {id} without a database row; use the original storage and database"
                );
            }
        }
    }
    for (id, repo) in repositories {
        // Startup can resume interrupted operations or honor a failed or
        // deleted row even when neither a live nor a trashed directory exists.
        ensure!(
            repo.status != "active" || live.contains(id),
            "database repository {id} is missing from legacy Git storage; use the original storage and database"
        );
    }
    Ok(())
}

fn check_scion_git_directories(directory: &File) -> Result<()> {
    use rustix::fs::{Dir, Mode, OFlags, openat};

    for name in ["repositories", "trash", "orphans", "tmp"] {
        let subdirectory = match openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(error) => return Err(error).with_context(|| format!("cannot inspect {name}/")),
        };
        // Earlier Scion previews initialized these Git directories on startup.
        for entry in Dir::read_from(&subdirectory)? {
            ensure!(
                matches!(entry?.file_name().to_bytes(), b"." | b".."),
                "storage contains a Git repository layout in {name}/; use the original Scion storage"
            );
        }
    }
    Ok(())
}

fn is_0083_payload_staging_name(name: &str) -> bool {
    name.strip_prefix(".tmp-").is_some_and(|suffix| {
        Uuid::parse_str(suffix).is_ok_and(|id| {
            id.get_version() == Some(uuid::Version::Random)
                && id.get_variant() == uuid::Variant::RFC4122
                && id.simple().to_string() == suffix
        })
    })
}

fn scion_repository_inventory(
    directory: &File,
    mut objects_to_verify: Option<&mut BTreeSet<(Uuid, String)>>,
) -> Result<BTreeSet<Uuid>> {
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, openat, statat};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let store = openat(directory, crate::changesets::ROOT_DIR, flags, Mode::empty())
        .context("cannot open the original Scion preview repository directory")?;
    let mut ids = BTreeSet::new();
    for entry in Dir::read_from(&store)? {
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let id = name
            .to_str()
            .ok()
            .and_then(|name| {
                Uuid::parse_str(name)
                    .ok()
                    .filter(|id| id.simple().to_string() == name)
            })
            .context("invalid legacy Scion repository directory name")?;
        let stat = statat(&store, name, AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            FileType::from_raw_mode(stat.st_mode) == FileType::Directory,
            "Scion storage repository {id} must be a real directory"
        );
        if let Some(objects) = objects_to_verify.as_deref_mut() {
            let repository = openat(&store, name, flags, Mode::empty())?;
            for entry in Dir::read_from(&repository)? {
                let entry = entry?;
                let name = entry.file_name();
                if matches!(name.to_bytes(), b"." | b"..") {
                    continue;
                }
                if name.to_str().is_ok_and(is_0083_payload_staging_name)
                    && FileType::from_raw_mode(
                        statat(&repository, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode,
                    ) == FileType::RegularFile
                {
                    continue;
                }
                let digest = name
                    .to_str()
                    .ok()
                    .filter(|name| name.parse::<githearth_core::ChangesetId>().is_ok())
                    .with_context(|| format!("storage contains Scion data for repository {id} with an invalid payload name"))?;
                objects.insert((id, digest.to_owned()));
            }
        }
        ids.insert(id);
    }
    Ok(ids)
}

async fn check_legacy(
    conn: &mut PgConnection,
    config: &Config,
    directory: Option<&File>,
    marked: bool,
    binding: Binding,
) -> Result<bool> {
    if matches!(binding, Binding::Archive) {
        return Ok(false);
    }
    let root = &config.storage_root;
    let baseline = if has_table(conn, "cutover_site").await? {
        sqlx::query_scalar::<_, i64>("SELECT replay_baseline FROM cutover_site")
            .fetch_optional(&mut *conn)
            .await?
    } else {
        None
    };
    let has_switch_report = crate::cutover::switch_evidence(root)?.is_some();
    ensure!(
        !has_switch_report || baseline.is_some(),
        "the storage switch report has no database switch baseline; use the original storage and database"
    );
    let pending_switch = if !marked && let Some(baseline) = baseline {
        ensure!(
            directory.is_some() && storage_subdirectory(root, "repositories")?,
            "the database switch baseline requires the original Hybrid storage root"
        );
        let has_native_publications = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM scion_operations WHERE publication_sequence > $1)",
        )
        .bind(baseline)
        .fetch_one(&mut *conn)
        .await?;
        let has_reverse_report = root.join(crate::cutover::REVERSE_REPORT).symlink_metadata();
        ensure!(
            !has_native_publications
                && has_reverse_report
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "the installation mode marker is missing despite evidence of Scion writes or reversal; restore the original marker and rerun migrate with the matching configuration"
        );
        ensure!(
            config.installation_mode == InstallationMode::Hybrid,
            "the legacy switch is pending; rerun migrate using the hybrid configuration"
        );
        true
    } else {
        false
    };
    let has_repositories = has_table(conn, "repositories").await?;
    let scion_schema = has_table(conn, "scion_changesets").await?;
    let history: BTreeSet<Uuid> = if scion_schema {
        sqlx::query_scalar("SELECT DISTINCT repository_id FROM scion_changesets")
            .fetch_all(&mut *conn)
            .await
            .context("cannot verify legacy Scion repository history")?
            .into_iter()
            .collect()
    } else {
        BTreeSet::new()
    };
    let repositories: BTreeMap<Uuid, LegacyRepository> = if has_repositories {
        // The older Git baseline predates organization erasure. Inspect the
        // source schema before referring to its erasure columns.
        let has_org_erasure = config.installation_mode == InstallationMode::Hybrid
            && sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (
                    SELECT 1 FROM pg_attribute
                    WHERE attrelid = to_regclass(format('%I.organizations', current_schema()))
                      AND attname = 'erasure_completed_at' AND NOT attisdropped
                )",
            )
            .fetch_one(&mut *conn)
            .await
            .context("cannot inspect legacy organization erasure schema")?;
        let query = if has_org_erasure {
            "SELECT r.id, r.status, o.deleted_at IS NOT NULL AND o.erasure_completed_at IS NULL
             FROM repositories r JOIN organizations o ON o.id = r.organization_id"
        } else {
            "SELECT id, status, false FROM repositories"
        };
        sqlx::query_as::<_, (Uuid, String, bool)>(query)
            .fetch_all(&mut *conn)
            .await
            .context("cannot read legacy database repository inventory")?
            .into_iter()
            .map(|(id, status, pending_org_erasure)| {
                (
                    id,
                    LegacyRepository {
                        status,
                        pending_org_erasure,
                    },
                )
            })
            .collect()
    } else {
        BTreeMap::new()
    };
    let has_scion_storage = storage_subdirectory(root, crate::changesets::ROOT_DIR)?;
    if config.installation_mode == InstallationMode::Hybrid {
        // 0083 prepared the Git side store and opened the payload directories,
        // even for an empty Git repo. For each new revision it wrote and synced
        // .tmp-<uuid> blobs, renamed them to SHA-256 digests, synced the
        // directories, then inserted the manifest, indexes and mapping. It
        // retained and synced Git recovery refs before updating Scion refs.
        // One transaction committed all those DB rows and the switch baseline
        // (switch only). Switch then published its report, then the mode
        // marker, each by syncing a temp file, renaming it and syncing the root.
        // The source mode marker could be Hybrid or absent until that rename.
        //
        // Require the 0083 schema and a consistent repository and manifest
        // inventory. Verify all digest-named files and require every manifest
        // blob in its own repository. Rollback, retry and branch deletion can
        // leave verified orphans and regular staging files for the Scion
        // sweep, even with no committed mappings.
        let projected = (has_scion_storage || !history.is_empty())
            && scion_schema
            && has_table(conn, "cutover_revisions").await?
            && sqlx::query_scalar::<_, bool>(
                "SELECT NOT EXISTS (
                    SELECT 1 FROM scion_changesets c
                    WHERE NOT EXISTS (
                        SELECT 1 FROM cutover_revisions m
                        WHERE m.repository_id = c.repository_id AND m.scion_revision = c.revision
                    )
                )",
            )
            .fetch_one(&mut *conn)
            .await?;
        ensure!(
            projected || history.is_empty(),
            "database contains Scion history; use its Scion storage or follow the installation conversion path; for interrupted reversal use the fenced scion_only configuration"
        );
        ensure!(
            (projected || !has_scion_storage) && !storage_subdirectory(root, "changesets")?,
            "storage contains Scion data; use a matching installation profile"
        );
        if projected {
            check_scion_inventory(directory, has_scion_storage, &repositories, &history)?;
        }
        git_repository_inventory(root, &repositories, false)?;
        return Ok(pending_switch);
    }

    if baseline.is_some() {
        ensure!(
            marked && has_switch_report,
            "the Scion mode marker has a database switch baseline but no switch report; use the original storage and database"
        );
        git_repository_inventory(root, &repositories, true)?;
        check_scion_inventory(directory, has_scion_storage, &repositories, &history)?;
        return Ok(false);
    }

    if let Some(directory) = directory {
        check_scion_git_directories(directory)?;
    }
    let confirmed = matches!(binding, Binding::ConfirmScionPreview);
    let legacy_database = has_repositories || has_table(conn, "_sqlx_migrations").await?;
    if !legacy_database && !confirmed && !has_scion_storage {
        return Ok(false);
    }
    ensure!(
        marked && (scion_schema || !legacy_database) && (!confirmed || legacy_database),
        "existing database or storage has no Scion installation identity; use the original preview database and storage"
    );
    if has_table(conn, "repository_pushes").await? {
        ensure!(
            !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM repository_pushes)")
                .fetch_one(&mut *conn)
                .await
                .context("cannot verify legacy Git repository activity")?,
            "database contains Git activity; use its Git storage or follow the installation conversion path"
        );
    }
    check_scion_inventory(directory, true, &repositories, &history)?;
    ensure!(
        confirmed
            || repositories
                .iter()
                .all(|(id, repo)| repo.status == "deleted" || history.contains(id)),
        "legacy repositories without Scion history require offline verification; see the upgrade guide for `migrate --confirm-original-scion-preview-pairing`"
    );
    Ok(false)
}

fn check_scion_inventory(
    directory: Option<&File>,
    has_scion_storage: bool,
    repositories: &BTreeMap<Uuid, LegacyRepository>,
    history: &BTreeSet<Uuid>,
) -> Result<()> {
    let directory = directory.context("Scion preview storage is missing")?;
    let inventory = if has_scion_storage {
        scion_repository_inventory(directory, None)?
    } else {
        BTreeSet::new()
    };
    for id in &inventory {
        ensure!(
            repositories.contains_key(id),
            "Scion storage contains repository {id} without a database row; use the original storage and database"
        );
    }
    for id in history {
        ensure!(
            inventory.contains(id),
            "database repository {id} is missing from legacy Scion storage; use the original storage and database"
        );
    }
    Ok(())
}

fn legacy_reverse_destination(config: &Config, directory: &File) -> Result<bool> {
    let root = &config.storage_root;
    Ok(config.installation_mode == InstallationMode::ScionOnly
        && InstallationMode::read_storage_at(directory, root)? == Some(InstallationMode::Hybrid)
        && crate::cutover::fenced(config)?
        && root.join(crate::cutover::REVERSE_REPORT).try_exists()?)
}

fn check_cutover_pending(
    identity: Option<&Identity>,
    config: &Config,
    directory: Option<&File>,
) -> Result<()> {
    if let Some(identity) = identity
        && let Some(action) = &identity.legacy_cutover_pending
    {
        bail!(
            "resume cutover with `cutover {action}` using the {} configuration",
            identity.profile
        );
    }
    if let Some(source) = identity.and_then(|id| id.cutover_source.as_deref()) {
        let action = if source == "hybrid" {
            "switch"
        } else {
            "reverse"
        };
        if source == "hybrid"
            && directory.is_some_and(|directory| {
                matches!(
                    InstallationMode::read_storage_at(directory, &config.storage_root),
                    Ok(None)
                )
            })
        {
            bail!("{RESUME_UNMARKED_SWITCH}");
        }
        bail!("resume cutover with `cutover {action}` using the {source} configuration");
    }
    Ok(())
}

pub(crate) fn verify_archived_identity(identity: Option<&Identity>, config: &Config) -> Result<()> {
    verify_snapshot_identity(identity, config, false)
}

pub(crate) fn verify_backup_source(identity: Option<&Identity>, config: &Config) -> Result<()> {
    verify_snapshot_identity(identity, config, true)
}

fn verify_snapshot_identity(
    identity: Option<&Identity>,
    config: &Config,
    source: bool,
) -> Result<()> {
    let directory = open_root(config)?.context("backup or restore has no storage root")?;
    check_cutover_pending(identity, config, Some(&directory))?;
    let marked = config
        .installation_mode
        .check_storage_at(&directory, &config.storage_root)?;
    let storage_id = storage_identity(&directory)?;
    if let Some(identity) = identity {
        check_profile(config, &identity.profile)?;
        ensure!(
            marked && storage_id == Some(identity.storage_id),
            "database and storage installation identities differ; use the matching storage root"
        );
        ensure!(
            !source || identity.pending_root.is_none(),
            "installation identity is pending; finish setup or run migrate"
        );
    } else {
        ensure!(
            storage_id.is_none(),
            "storage belongs to a different database installation"
        );
    }
    Ok(())
}

async fn check(
    conn: &mut PgConnection,
    config: &Config,
    directory: Option<&File>,
    binding: Binding,
) -> Result<(Option<Identity>, bool)> {
    let allow_pending = !matches!(binding, Binding::Verify);
    let identity = database_identity(conn).await?;
    if let Some(id) = &identity
        && upgrading_pending_cutover(id, binding)
    {
        let source = id
            .cutover_source
            .as_deref()
            .context("missing cutover source")?;
        let directory = directory.context("cutover storage root is missing")?;
        ensure!(
            source == config.installation_mode.as_str()
                && storage_identity(directory)? == Some(id.storage_id)
                && InstallationMode::read_storage_at(directory, &config.storage_root)?
                    .is_none_or(|mode| mode.as_str() == source || mode.as_str() == id.profile),
            "run migrate using the recorded {source} source configuration and matching storage"
        );
        return Ok((identity, false));
    }
    check_cutover_pending(identity.as_ref(), config, directory)?;
    let root = &config.storage_root;
    let (marked, storage_id) = match directory {
        Some(directory) => (
            (matches!(binding, Binding::Migrate)
                && identity.as_ref().is_none_or(|id| id.pending_root.is_some())
                && legacy_reverse_destination(config, directory)?)
                || config.installation_mode.check_storage_at(directory, root)?,
            storage_identity(directory)?,
        ),
        None => (false, None),
    };
    match identity.as_ref() {
        Some(id) => {
            check_profile(config, &id.profile)?;
            if allow_pending
                && (storage_id.is_none() || storage_id == Some(id.storage_id))
                && let (Some(pending), Some(directory)) = (&id.pending_root, directory)
                && *pending == root_fingerprint(directory, root)?
            {
                if marked {
                    return Ok((identity, false));
                }
                let pending_switch = config.installation_mode == InstallationMode::Hybrid
                    && check_legacy(conn, config, Some(directory), false, Binding::Migrate).await?;
                return Ok((identity, pending_switch));
            }
            ensure!(
                marked && storage_id == Some(id.storage_id),
                "database and storage installation identities differ; use the matching storage root"
            );
            ensure!(
                allow_pending || id.pending_root.is_none(),
                "installation identity is pending; finish setup or run migrate"
            );
        }
        None => {
            ensure!(
                allow_pending,
                "database has no installation identity; run migrate with its original storage root"
            );
            ensure!(
                storage_id.is_none(),
                "storage belongs to a different database installation"
            );
            let pending_switch = check_legacy(conn, config, directory, marked, binding).await?;
            return Ok((identity, pending_switch));
        }
    }
    Ok((identity, false))
}

pub async fn verify(pool: &PgPool, config: &Config) -> Result<()> {
    let directory = open_root(config)?;
    check(
        &mut *pool.acquire().await?,
        config,
        directory.as_ref(),
        Binding::Verify,
    )
    .await?;
    Ok(())
}

fn publish(directory: &File, id: Uuid, replace: bool) -> Result<()> {
    use rustix::fs::{AtFlags, Mode, OFlags, linkat, openat, renameat, unlinkat};
    let temporary = format!(
        "{}{}",
        InstallationMode::MARKER_TEMP_PREFIX,
        Uuid::new_v4().simple()
    );
    let mut file = File::from(openat(
        directory,
        temporary.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    let result = (|| -> Result<()> {
        writeln!(file, "{id}")?;
        file.sync_all()?;
        if replace {
            renameat(directory, temporary.as_str(), directory, MARKER)?;
        } else {
            linkat(
                directory,
                temporary.as_str(),
                directory,
                MARKER,
                AtFlags::empty(),
            )?;
        }
        Ok(())
    })();
    let _ = unlinkat(directory, temporary.as_str(), AtFlags::empty());
    result
}

async fn lock_database(pool: &PgPool) -> Result<sqlx::pool::PoolConnection<sqlx::Postgres>> {
    let mut conn = pool.acquire().await?;
    // A canceled or failed command must never return a session holding this lock.
    conn.close_on_drop();
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(DATABASE_LOCK)
        .execute(&mut *conn)
        .await
        .context("cannot lock installation database")?;
    Ok(conn)
}

async fn begin_durable(conn: &mut PgConnection) -> Result<sqlx::Transaction<'_, sqlx::Postgres>> {
    let mut tx = conn.begin().await?;
    sqlx::query("SET LOCAL synchronous_commit = on")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Hold the binding locks while cutover checks and changes authority.
pub(crate) struct CutoverBinding {
    conn: PgConnection,
    directory: File,
    _storage_lock: File,
}

pub(crate) enum CutoverSource {
    Ready,
    Committed { unmarked: bool },
    UnmarkedLegacySwitch,
}

impl CutoverBinding {
    pub(crate) async fn lock(pool: &PgPool, config: &Config) -> Result<Self> {
        // Cutover also needs the pool for projection and replay, even when its
        // configured limit is one connection.
        let conn = lock_database(pool).await?.detach();
        let directory = open_root(config)?.context("cutover storage root is missing")?;
        let storage_lock = lock_storage_for_binding(&directory).await?;
        Ok(Self {
            conn,
            directory,
            _storage_lock: storage_lock,
        })
    }

    pub(crate) async fn verify_source(
        &mut self,
        config: &Config,
        destination: Option<InstallationMode>,
    ) -> Result<CutoverSource> {
        let identity = database_identity(&mut self.conn).await?.context(
            "database has no installation identity; run migrate with its original storage root",
        )?;
        let source = config.installation_mode;
        let marker = InstallationMode::read_storage_at(&self.directory, &config.storage_root)?;
        ensure!(
            storage_identity(&self.directory)? == Some(identity.storage_id),
            "database and storage installation identities differ; use the matching storage root"
        );
        ensure!(
            identity.pending_root.is_none(),
            "installation identity is pending; finish setup or run migrate"
        );
        if let Some(recorded_source) = identity.cutover_source {
            if marker.is_none()
                && recorded_source == InstallationMode::Hybrid.as_str()
                && destination.is_some()
            {
                return Ok(CutoverSource::UnmarkedLegacySwitch);
            }
            ensure!(
                recorded_source == source.as_str()
                    && destination.is_some_and(|target| {
                        identity.profile == target.as_str()
                            && (marker.is_none()
                                || marker == Some(source)
                                || marker == Some(target))
                    }),
                "resume cutover using the recorded {recorded_source} source configuration and matching storage"
            );
            return Ok(CutoverSource::Committed {
                unmarked: marker.is_none(),
            });
        }
        check_profile(config, &identity.profile)?;
        ensure!(
            marker == Some(source)
                || (identity.legacy_cutover_pending.as_deref() == Some("reverse")
                    && source == InstallationMode::ScionOnly
                    && destination == Some(InstallationMode::Hybrid)
                    && marker == destination),
            "database and storage installation modes differ"
        );
        if let Some(action) = &identity.legacy_cutover_pending {
            ensure!(
                destination.is_some(),
                "resume cutover with `cutover {action}` using the {} configuration",
                source.as_str()
            );
        }
        Ok(CutoverSource::Ready)
    }

    pub(crate) async fn verify_legacy_ref_state(&mut self, config: &Config) -> Result<()> {
        verify_legacy_ref_state(&mut self.conn, config).await?;
        Ok(())
    }

    pub(crate) async fn change_profile(
        &mut self,
        source: InstallationMode,
        destination: InstallationMode,
    ) -> Result<()> {
        let mut tx = begin_durable(&mut self.conn).await?;
        let changed = sqlx::query(
            "UPDATE installation_identity
             SET profile = $1, cutover_source = $2, legacy_cutover_pending = NULL
             WHERE profile = $2 AND pending_root IS NULL
               AND (cutover_source IS NULL OR cutover_source = $1)",
        )
        .bind(destination.as_str())
        .bind(source.as_str())
        .execute(&mut *tx)
        .await?;
        ensure!(
            changed.rows_affected() == 1,
            "installation profile changed during cutover"
        );
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn finish_transition(
        &mut self,
        config: &Config,
        source: InstallationMode,
    ) -> Result<()> {
        let mut tx = begin_durable(&mut self.conn).await?;
        let cleared = sqlx::query(
            "UPDATE installation_identity SET cutover_source = NULL
             WHERE profile = $1 AND cutover_source = $2",
        )
        .bind(config.installation_mode.as_str())
        .bind(source.as_str())
        .execute(&mut *tx)
        .await?;
        ensure!(
            cleared.rows_affected() == 1,
            "installation profile changed during cutover"
        );
        check(&mut tx, config, Some(&self.directory), Binding::Verify).await?;
        tx.commit().await?;
        Ok(())
    }
}

async fn reserve_binding(
    conn: &mut PgConnection,
    config: &Config,
    directory: &File,
    identity: Option<Identity>,
) -> Result<Identity> {
    if let Some(identity) = identity {
        if identity.pending_root.is_some() {
            // A prior version could have reserved this row asynchronously.
            // Write it in this transaction so commit flushes the earlier WAL too.
            sqlx::query("UPDATE installation_identity SET pending_root = pending_root")
                .execute(conn)
                .await?;
        }
        return Ok(identity);
    }
    let profile = config.installation_mode.as_str();
    let id = Uuid::new_v4();
    let root = root_fingerprint(directory, &config.storage_root)?;
    sqlx::query(
        "INSERT INTO installation_identity (profile, storage_id, pending_root) VALUES ($1, $2, $3)",
    )
    .bind(profile)
    .bind(id)
    .bind(&root)
    .execute(conn)
    .await
    .context("cannot reserve installation identity")?;
    Ok(Identity {
        profile: profile.into(),
        storage_id: id,
        pending_root: Some(root),
        cutover_source: None,
        legacy_cutover_pending: None,
        has_legacy_cutover_pending: true,
    })
}

async fn finish_binding(
    conn: &mut PgConnection,
    directory: &File,
    identity: Identity,
    outcome: MigrationOutcome,
) -> Result<()> {
    if identity.pending_root.is_none() {
        return Ok(());
    }
    if storage_identity(directory)?.is_none() {
        publish(directory, identity.storage_id, false)?;
    }
    directory.sync_all()?;
    let mut tx = begin_durable(conn).await?;
    let update = match outcome {
        MigrationOutcome::PendingSwitch => sqlx::query(
            "UPDATE installation_identity
             SET pending_root = NULL, profile = 'scion_only', cutover_source = 'hybrid'",
        ),
        MigrationOutcome::PendingMarkedSwitch | MigrationOutcome::PendingReverse => sqlx::query(
            "UPDATE installation_identity SET pending_root = NULL, legacy_cutover_pending = $1",
        )
        .bind(if outcome == MigrationOutcome::PendingMarkedSwitch {
            "switch"
        } else {
            "reverse"
        }),
        MigrationOutcome::Bound => {
            sqlx::query("UPDATE installation_identity SET pending_root = NULL")
        }
    };
    update
        .execute(&mut *tx)
        .await
        .context("cannot finalize installation identity")?;
    tx.commit().await?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationOutcome {
    Bound,
    PendingSwitch,
    PendingMarkedSwitch,
    PendingReverse,
}

fn upgrading_pending_cutover(identity: &Identity, binding: Binding) -> bool {
    matches!(binding, Binding::Migrate)
        && identity.cutover_source.is_some()
        && !identity.has_legacy_cutover_pending
}

pub async fn migrate(
    pool: &PgPool,
    config: &Config,
    prepare: impl FnOnce(bool) -> Result<()>,
) -> Result<MigrationOutcome> {
    migrate_with_binding(pool, config, prepare, Binding::Migrate).await
}

pub async fn migrate_confirmed_scion_preview(pool: &PgPool, config: &Config) -> Result<()> {
    ensure!(
        config.installation_mode == InstallationMode::ScionOnly,
        "preview binding requires installation_mode = \"scion_only\""
    );
    ensure!(
        matches!(
            crate::maintenance::prove(config).await?,
            crate::maintenance::Fence::NotRunning { .. }
        ),
        "stop the Scion preview server before binding"
    );
    migrate_with_binding(pool, config, |_| Ok(()), Binding::ConfirmScionPreview).await?;
    Ok(())
}

async fn verify_legacy_ref_state(
    conn: &mut PgConnection,
    config: &Config,
) -> Result<LegacyRefState> {
    let has_journal = has_table(conn, "repository_pushes").await?;
    let has_projection = has_table(conn, "cutover_revisions").await?;
    if has_journal || has_projection {
        return crate::cutover::verify_legacy_ref_state(conn, config, has_journal, has_projection)
            .await
            .context("legacy Git storage is stale or inconsistent with the database; use the original storage and database");
    }
    Ok(LegacyRefState::Current)
}

async fn migrate_with_binding(
    pool: &PgPool,
    config: &Config,
    prepare: impl FnOnce(bool) -> Result<()>,
    binding: Binding,
) -> Result<MigrationOutcome> {
    let _lease = crate::cutover::binding_lease(config)?;
    let mut conn = lock_database(pool).await?;
    let root = &config.storage_root;
    let (directory, created) = match open_root(config)? {
        Some(directory) => (directory, false),
        None => {
            check(&mut conn, config, None, binding).await?;
            let created = crate::setup::create_storage_root(root)?;
            let directory = open_root(config)?.context("storage root disappeared")?;
            (directory, created)
        }
    };
    // Reject mismatched legacy roots before creating a persistent lock file.
    // Recheck under the lock in case another installation bound this root.
    use rustix::fs::{AtFlags, statat};
    if !created
        && statat(&directory, STORAGE_LOCK, AtFlags::SYMLINK_NOFOLLOW)
            .is_err_and(|error| error == rustix::io::Errno::NOENT)
    {
        check(&mut conn, config, Some(&directory), binding).await?;
    }
    let _storage_lock = lock_storage_for_binding(&directory).await?;
    let (identity, pending_switch) = check(&mut conn, config, Some(&directory), binding).await?;
    let legacy_state = if identity.as_ref().is_none_or(|id| id.pending_root.is_some()) {
        verify_legacy_ref_state(&mut conn, config).await?
    } else {
        LegacyRefState::Current
    };
    let reverse_marker_published = matches!(binding, Binding::Migrate)
        && identity.as_ref().is_none_or(|id| id.pending_root.is_some())
        && legacy_reverse_destination(config, &directory)?;
    if reverse_marker_published && legacy_state != LegacyRefState::PendingReverse {
        config
            .installation_mode
            .check_storage_at(&directory, root)?;
    }
    if identity.as_ref().is_none_or(|id| id.pending_root.is_some())
        && has_table(&mut conn, "scion_changesets").await?
    {
        let mut expected = scion::inventory(&mut conn)
            .await
            .context("cannot read Scion manifest inventory")?;
        let verify_projection = config.installation_mode == InstallationMode::Hybrid
            && storage_subdirectory(root, crate::changesets::ROOT_DIR)?;
        let directory = directory.try_clone()?;
        tokio::task::spawn_blocking(move || {
            if verify_projection {
                scion_repository_inventory(&directory, Some(&mut expected.objects))?;
            }
            scion::verify_objects_at(&directory, &expected)
                .context("cannot verify Scion blobs; use the original storage and database")
        })
        .await??;
    }
    // Setup supplies its config and keys only after the locked check.
    prepare(created)?;

    // Commit the migration and its binding reservation together, so a retry
    // can distinguish an interrupted fresh install from a legacy database.
    let mut tx = begin_durable(&mut conn).await?;
    MIGRATOR.run_direct(&mut *tx).await.map_err(|_| {
        anyhow::anyhow!("migration failed; inspect database availability and migration history")
    })?;
    let identity = reserve_binding(&mut tx, config, &directory, identity).await?;
    tx.commit().await?;

    if upgrading_pending_cutover(&identity, binding) {
        // An 0084 cutover may need the new schema to finish publication.
        // Keep both its committed profile and its source marker in place.
        return Ok(if config.installation_mode == InstallationMode::ScionOnly {
            MigrationOutcome::PendingReverse
        } else if InstallationMode::read_storage_at(&directory, root)?.is_none() {
            MigrationOutcome::PendingSwitch
        } else {
            MigrationOutcome::PendingMarkedSwitch
        });
    }

    // Preserve the mode marker for a legacy handoff. The pending state
    // lets the source command finish after the storage identity is durable.
    if !pending_switch && !reverse_marker_published {
        config
            .installation_mode
            .record_in_locked_storage(root, &directory)?;
    }

    let outcome = if pending_switch {
        MigrationOutcome::PendingSwitch
    } else {
        match legacy_state {
            LegacyRefState::Current => MigrationOutcome::Bound,
            LegacyRefState::PendingSwitch => MigrationOutcome::PendingMarkedSwitch,
            LegacyRefState::PendingReverse => MigrationOutcome::PendingReverse,
        }
    };
    finish_binding(&mut conn, &directory, identity, outcome).await?;
    Ok(outcome)
}

/// Import and restore own both destinations and have checked the archive profile
/// and inventory. Older backups still need the normal upgrade.
pub(crate) async fn bind_archive(pool: &PgPool, config: &Config) -> Result<()> {
    let mut conn = lock_database(pool).await?;
    let directory = open_root(config)?.context("archive has no storage root")?;
    let _storage_lock = lock_storage_for_binding(&directory).await?;
    let (identity, _) = check(&mut conn, config, Some(&directory), Binding::Archive).await?;
    if let Some(identity) = identity {
        verify_archived_identity(Some(&identity), config)?;
        let id = Uuid::new_v4();
        let mut tx = begin_durable(&mut conn).await?;
        sqlx::query("UPDATE installation_identity SET storage_id = $1, pending_root = NULL")
            .bind(id)
            .execute(&mut *tx)
            .await
            .context("cannot reassign restored installation identity")?;
        publish(&directory, id, true)?;
        directory.sync_all()?;
        tx.commit().await?;
    } else if has_table(&mut conn, "installation_identity").await? {
        let mut tx = begin_durable(&mut conn).await?;
        let identity = reserve_binding(&mut tx, config, &directory, identity).await?;
        tx.commit().await?;
        config
            .installation_mode
            .record_in_locked_storage(&config.storage_root, &directory)?;
        finish_binding(&mut conn, &directory, identity, MigrationOutcome::Bound).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::OpenOptions, fs::TryLockError};

    #[test]
    fn independent_storage_lock_holders_serialize() {
        let root = tempfile::tempdir().unwrap();
        let directory = File::open(root.path()).unwrap();
        let first = lock_storage(&directory).unwrap();
        let second = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.path().join(STORAGE_LOCK))
            .unwrap();
        assert!(matches!(second.try_lock(), Err(TryLockError::WouldBlock)));

        drop(first);
        second.try_lock().unwrap();
        let third = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.path().join(STORAGE_LOCK))
            .unwrap();
        assert!(matches!(third.try_lock(), Err(TryLockError::WouldBlock)));
    }
}
