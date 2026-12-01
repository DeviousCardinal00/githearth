//! Binds a database and storage tree before either can be used by a server.
use crate::{
    MIGRATOR,
    changesets::operations as scion,
    config::{Config, InstallationMode},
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
#[derive(sqlx::FromRow)]
pub(crate) struct Identity {
    profile: String,
    storage_id: Uuid,
    pending_root: Option<String>,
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
    sqlx::query_as("SELECT profile, storage_id, pending_root FROM installation_identity")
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
                    repositories
                        .get(&id)
                        .is_some_and(|repo| repo.status != "deleted" || repo.pending_org_erasure),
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

fn scion_repository_inventory(directory: &File) -> Result<BTreeSet<Uuid>> {
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, openat, statat};
    let store = openat(
        directory,
        crate::changesets::ROOT_DIR,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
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
) -> Result<()> {
    if matches!(binding, Binding::Archive) {
        return Ok(());
    }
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
    let root = &config.storage_root;
    if config.installation_mode == InstallationMode::Hybrid {
        ensure!(
            history.is_empty(),
            "database contains Scion history; use its Scion storage or follow the installation conversion path"
        );
        for name in [crate::changesets::ROOT_DIR, "changesets"] {
            ensure!(
                !storage_subdirectory(root, name)?,
                "storage contains Scion data; use a matching installation profile"
            );
        }
        return git_repository_inventory(root, &repositories);
    }

    if let Some(directory) = directory {
        check_scion_git_directories(directory)?;
    }
    let confirmed = matches!(binding, Binding::ConfirmScionPreview);
    let legacy_database = has_repositories || has_table(conn, "_sqlx_migrations").await?;
    if !legacy_database && !confirmed && !storage_subdirectory(root, crate::changesets::ROOT_DIR)? {
        return Ok(());
    }
    ensure!(
        marked && (scion_schema || !legacy_database) && (!confirmed || legacy_database),
        "existing database or storage has no Scion installation identity; use the original preview database and storage"
    );
    let directory = directory.context("Scion preview storage is missing")?;
    let inventory = scion_repository_inventory(directory)?;
    if has_table(conn, "repository_pushes").await? {
        ensure!(
            !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM repository_pushes)")
                .fetch_one(&mut *conn)
                .await
                .context("cannot verify legacy Git repository activity")?,
            "database contains Git activity; use its Git storage or follow the installation conversion path"
        );
    }
    for id in &inventory {
        ensure!(
            repositories.contains_key(id),
            "Scion storage contains repository {id} without a database row; use the original storage and database"
        );
    }
    for id in &history {
        ensure!(
            inventory.contains(id),
            "database repository {id} is missing from legacy Scion storage; use the original storage and database"
        );
    }
    ensure!(
        confirmed
            || repositories
                .iter()
                .all(|(id, repo)| repo.status == "deleted" || history.contains(id)),
        "legacy repositories without Scion history require offline verification; see the upgrade guide for `migrate --confirm-original-scion-preview-pairing`"
    );
    Ok(())
}

async fn check(
    conn: &mut PgConnection,
    config: &Config,
    directory: Option<&File>,
    binding: Binding,
) -> Result<Option<Identity>> {
    let identity = database_identity(conn).await?;
    let marked = check_identity(identity.as_ref(), config, directory, binding)?;
    if identity.is_none() {
        check_legacy(conn, config, directory, marked, binding).await?;
    }
    Ok(identity)
}

pub(crate) fn verify_archived_identity(identity: Option<&Identity>, config: &Config) -> Result<()> {
    let directory = open_root(config)?.context("archive has no storage root")?;
    check_identity(identity, config, Some(&directory), Binding::Archive)?;
    Ok(())
}

pub(crate) fn verify_backup_source(identity: Option<&Identity>, config: &Config) -> Result<()> {
    let directory = open_root(config)?.context("backup source has no storage root")?;
    let binding = if identity.is_some() {
        Binding::Verify
    } else {
        Binding::Archive
    };
    check_identity(identity, config, Some(&directory), binding)?;
    Ok(())
}

fn check_identity(
    identity: Option<&Identity>,
    config: &Config,
    directory: Option<&File>,
    binding: Binding,
) -> Result<bool> {
    let allow_pending = !matches!(binding, Binding::Verify);
    let root = &config.storage_root;
    let (marked, storage_id) = match directory {
        Some(directory) => (
            config.installation_mode.check_storage_at(directory, root)?,
            storage_identity(directory)?,
        ),
        None => (false, None),
    };
    match identity {
        Some(identity) => {
            check_profile(config, &identity.profile)?;
            if allow_pending
                && storage_id.is_none()
                && marked
                && let (Some(pending), Some(directory)) = (&identity.pending_root, directory)
                && *pending == root_fingerprint(directory, root)?
            {
                return Ok(marked);
            }
            ensure!(
                marked && storage_id == Some(identity.storage_id),
                "database and storage installation identities differ; use the matching storage root"
            );
            ensure!(
                allow_pending || identity.pending_root.is_none(),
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
        }
    }
    Ok(marked)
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

async fn reserve_binding(
    conn: &mut PgConnection,
    config: &Config,
    directory: &File,
) -> Result<Identity> {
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
    })
}

async fn finish_binding(
    conn: &mut PgConnection,
    directory: &File,
    identity: Identity,
) -> Result<()> {
    if identity.pending_root.is_none() {
        return Ok(());
    }
    if storage_identity(directory)?.is_none() {
        publish(directory, identity.storage_id, false)?;
    }
    directory.sync_all()?;
    sqlx::query("UPDATE installation_identity SET pending_root = NULL")
        .execute(conn)
        .await
        .context("cannot finalize installation identity")?;
    Ok(())
}

pub async fn migrate(
    pool: &PgPool,
    config: &Config,
    prepare: impl FnOnce(bool) -> Result<()>,
) -> Result<()> {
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
    migrate_with_binding(pool, config, |_| Ok(()), Binding::ConfirmScionPreview).await
}

async fn migrate_with_binding(
    pool: &PgPool,
    config: &Config,
    prepare: impl FnOnce(bool) -> Result<()>,
    binding: Binding,
) -> Result<()> {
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
    let identity = check(&mut conn, config, Some(&directory), binding).await?;
    if config.installation_mode == InstallationMode::ScionOnly
        && identity.as_ref().is_none_or(|id| id.pending_root.is_some())
        && has_table(&mut conn, "scion_changesets").await?
    {
        let expected = scion::inventory(&mut conn)
            .await
            .context("cannot read Scion manifest inventory")?;
        let directory = directory.try_clone()?;
        tokio::task::spawn_blocking(move || scion::verify_objects_at(&directory, &expected))
            .await?
            .context("cannot verify Scion blobs; use the original storage and database")?;
    }
    // Setup supplies its config and keys only after the locked check.
    prepare(created)?;
    config
        .installation_mode
        .record_in_locked_storage(root, &directory)?;

    // Commit the migration and its binding reservation together, so a retry
    // can distinguish an interrupted fresh install from a legacy database.
    let mut tx = conn.begin().await?;
    MIGRATOR.run_direct(&mut *tx).await.map_err(|_| {
        anyhow::anyhow!("migration failed; inspect database availability and migration history")
    })?;
    let identity = match identity {
        Some(identity) => identity,
        None => reserve_binding(&mut tx, config, &directory).await?,
    };
    tx.commit().await?;
    finish_binding(&mut conn, &directory, identity).await
}

/// Import and restore own both destinations and have checked the archive profile
/// and inventory. Older backups still need the normal upgrade.
pub(crate) async fn bind_archive(pool: &PgPool, config: &Config) -> Result<()> {
    let mut conn = lock_database(pool).await?;
    let directory = open_root(config)?.context("archive has no storage root")?;
    let _storage_lock = lock_storage_for_binding(&directory).await?;
    let identity = check(&mut conn, config, Some(&directory), Binding::Archive).await?;
    if has_table(&mut conn, "installation_identity").await? {
        config
            .installation_mode
            .record_in_locked_storage(&config.storage_root, &directory)?;
        if identity.is_some() {
            // The archived pair matched. Give the staged restore its own
            // identity so it cannot be served or recovered with source storage.
            let id = Uuid::new_v4();
            let mut tx = conn.begin().await?;
            sqlx::query("UPDATE installation_identity SET storage_id = $1, pending_root = NULL")
                .bind(id)
                .execute(&mut *tx)
                .await
                .context("cannot reassign restored installation identity")?;
            publish(&directory, id, true)?;
            directory.sync_all()?;
            tx.commit().await?;
        } else {
            let identity = reserve_binding(&mut conn, config, &directory).await?;
            finish_binding(&mut conn, &directory, identity).await?;
        }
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
