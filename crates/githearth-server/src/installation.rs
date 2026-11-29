//! Binds a database and storage tree before either can be used by a server.
use crate::{
    MIGRATOR,
    config::{Config, InstallationMode},
};
use anyhow::{Context, Result, bail, ensure};
use sqlx::{Connection, PgConnection, PgPool};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};
use uuid::Uuid;

const MARKER: &str = ".githearth-storage-id";
const LOCK: i64 = 0x4748_5052_4f46_494c;
#[derive(sqlx::FromRow)]
struct Identity {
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

async fn database_identity(conn: &mut PgConnection) -> Result<Option<Identity>> {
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

// Upgrade installs predating 0079. A Git-era database defaults to Hybrid.
// Preview Scion storage must have its old marker, and each live database
// repository must have native history. Empty legacy repositories have no
// backend discriminator, so a populated, ambiguous database is refused.
async fn check_legacy(
    conn: &mut PgConnection,
    config: &Config,
    marked: bool,
    trusted_archive: bool,
) -> Result<()> {
    if trusted_archive {
        return Ok(());
    }
    let scion_schema = has_table(conn, "scion_changesets").await?;
    if config.installation_mode == InstallationMode::Hybrid {
        if scion_schema
            && sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM scion_changesets)")
                .fetch_one(&mut *conn)
                .await?
        {
            bail!(
                "database contains Scion history; use its Scion storage or follow the installation conversion path"
            );
        }
        let git_storage = config
            .storage_root
            .join("repositories")
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_dir());
        if !git_storage && has_table(conn, "repositories").await? {
            ensure!(
                !sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM repositories WHERE status <> 'deleted')"
                )
                .fetch_one(conn)
                .await
                .context("cannot verify legacy database repository history")?,
                "database has existing repositories; use its original Git storage for migration"
            );
        }
        for name in [crate::changesets::ROOT_DIR, "changesets"] {
            ensure!(
                config.storage_root.join(name).symlink_metadata().is_err(),
                "storage contains Scion data; use a matching installation profile"
            );
        }
    } else if has_table(conn, "repositories").await? || has_table(conn, "_sqlx_migrations").await? {
        ensure!(
            marked
                && scion_schema
                && config
                    .storage_root
                    .join(crate::changesets::ROOT_DIR)
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.is_dir()),
            "existing database has no Scion installation identity; use the original preview storage or follow the installation conversion path"
        );
        let git_repositories: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM repository_pushes) OR EXISTS( \
             SELECT 1 FROM repositories r WHERE r.status <> 'deleted' AND \
             NOT EXISTS(SELECT 1 FROM scion_changesets c WHERE c.repository_id = r.id))",
        )
        .fetch_one(conn)
        .await
        .context("cannot verify legacy database repository history")?;
        ensure!(
            !git_repositories,
            "database has Git activity or repositories without verifiable Scion history; use the \
             original installation or follow the installation conversion path"
        );
    }
    Ok(())
}

async fn check(
    conn: &mut PgConnection,
    config: &Config,
    directory: Option<&File>,
    allow_pending: bool,
    trusted_archive: bool,
) -> Result<Option<Identity>> {
    let identity = database_identity(conn).await?;
    let root = &config.storage_root;
    let (marked, storage_id) = match directory {
        Some(directory) => (
            config.installation_mode.check_storage_at(directory, root)?,
            storage_identity(directory)?,
        ),
        None => (false, None),
    };
    match &identity {
        Some(binding) => {
            check_profile(config, &binding.profile)?;
            if allow_pending
                && storage_id.is_none()
                && marked
                && let (Some(pending), Some(directory)) = (&binding.pending_root, directory)
                && *pending == root_fingerprint(directory, root)?
            {
                return Ok(identity);
            }
            ensure!(
                marked && storage_id == Some(binding.storage_id),
                "database and storage installation identities differ; use the matching storage root"
            );
            ensure!(
                allow_pending || binding.pending_root.is_none(),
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
            check_legacy(conn, config, marked, trusted_archive).await?;
        }
    }
    Ok(identity)
}

pub async fn verify(pool: &PgPool, config: &Config) -> Result<()> {
    let directory = open_root(config)?;
    check(
        &mut *pool.acquire().await?,
        config,
        directory.as_ref(),
        false,
        false,
    )
    .await?;
    Ok(())
}

fn publish(directory: &File, id: Uuid) -> Result<()> {
    use rustix::fs::{AtFlags, Mode, OFlags, linkat, openat, unlinkat};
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
        linkat(
            directory,
            temporary.as_str(),
            directory,
            MARKER,
            AtFlags::empty(),
        )?;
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
        .bind(LOCK)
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
        publish(directory, identity.storage_id)?;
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
    let mut conn = lock_database(pool).await?;
    let directory = open_root(config)?;
    check(&mut conn, config, directory.as_ref(), true, false).await?;

    let root = &config.storage_root;
    let created = directory.is_none() && crate::setup::create_storage_root(root)?;
    let directory = open_root(config)?.context("storage root disappeared")?;
    directory.lock()?;
    let identity = check(&mut conn, config, Some(&directory), true, false).await?;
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

/// Import and restore have already checked the archive profile and inventory
/// and own both destinations. Older backups still need the normal upgrade.
pub(crate) async fn bind_archive(pool: &PgPool, config: &Config) -> Result<()> {
    let mut conn = lock_database(pool).await?;
    let directory = open_root(config)?.context("archive has no storage root")?;
    directory.lock()?;
    let identity = check(&mut conn, config, Some(&directory), true, true).await?;
    if has_table(&mut conn, "installation_identity").await? {
        config
            .installation_mode
            .record_in_locked_storage(&config.storage_root, &directory)?;
        let identity = match identity {
            Some(identity) => identity,
            None => reserve_binding(&mut conn, config, &directory).await?,
        };
        finish_binding(&mut conn, &directory, identity).await?;
    }
    Ok(())
}
