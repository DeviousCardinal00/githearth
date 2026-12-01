//! Durable repository storage layout and lifecycle (ADR 0003 "Storage layout").

use crate::{StorageError, checked, git, journal};
use githearth_core::{GitRef, ObjectId, RepositoryId, RepositoryReader};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub use githearth_core::GitObjectFormat as ObjectFormat;

pub const CUTOVER_REF_PREFIX: &str = "refs/githearth/cutover/";

/// An independent object database that follows its owning bare repository
/// through backup, trash, and restore.
pub fn cutover_path(repository: &Path) -> PathBuf {
    repository.join("githearth-cutover.git")
}

pub fn existing_cutover_path(repository: &Path) -> io::Result<Option<PathBuf>> {
    let path = cutover_path(repository);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(path)),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid cutover repository directory",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn detect_object_format(repo: &Path) -> Result<ObjectFormat, StorageError> {
    let output = checked(
        git()
            .arg("--git-dir")
            .arg(repo)
            .args(["rev-parse", "--show-object-format"])
            .output()?,
    )?;
    match String::from_utf8_lossy(&output).trim() {
        "sha1" => Ok(ObjectFormat::Sha1),
        "sha256" => Ok(ObjectFormat::Sha256),
        other => Err(StorageError::Invalid(format!(
            "unrecognized object format: {other}"
        ))),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GitVersion {
    pub major: u32,
    pub minor: u32,
}

pub fn parse_version(text: &str) -> Result<GitVersion, StorageError> {
    let rest = text
        .trim()
        .strip_prefix("git version ")
        .ok_or_else(|| StorageError::Invalid("unrecognized git --version output".into()))?;
    let mut parts = rest
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty());
    let major = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| StorageError::Invalid("unrecognized git --version output".into()))?;
    let minor = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| StorageError::Invalid("unrecognized git --version output".into()))?;
    if major < 2 || (major == 2 && minor < 40) {
        return Err(StorageError::Invalid(format!(
            "git {major}.{minor} is older than 2.40"
        )));
    }
    Ok(GitVersion { major, minor })
}

pub fn check_git_version() -> Result<GitVersion, StorageError> {
    let output = checked(git().arg("--version").output()?)?;
    parse_version(&String::from_utf8_lossy(&output))
}

#[derive(Clone, Debug)]
pub struct StorageOptions {
    pub hooks_path: PathBuf,
    pub max_input_size: usize,
}

impl Default for StorageOptions {
    fn default() -> Self {
        Self {
            hooks_path: PathBuf::new(),
            max_input_size: 0,
        }
    }
}

/// A guard that holds the per-repository filesystem lock.
///
/// It holds two locks: an in-process [`tokio::sync::Mutex`] and, on Unix, an
/// exclusive `flock` on `<storage-root>/locks/<repository id>`. The mutex
/// serialises tasks inside one process; the file lock serialises **separate
/// processes** that act on the same storage root — the server's reconciler
/// (trash purge) and the `githearth repository restore` CLI, which is its own
/// process and performs the trash → `repositories/` rename itself.
///
/// Callers acquire it with [`Storage::lock_repository`] and **must** move the
/// guard into the `spawn_blocking` closure that performs the directory
/// operation.  Moving the guard into the blocking worker prevents a cancelled
/// request from dropping the lock while the directory operator is still
/// running.
pub struct RepositoryGuard {
    /// In-process half: the same mutex [`Storage::repository_lock`] returns.
    _mutex: tokio::sync::OwnedMutexGuard<()>,
    /// Inter-process half. Closing the descriptor releases the `flock`; the
    /// explicit struct field keeps it open for the guard's whole lifetime.
    #[cfg(unix)]
    _file: std::fs::File,
}

/// Durable repository storage.
///
/// All public methods on this type are lock-free — they do **not** acquire
/// the per-repository filesystem lock internally.  Callers are responsible
/// for acquiring the lock via [`Storage::lock_repository`] before calling
/// [`create`](Storage::create), [`trash`](Storage::trash), [`restore`](Storage::restore),
/// or [`orphan`](Storage::orphan), and for moving the resulting
/// [`RepositoryGuard`] into the `spawn_blocking` closure that performs the
/// directory operation.
pub struct Storage {
    root: PathBuf,
    options: StorageOptions,
    locks: Mutex<HashMap<Uuid, Weak<tokio::sync::Mutex<()>>>>,
}

fn simple(id: Uuid) -> String {
    id.simple().to_string()
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}

/// Open (creating if needed) `<root>/locks/<id>` and take an exclusive
/// `flock` on it, blocking until another process releases it.
///
/// The lock directory is created here as well as by [`Storage::open`] so a
/// storage opened read-only (the `githearth check` CLI) can still be locked
/// if a caller needs to.
#[cfg(unix)]
fn lock_file(root: &Path, repository: Uuid) -> io::Result<fs::File> {
    let dir = root.join("locks");
    fs::create_dir_all(&dir)?;
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(simple(repository)))?;
    loop {
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive) {
            Ok(()) => return Ok(file),
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(not(unix))]
fn sync_dir(_: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn fsync_tree(root: &Path) -> io::Result<()> {
    fn collect(dir: &Path, dirs: &mut Vec<PathBuf>) -> io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                collect(&entry.path(), dirs)?;
            }
        }
        dirs.push(dir.to_path_buf());
        Ok(())
    }
    let mut dirs = Vec::new();
    collect(root, &mut dirs)?;
    for dir in dirs {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn fsync_tree(_: &Path) -> io::Result<()> {
    Ok(())
}

fn mkdir0700(path: &Path) -> Result<(), StorageError> {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

impl Storage {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with(root, StorageOptions::default())
    }

    pub fn open_with(
        root: impl AsRef<Path>,
        options: StorageOptions,
    ) -> Result<Self, StorageError> {
        fs::create_dir_all(root.as_ref())?;
        let storage = Self::open_root(root, options)?;
        for sub in ["repositories", "tmp", "trash", "orphans", "locks"] {
            mkdir0700(&storage.root.join(sub))?;
        }
        Ok(storage)
    }

    /// Construct a storage handle without initializing any Git directories.
    pub fn open_root(
        root: impl AsRef<Path>,
        options: StorageOptions,
    ) -> Result<Self, StorageError> {
        let root = root.as_ref();
        let metadata = fs::symlink_metadata(root)?;
        if !metadata.is_dir() {
            return Err(StorageError::Invalid(
                "storage root must be a directory and must not be a symlink".into(),
            ));
        }
        Ok(Self {
            root: fs::canonicalize(root)?,
            options,
            locks: Mutex::new(HashMap::new()),
        })
    }

    /// Read-only open: does not create, chmod, or modify anything on disk.
    pub fn open_existing(root: impl AsRef<Path>) -> Result<Self, StorageError> {
        let root_ref = root.as_ref();
        if !root_ref.is_dir() {
            return Err(StorageError::Invalid(
                "storage root does not exist or is not a directory".into(),
            ));
        }
        if fs::symlink_metadata(root_ref)?.file_type().is_symlink() {
            return Err(StorageError::Invalid(
                "storage root must not be a symlink".into(),
            ));
        }
        let root = fs::canonicalize(root_ref)?;
        let repos = root.join("repositories");
        if !repos.is_dir() {
            return Err(StorageError::Invalid(
                "storage root has no repositories/ directory".into(),
            ));
        }
        if fs::symlink_metadata(&repos)?.file_type().is_symlink() {
            return Err(StorageError::Invalid(
                "repositories/ must not be a symlink".into(),
            ));
        }
        Ok(Self {
            root,
            options: StorageOptions::default(),
            locks: Mutex::new(HashMap::new()),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the per-repository lock for `repository`, creating it if the
    /// [`Weak`] is dead or missing.
    ///
    /// This is only the **in-process** half of [`Storage::lock_repository`]:
    /// it does not exclude another process.  Production callers must use
    /// [`Storage::lock_repository`], which also takes the inter-process
    /// `flock`.
    ///
    /// Two calls for the same id while any [`Arc`] is alive return the same
    /// mutex ([`Arc::ptr_eq`]); different ids never block each other.
    ///
    /// Dead [`Weak`] entries are pruned while the map lock is held, so the
    /// map never grows without bound.
    ///
    /// The returned lock is **not** acquired by this function — the caller
    /// must acquire it with `.lock_owned().await` (async) or
    /// `.blocking_lock_owned()` (sync) and move the resulting
    /// [`RepositoryGuard`] into the `spawn_blocking` closure.
    ///
    /// # Lock ordering
    ///
    /// The repository lock MUST be acquired **before** any database pool
    /// connection.  Never await this lock while holding a pool connection.
    /// The API follows this order (lock then connection); the reconciler
    /// must do the same to avoid deadlock on a single-connection pool.
    pub fn repository_lock(&self, repository: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Prune dead entries while we hold the lock.
        map.retain(|_, w| w.strong_count() > 0);
        // If a live entry exists, upgrade and return the same Arc.
        if let Some(arc) = map.get(&repository).and_then(|w| w.upgrade()) {
            return arc;
        }
        // Create a new mutex, store a Weak to it, and return the Arc.
        let arc = Arc::new(tokio::sync::Mutex::new(()));
        map.insert(repository, Arc::downgrade(&arc));
        arc
    }

    /// Acquire the per-repository filesystem lock for every action that moves
    /// or removes a repository directory.
    ///
    /// Takes the in-process mutex ([`Storage::repository_lock`]) first, then
    /// blocks for the inter-process `flock`.  Both are held by the returned
    /// [`RepositoryGuard`]; move it into the `spawn_blocking` closure that
    /// performs the directory operation.
    ///
    /// The file lock is what makes the server's trash purge and a CLI restore
    /// mutually exclusive: they are different processes, so an in-process
    /// mutex alone lets `remove_dir_all` delete entries out of a directory
    /// that is being renamed into `repositories/`, losing restored objects.
    ///
    /// # Lock ordering
    ///
    /// As with [`Storage::repository_lock`], acquire this **before** any
    /// database pool connection.
    pub async fn lock_repository(&self, repository: Uuid) -> Result<RepositoryGuard, StorageError> {
        let mutex = self.repository_lock(repository).lock_owned().await;
        #[cfg(unix)]
        {
            let root = self.root.clone();
            tokio::task::spawn_blocking(move || {
                // Keep ownership in the worker if a deadline cancels the
                // caller while the file lock is held by another process.
                let file = lock_file(&root, repository)?;
                Ok(RepositoryGuard {
                    _mutex: mutex,
                    _file: file,
                })
            })
            .await
            .map_err(|_| StorageError::Invalid("repository lock task panicked".to_owned()))?
        }
        #[cfg(not(unix))]
        {
            Ok(RepositoryGuard { _mutex: mutex })
        }
    }

    /// Number of entries currently in the lock map (including dead [`Weak`]
    /// entries that have not yet been pruned).
    #[doc(hidden)]
    pub fn lock_entries(&self) -> usize {
        self.locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    pub fn repository_path(&self, repository: Uuid) -> PathBuf {
        let id = simple(repository);
        self.root
            .join("repositories")
            .join(&id[..2])
            .join(format!("{id}.git"))
    }

    /// Verified canonical path of a repository's Git directory, for read-only
    /// browsing. Errors (including a missing directory) are the caller's to
    /// map; no detail about the filesystem layout is exposed here.
    pub fn read_path(&self, repository: Uuid) -> Result<PathBuf, StorageError> {
        self.verified_dir(&self.repository_path(repository))
    }

    /// Open request-local object access without acquiring the writer lock.
    pub fn local_repository<'a>(
        &self,
        repository: Uuid,
        scratch: &'a ScratchDir,
        deadline: std::time::Instant,
    ) -> Result<crate::browse::LocalRepository<'a>, StorageError> {
        crate::browse::LocalRepository::open(&self.read_path(repository)?, scratch, deadline)
    }

    #[cfg(test)]
    pub(crate) fn local_repository_at<'a>(
        &self,
        repo: &Path,
        scratch: &'a ScratchDir,
        deadline: std::time::Instant,
    ) -> Result<crate::browse::LocalRepository<'a>, StorageError> {
        crate::browse::LocalRepository::open(repo, scratch, deadline)
    }

    /// Whether the repository's Git directory currently exists on disk. A
    /// deleted (or never-created) repository has no directory, so callers that
    /// only need a tip can treat a gone source repository as "no branch"
    /// instead of a storage error.
    pub fn has_repository(&self, repository: Uuid) -> bool {
        self.repository_path(repository).is_dir()
    }

    fn tmp_path(&self, operation: Uuid) -> PathBuf {
        self.root.join("tmp").join(simple(operation))
    }

    /// `<dir>/<id>.<secs>.git`, bumping `secs` past any existing entry so two moves of
    /// the same repository within one second cannot collide.
    fn timestamped_path(&self, dir: &str, repository: Uuid, now: u64) -> PathBuf {
        (now..)
            .map(|secs| {
                self.root
                    .join(dir)
                    .join(format!("{}.{}.git", simple(repository), secs))
            })
            .find(|path| !path.exists())
            .expect("an unused timestamp exists")
    }

    fn trash_path(&self, repository: Uuid, now: u64) -> PathBuf {
        self.timestamped_path("trash", repository, now)
    }

    fn orphan_path(&self, repository: Uuid, now: u64) -> PathBuf {
        self.timestamped_path("orphans", repository, now)
    }

    /// Read-only check that the repository's Git directory is a real directory
    /// inside the storage root and can be listed. A transfer changes no bytes on
    /// disk, so this is all it needs from storage: it proves the history it is
    /// moving is there and readable before anything in the database changes.
    /// Errors are the caller's to map; no layout detail is returned.
    pub fn repository_paths_ok(&self, repository: Uuid) -> Result<(), StorageError> {
        let path = self.read_path(repository)?;
        // A directory that cannot be listed is not a repository a move could
        // leave usable; this reads one entry and fails on EACCES.
        let mut entries = fs::read_dir(&path)?;
        let _ = entries.next();
        Ok(())
    }

    fn verified_dir(&self, path: &Path) -> Result<PathBuf, StorageError> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_dir() {
            return Err(StorageError::Invalid(
                "storage path must be a real directory, not a symlink".into(),
            ));
        }
        let canonical = fs::canonicalize(path)?;
        if !canonical.starts_with(&self.root) {
            return Err(StorageError::Invalid(
                "path escaped the configured storage root".into(),
            ));
        }
        Ok(canonical)
    }

    fn ensure_parent(&self, path: &Path) -> Result<PathBuf, StorageError> {
        let parent = path
            .parent()
            .ok_or_else(|| StorageError::Invalid("path has no parent".into()))?;
        fs::create_dir_all(parent)?;
        self.verified_dir(parent)
    }

    fn sync_ancestors(&self, path: &Path) -> Result<(), StorageError> {
        let mut dir = path.parent();
        while let Some(d) = dir {
            if d == self.root {
                break;
            }
            sync_dir(d)?;
            dir = d.parent();
        }
        Ok(())
    }

    fn configure(&self, repo: &Path) -> Result<(), StorageError> {
        let max_input_size = self.options.max_input_size.to_string();
        let configs = [
            ("core.fsync", "objects,derived-metadata,reference"),
            ("core.fsyncMethod", "fsync"),
            ("receive.fsckObjects", "true"),
            ("transfer.fsckObjects", "true"),
            ("receive.denyNonFastForwards", "false"),
            ("receive.denyDeletes", "false"),
            ("receive.maxInputSize", max_input_size.as_str()),
            ("gc.auto", "0"),
        ];
        for (key, value) in configs {
            checked(
                git()
                    .arg("--git-dir")
                    .arg(repo)
                    .args(["config", key, value])
                    .output()?,
            )?;
        }
        if !self.options.hooks_path.as_os_str().is_empty() {
            checked(
                git()
                    .arg("--git-dir")
                    .arg(repo)
                    .args(["config", "core.hooksPath"])
                    .arg(&self.options.hooks_path)
                    .output()?,
            )?;
        }
        Ok(())
    }

    pub fn create(
        &self,
        repository: Uuid,
        operation: Uuid,
        format: ObjectFormat,
    ) -> Result<PathBuf, StorageError> {
        let final_path = self.repository_path(repository);
        if let Ok(existing) = self.verified_dir(&final_path) {
            if detect_object_format(&existing)? == format {
                return Ok(existing);
            }
            return Err(StorageError::Invalid(
                "existing repository has a different object format".into(),
            ));
        }
        let tmp = self.tmp_path(operation);
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir(&tmp)?;
        checked(
            git()
                .args([
                    "-c",
                    "init.defaultBranch=main",
                    "init",
                    "--bare",
                    "--object-format",
                    format.as_str(),
                    "--",
                ])
                .arg(&tmp)
                .output()?,
        )?;
        self.configure(&tmp)?;
        fs::create_dir(tmp.join("githearth"))?;
        fsync_tree(&tmp)?;
        self.ensure_parent(&final_path)?;
        fs::rename(&tmp, &final_path)?;
        self.sync_ancestors(&final_path)?;
        self.verified_dir(&final_path)
    }

    /// Copies every head and tag ref (and the objects they reach) from `source`
    /// into `target`, which must already exist (see [`create`](Storage::create)).
    /// The target keeps its own configuration, hooks and empty journal; only Git
    /// objects and branch/tag refs are brought over. Used to create a fork.
    ///
    /// The source's `HEAD` is mirrored too, so a fork of a repository whose
    /// default branch is not `main` still points its default branch at the same
    /// branch instead of a dangling `main` (which would break `git clone`).
    ///
    /// The caller must hold the target repository's lock (and, to be safe
    /// against concurrent pushes, the source's) before calling this.
    pub fn fetch_refs(&self, target: Uuid, source: Uuid) -> Result<(), StorageError> {
        let target_path = self.verified_dir(&self.repository_path(target))?;
        let source_path = self.verified_dir(&self.repository_path(source))?;
        checked(
            git()
                .arg("--git-dir")
                .arg(&target_path)
                // A server-managed copy, not a user push: skip the
                // reference-transaction hook that refuses internal ref writes.
                .args(["-c", "core.hooksPath=/dev/null"])
                .args(["fetch", "--no-write-fetch-head", "--"])
                .arg(&source_path)
                .args(["+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"])
                .output()?,
        )?;
        // Mirror the source's HEAD (symbolic ref, or a detached object id) so
        // the fork's default branch matches the parent's.
        let head = std::fs::read_to_string(source_path.join("HEAD"))?;
        std::fs::write(target_path.join("HEAD"), head)?;
        Ok(())
    }

    /// Fetches one ref (as `refs/...`) and the objects it reaches from `source`
    /// into `target` without creating or moving any ref in the target. Used to
    /// bring a fork's head branch into the target so a merge candidate can be
    /// built there (ADR 0008). The caller must hold the target's lock and, to
    /// be safe against a concurrent push, the source's.
    pub fn fetch_ref(
        &self,
        target: Uuid,
        source: Uuid,
        reference: &str,
    ) -> Result<(), StorageError> {
        let target_path = self.verified_dir(&self.repository_path(target))?;
        let source_path = self.verified_dir(&self.repository_path(source))?;
        checked(
            git()
                .arg("--git-dir")
                .arg(&target_path)
                // Objects only, no target ref is written, but keep the hook
                // disabled so an internal ref write can never run admission.
                .args(["-c", "core.hooksPath=/dev/null"])
                .args(["fetch", "--no-write-fetch-head", "--"])
                .arg(&source_path)
                .arg(reference)
                .output()?,
        )?;
        Ok(())
    }

    /// Whether `repository` stores object `oid`.
    pub fn repository_has_object(&self, repository: Uuid, oid: &str) -> Result<bool, StorageError> {
        if !is_lower_hex(oid.bytes().next().unwrap_or(0)) || !matches!(oid.len(), 40 | 64) {
            return Ok(false);
        }
        let Ok(path) = self.verified_dir(&self.repository_path(repository)) else {
            return Ok(false);
        };
        let output = git()
            .arg("--git-dir")
            .arg(path.join("."))
            .args(["cat-file", "-e", oid])
            .output()?;
        Ok(output.status.success())
    }

    /// Copies the objects `commit` reaches from `source` into `target` and
    /// returns the bytes the target's `objects/` grew by, refusing **before
    /// any change** when that would exceed `max_bytes`.
    ///
    /// This is the plan's "cap on bytes fetched per fork pull request"
    /// (`docs/plan/04-forge-roadmap.md`, housekeeping), with the copy charged
    /// to the target organization because the bytes live in the target. The
    /// bound is measured, not trusted: the missing objects are listed in
    /// `target` (which is a full copy of its fork's history, so its own refs
    /// are the right exclusion), sized from `source`, and summed before the
    /// pack is built. The target's `objects/` growth is measured after as well,
    /// so a fetch that passed the bound but grew the target more still reports
    /// [`StorageError::FetchLimit`].
    ///
    /// The caller holds `target`'s lock. `None` copies without a cap (the
    /// operator/CLI path that has no quota to charge).
    pub fn mirror_objects(
        &self,
        target: Uuid,
        source: Uuid,
        commit: &str,
        max_bytes: Option<u64>,
    ) -> Result<u64, StorageError> {
        let target_path = self.verified_dir(&self.repository_path(target))?;
        let source_path = self.verified_dir(&self.repository_path(source))?;
        if !is_full_oid(commit) {
            return Err(StorageError::Invalid(
                "commit must be a full object id".into(),
            ));
        }
        let missing = missing_objects(&target_path, &source_path, commit)?;
        if missing.is_empty() {
            return Ok(0);
        }
        if let Some(max) = max_bytes {
            let incoming = object_bytes(&source_path, &missing)?;
            if incoming > max {
                return Err(StorageError::FetchLimit { incoming, max });
            }
        }
        let before = dir_size(&target_path.join("objects"), None)?;
        let pack = checked(
            git()
                .arg("--git-dir")
                .arg(&source_path)
                .args(["pack-objects", "--stdout", "--revs", "--delta-base-offset"])
                .arg("--quiet")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .and_then(|mut child| {
                    use std::io::Write;
                    let mut stdin = child.stdin.take().expect("piped stdin");
                    for id in &missing {
                        writeln!(stdin, "{id}")?;
                    }
                    drop(stdin);
                    child.wait_with_output()
                })?,
        )?;
        // `pack-objects` writes a progress-free pack to stdout; the target's
        // indexer verifies every object and writes the pack. No ref is
        // created, no hook runs, and a failed import leaves nothing behind.
        let mut child = git()
            .arg("--git-dir")
            .arg(&target_path)
            .args(["index-pack", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().expect("piped stdin");
            stdin.write_all(&pack)?;
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(StorageError::Git(format!(
                "index-pack: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        let after = dir_size(&target_path.join("objects"), None)?;
        let added = after.saturating_sub(before);
        if let Some(max) = max_bytes
            && added > max
        {
            return Err(StorageError::FetchLimit {
                incoming: added,
                max,
            });
        }
        Ok(added)
    }

    pub fn trash(&self, repository: Uuid) -> Result<PathBuf, StorageError> {
        let source = self.repository_path(repository);
        self.verified_dir(&source)?;
        let target = self.trash_path(repository, now_seconds());
        fs::rename(&source, &target)?;
        self.sync_ancestors(&target)?;
        Ok(target)
    }

    pub fn restore(&self, repository: Uuid, trashed: &Path) -> Result<PathBuf, StorageError> {
        let canonical = self.verified_dir(trashed)?;
        if canonical.parent() != Some(self.root.join("trash").as_path()) {
            return Err(StorageError::Invalid(
                "trashed path is not inside the trash directory".into(),
            ));
        }
        let target = self.repository_path(repository);
        self.ensure_parent(&target)?;
        fs::rename(&canonical, &target)?;
        self.sync_ancestors(&target)?;
        self.verified_dir(&target)
    }

    pub fn orphan(&self, repository: Uuid) -> Result<PathBuf, StorageError> {
        let source = self.repository_path(repository);
        self.verified_dir(&source)?;
        let target = self.orphan_path(repository, now_seconds());
        fs::rename(&source, &target)?;
        self.sync_ancestors(&target)?;
        Ok(target)
    }

    fn timestamped(name: &str) -> Option<(&str, u64)> {
        let stem = name.strip_suffix(".git")?;
        let (id, secs) = stem.rsplit_once('.')?;
        Some((id, secs.parse().ok()?))
    }

    /// One entry in `trash/`. `seconds` is the encoded move time used by the
    /// retention sweep; `repository` is the row id parsed back out of it.
    pub fn list_trash(&self) -> Result<Vec<TrashEntry>, StorageError> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(self.root.join("trash"))? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some((id, secs)) = Self::timestamped(&name)
                && let Ok(repository) = Uuid::parse_str(id)
            {
                entries.push(TrashEntry {
                    repository,
                    seconds: secs,
                    path: entry.path(),
                });
            }
        }
        entries.sort_by_key(|entry| (entry.repository, entry.seconds));
        Ok(entries)
    }

    /// Return the journal-only directory for an expired repository, including
    /// during an interrupted purge that has yet to remove its Git objects.
    pub fn retained_journal(&self, repository: Uuid) -> Result<Option<PathBuf>, StorageError> {
        let root = self.root.join("retained-journals");
        let path = root.join(simple(repository));
        for dir in [&root, &path, &path.join("githearth")] {
            match fs::symlink_metadata(dir) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => {
                    return Err(StorageError::Invalid(
                        "invalid retained journal directory".into(),
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(Some(path))
    }

    /// Move an expired journal before deleting the containing repository.
    /// Call under the repository guard after authenticating the full chain.
    pub fn retain_trash_journal(&self, entry: &TrashEntry) -> Result<(), StorageError> {
        let root = self.root.join("retained-journals");
        let path = root.join(simple(entry.repository));
        let source = entry.path.join("githearth");
        if self.retained_journal(entry.repository)?.is_none() {
            if entry.path.parent() != Some(self.root.join("trash").as_path())
                || self.verified_dir(&source)? != source
            {
                return Err(StorageError::Invalid(
                    "invalid journal retention path".into(),
                ));
            }
            mkdir0700(&root)?;
            mkdir0700(&path)?;
            // Make the destination's ancestors durable before the rename.
            self.sync_ancestors(&path.join("githearth"))?;
            sync_dir(&self.root)?;
            fs::rename(&source, path.join("githearth"))?;
        }
        // Retry these syncs when a previous purge stopped after the rename.
        sync_dir(&path)?;
        sync_dir(&entry.path)?;
        Ok(())
    }

    /// The newest trash entry for `repository`, or `None` when the purge has
    /// already removed it (the restore must then be refused). A delete after a
    /// restore starts a new cycle and adds a newer entry, so newest is the one
    /// the current `deleted` row owns.
    pub fn find_trash(&self, repository: Uuid) -> Result<Option<TrashEntry>, StorageError> {
        if self.retained_journal(repository)?.is_some() {
            return Ok(None);
        }
        Ok(self
            .list_trash()?
            .into_iter()
            .filter(|entry| entry.repository == repository)
            .max_by_key(|entry| entry.seconds))
    }

    /// Remove one trash entry. Used by the reconciler after it has taken the
    /// repository lock and re-checked the row, so a mid-restore move is never
    /// mistaken for an expired entry.
    ///
    /// There is deliberately no batch "purge everything older than" helper:
    /// retention is applied per entry, under the repository lock, after a
    /// status re-read (see `reconcile::reconcile_once`).  A blind sweep would
    /// reintroduce the unlock/remove race this per-entry API prevents.
    pub fn remove_trash_entry(&self, entry: &TrashEntry) -> Result<(), StorageError> {
        fs::remove_dir_all(&entry.path)?;
        Ok(())
    }

    /// Permanently clear a tombstoned repository. The caller holds its
    /// lifecycle lock across removal so trash, restore and create cannot race.
    pub fn erase_repository(&self, repository: Uuid, operation: Uuid) -> Result<(), StorageError> {
        let name = simple(repository);
        let mut paths = vec![
            self.repository_path(repository),
            self.tmp_path(operation),
            self.root.join("retained-journals").join(&name),
        ];
        let mut parents = std::collections::BTreeSet::new();
        for path in &paths {
            parents.extend(
                path.ancestors()
                    .skip(1)
                    .take_while(|p| *p != self.root)
                    .map(Path::to_path_buf),
            );
        }
        for tree in ["trash", "orphans"] {
            let path = self.root.join(tree);
            parents.insert(path.clone());
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                if Self::timestamped(&entry.file_name().to_string_lossy())
                    .is_some_and(|(id, _)| id == name)
                {
                    paths.push(entry.path());
                }
            }
        }
        for path in paths {
            match self.verified_dir(&path) {
                Ok(canonical) if canonical == path => {
                    fs::remove_dir_all(&path)?;
                }
                Ok(_) => return Err(StorageError::Invalid("unexpected erasure path".into())),
                Err(StorageError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        // Retry the parent syncs even when a previous attempt already unlinked
        // the directories. Sync children before their parents.
        for path in parents.into_iter().rev() {
            match self.verified_dir(&path) {
                Ok(canonical) if canonical == path => sync_dir(&path)?,
                Ok(_) => return Err(StorageError::Invalid("unexpected erasure path".into())),
                Err(StorageError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        sync_dir(&self.root)?;
        Ok(())
    }

    pub fn upload_pack(
        &self,
        repository: Uuid,
        mode: PackMode,
        protocol: Option<&str>,
    ) -> Result<std::process::Command, StorageError> {
        let path = self.verified_dir(&self.repository_path(repository))?;
        let mut cmd = crate::git();
        cmd.arg("upload-pack").arg("--strict");
        mode.args(&mut cmd);
        cmd.arg(&path);
        if let Some(proto) = protocol {
            validate_git_protocol(proto)?;
            cmd.env("GIT_PROTOCOL", proto);
        }
        Ok(cmd)
    }

    /// Launch receive-pack and its hooks with the server's inherited resource limits.
    pub fn receive_pack(
        &self,
        repository: Uuid,
        mode: PackMode,
        protocol: Option<&str>,
        hooks_dir: &Path,
    ) -> Result<std::process::Command, StorageError> {
        let path = self.verified_dir(&self.repository_path(repository))?;
        let mut cmd = crate::git();
        // Repositories created before hooks existed still run our hooks.
        if !hooks_dir.as_os_str().is_empty() {
            cmd.arg("-c")
                .arg(format!("core.hooksPath={}", hooks_dir.display()));
        }
        cmd.arg("receive-pack");
        mode.args(&mut cmd);
        cmd.arg(&path);
        if let Some(proto) = protocol {
            validate_git_protocol(proto)?;
            cmd.env("GIT_PROTOCOL", proto);
        }
        Ok(cmd)
    }

    /// Removes stale `*.lock` files under the repository's `refs/` and its
    /// `HEAD.lock` and `packed-refs.lock`, left behind by a killed ref writer.
    ///
    /// The caller holds the per-repository lock or the exclusive cutover lease.
    pub fn remove_stale_locks(&self, repository: Uuid) -> Result<(), StorageError> {
        self.remove_stale_locks_at(&self.repository_path(repository))
    }

    /// Clean the selected live or retained Git directory under the same lock.
    pub fn remove_stale_locks_at(&self, path: &Path) -> Result<(), StorageError> {
        let path = self.verified_dir(path)?;
        remove_lock_file(&path.join("HEAD.lock"))?;
        remove_lock_file(&path.join("packed-refs.lock"))?;
        remove_lock_files_recursively(&path.join("refs"))
    }

    /// Prune empty directories below refs/ after stale lock cleanup, while
    /// holding the exclusive cutover lease. Git requires refs/ itself to exist.
    pub fn prune_empty_ref_dirs_at(&self, path: &Path) -> Result<(), StorageError> {
        let refs = self.verified_dir(path)?.join("refs");
        match fs::symlink_metadata(&refs) {
            Ok(metadata) if metadata.is_dir() => prune_empty_subdirs(&refs)?,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    pub fn scan(&self) -> Result<Scan, StorageError> {
        let mut repositories = Vec::new();
        let mut malformed = Vec::new();
        for pair in fs::read_dir(self.root.join("repositories"))? {
            let pair = pair?;
            let pair_name = pair.file_name();
            let pair_name = pair_name.to_string_lossy();
            if !pair.file_type()?.is_dir() {
                malformed.push(format!("repositories/{pair_name}"));
                continue;
            }
            if pair_name.len() != 2
                || !pair_name
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                malformed.push(format!("repositories/{pair_name}"));
                continue;
            }
            for entry in fs::read_dir(pair.path())? {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if !entry.file_type()?.is_dir() {
                    malformed.push(format!("repositories/{pair_name}/{name}"));
                    continue;
                }
                let stem = match name.strip_suffix(".git") {
                    Some(s) if s.len() == 32 && s.bytes().all(is_lower_hex) => s,
                    _ => {
                        malformed.push(format!("repositories/{pair_name}/{name}"));
                        continue;
                    }
                };
                match Uuid::parse_str(stem) {
                    Ok(id) => repositories.push(id),
                    Err(_) => malformed.push(format!("repositories/{pair_name}/{name}")),
                }
            }
        }
        Ok(Scan {
            repositories,
            malformed,
        })
    }

    /// List every entry under `tmp/`.  Each entry holds the file name and the
    /// parsed operation id, or `None` when the name is not a UUID.
    ///
    /// This is the first phase of two-phase tmp cleanup.  The caller must list
    /// candidates *before* reading the live operation set; see [`clean_tmp`].
    pub fn list_tmp(&self) -> Result<Vec<TmpEntry>, StorageError> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(self.root.join("tmp"))? {
            let entry = entry?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();

            // Reject anything containing a path separator, or equal to `.`/`..`.
            if name_str.contains(std::path::MAIN_SEPARATOR) || name_str == "." || name_str == ".." {
                continue;
            }

            let operation = Uuid::parse_str(&name_str).ok();
            entries.push(TmpEntry {
                name: name_str.into_owned(),
                operation,
            });
        }
        Ok(entries)
    }

    /// Remove tmp entries whose operation is not in `live_operations`.
    ///
    /// **Call-order invariant:** `candidates` MUST have been obtained via
    /// [`list_tmp`] *before* `live_operations` was read.  This guarantees that
    /// any directory already on disk at listing time belongs to a `creating`
    /// row that the live-set query will observe — because the API commits the
    /// row *before* it creates `tmp/<operation>`.
    ///
    /// Scratch directories with a shared lease are skipped. Other entries
    /// whose name is not a UUID cannot belong to a create. An entry that no longer
    /// exists (e.g. the create finished and renamed it) is silently skipped
    /// (`NotFound` is not an error).  Returns the number of entries actually
    /// removed.
    pub fn clean_tmp(
        &self,
        candidates: &[TmpEntry],
        live_operations: &HashSet<Uuid>,
    ) -> Result<usize, StorageError> {
        let mut removed = 0;
        for candidate in candidates {
            let live = candidate
                .operation
                .is_some_and(|id| live_operations.contains(&id));
            if live {
                continue;
            }
            let path = self.root.join("tmp").join(&candidate.name);
            // Keep the exclusive lease through removal, including for old object views.
            let _lease = if candidate.name.starts_with(SCRATCH_PREFIX)
                || candidate.name.starts_with("githearth-objects-")
            {
                let Some(lease) = tmp_lease(
                    &self.root,
                    &candidate.name,
                    rustix::fs::FlockOperation::NonBlockingLockExclusive,
                )?
                else {
                    continue;
                };
                Some(lease)
            } else {
                None
            };
            match fs::remove_dir_all(&path) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // The entry disappeared between list_tmp and now — the
                    // create completed and renamed it, or another reconciler
                    // pass cleaned it.  Not an error.
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(removed)
    }

    /// Create leased scratch for read-only commands (e.g. compare's merge-tree).
    pub fn scratch_dir(&self) -> Result<ScratchDir, StorageError> {
        use std::os::unix::fs::DirBuilderExt;

        let name = format!("{SCRATCH_PREFIX}{}", Uuid::new_v4());
        let path = self.root.join("tmp").join(&name);
        let lease = tmp_lease(
            &self.root,
            &name,
            rustix::fs::FlockOperation::NonBlockingLockShared,
        )?
        .ok_or(StorageError::Timeout)?;
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(ScratchDir {
            path,
            _lease: lease,
        })
    }
}

const SCRATCH_PREFIX: &str = "githearth-scratch-";

fn tmp_lease(
    root: &Path,
    name: &str,
    operation: rustix::fs::FlockOperation,
) -> Result<Option<fs::File>, StorageError> {
    use rustix::fs::{CWD, Mode, OFlags, flock, openat};
    use rustix::io::Errno;

    // Use a bounded set of permanent files so cleanup can remove scratch
    // directories without unlinking a held lock or leaking one file per use.
    let shard = Sha256::digest(name.as_bytes())[0];
    let locks = root.join("locks");
    fs::create_dir_all(&locks)?;
    let file = fs::File::from(
        openat(
            CWD,
            locks.join(format!("scratch-{shard:02x}")),
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(io::Error::from)?,
    );
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("scratch lease is not a regular file").into());
    }
    match flock(&file, operation) {
        Ok(()) => Ok(Some(file)),
        Err(Errno::WOULDBLOCK) => Ok(None),
        Err(error) => Err(io::Error::from(error).into()),
    }
}

/// A fresh scratch directory under `<root>/tmp/`; removed on drop.
pub struct ScratchDir {
    path: PathBuf,
    _lease: fs::File,
}

impl ScratchDir {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// An entry under `trash/`, parsed from its `<id>.<seconds>.git` name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrashEntry {
    pub repository: Uuid,
    pub seconds: u64,
    pub path: PathBuf,
}

/// A single entry under `tmp/` returned by [`Storage::list_tmp`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TmpEntry {
    /// Raw file name (a single path component, never `.` or `..`).
    pub name: String,
    /// Parsed operation id, or `None` when the name is not a valid UUID.
    pub operation: Option<Uuid>,
}

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn is_full_oid(oid: &str) -> bool {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    matches!(oid.len(), 40 | 64) && oid.bytes().all(hex)
}

/// The objects `commit` reaches in `source` that `target` does not hold.
///
/// Both repositories are full copies (a fork holds its parent's history at
/// fork time), so the target's object set is read once with
/// `rev-list --objects --all` and the source's walk is filtered by it. The
/// exclusion runs in the source because a target with an unreachable object
/// that ties its refs together would otherwise make `--not --all` drop the
/// object itself, and a target without the commit cannot resolve it at all.
fn missing_objects(
    target_path: &Path,
    source_path: &Path,
    commit: &str,
) -> Result<Vec<String>, StorageError> {
    let have = checked(
        git()
            .arg("--git-dir")
            .arg(target_path)
            .args(["rev-list", "--objects", "--all"])
            .output()?,
    )?;
    let have: HashSet<String> = String::from_utf8_lossy(&have)
        .lines()
        .filter_map(|line| line.split(' ').next())
        .map(str::to_owned)
        .collect();
    let walked = checked(
        git()
            .arg("--git-dir")
            .arg(source_path)
            .args(["rev-list", "--objects", commit])
            .output()?,
    )?;
    Ok(String::from_utf8_lossy(&walked)
        .lines()
        .filter_map(|line| line.split(' ').next())
        .filter(|id| !id.is_empty() && !have.contains(*id))
        .map(str::to_owned)
        .collect())
}

/// The stored size of `ids` as the target will keep them: each object's type
/// and body length from `cat-file --batch-check` in `source`, plus
/// [`OBJECT_OVERHEAD_BYTES`] of framing. A compressed object is smaller on
/// disk than its body, so this is an upper bound: the cap can only refuse a
/// fetch that might have fit, never let one through that does not.
fn object_bytes(source_path: &Path, ids: &[String]) -> Result<u64, StorageError> {
    let mut child = git()
        .arg("--git-dir")
        .arg(source_path)
        .args(["cat-file", "--batch-check"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()?;
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().expect("piped stdin");
        for id in ids {
            writeln!(stdin, "{id}")?;
        }
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(StorageError::Git(format!(
            "cat-file --batch-check: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let mut total: u64 = 0;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        // "<oid> <type> <size>".
        let mut fields = line.split(' ');
        let (Some(_oid), Some(kind), Some(size)) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(StorageError::Invalid(
                "unexpected cat-file output for an incoming object".into(),
            ));
        };
        let size: u64 = size
            .parse()
            .map_err(|_| StorageError::Invalid("unparseable object size".into()))?;
        total = total
            .saturating_add(size)
            .saturating_add(kind.len() as u64 + 32)
            .saturating_add(OBJECT_OVERHEAD_BYTES);
    }
    Ok(total)
}

/// Per-object framing a loose object costs beyond its body: the type and
/// length header, the two-byte zlib header and checksum, and the fan-out
/// directory entry. Measured at 68.6 bytes per object on the housekeeping
/// repository, which is the number the operator note publishes.
const OBJECT_OVERHEAD_BYTES: u64 = 24;

/// Unlink one lock file, tolerating its absence.
fn remove_lock_file(path: &Path) -> Result<(), StorageError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Recursively unlink `*.lock` files.  Symlinked directories are not followed
/// (their metadata is read without following); a `.lock` symlink is unlinked.
fn remove_lock_files_recursively(dir: &Path) -> Result<(), StorageError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.is_dir() {
            remove_lock_files_recursively(&entry.path())?;
        } else if entry.file_name().to_string_lossy().ends_with(".lock") {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

fn prune_empty_subdirs(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let path = entry.path();
            prune_empty_subdirs(&path)?;
            match fs::remove_dir(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

/// Whether all supplied objects are reachable from the repository's current
/// refs. The walk uses the permanent object store and ignores replace refs.
pub fn objects_already_reachable(
    repo: &Path,
    oids: &[String],
    timeout: std::time::Duration,
) -> Result<bool, StorageError> {
    if oids
        .iter()
        .any(|oid| !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(StorageError::Invalid("expected full object ids".into()));
    }
    let mut command = crate::browse::cmd(repo);
    command.env("GIT_NO_REPLACE_OBJECTS", "1").args([
        "rev-list",
        "--objects",
        "--no-object-names",
        "--not",
        "--all",
        "--not",
        "--stdin",
    ]);
    let result = crate::browse::run_bounded_input(command, oids.join("\n").as_bytes(), 1, timeout)?;
    if !result.success {
        return Err(StorageError::Git(
            String::from_utf8_lossy(&result.stderr).into_owned(),
        ));
    }
    Ok(result.stdout.is_empty() && !result.truncated)
}

/// Size of an object directory excluding receive-pack quarantine directories.
pub fn permanent_objects_size(objects: &Path) -> io::Result<u64> {
    dir_size_filtered(objects, |entry| {
        entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(b"tmp_objdir-incoming-")
    })
}

/// Sum of regular-file lengths in `dir`, recursing into subdirectories.
/// Symlinks are not followed; `excluded_subdir` (if Some) is skipped entirely.
pub fn dir_size(dir: &Path, excluded_subdir: Option<&Path>) -> io::Result<u64> {
    dir_size_filtered(dir, |entry| {
        excluded_subdir.is_some_and(|ex| entry.path() == ex)
    })
}

fn dir_size_filtered(dir: &Path, exclude: impl Fn(&fs::DirEntry) -> bool) -> io::Result<u64> {
    let mut total = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if exclude(&entry) && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        let ft = metadata.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            total += dir_size(&entry.path(), None)?;
        } else {
            total += metadata.len();
        }
    }
    Ok(total)
}

/// How `upload-pack` / `receive-pack` talk to the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackMode {
    /// Smart HTTP: the ref advertisement only.
    Advertise,
    /// Smart HTTP: one stateless request/response after the advertisement.
    Rpc,
    /// SSH: one bidirectional session, advertisement first.
    Session,
}

impl PackMode {
    fn args(self, cmd: &mut std::process::Command) {
        match self {
            PackMode::Advertise => cmd.args(["--stateless-rpc", "--advertise-refs"]),
            PackMode::Rpc => cmd.arg("--stateless-rpc"),
            PackMode::Session => cmd,
        };
    }
}

pub fn validate_git_protocol(value: &str) -> Result<(), StorageError> {
    if value.is_empty() || value.len() > 256 {
        return Err(StorageError::Invalid(
            "GIT_PROTOCOL must be 1..256 bytes".into(),
        ));
    }
    for part in value.split(':') {
        match part {
            "version=0" | "version=1" | "version=2" => {}
            other => {
                return Err(StorageError::Invalid(format!(
                    "unsupported GIT_PROTOCOL component: {other}"
                )));
            }
        }
    }
    Ok(())
}

/// Current `refs/heads/*` and `refs/tags/*` as `refname -> ObjectId`, for
/// journal classification.
pub fn read_refs(repo_path: &Path) -> Result<HashMap<String, ObjectId>, StorageError> {
    let output = checked(
        git()
            .arg("--git-dir")
            .arg(repo_path)
            .args(["for-each-ref", "--format=%(objectname) %(refname)"])
            .args(["refs/heads/", "refs/tags/"])
            .output()?,
    )?;
    let text = String::from_utf8(output)
        .map_err(|e| StorageError::Invalid(format!("non-UTF-8 ref output: {e}")))?;
    let mut refs = HashMap::new();
    for line in text.lines() {
        let (oid, name) = line
            .split_once(' ')
            .ok_or_else(|| StorageError::Invalid("unexpected ref record".into()))?;
        refs.insert(
            name.to_owned(),
            oid.parse()
                .map_err(|e: githearth_core::InvalidId| StorageError::Invalid(e.to_string()))?,
        );
    }
    Ok(refs)
}

impl Storage {
    fn run(&self, repository: &RepositoryId, args: &[&str]) -> Result<Vec<u8>, StorageError> {
        let uuid = Uuid::parse_str(&repository.to_string())
            .map_err(|e| StorageError::Invalid(e.to_string()))?;
        let path = self.verified_dir(&self.repository_path(uuid))?;
        checked(git().arg("--git-dir").arg(&path).args(args).output()?)
    }
}

impl RepositoryReader for Storage {
    type Error = StorageError;

    fn list_refs(&self, repository: &RepositoryId) -> Result<Vec<GitRef>, StorageError> {
        let bytes = self.run(
            repository,
            &[
                "for-each-ref",
                "--format=%(objectname) %(refname)",
                "refs/heads/",
                "refs/tags/",
            ],
        )?;
        let text = String::from_utf8(bytes).map_err(|e| StorageError::Invalid(e.to_string()))?;
        text.lines()
            .map(|line| {
                let (oid, name) = line
                    .split_once(' ')
                    .ok_or_else(|| StorageError::Invalid("unexpected ref record".into()))?;
                Ok(GitRef {
                    name: name.to_owned(),
                    target: oid.parse().map_err(|e: githearth_core::InvalidId| {
                        StorageError::Invalid(e.to_string())
                    })?,
                })
            })
            .collect()
    }

    fn read_blob(
        &self,
        repository: &RepositoryId,
        object: &ObjectId,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        let oid = object.to_string();
        if self.run(repository, &["cat-file", "-t", &oid])? != b"blob\n" {
            return Err(StorageError::Invalid(
                "requested object is not a blob".into(),
            ));
        }
        let size_bytes = self.run(repository, &["cat-file", "-s", &oid])?;
        let size: u64 = String::from_utf8_lossy(&size_bytes)
            .trim()
            .parse()
            .map_err(|_| StorageError::Invalid("invalid blob size".into()))?;
        if size > max_bytes as u64 {
            return Err(StorageError::TooLarge {
                size,
                limit: max_bytes,
            });
        }
        let data = self.run(repository, &["cat-file", "blob", &oid])?;
        if data.len() as u64 != size {
            return Err(StorageError::Invalid("blob length mismatch".into()));
        }
        Ok(data)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Scan {
    pub repositories: Vec<Uuid>,
    pub malformed: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Problem {
    pub subject: String,
    pub message: String,
}

impl Storage {
    pub fn check(&self) -> Result<(usize, Vec<Problem>), StorageError> {
        let mut problems = Vec::new();
        let scan = self.scan()?;
        for m in &scan.malformed {
            problems.push(Problem {
                subject: m.clone(),
                message: "malformed entry".to_owned(),
            });
        }
        for repo_id in &scan.repositories {
            let repo_path = self.repository_path(*repo_id);
            let subject = repo_id.simple().to_string();
            let output = git()
                .arg("--git-dir")
                .arg(&repo_path)
                .args(["fsck", "--full", "--no-progress", "--no-dangling"])
                .output()?;
            if !output.status.success() {
                let first_line = String::from_utf8_lossy(&output.stderr)
                    .lines()
                    .next()
                    .unwrap_or("git fsck failed")
                    .to_owned();
                problems.push(Problem {
                    subject: subject.clone(),
                    message: first_line,
                });
            }
            match journal::verify(&repo_path) {
                Ok(_) => {}
                Err(e) => problems.push(Problem {
                    subject: subject.clone(),
                    message: format!("journal: {e}"),
                }),
            }
        }
        Ok((scan.repositories.len(), problems))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn dir_size_nested_files() {
        let tmp = std::env::temp_dir().join(format!("githearth-dirsize-{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("a/b")).unwrap();
        fs::write(tmp.join("a/b/c.txt"), [0u8; 100]).unwrap();
        fs::write(tmp.join("a/b/d.txt"), [0u8; 50]).unwrap();
        assert_eq!(dir_size(&tmp, None).unwrap(), 150);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dir_size_empty_dir() {
        let tmp = std::env::temp_dir().join(format!("githearth-dirsize-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        assert_eq!(dir_size(&tmp, None).unwrap(), 0);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dir_size_symlink_not_followed() {
        let tmp = std::env::temp_dir().join(format!("githearth-dirsize-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("real.txt"), [0u8; 42]).unwrap();
        std::os::unix::fs::symlink(tmp.join("real.txt"), tmp.join("link.txt")).unwrap();
        assert_eq!(dir_size(&tmp, None).unwrap(), 42);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dir_size_excluded_subdir() {
        let tmp = std::env::temp_dir().join(format!("githearth-dirsize-{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("keep")).unwrap();
        fs::create_dir_all(tmp.join("skip")).unwrap();
        fs::write(tmp.join("keep/a.txt"), [0u8; 100]).unwrap();
        fs::write(tmp.join("skip/b.txt"), [0u8; 999]).unwrap();
        assert_eq!(dir_size(&tmp, Some(&tmp.join("skip"))).unwrap(), 100);
        let _ = fs::remove_dir_all(&tmp);
    }
}
