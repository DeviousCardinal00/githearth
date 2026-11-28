//! Read-only repository browsing: refs, trees, blobs, commits and diffs.
//!
//! Every Git process runs through the sanitized [`crate::git`] command with
//! its stdout read capped and the caller-supplied deadline enforced by
//! killing the child on overrun. Output is parsed from NUL-separated formats;
//! user-controlled paths and revisions are validated before Git sees them.

use crate::{StorageError, git, layout::RepositoryGuard};
use githearth_core::{ObjectId, RevisionId};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, symlink};
use std::os::unix::process::CommandExt;

use rustix::fs::{AtFlags, CWD, Dir, FileType, FlockOperation, Mode, OFlags, linkat, openat};
use rustix::process::{Pid, Signal, kill_process_group};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

/// Largest blob we will ever read into memory.
pub const MAX_BLOB_BYTES: usize = 1 << 20;
/// Largest diff patch we will emit.
pub const MAX_PATCH_BYTES: usize = 1 << 20;
/// Largest output of a metadata/listing command.
pub const MAX_OUTPUT_BYTES: usize = 1 << 20;
/// Most files reported per commit diff.
pub const MAX_DIFF_FILES: usize = 300;
/// Largest user-facing log page.
pub const MAX_LOG_LIMIT: usize = 100;
/// Most commits reported by a comparison's commit list.
pub const MAX_COMPARE_COMMITS: usize = 250;

pub fn valid_rev(rev: &str) -> bool {
    !rev.is_empty()
        && !rev.starts_with('-')
        && !rev.contains("..")
        && !rev.contains(':')
        && !rev.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.starts_with('/')
        && !path.contains('\0')
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

pub(crate) fn cmd(repo: &Path) -> Command {
    repo_cmd(git(), repo)
}

fn repo_cmd(mut c: Command, repo: &Path) -> Command {
    c.arg("--git-dir")
        .arg(repo)
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        // Older supported Git versions can still attempt a promisor fetch.
        .env("GIT_ALLOW_PROTOCOL", "");
    c
}

fn immutable_cmd(repo: &Path) -> Command {
    let mut command = cmd(repo);
    command.arg("--no-replace-objects");
    command
}

// Git reconstructs packed deltas before streaming any bytes. Bound individual
// allocations even on hosts without an enforceable address-space limit, and
// keep pack windows and cached delta bases small.
const MAX_GIT_ALLOCATION: usize = 32 << 20;

fn bounded_object_cmd(repo: &Path) -> Command {
    #[cfg(target_os = "linux")]
    let command = {
        // The script is fixed, and Git arguments are passed as positional
        // parameters. exec preserves the PID so the deadline can kill Git.
        let mut command = Command::new("/bin/sh");
        crate::configure_git(&mut command);
        command.args([
            "-c",
            r#"ulimit -Sv 262144 || exit 125; exec git "$@""#,
            "git",
        ]);
        command
    };
    #[cfg(not(target_os = "linux"))]
    let command = git();

    let mut command = repo_cmd(command, repo);
    command
        .env("GIT_ALLOC_LIMIT", MAX_GIT_ALLOCATION.to_string())
        .args([
            "-c",
            "core.deltaBaseCacheLimit=1",
            "-c",
            "core.packedGitWindowSize=16m",
            "-c",
            "core.packedGitLimit=64m",
        ]);
    command
}

fn bounded_immutable_cmd(repo: &Path) -> Command {
    let mut command = bounded_object_cmd(repo);
    command.arg("--no-replace-objects");
    command
}

// Keep a bounded set of immutable views across requests. The reconciler also
// sweeps these scratch directories, including ones left by a previous process.
const MAX_CACHED_OBJECT_VIEWS: usize = 8;
pub(crate) const OBJECT_VIEW_PREFIX: &str = "githearth-objects-";

#[derive(Default)]
pub(crate) struct LocalObjectCache {
    state: Arc<Mutex<ObjectViews>>,
}

#[derive(Default)]
struct ObjectViews {
    entries: VecDeque<(PathBuf, Arc<LocalObjectView>)>,
    builds: HashMap<PathBuf, Arc<ObjectViewBuild>>,
}

#[derive(Default)]
struct ObjectViewBuild {
    generation: Option<Weak<RepositoryGuard>>,
    result: Mutex<Option<Result<(), StorageError>>>,
    ready: Condvar,
}

impl ObjectViewBuild {
    fn wait(&self, deadline: Instant) -> Result<(), StorageError> {
        let mut result = self.result.lock().unwrap();
        while result.is_none() {
            (result, _) = self
                .ready
                .wait_timeout(result, remaining(deadline)?)
                .unwrap();
        }
        remaining(deadline)?;
        match result.as_ref().unwrap() {
            Ok(()) => Ok(()),
            Err(StorageError::Timeout) => Err(StorageError::Timeout),
            Err(error) => Err(StorageError::Invalid(error.to_string())),
        }
    }
}

// Git publishes loose objects and pack/index files by linking or renaming
// them into place. Track directory changes without visiting individual files.
#[derive(PartialEq, Eq)]
struct DirectoryStamp {
    device: u64,
    inode: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl From<fs::Metadata> for DirectoryStamp {
    fn from(meta: fs::Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

#[derive(PartialEq, Eq)]
struct ObjectStoreStamp {
    root: DirectoryStamp,
    directories: BTreeMap<OsString, DirectoryStamp>,
}

fn object_directory(name: &[u8]) -> bool {
    name == b"pack" || (name.len() == 2 && name.iter().all(u8::is_ascii_hexdigit))
}

impl ObjectStoreStamp {
    fn read(objects: &Path, deadline: Option<Instant>) -> Result<Self, StorageError> {
        let root = fs::symlink_metadata(objects)?;
        if !root.is_dir() {
            return Err(StorageError::Invalid("invalid object directory".into()));
        }
        let mut directories = BTreeMap::new();
        for entry in fs::read_dir(objects)? {
            if let Some(deadline) = deadline {
                remaining(deadline)?;
            }
            let entry = entry?;
            let name = entry.file_name();
            if object_directory(name.as_bytes()) {
                match fs::symlink_metadata(entry.path()) {
                    Ok(meta) if meta.is_dir() => {
                        directories.insert(name, meta.into());
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(Self {
            root: root.into(),
            directories,
        })
    }
}

impl LocalObjectCache {
    pub(crate) fn building_generation(&self, repo: &Path) -> Option<Arc<RepositoryGuard>> {
        self.state
            .lock()
            .unwrap()
            .builds
            .get(repo)?
            .generation
            .as_ref()?
            .upgrade()
    }

    fn view(
        &self,
        repo: &Path,
        scratch_root: &Path,
        deadline: Instant,
        generation: Option<&Arc<RepositoryGuard>>,
    ) -> Result<(Arc<LocalObjectView>, fs::File), StorageError> {
        loop {
            remaining(deadline)?;
            let stamp = ObjectStoreStamp::read(&repo.join("objects"), Some(deadline))?;
            let build = {
                let mut state = self.state.lock().unwrap();
                if let Some(index) = state
                    .entries
                    .iter()
                    .position(|(path, view)| path == repo && view.stamp == stamp)
                {
                    let entry = state.entries.remove(index).expect("cached object view");
                    if let Some(lease) = entry.1.lease()? {
                        let view = Arc::clone(&entry.1);
                        state.entries.push_front(entry);
                        return Ok((view, lease));
                    }
                }
                if let Some(build) = state.builds.get(repo) {
                    Arc::clone(build)
                } else {
                    self.start_build(&mut state, repo, scratch_root, stamp, generation.cloned())?
                }
            };
            build.wait(deadline)?;
        }
    }

    // Populate the shared cache independently of any request's deadline.
    // Deduplicate by repository and bound the number of concurrent scans.
    fn start_build(
        &self,
        state: &mut ObjectViews,
        repo: &Path,
        scratch_root: &Path,
        stamp: ObjectStoreStamp,
        generation: Option<Arc<RepositoryGuard>>,
    ) -> Result<Arc<ObjectViewBuild>, StorageError> {
        if state.builds.len() >= MAX_CACHED_OBJECT_VIEWS {
            return Err(StorageError::Timeout);
        }
        let build = Arc::new(ObjectViewBuild {
            generation: generation.as_ref().map(Arc::downgrade),
            ..ObjectViewBuild::default()
        });
        let completion = Arc::clone(&build);
        let cache = Arc::clone(&self.state);
        let repo = repo.to_owned();
        let scratch_root = scratch_root.to_owned();
        let build_repo = repo.clone();
        std::thread::Builder::new().spawn(move || {
            let objects = build_repo.join("objects");
            // Receive-pack and maintenance take this same lock. Hold it
            // through publication even if the request waiting on us expires.
            let result = LocalObjectView::build(&objects, &scratch_root, stamp);
            let mut state = cache.lock().unwrap();
            let mut discarded = None;
            let result = result.map(|(view, _lease)| {
                if let Some(index) = state
                    .entries
                    .iter()
                    .position(|(path, _)| path == &build_repo)
                {
                    discarded = state.entries.remove(index);
                } else if state.entries.len() == MAX_CACHED_OBJECT_VIEWS {
                    discarded = state.entries.pop_back();
                }
                state
                    .entries
                    .push_front((build_repo.clone(), Arc::new(view)));
            });
            *completion.result.lock().unwrap() = Some(result);
            state.builds.remove(&build_repo);
            completion.ready.notify_all();
            drop(state);
            drop(generation);
            drop(discarded);
        })?;
        state.builds.insert(repo, Arc::clone(&build));
        Ok(build)
    }
}

struct LocalObjectView {
    path: PathBuf,
    stamp: ObjectStoreStamp,
}

impl LocalObjectView {
    fn build(
        objects: &Path,
        scratch_root: &Path,
        stamp: ObjectStoreStamp,
    ) -> Result<(Self, fs::File), StorageError> {
        let (path, lease) = crate::layout::leased_tmp_dir(scratch_root, OBJECT_VIEW_PREFIX)?;
        let view = Self { path, stamp };
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let objects = openat(CWD, objects, flags, Mode::empty()).map_err(std::io::Error::from)?;
        for name in view.stamp.directories.keys() {
            let pack = name == "pack";
            let directory = match openat(&objects, name, flags, Mode::empty()) {
                Ok(directory) => directory,
                Err(
                    rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP,
                ) => continue,
                Err(error) => return Err(std::io::Error::from(error).into()),
            };
            let dest = view.path.join(name);
            fs::create_dir(&dest)?;
            for file in Dir::read_from(&directory).map_err(std::io::Error::from)? {
                let file = file.map_err(std::io::Error::from)?;
                let name = file.file_name().to_bytes();
                let object_file = if pack {
                    name.starts_with(b"pack-")
                        && (name.ends_with(b".pack") || name.ends_with(b".idx"))
                } else {
                    matches!(name.len(), 38 | 62) && name.iter().all(u8::is_ascii_hexdigit)
                };
                if !object_file
                    || !matches!(file.file_type(), FileType::RegularFile | FileType::Unknown)
                {
                    continue;
                }
                let target = dest.join(std::ffi::OsStr::from_bytes(name));
                // linkat without SYMLINK_FOLLOW pins the directory entry. Verify
                // the linked inode too, in case it changed during enumeration.
                match linkat(&directory, file.file_name(), CWD, &target, AtFlags::empty()) {
                    Ok(()) => {
                        if !fs::symlink_metadata(&target)?.is_file() {
                            fs::remove_file(target)?;
                        }
                    }
                    Err(rustix::io::Errno::NOENT) => {}
                    Err(error) => return Err(std::io::Error::from(error).into()),
                }
            }
        }
        Ok((view, lease))
    }

    // A request holds a shared lock until its last Git command exits. The
    // scratch sweeper can reclaim idle views, including after a restart.
    fn lease(&self) -> Result<Option<fs::File>, StorageError> {
        crate::layout::tmp_lease(&self.path, FlockOperation::NonBlockingLockShared)
    }
}

impl Drop for LocalObjectView {
    fn drop(&mut self) {
        // Unlinking a large view can take longer than the request's Git budget.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let path = std::mem::take(&mut self.path);
            runtime.spawn_blocking(move || {
                let _ = fs::remove_dir_all(path);
            });
        } else {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Request-local Git metadata plus a verified, reusable object directory.
pub struct LocalRepository<'a> {
    path: PathBuf,
    _scratch: &'a crate::layout::ScratchDir,
    deadline: Instant,
    objects: Arc<LocalObjectView>,
    _lease: fs::File,
    scoped: bool,
    _generation: Option<Arc<RepositoryGuard>>,
}

impl<'a> LocalRepository<'a> {
    pub(crate) fn open(
        repo: &Path,
        scratch: &'a crate::layout::ScratchDir,
        scratch_root: &Path,
        cache: &LocalObjectCache,
        deadline: Instant,
        scoped: bool,
        generation: Option<Arc<RepositoryGuard>>,
    ) -> Result<Self, StorageError> {
        remaining(deadline)?;
        let repo = repo.canonicalize()?;
        let (objects, lease) = cache.view(&repo, scratch_root, deadline, generation.as_ref())?;
        let path = scratch.path().join("repository");
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let local = Self {
            path,
            _scratch: scratch,
            deadline,
            objects,
            _lease: lease,
            scoped,
            _generation: generation,
        };
        fs::copy(repo.join("HEAD"), local.path.join("HEAD"))?;
        for name in [
            "config",
            "refs",
            "packed-refs",
            "reftable",
            "shallow",
            "logs",
        ] {
            symlink(repo.join(name), local.path.join(name))?;
        }
        symlink(&local.objects.path, local.path.join("objects"))?;
        remaining(deadline)?;
        Ok(local)
    }

    fn path(&self) -> &Path {
        &self.path
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn check_deadline(&self) -> Result<(), StorageError> {
        remaining(self.deadline).map(|_| ())
    }

    fn commands(&self) -> BrowseCommands<'_> {
        BrowseCommands {
            repo: self.path(),
            deadline: self.deadline,
            command: if self.scoped {
                bounded_immutable_cmd
            } else {
                cmd
            },
        }
    }

    pub fn tree(
        &self,
        id: &ObjectId,
        path: Option<&str>,
    ) -> Result<Option<Vec<TreeEntry>>, StorageError> {
        tree_impl(self.commands(), id.as_str(), path, MAX_OUTPUT_BYTES)
    }

    pub fn log(
        &self,
        id: &ObjectId,
        path: Option<&str>,
        after: Option<u64>,
        count: usize,
    ) -> Result<Vec<CommitSummary>, StorageError> {
        log_impl(self.commands(), id.as_str(), path, after, count)
    }

    pub fn commit(&self, id: &ObjectId) -> Result<Option<CommitDetail>, StorageError> {
        commit_impl(self.commands(), id.as_str(), MAX_OUTPUT_BYTES)
    }

    pub fn compare(
        &self,
        scratch: &Path,
        base: &ObjectId,
        head: &ObjectId,
    ) -> Result<Comparison, StorageError> {
        compare_impl(self.commands(), scratch, base.to_string(), head.to_string())
    }

    /// Read a blob at a commit already checked by this view's resolver.
    pub fn blob(
        &self,
        id: &ObjectId,
        path: &str,
        max_bytes: usize,
        immutable: bool,
    ) -> Result<Option<Blob>, StorageError> {
        blob_impl(
            self.path(),
            id.as_str(),
            self.scoped || immutable,
            path,
            max_bytes,
            self.deadline,
        )
    }

    /// Resolve a commit in the local object store. Callers must still check
    /// publication or authorize access to a live pull request pin.
    pub fn resolve_local(&self, rev: &str) -> Result<Option<ObjectId>, StorageError> {
        resolve_commit_until(bounded_immutable_cmd(self.path()), rev, self.deadline)
    }

    /// Resolve only commits published through this repository's branches or
    /// tags. Internal pull request pins and dangling objects may hold fork history.
    pub fn resolve(&self, rev: &str) -> Result<Option<ObjectId>, StorageError> {
        let Some(oid) = self.resolve_local(rev)? else {
            return Ok(None);
        };
        Ok(self.is_published(&oid)?.then_some(oid))
    }

    pub fn is_published(&self, oid: &ObjectId) -> Result<bool, StorageError> {
        let mut command = bounded_immutable_cmd(self.path());
        command.args([
            "for-each-ref",
            "--count=1",
            "--format=%(refname)",
            "--contains",
            oid.as_str(),
            "refs/heads",
            "refs/tags",
        ]);
        let refs = run_until(command, None, MAX_OUTPUT_BYTES, self.deadline)?;
        Ok(!refs.is_empty())
    }
}

#[derive(Clone, Copy)]
struct BrowseCommands<'a> {
    repo: &'a Path,
    deadline: Instant,
    command: fn(&Path) -> Command,
}

impl<'a> BrowseCommands<'a> {
    fn legacy(repo: &'a Path, timeout: Duration) -> Self {
        Self {
            repo,
            deadline: Instant::now() + timeout,
            command: cmd,
        }
    }

    fn command(self) -> Command {
        (self.command)(self.repo)
    }

    fn run(self, command: Command, cap: usize) -> Result<RunResult, StorageError> {
        run_bounded_impl(command, None, cap, self.deadline, false)
    }

    fn checked(self, command: Command) -> Result<Vec<u8>, StorageError> {
        run_until(command, None, MAX_OUTPUT_BYTES, self.deadline)
    }
}

fn remaining(deadline: Instant) -> Result<Duration, StorageError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(StorageError::Timeout)
}

/// Read a child pipe fully, storing at most `cap + 1` bytes so the caller can
/// detect truncation while the child never blocks on a full pipe.
fn read_capped(mut reader: impl Read, cap: usize) -> Vec<u8> {
    let mut buf = [0u8; 8192];
    let mut out = Vec::new();
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        let remaining = (cap + 1).saturating_sub(out.len());
        if remaining > 0 {
            out.extend_from_slice(&buf[..n.min(remaining)]);
        }
    }
    out
}

pub(crate) struct RunResult {
    pub(crate) success: bool,
    pub(crate) code: Option<i32>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) truncated: bool,
}

pub(crate) fn run_bounded(
    command: Command,
    max_output: usize,
    timeout: Duration,
) -> Result<RunResult, StorageError> {
    run_bounded_impl(command, None, max_output, Instant::now() + timeout, false)
}

pub(crate) fn run_bounded_input(
    command: Command,
    input: &[u8],
    max_output: usize,
    timeout: Duration,
) -> Result<RunResult, StorageError> {
    run_bounded_impl(
        command,
        Some(input),
        max_output,
        Instant::now() + timeout,
        false,
    )
}

fn run_bounded_impl(
    mut command: Command,
    input: Option<&[u8]>,
    max_output: usize,
    deadline: Instant,
    prefix: bool,
) -> Result<RunResult, StorageError> {
    remaining(deadline)?;
    command.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = command
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| StorageError::Invalid("git stdout unavailable".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| StorageError::Invalid("git stderr unavailable".into()))?;
    let stdout_thread = std::thread::spawn(move || -> std::io::Result<_> {
        if prefix {
            let mut bytes = vec![0; max_output];
            stdout.read_exact(&mut bytes)?;
            Ok(bytes)
        } else {
            Ok(read_capped(stdout, max_output))
        }
    });
    let stderr_thread = std::thread::spawn(move || read_capped(stderr, 64 * 1024));

    // Write stdin from a thread so a child that stops reading cannot block us
    // past the deadline; killing the child breaks the pipe and ends the write.
    // The child's exit status reports a short write, so EPIPE is ignored.
    let stdin_thread = match (input, child.stdin.take()) {
        (Some(data), Some(mut stdin)) => {
            let data = data.to_vec();
            Some(std::thread::spawn(move || {
                let _ = stdin.write_all(&data);
            }))
        }
        _ => None,
    };

    let group = Pid::from_child(&child);
    let mut exited = None;
    let status = loop {
        let Ok(left) = remaining(deadline) else {
            let _ = kill_process_group(group, Signal::KILL);
            let _ = child.wait();
            return Err(StorageError::Timeout);
        };
        if exited.is_none() {
            exited = child.try_wait()?;
            if exited.is_none() && prefix && stdout_thread.is_finished() {
                let _ = kill_process_group(group, Signal::KILL);
                exited = Some(child.wait()?);
            }
        }
        // A Git helper may inherit the pipes and outlive Git itself.
        if let Some(status) = exited
            && stdout_thread.is_finished()
            && stderr_thread.is_finished()
            && stdin_thread
                .as_ref()
                .is_none_or(std::thread::JoinHandle::is_finished)
        {
            break status;
        }
        std::thread::sleep(left.min(Duration::from_millis(5)));
    };
    if let Some(writer) = stdin_thread {
        writer
            .join()
            .map_err(|_| StorageError::Invalid("git writer panicked".into()))?;
    }
    let stdout = stdout_thread
        .join()
        .map_err(|_| StorageError::Invalid("git reader panicked".into()))?;
    let stderr = stderr_thread
        .join()
        .map_err(|_| StorageError::Invalid("git reader panicked".into()))?;
    let stdout = stdout.map_err(|err| {
        if status.success() || stderr.is_empty() {
            err.into()
        } else {
            stderr_error(&stderr)
        }
    })?;
    remaining(deadline)?;
    Ok(RunResult {
        // In prefix mode, reading the exact number of bytes succeeds even
        // when we stopped Git before it could exit normally.
        success: prefix || status.success(),
        code: status.code(),
        truncated: stdout.len() > max_output,
        stdout,
        stderr,
    })
}

fn read_prefix(command: Command, bytes: usize, deadline: Instant) -> Result<Vec<u8>, StorageError> {
    Ok(run_bounded_impl(command, None, bytes, deadline, true)?.stdout)
}

/// Run a command that must succeed and fit within `max_output`.
fn run(command: Command, timeout: Duration, max_output: usize) -> Result<Vec<u8>, StorageError> {
    run_until(command, None, max_output, Instant::now() + timeout)
}

fn run_until(
    command: Command,
    input: Option<&[u8]>,
    max_output: usize,
    deadline: Instant,
) -> Result<Vec<u8>, StorageError> {
    let result = run_bounded_impl(command, input, max_output, deadline, false)?;
    if !result.success {
        return Err(stderr_error(&result.stderr));
    }
    if result.truncated {
        return Err(StorageError::TooLarge {
            size: result.stdout.len() as u64,
            limit: max_output,
        });
    }
    Ok(result.stdout)
}

/// NUL-separated fields, dropping only the final empty trailing field.
pub(crate) fn nul_fields(bytes: &[u8]) -> Vec<&[u8]> {
    let mut fields: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    if fields.last().is_some_and(|f| f.is_empty()) {
        fields.pop();
    }
    fields
}

pub(crate) fn utf8(bytes: &[u8]) -> Result<String, StorageError> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| StorageError::Invalid("git output is not UTF-8".into()))
}

pub fn resolve(repo: &Path, rev: &str, timeout: Duration) -> Result<Option<String>, StorageError> {
    resolve_commit(cmd(repo), rev, timeout).map(|oid| oid.map(|oid| oid.to_string()))
}

/// Resolve a Git revision expression to its full immutable commit identity.
pub fn resolve_revision(
    repo: &Path,
    rev: &str,
    timeout: Duration,
) -> Result<Option<RevisionId>, StorageError> {
    resolve_commit(immutable_cmd(repo), rev, timeout).map(|oid| oid.map(RevisionId::Git))
}

fn resolve_commit(
    command: Command,
    rev: &str,
    timeout: Duration,
) -> Result<Option<ObjectId>, StorageError> {
    resolve_commit_until(command, rev, Instant::now() + timeout)
}

fn resolve_commit_until(
    mut command: Command,
    rev: &str,
    deadline: Instant,
) -> Result<Option<ObjectId>, StorageError> {
    if !valid_rev(rev) {
        return Err(StorageError::Invalid("invalid revision".into()));
    }
    command.args(["rev-parse", "--verify", "--quiet", "--end-of-options"]);
    command.arg(format!("{rev}^{{commit}}"));
    let result = run_bounded_impl(command, None, MAX_OUTPUT_BYTES, deadline, false)?;
    if lookup_failed(&result)? {
        return Ok(None);
    }
    let oid = utf8(&result.stdout)?
        .trim()
        .parse::<ObjectId>()
        .map_err(|_| StorageError::Invalid("invalid resolved commit ID".into()))?;
    Ok(Some(oid))
}

// Missing objects are ordinary lookup failures. Keep a resource refusal
// distinct so callers can report it as a service error.
fn lookup_failed(result: &RunResult) -> Result<bool, StorageError> {
    if !result.success && matches!(stderr_error(&result.stderr), StorageError::MemoryLimit) {
        return Err(StorageError::MemoryLimit);
    }
    Ok(!result.success)
}

/// Every branch's tip in one `for-each-ref` call, keyed by branch name. Used
/// by the housekeeping pin refresh: one bounded Git call instead of one
/// `rev-parse` per open pull request.
pub fn branch_tips(
    repo: &Path,
    timeout: Duration,
) -> Result<HashMap<String, String>, StorageError> {
    let mut command = cmd(repo);
    command.args([
        "for-each-ref",
        "--format=%(objectname) %(refname)",
        "refs/heads",
    ]);
    let out = run(command, timeout, MAX_OUTPUT_BYTES)?;
    let mut tips = HashMap::new();
    for line in String::from_utf8_lossy(&out).lines() {
        let Some((target, name)) = line.trim().split_once(' ') else {
            continue;
        };
        if let Some(branch) = name.strip_prefix("refs/heads/") {
            tips.insert(branch.to_owned(), target.to_owned());
        }
    }
    Ok(tips)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefInfo {
    pub name: String,
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refs {
    pub default_branch: Option<String>,
    pub branches: Vec<RefInfo>,
    pub tags: Vec<RefInfo>,
}

pub fn refs(repo: &Path, timeout: Duration) -> Result<Refs, StorageError> {
    refs_impl(BrowseCommands::legacy(repo, timeout))
}

/// Listing raw ref targets and symbolic HEAD requires no object access.
pub fn refs_until(repo: &Path, deadline: Instant) -> Result<Refs, StorageError> {
    refs_impl(BrowseCommands {
        repo,
        deadline,
        command: immutable_cmd,
    })
}

fn refs_impl(commands: BrowseCommands<'_>) -> Result<Refs, StorageError> {
    let mut command = commands.command();
    command.args([
        "for-each-ref",
        "--format=%(objectname) %(refname)",
        "refs/heads",
        "refs/tags",
    ]);
    let out = commands.checked(command)?;

    let mut branches = Vec::new();
    let mut tags = Vec::new();
    for line in String::from_utf8_lossy(&out).lines() {
        let (target, name) = line
            .trim()
            .split_once(' ')
            .ok_or_else(|| StorageError::Invalid("unexpected ref record".into()))?;
        let info = RefInfo {
            name: name
                .strip_prefix("refs/heads/")
                .or_else(|| name.strip_prefix("refs/tags/"))
                .unwrap_or(name)
                .to_owned(),
            target: target.to_owned(),
        };
        if name.starts_with("refs/heads/") {
            branches.push(info);
        } else if name.starts_with("refs/tags/") {
            tags.push(info);
        }
    }

    let mut command = commands.command();
    command.args(["symbolic-ref", "--quiet", "HEAD"]);
    let result = commands.run(command, MAX_OUTPUT_BYTES)?;
    let default_branch = if result.success {
        let name = String::from_utf8_lossy(&result.stdout);
        name.trim().strip_prefix("refs/heads/").map(str::to_owned)
    } else {
        None
    };

    Ok(Refs {
        default_branch,
        branches,
        tags,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Blob,
    Tree,
    Commit,
    Symlink,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeEntry {
    pub name: String,
    pub kind: EntryKind,
    pub mode: String,
    pub id: String,
    pub size: Option<u64>,
}

pub fn tree(
    repo: &Path,
    commit: &str,
    path: Option<&str>,
    timeout: Duration,
) -> Result<Option<Vec<TreeEntry>>, StorageError> {
    tree_impl(
        BrowseCommands::legacy(repo, timeout),
        commit,
        path,
        MAX_OUTPUT_BYTES,
    )
}

fn tree_impl(
    commands: BrowseCommands<'_>,
    commit: &str,
    path: Option<&str>,
    max_output: usize,
) -> Result<Option<Vec<TreeEntry>>, StorageError> {
    if let Some(path) = path
        && !valid_path(path)
    {
        return Err(StorageError::Invalid("invalid path".into()));
    }
    let mut command = commands.command();
    match path {
        None => {
            command.args(["ls-tree", "-z", "-l", commit]);
        }
        // List the tree object at `<commit>:<path>`, not the entry itself:
        // `ls-tree <commit> -- <path>` would return the directory entry.
        Some(path) => {
            command.args(["ls-tree", "-z", "-l"]);
            command.arg(format!("{commit}:{path}"));
        }
    }
    let result = commands.run(command, max_output)?;
    // A path that does not exist or is not a tree makes ls-tree fail.
    if lookup_failed(&result)? {
        return Ok(None);
    }
    if result.truncated {
        return Err(StorageError::TooLarge {
            size: result.stdout.len() as u64,
            limit: max_output,
        });
    }

    let mut entries = Vec::new();
    for record in nul_fields(&result.stdout) {
        let (meta, name) = record
            .iter()
            .position(|&b| b == b'\t')
            .map(|i| (&record[..i], &record[i + 1..]))
            .ok_or_else(|| StorageError::Invalid("unexpected ls-tree record".into()))?;
        let mut parts = std::str::from_utf8(meta)
            .map_err(|_| StorageError::Invalid("ls-tree record is not UTF-8".into()))?
            .split_whitespace();
        let mode = parts
            .next()
            .ok_or_else(|| StorageError::Invalid("ls-tree record has no mode".into()))?;
        let kind_bytes = parts
            .next()
            .ok_or_else(|| StorageError::Invalid("ls-tree record has no type".into()))?;
        let id = parts
            .next()
            .ok_or_else(|| StorageError::Invalid("ls-tree record has no id".into()))?;
        let size = parts
            .next()
            .ok_or_else(|| StorageError::Invalid("ls-tree record has no size".into()))?;
        let kind = match kind_bytes {
            "tree" => EntryKind::Tree,
            "commit" => EntryKind::Commit,
            _ if mode.starts_with("12") => EntryKind::Symlink,
            _ => EntryKind::Blob,
        };
        entries.push(TreeEntry {
            name: utf8(name)?,
            kind,
            mode: mode.to_owned(),
            id: id.to_owned(),
            size: if size == "-" {
                None
            } else {
                Some(
                    size.parse()
                        .map_err(|_| StorageError::Invalid("invalid ls-tree blob size".into()))?,
                )
            },
        });
    }
    entries.sort_by(|a, b| {
        let a_dir = matches!(a.kind, EntryKind::Tree | EntryKind::Commit);
        let b_dir = matches!(b.kind, EntryKind::Tree | EntryKind::Commit);
        b_dir.cmp(&a_dir).then_with(|| a.name.cmp(&b.name))
    });
    Ok(Some(entries))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blob {
    pub id: String,
    pub size: u64,
    pub binary: bool,
    pub truncated: bool,
    pub content: Vec<u8>,
}

pub fn blob(
    repo: &Path,
    commit: &str,
    path: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Option<Blob>, StorageError> {
    blob_impl(
        repo,
        commit,
        false,
        path,
        max_bytes,
        Instant::now() + timeout,
    )
}

/// Read a path at a directly named commit in this repository's object format.
/// All object lookups ignore replacement refs.
pub fn blob_at_revision(
    repo: &Path,
    revision: &RevisionId,
    path: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Option<Blob>, StorageError> {
    let deadline = Instant::now() + timeout;
    let RevisionId::Git(oid) = revision;
    if resolve_commit_until(bounded_immutable_cmd(repo), oid.as_str(), deadline)?.as_ref()
        != Some(oid)
    {
        return Ok(None);
    }
    blob_impl(repo, oid.as_str(), true, path, max_bytes, deadline)
}

fn blob_impl(
    repo: &Path,
    commit: &str,
    immutable: bool,
    path: &str,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Option<Blob>, StorageError> {
    if !valid_path(path) {
        return Err(StorageError::Invalid("invalid path".into()));
    }
    let max_bytes = max_bytes.min(MAX_BLOB_BYTES);
    let make_command = || {
        if immutable {
            bounded_immutable_cmd(repo)
        } else {
            bounded_object_cmd(repo)
        }
    };

    let mut command = make_command();
    command
        .args(["rev-parse", "--verify", "--quiet", "--end-of-options"])
        .arg(format!("{commit}:{path}"));
    let result = run_bounded_impl(command, None, MAX_OUTPUT_BYTES, deadline, false)?;
    if lookup_failed(&result)? {
        return Ok(None);
    }
    let id = utf8(&result.stdout)?.trim().to_owned();

    let mut command = make_command();
    command.args(["cat-file", "-t", &id]);
    let kind = run_bounded_impl(command, None, MAX_OUTPUT_BYTES, deadline, false)?;
    // A gitlink points at a commit object that need not exist in this
    // repository; a missing or non-blob object is "not found", not an error.
    if lookup_failed(&kind)? || String::from_utf8_lossy(&kind.stdout).trim() != "blob" {
        return Ok(None);
    }

    let mut command = make_command();
    command.args(["cat-file", "-s", &id]);
    let size_out = run_until(command, None, MAX_OUTPUT_BYTES, deadline)?;
    let size: u64 = String::from_utf8_lossy(&size_out)
        .trim()
        .parse()
        .map_err(|_| StorageError::Invalid("invalid blob size".into()))?;

    let command = make_command();
    let truncated = size > max_bytes as u64;
    let content = if truncated {
        blob_prefix(command, &id, max_bytes, deadline)?
    } else {
        let mut command = command;
        command.args(["cat-file", "blob", &id]);
        run_until(command, None, max_bytes, deadline)?
    };
    let binary = content.contains(&0);
    Ok(Some(Blob {
        id,
        size,
        binary,
        truncated,
        content,
    }))
}

fn blob_prefix(
    mut command: Command,
    id: &str,
    bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, StorageError> {
    // Stream large packed base objects without allocating the whole blob.
    // This option also controls diff classification, so set it only here.
    command.args(["-c", "core.bigFileThreshold=1m", "cat-file", "blob", id]);
    read_prefix(command, bytes, deadline)
}

/// Most paths one batch read may name.
pub const MAX_BATCH_PATHS: usize = 100;
/// Largest total of returned blob bytes (after per-file truncation) in one
/// batch read. A batch over it is refused whole, never cut short.
pub const MAX_BATCH_BYTES: usize = 8 << 20;

/// The outcome of [`blobs_at_revision`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchRead {
    /// The commit does not exist in this repository (or has another format).
    RevisionNotFound,
    /// The returned bytes would exceed the total budget; no content was read.
    OverBudget { total: u64 },
    /// One entry per requested path, in request order; `None` is a missing
    /// path or a path that names a tree, a submodule or another non-blob.
    Files(Vec<Option<Blob>>),
}

/// Read several paths at one directly named commit of this repository. Object
/// lookups ignore replacement refs and only this repository's object store is
/// consulted. Each blob is truncated to `max_bytes` (at most
/// [`MAX_BLOB_BYTES`]); if the truncated contents together exceed `max_total`
/// the batch is refused before any blob content is read.
pub fn blobs_at_revision(
    local: &LocalRepository<'_>,
    revision: &RevisionId,
    paths: &[String],
    max_bytes: usize,
    max_total: usize,
) -> Result<BatchRead, StorageError> {
    let deadline = local.deadline;
    if paths.is_empty() || paths.len() > MAX_BATCH_PATHS || !paths.iter().all(|p| valid_path(p)) {
        return Err(StorageError::Invalid("invalid batch".into()));
    }
    let repo = local.path();
    let max_bytes = max_bytes.clamp(1, MAX_BLOB_BYTES);
    let RevisionId::Git(oid) = revision;
    let resolved = local.resolve(oid.as_str())?;
    if resolved.as_ref() != Some(oid) {
        return Ok(BatchRead::RevisionNotFound);
    }

    let entries = batch_blob_ids(repo, oid, paths, deadline)?;
    let mut sizes = HashMap::new();
    for id in entries.values() {
        sizes.insert(id.as_str(), 0u64);
    }
    if !sizes.is_empty() {
        let input: String = sizes.keys().map(|id| format!("{id}\n")).collect();
        let mut command = bounded_immutable_cmd(repo);
        command.arg("cat-file").arg("--batch-check");
        let listing = run_until(command, Some(input.as_bytes()), MAX_OUTPUT_BYTES, deadline)?;
        let records = utf8(&listing)?;
        let mut records = records.lines();
        for id in input.lines() {
            let prefix = format!("{id} blob ");
            let record = records
                .next()
                .ok_or_else(|| StorageError::Invalid("unexpected cat-file size output".into()))?;
            let size = record
                .strip_prefix(&prefix)
                .and_then(|size| size.parse::<u64>().ok())
                .ok_or_else(|| StorageError::Invalid("unexpected cat-file blob size".into()))?;
            *sizes.get_mut(id).expect("queried blob ID") = size;
        }
    }
    let found: Vec<_> = paths
        .iter()
        .map(|p| {
            entries
                .get(p.as_bytes())
                .map(|id| (id.as_str(), sizes[id.as_str()]))
        })
        .collect();
    let total: u64 = found
        .iter()
        .flatten()
        .map(|(_, size)| (*size).min(max_bytes as u64))
        .sum();
    if total > max_total as u64 {
        return Ok(BatchRead::OverBudget { total });
    }

    // Blobs that fit are read in one `cat-file --batch`; a larger blob is read
    // alone with its output capped, so Git never streams more than needed.
    let mut contents: HashMap<String, (Vec<u8>, bool)> = HashMap::new();
    let mut whole: Vec<(&str, u64)> = Vec::new();
    for &(id, size) in found.iter().flatten() {
        if contents.contains_key(id) || whole.iter().any(|(w, _)| *w == id) {
            continue;
        }
        if size > max_bytes as u64 {
            let content = blob_prefix(bounded_immutable_cmd(repo), id, max_bytes, deadline)?;
            contents.insert(id.to_owned(), (content, true));
        } else {
            whole.push((id, size));
        }
    }
    if !whole.is_empty() {
        let input: String = whole.iter().map(|(id, _)| format!("{id}\n")).collect();
        let expected: usize = whole
            .iter()
            .map(|(id, size)| id.len() + 32 + *size as usize)
            .sum();
        let mut command = bounded_immutable_cmd(repo);
        command.args(["cat-file", "--batch"]);
        let output = run_until(command, Some(input.as_bytes()), expected, deadline)?;
        let mut rest = output.as_slice();
        for (id, size) in &whole {
            let newline = rest
                .iter()
                .position(|&b| b == b'\n')
                .ok_or_else(|| StorageError::Invalid("unexpected cat-file output".into()))?;
            let header = std::str::from_utf8(&rest[..newline])
                .map_err(|_| StorageError::Invalid("unexpected cat-file output".into()))?;
            if header != format!("{id} blob {size}") {
                return Err(StorageError::Invalid("unexpected cat-file output".into()));
            }
            let start = newline + 1;
            let end = start + *size as usize;
            if rest.len() <= end || rest[end] != b'\n' {
                return Err(StorageError::Invalid("unexpected cat-file output".into()));
            }
            contents.insert((*id).to_owned(), (rest[start..end].to_vec(), false));
            rest = &rest[end + 1..];
        }
    }

    Ok(BatchRead::Files(
        found
            .into_iter()
            .map(|entry| {
                entry.map(|(id, size)| {
                    let (content, truncated) = contents[id].clone();
                    Blob {
                        id: id.to_owned(),
                        size,
                        binary: content.contains(&0),
                        truncated,
                        content,
                    }
                })
            })
            .collect(),
    ))
}

fn batch_blob_ids(
    repo: &Path,
    oid: &ObjectId,
    paths: &[String],
    deadline: Instant,
) -> Result<HashMap<Vec<u8>, String>, StorageError> {
    // Pathspecs of equal depth cannot contain one another. When a tree and
    // its descendant share a call, ls-tree can emit the whole subtree.
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for path in paths {
        groups
            .entry(path.matches('/').count())
            .or_default()
            .push(path.as_str());
    }
    let mut entries = HashMap::new();
    for group in groups.values() {
        // Bound argv even when the caller supplies many maximum-length paths.
        for chunk in group.chunks(16) {
            let mut command = bounded_immutable_cmd(repo);
            command.args(["ls-tree", "-z", "--full-tree", "--end-of-options"]);
            command.arg(oid.as_str()).arg("--").args(chunk);
            let listing = run_until(command, None, MAX_OUTPUT_BYTES, deadline)?;
            for record in nul_fields(&listing) {
                let (meta, name) = record
                    .iter()
                    .position(|&b| b == b'\t')
                    .map(|i| (&record[..i], &record[i + 1..]))
                    .ok_or_else(|| StorageError::Invalid("unexpected ls-tree record".into()))?;
                let metadata = std::str::from_utf8(meta)
                    .map_err(|_| StorageError::Invalid("ls-tree record is not UTF-8".into()))?;
                let mut parts = metadata.split_whitespace();
                if let (Some(_), Some("blob"), Some(id)) =
                    (parts.next(), parts.next(), parts.next())
                    && chunk.iter().any(|path| path.as_bytes() == name)
                {
                    entries.insert(name.to_vec(), id.to_owned());
                }
            }
        }
    }
    Ok(entries)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitSummary {
    pub id: String,
    pub parents: Vec<String>,
    pub author_name: String,
    pub author_email: String,
    pub author_time: i64,
    pub committer_name: String,
    pub committer_email: String,
    pub committer_time: i64,
    pub summary: String,
}

const LOG_FORMAT: &str = "%H%x00%P%x00%an%x00%ae%x00%at%x00%cn%x00%ce%x00%ct%x00%s";

pub fn log(
    repo: &Path,
    commit: &str,
    path: Option<&str>,
    after: Option<u64>,
    count: usize,
    timeout: Duration,
) -> Result<Vec<CommitSummary>, StorageError> {
    log_impl(
        BrowseCommands::legacy(repo, timeout),
        commit,
        path,
        after,
        count,
    )
}

fn log_impl(
    commands: BrowseCommands<'_>,
    commit: &str,
    path: Option<&str>,
    after: Option<u64>,
    count: usize,
) -> Result<Vec<CommitSummary>, StorageError> {
    if let Some(path) = path
        && !valid_path(path)
    {
        return Err(StorageError::Invalid("invalid path".into()));
    }
    let count = count.min(MAX_LOG_LIMIT + 1);
    let mut command = commands.command();
    command.args(["log", "-z", &format!("--format={LOG_FORMAT}")]);
    if let Some(after) = after {
        command.arg(format!("--skip={after}"));
    }
    command.arg(format!("--max-count={count}"));
    command.arg(commit);
    if let Some(path) = path {
        command.arg("--").arg(path);
    }
    let out = commands.checked(command)?;
    parse_commits(&out, true)
}

const DETAIL_FORMAT: &str = "%H%x00%P%x00%an%x00%ae%x00%at%x00%cn%x00%ce%x00%ct%x00%B";

fn parse_commits(bytes: &[u8], summary: bool) -> Result<Vec<CommitSummary>, StorageError> {
    let fields = nul_fields(bytes);
    if !fields.len().is_multiple_of(9) {
        return Err(StorageError::Invalid("unexpected git log output".into()));
    }
    let mut commits = Vec::with_capacity(fields.len() / 9);
    for chunk in fields.as_chunks::<9>().0 {
        let parents = utf8(chunk[1])?;
        commits.push(CommitSummary {
            id: utf8(chunk[0])?,
            parents: if parents.is_empty() {
                Vec::new()
            } else {
                parents.split(' ').map(str::to_owned).collect()
            },
            author_name: utf8(chunk[2])?,
            author_email: utf8(chunk[3])?,
            author_time: utf8(chunk[4])?
                .parse()
                .map_err(|_| StorageError::Invalid("invalid author time".into()))?,
            committer_name: utf8(chunk[5])?,
            committer_email: utf8(chunk[6])?,
            committer_time: utf8(chunk[7])?
                .parse()
                .map_err(|_| StorageError::Invalid("invalid committer time".into()))?,
            summary: if summary {
                utf8(chunk[8])?
            } else {
                utf8(chunk[8])?.trim_end_matches('\n').to_owned()
            },
        });
    }
    Ok(commits)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDiff {
    pub old_path: String,
    pub new_path: String,
    pub status: String,
    pub additions: u64,
    pub deletions: u64,
    pub binary: bool,
    pub patch: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitDetail {
    pub id: String,
    pub parents: Vec<String>,
    pub author_name: String,
    pub author_email: String,
    pub author_time: i64,
    pub committer_name: String,
    pub committer_email: String,
    pub committer_time: i64,
    pub message: String,
    pub truncated: bool,
    pub files: Vec<FileDiff>,
}

pub fn commit(
    repo: &Path,
    id: &str,
    timeout: Duration,
) -> Result<Option<CommitDetail>, StorageError> {
    commit_impl(BrowseCommands::legacy(repo, timeout), id, MAX_OUTPUT_BYTES)
}

fn commit_impl(
    commands: BrowseCommands<'_>,
    id: &str,
    max_output: usize,
) -> Result<Option<CommitDetail>, StorageError> {
    let mut command = commands.command();
    command.args(["log", "-1", "-z", &format!("--format={DETAIL_FORMAT}"), id]);
    let result = commands.run(command, MAX_OUTPUT_BYTES)?;
    if lookup_failed(&result)? {
        return Ok(None);
    }
    let summaries = parse_commits(&result.stdout, false)?;
    let summary = summaries
        .into_iter()
        .next()
        .expect("a successful `log -1` always yields one commit");

    let root = summary.parents.is_empty();
    let left = if root {
        None
    } else {
        Some(
            summary
                .parents
                .first()
                .expect("non-root has a parent")
                .as_str(),
        )
    };
    let (files, truncated) = diff_between(commands, left, id, max_output)?;

    Ok(Some(CommitDetail {
        id: summary.id,
        parents: summary.parents,
        author_name: summary.author_name,
        author_email: summary.author_email,
        author_time: summary.author_time,
        committer_name: summary.committer_name,
        committer_email: summary.committer_email,
        committer_time: summary.committer_time,
        message: summary.summary,
        truncated,
        files,
    }))
}

/// Diff two trees (the empty tree when `left` is `None`), rename-aware, with
/// the same per-file shape, bounds and truncation flags as `commit`. Shared by
/// [`commit_impl`] and [`compare`].
fn diff_between(
    commands: BrowseCommands<'_>,
    left: Option<&str>,
    right: &str,
    max_output: usize,
) -> Result<(Vec<FileDiff>, bool), StorageError> {
    // Runs one of the three diff-tree listings against `left..right`.
    let diff = |flags: &[&str], cap| -> Result<RunResult, StorageError> {
        let mut command = commands.command();
        command.arg("-c").arg("core.quotePath=false");
        command.args(["diff-tree", "-r", "-M", "--no-ext-diff", "--no-textconv"]);
        command.args(flags);
        command.arg("--no-commit-id");
        match left {
            None => {
                command.arg("--root").arg(right);
            }
            Some(left) => {
                command.arg(left).arg(right);
            }
        }
        let result = commands.run(command, cap)?;
        if !result.success {
            return Err(stderr_error(&result.stderr));
        }
        Ok(result)
    };

    // Status + paths for every changed file. A listing larger than
    // `max_output` is truncated: only complete records are kept and the
    // result is flagged, not failed.
    let name_status = diff(&["--name-status", "-z"], max_output)?;
    let mut truncated = name_status.truncated;
    let statuses = parse_name_status(&name_status.stdout, name_status.truncated)?;

    // Per-file addition/deletion counts.
    let numstat = diff(&["--numstat", "-z"], max_output)?;
    truncated |= numstat.truncated;
    let counts = parse_numstat(&numstat.stdout, numstat.truncated)?;

    // Bounded unified patch text.
    let patch = diff(&["-p"], MAX_PATCH_BYTES)?;
    truncated |= patch.truncated;
    let patch_text = String::from_utf8_lossy(&patch.stdout).into_owned();

    let mut stats: HashMap<(String, String), (u64, u64, bool)> = HashMap::new();
    for (old, new, additions, deletions, binary) in counts {
        stats.insert((old, new), (additions, deletions, binary));
    }

    let mut files: Vec<FileDiff> = Vec::new();
    for (status, old, new) in statuses {
        let (additions, deletions, binary) = stats
            .get(&(old.clone(), new.clone()))
            .copied()
            .unwrap_or((0, 0, false));
        files.push(FileDiff {
            old_path: old,
            new_path: new,
            status,
            additions,
            deletions,
            binary,
            patch: String::new(),
        });
    }

    if files.len() > MAX_DIFF_FILES {
        truncated = true;
        files.truncate(MAX_DIFF_FILES);
    }

    let chunks = split_patch(&patch_text);
    // A type change is one `T` name-status record but two `diff --git`
    // chunks (delete + add); every other record has exactly one. Assign by
    // that count rather than position so later files keep their own patch.
    let mut chunks = chunks.into_iter();
    for file in &mut files {
        let mut patch = String::new();
        let pieces = if file.status == "T" { 2 } else { 1 };
        for _ in 0..pieces {
            if let Some(chunk) = chunks.next() {
                patch.push_str(&chunk);
            }
        }
        file.patch = patch;
    }
    if files.iter().any(|f| f.patch.is_empty() && !f.binary) {
        truncated = true;
    }

    Ok((files, truncated))
}

/// The files changed between `base` and `head`, using the same three-dot diff
/// as [`compare`] (merge base to head; unrelated histories diff base..head).
/// Cheaper than `compare`: it skips commit listing and merge-tree. `None` means
/// one of the revisions was not found. The inner `bool` reports whether the
/// diff listing was truncated, so callers can fail closed.
pub fn changed_files(
    repo: &Path,
    base: &str,
    head: &str,
    timeout: Duration,
) -> Result<Option<(Vec<FileDiff>, bool)>, StorageError> {
    changed_files_impl(repo, base, head, timeout, MAX_OUTPUT_BYTES)
}

fn changed_files_impl(
    repo: &Path,
    base: &str,
    head: &str,
    timeout: Duration,
    max_output: usize,
) -> Result<Option<(Vec<FileDiff>, bool)>, StorageError> {
    if !valid_rev(base) || !valid_rev(head) {
        return Err(StorageError::Invalid("invalid revision".into()));
    }
    let commands = BrowseCommands::legacy(repo, timeout);
    let Some(base_id) = resolve_commit_until(commands.command(), base, commands.deadline)? else {
        return Ok(None);
    };
    let Some(head_id) = resolve_commit_until(commands.command(), head, commands.deadline)? else {
        return Ok(None);
    };

    let merge_base = merge_base(commands, base_id.as_str(), head_id.as_str())?;
    let diff_left = merge_base.as_deref().unwrap_or(base_id.as_str());
    let (files, truncated) = diff_between(commands, Some(diff_left), head_id.as_str(), max_output)?;
    Ok(Some((files, truncated)))
}

/// Mergeability of a comparison's head into its base.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mergeability {
    Clean,
    Conflicts(Vec<String>),
    Unrelated,
    UpToDate,
}

/// Read-only comparison of two revisions of one repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    pub base_id: String,
    pub head_id: String,
    pub merge_base: Option<String>,
    pub ahead_by: u64,
    pub behind_by: u64,
    pub commits: Vec<CommitSummary>,
    pub commits_truncated: bool,
    pub mergeable: Mergeability,
    pub files: Vec<FileDiff>,
    pub truncated: bool,
}

/// Compare `base` and `head`, writing merge-tree objects into `scratch`
/// instead of the repository. `None` means one of the revisions was not found.
pub fn compare(
    repo: &Path,
    scratch: &Path,
    base: &str,
    head: &str,
    timeout: Duration,
) -> Result<Option<Comparison>, StorageError> {
    let commands = BrowseCommands::legacy(repo, timeout);
    let Some(base) = resolve_commit_until(commands.command(), base, commands.deadline)? else {
        return Ok(None);
    };
    let Some(head) = resolve_commit_until(commands.command(), head, commands.deadline)? else {
        return Ok(None);
    };
    compare_impl(commands, scratch, base.to_string(), head.to_string()).map(Some)
}

fn merge_base(
    commands: BrowseCommands<'_>,
    base: &str,
    head: &str,
) -> Result<Option<String>, StorageError> {
    let mut command = commands.command();
    command.args(["merge-base", base, head]);
    let result = commands.run(command, MAX_OUTPUT_BYTES)?;
    // Exit 1 means the histories share no ancestor.
    if result.success {
        Ok(Some(
            String::from_utf8_lossy(&result.stdout).trim().to_owned(),
        ))
    } else if result.code == Some(1) {
        Ok(None)
    } else {
        Err(stderr_error(&result.stderr))
    }
}

fn compare_impl(
    commands: BrowseCommands<'_>,
    scratch: &Path,
    base_id: String,
    head_id: String,
) -> Result<Comparison, StorageError> {
    let merge_base = merge_base(commands, &base_id, &head_id)?;

    let (ahead_by, behind_by) = {
        let mut command = commands.command();
        command.args([
            "rev-list",
            "--left-right",
            "--count",
            &format!("{base_id}...{head_id}"),
        ]);
        let out = commands.checked(command)?;
        parse_left_right(&out)?
    };

    // Commits in head but not in base, newest first, capped at 250.
    let mut command = commands.command();
    command.args(["log", "-z", &format!("--format={LOG_FORMAT}")]);
    command.arg(format!("--max-count={}", MAX_COMPARE_COMMITS + 1));
    command.arg(format!("{base_id}..{head_id}"));
    let out = commands.checked(command)?;
    let mut commits = parse_commits(&out, true)?;
    let commits_truncated = commits.len() > MAX_COMPARE_COMMITS;
    commits.truncate(MAX_COMPARE_COMMITS);

    // Three-dot diff: merge base to head; unrelated histories diff base..head.
    let diff_left = merge_base.as_deref().unwrap_or(&base_id);
    let (files, truncated) = diff_between(commands, Some(diff_left), &head_id, MAX_OUTPUT_BYTES)?;

    let mergeable = match &merge_base {
        None => Mergeability::Unrelated,
        Some(_) if ahead_by == 0 => Mergeability::UpToDate,
        Some(_) => run_merge_tree(commands, scratch, &base_id, &head_id)?,
    };

    Ok(Comparison {
        base_id,
        head_id,
        merge_base,
        ahead_by,
        behind_by,
        commits,
        commits_truncated,
        mergeable,
        files,
        truncated,
    })
}

/// Parse `rev-list --left-right --count base...head` output
/// `<base-only>\t<head-only>` into `(ahead_by, behind_by)`.
fn parse_left_right(bytes: &[u8]) -> Result<(u64, u64), StorageError> {
    let text = utf8(bytes)?;
    let mut parts = text.split_whitespace();
    let err = || StorageError::Invalid("unexpected rev-list output".into());
    let left: u64 = parts.next().ok_or_else(err)?.parse().map_err(|_| err())?;
    let right: u64 = parts.next().ok_or_else(err)?.parse().map_err(|_| err())?;
    Ok((right, left))
}

/// Run `git merge-tree --write-tree` writing objects to `scratch` only.
///
/// Exit 0 is clean, exit 1 lists conflicted paths after the tree id line
/// (NUL-separated with `-z`); anything else is an error. A scratch directory
/// removed mid-run makes Git fail here rather than return a wrong answer.
fn run_merge_tree(
    commands: BrowseCommands<'_>,
    scratch: &Path,
    base: &str,
    head: &str,
) -> Result<Mergeability, StorageError> {
    let mut command = commands.command();
    command
        .args([
            "merge-tree",
            "--write-tree",
            "--name-only",
            "--no-messages",
            "-z",
        ])
        .arg(base)
        .arg(head)
        .env("GIT_OBJECT_DIRECTORY", scratch)
        .env(
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            commands.repo.join("objects"),
        );
    let result = commands.run(command, MAX_OUTPUT_BYTES)?;
    if !result.success && matches!(stderr_error(&result.stderr), StorageError::MemoryLimit) {
        return Err(StorageError::MemoryLimit);
    }
    Ok(
        match parse_merge_tree(
            result.code,
            &result.stdout,
            &result.stderr,
            result.truncated,
        )? {
            MergeTree::Clean(_) => Mergeability::Clean,
            MergeTree::Conflicts(paths) => Mergeability::Conflicts(paths),
        },
    )
}

/// Outcome of `git merge-tree --write-tree`: the written tree id, or the
/// conflicted paths.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MergeTree {
    Clean(String),
    Conflicts(Vec<String>),
}

/// Interpret `git merge-tree --write-tree --name-only --no-messages -z`
/// output: exit 0 is clean, exit 1 lists conflicted paths after the tree id
/// line (NUL-separated); anything else is an error.
pub(crate) fn parse_merge_tree(
    code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
    truncated: bool,
) -> Result<MergeTree, StorageError> {
    match code {
        Some(0) => Ok(MergeTree::Clean(
            nul_fields(stdout)
                .first()
                .map(|f| utf8(f))
                .transpose()?
                .unwrap_or_default(),
        )),
        Some(1) => {
            if truncated {
                return Err(StorageError::TooLarge {
                    size: stdout.len() as u64,
                    limit: MAX_OUTPUT_BYTES,
                });
            }
            let fields = nul_fields(stdout);
            // First field is the written tree id; the rest are conflicted paths.
            let paths = fields
                .into_iter()
                .skip(1)
                .map(utf8)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(MergeTree::Conflicts(paths))
        }
        _ => Err(stderr_error(stderr)),
    }
}

pub(crate) fn stderr_error(stderr: &[u8]) -> StorageError {
    let message = String::from_utf8_lossy(stderr);
    let message = message.trim();
    if message.lines().any(|line| {
        line.starts_with("fatal: attempting to allocate ")
            || line.starts_with("error: attempting to allocate ")
            || line.starts_with("fatal: Out of memory")
            || line.starts_with("fatal: packfile ") && line.contains("cannot be mapped")
    }) {
        return StorageError::MemoryLimit;
    }
    StorageError::Git(if message.is_empty() {
        "git exited non-zero".into()
    } else {
        message.to_owned()
    })
}

type NameStatus = (String, String, String);
type Numstat = (String, String, u64, u64, bool);

fn parse_name_status(bytes: &[u8], truncated: bool) -> Result<Vec<NameStatus>, StorageError> {
    let tokens = nul_fields(bytes);
    let mut files = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let status = utf8(tokens[i])?;
        if status.starts_with('R') || status.starts_with('C') {
            let (Some(old), Some(new)) = (tokens.get(i + 1), tokens.get(i + 2)) else {
                if truncated {
                    break;
                }
                return Err(StorageError::Invalid("truncated rename record".into()));
            };
            files.push((status, utf8(old)?, utf8(new)?));
            i += 3;
        } else {
            let Some(path) = tokens.get(i + 1) else {
                if truncated {
                    break;
                }
                return Err(StorageError::Invalid("truncated status record".into()));
            };
            let path = utf8(path)?;
            files.push((status, path.clone(), path));
            i += 2;
        }
    }
    Ok(files)
}

fn parse_numstat(bytes: &[u8], truncated: bool) -> Result<Vec<Numstat>, StorageError> {
    let tokens = nul_fields(bytes);
    let mut files = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let mut parts = tokens[i].splitn(3, |&b| b == b'\t');
        // splitn always yields at least one field.
        let add = parts.next().expect("splitn yields a field");
        let del = parts.next();
        let rest = parts.next();
        let binary = add == b"-" && del == Some(b"-");
        let additions = if binary {
            0
        } else {
            utf8(add)?
                .parse()
                .map_err(|_| StorageError::Invalid("invalid numstat count".into()))?
        };
        let deletions = match del {
            Some(del) if del != b"-" => utf8(del)?
                .parse()
                .map_err(|_| StorageError::Invalid("invalid numstat count".into()))?,
            _ => 0,
        };
        match rest {
            Some(rest) if !rest.is_empty() => {
                let path = utf8(rest)?;
                files.push((path.clone(), path, additions, deletions, binary));
                i += 1;
            }
            _ => {
                let (Some(old), Some(new)) = (tokens.get(i + 1), tokens.get(i + 2)) else {
                    if truncated {
                        break;
                    }
                    return Err(StorageError::Invalid("truncated numstat rename".into()));
                };
                files.push((utf8(old)?, utf8(new)?, additions, deletions, binary));
                i += 3;
            }
        }
    }
    Ok(files)
}

fn split_patch(text: &str) -> Vec<String> {
    let mut chunks: Vec<String> = Vec::new();
    let mut current = String::new();
    for line in text.split_inclusive('\n') {
        if line.starts_with("diff --git ") && !current.is_empty() {
            chunks.push(std::mem::take(&mut current));
        }
        current.push_str(line);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    use githearth_core::GitObjectFormat;
    use std::process::Command as StdCommand;

    fn run_git(args: &[&str]) -> String {
        let mut command = StdCommand::new("git");
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("LC_ALL", "C")
            .args(args);
        let out = command.output().expect("git");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    #[test]
    fn rev_validator_rejects_injection_and_ranges() {
        for bad in [
            "", "-", "--help", "a..b", "a:b", "a b", "a\nb", "a\tb", "\x01",
        ] {
            assert!(!valid_rev(bad), "{bad:?} should be rejected");
        }
        for ok in [
            "HEAD",
            "main",
            "refs/heads/main",
            "v1.0",
            "deadbeef",
            "HEAD~1",
            "main^{commit}",
        ] {
            assert!(valid_rev(ok), "{ok:?} should be accepted");
        }
    }

    #[test]
    fn path_validator_rejects_escape_and_empty_segments() {
        for bad in [
            "",
            "/",
            "/abs",
            "a/",
            "/a",
            "a//b",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "a\0b",
            &"x".repeat(4097),
        ] {
            assert!(!valid_path(bad), "{bad:?} should be rejected");
        }
        for ok in ["a", "a/b", "a b", "ünïcode/文件", "a.b", "dir/file.txt"] {
            assert!(valid_path(ok), "{ok:?} should be accepted");
        }
    }

    #[test]
    fn split_patch_groups_files() {
        let text = "diff --git a/x b/x\n+x\ndiff --git a/y b/y\n+y\n";
        let chunks = split_patch(text);
        assert_eq!(chunks.len(), 2);
        assert!(chunks[0].starts_with("diff --git a/x b/x\n"));
        assert!(chunks[1].starts_with("diff --git a/y b/y\n"));
    }

    #[test]
    fn commit_truncates_oversized_diff_listing() {
        let dir = std::env::temp_dir().join(format!("browse-commit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        run_git(&["init", "-q", "-b", "main", d]);
        for name in ["a.txt", "b.txt", "c.txt"] {
            std::fs::write(dir.join(name), "x\n").unwrap();
        }
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "root",
        ]);
        let head = run_git(&["-C", d, "rev-parse", "HEAD"]);
        let repo = dir.join(".git");
        // A listing cap too small for three records keeps only the complete
        // ones and flags the result, instead of failing.
        let detail = commit_impl(
            BrowseCommands::legacy(&repo, Duration::from_secs(10)),
            &head,
            15,
        )
        .unwrap()
        .unwrap();
        assert!(detail.truncated);
        assert!(!detail.files.is_empty());
        assert!(detail.files.len() < 3);
        assert!(detail.files.iter().all(|f| f.status == "A"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn commit_assigns_type_change_chunks_to_the_right_files() {
        let dir = std::env::temp_dir().join(format!("browse-type-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        run_git(&["init", "-q", "-b", "main", d]);
        std::fs::write(dir.join("f"), "a\n").unwrap();
        std::fs::write(dir.join("z"), "b\n").unwrap();
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "1",
        ]);
        std::fs::remove_file(dir.join("f")).unwrap();
        std::os::unix::fs::symlink("z", dir.join("f")).unwrap();
        std::fs::write(dir.join("z"), "b\nc\n").unwrap();
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "2",
        ]);
        let head = run_git(&["-C", d, "rev-parse", "HEAD"]);
        let repo = dir.join(".git");

        let detail = commit(&repo, &head, Duration::from_secs(10))
            .unwrap()
            .unwrap();
        let files = &detail.files;
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].status, "T");
        assert_eq!(files[0].new_path, "f");
        assert!(
            files[0].patch.contains("120000"),
            "type change keeps its add chunk: {}",
            files[0].patch
        );
        assert!(
            !files[0].patch.contains("+c"),
            "type change patch must not leak z: {}",
            files[0].patch
        );
        assert_eq!(files[1].status, "M");
        assert_eq!(files[1].new_path, "z");
        assert!(
            files[1].patch.contains("+c"),
            "z patch keeps its own content: {}",
            files[1].patch
        );
        assert!(
            !files[1].patch.contains("120000"),
            "z patch must not leak f: {}",
            files[1].patch
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A small repository on disk: returns (work tree, git dir, HEAD commit).
    fn make_repo() -> (std::path::PathBuf, std::path::PathBuf, String) {
        make_repo_with_format(GitObjectFormat::Sha1)
    }

    fn make_repo_with_format(
        format: GitObjectFormat,
    ) -> (std::path::PathBuf, std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("browse-unit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let object_format = format!("--object-format={}", format.as_str());
        run_git(&["init", "-q", &object_format, "-b", "main", d]);
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        std::fs::write(dir.join("docs/guide.md"), "guide\n").unwrap();
        std::fs::write(dir.join("a.txt"), "hello\n").unwrap();
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "root",
        ]);
        let head = run_git(&["-C", d, "rev-parse", "HEAD"]);
        (dir.clone(), dir.join(".git"), head)
    }

    #[test]
    fn typed_blob_reads_the_resolved_commit_in_both_object_formats() {
        for format in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
            let (dir, repo, head) = make_repo_with_format(format);
            let timeout = Duration::from_secs(5);
            let revision = resolve_revision(&repo, "main", timeout).unwrap().unwrap();
            assert_eq!(
                revision.to_string(),
                format!("git:{}:{head}", format.as_str())
            );
            assert_eq!(
                resolve(&repo, "main", timeout).unwrap().as_deref(),
                Some(head.as_str())
            );
            assert_eq!(
                resolve_revision(&repo, "no-such-branch", timeout).unwrap(),
                None
            );

            let work = dir.to_str().unwrap();
            std::fs::write(dir.join("a.txt"), "changed\n").unwrap();
            run_git(&[
                "-C",
                work,
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@t",
                "commit",
                "-qam",
                "next",
            ]);
            let old = blob_at_revision(&repo, &revision, "a.txt", MAX_BLOB_BYTES, timeout)
                .unwrap()
                .unwrap();
            let latest = blob(&repo, "main", "a.txt", MAX_BLOB_BYTES, timeout)
                .unwrap()
                .unwrap();
            assert_eq!(old.content, b"hello\n");
            assert_eq!(latest.content, b"changed\n");

            if format == GitObjectFormat::Sha256 {
                let prefix = &head[..40];
                let wrong_format: RevisionId = format!("git:sha1:{prefix}").parse().unwrap();
                assert!(
                    blob(&repo, prefix, "a.txt", MAX_BLOB_BYTES, timeout)
                        .unwrap()
                        .is_some()
                );
                assert_eq!(
                    blob_at_revision(&repo, &wrong_format, "a.txt", MAX_BLOB_BYTES, timeout)
                        .unwrap(),
                    None
                );
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    fn blobs_at_revision(
        repo: &Path,
        revision: &RevisionId,
        paths: &[String],
        max_bytes: usize,
        max_total: usize,
        timeout: Duration,
    ) -> Result<BatchRead, StorageError> {
        let storage = crate::layout::Storage::open(repo.parent().unwrap().join("storage"))?;
        let scratch = storage.scratch_dir()?;
        let local = storage.local_repository_at(repo, &scratch, Instant::now() + timeout, true)?;
        super::blobs_at_revision(&local, revision, paths, max_bytes, max_total)
    }

    fn batch_files(read: BatchRead) -> Vec<Option<Blob>> {
        match read {
            BatchRead::Files(files) => files,
            other => panic!("expected files, got {other:?}"),
        }
    }

    #[test]
    fn batch_read_returns_text_binary_truncated_and_missing_in_order() {
        for format in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
            let (dir, repo, _) = make_repo_with_format(format);
            let work = dir.to_str().unwrap();
            let timeout = Duration::from_secs(5);
            std::fs::create_dir_all(dir.join("nested/deeper")).unwrap();
            std::fs::write(dir.join("nested/deeper/x.rs"), "fn x() {}\n").unwrap();
            std::fs::write(dir.join("bin.dat"), [0u8, 1, 2, 0xff]).unwrap();
            std::fs::write(dir.join("big.txt"), "z".repeat(100)).unwrap();
            std::fs::write(dir.join("--"), "dashes\n").unwrap();
            std::fs::write(dir.join("-n"), "opt\n").unwrap();
            std::fs::write(dir.join("sp ace"), "space\n").unwrap();
            run_git(&["-C", work, "add", "-A"]);
            run_git(&[
                "-C",
                work,
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@t",
                "commit",
                "-qm",
                "batch",
            ]);
            let revision = resolve_revision(&repo, "main", timeout).unwrap().unwrap();
            let paths: Vec<String> = [
                "a.txt",
                "nested/deeper/x.rs",
                "bin.dat",
                "big.txt",
                "nope.txt",
                "nested",
                "a.txt",
                "--",
                "-n",
                "sp ace",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            let files = batch_files(
                blobs_at_revision(&repo, &revision, &paths, 10, MAX_BATCH_BYTES, timeout).unwrap(),
            );
            assert_eq!(files.len(), paths.len());
            let a = files[0].as_ref().unwrap();
            assert_eq!(
                (a.content.as_slice(), a.binary, a.truncated),
                (&b"hello\n"[..], false, false)
            );
            assert_eq!(files[1].as_ref().unwrap().content, b"fn x() {}\n");
            let bin = files[2].as_ref().unwrap();
            assert!(bin.binary && !bin.truncated);
            assert_eq!(bin.content, [0u8, 1, 2, 0xff]);
            let big = files[3].as_ref().unwrap();
            assert!(big.truncated);
            assert_eq!((big.size, big.content.len()), (100, 10));
            assert_eq!(files[4], None, "a missing path");
            assert_eq!(files[5], None, "a tree is not a blob");
            assert_eq!(files[6], files[0], "duplicates are answered per occurrence");
            assert_eq!(files[7].as_ref().unwrap().content, b"dashes\n");
            assert_eq!(files[8].as_ref().unwrap().content, b"opt\n");
            assert_eq!(files[9].as_ref().unwrap().content, b"space\n");
            assert_eq!(
                a.id,
                run_git(&["-C", work, "rev-parse", "HEAD:a.txt"]),
                "the blob ID is Git's"
            );

            // The total budget counts truncated sizes and refuses the batch whole.
            assert_eq!(
                blobs_at_revision(&repo, &revision, &paths, 10, 20, timeout).unwrap(),
                BatchRead::OverBudget { total: 53 }
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn batch_read_resolves_only_the_requested_entries() {
        let (dir, repo, _) = make_repo();
        let work = dir.to_str().unwrap();
        let blob = run_git(&["-C", work, "rev-parse", "HEAD:a.txt"]);
        let records: String = (0..6_000)
            .map(|i| format!("100644 blob {blob}\t{i:04}{}.txt\n", "x".repeat(150)))
            .collect();
        assert!(records.len() > MAX_OUTPUT_BYTES);
        let timeout = Duration::from_secs(5);
        let mut command = cmd(&repo);
        command.arg("mktree");
        let tree = run_bounded_input(command, records.as_bytes(), 128, timeout).unwrap();
        assert!(tree.success);
        let tree = utf8(&tree.stdout).unwrap();
        let mut command = cmd(&repo);
        command.arg("mktree");
        let input = format!("040000 tree {}\twide\n", tree.trim());
        let root = run_bounded_input(command, input.as_bytes(), 128, timeout).unwrap();
        assert!(root.success);
        let root = utf8(&root.stdout).unwrap();
        let commit = run_git(&[
            "-C",
            work,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit-tree",
            root.trim(),
            "-m",
            "wide tree",
        ]);
        run_git(&["-C", work, "update-ref", "refs/heads/wide", &commit]);
        let revision = RevisionId::Git(commit.parse().unwrap());
        let paths = [
            "wide".to_owned(),
            format!("wide/0000{}.txt", "x".repeat(150)),
        ];
        let files = batch_files(
            blobs_at_revision(&repo, &revision, &paths, 10, MAX_BATCH_BYTES, timeout).unwrap(),
        );
        assert_eq!(files[0], None);
        assert_eq!(files[1].as_ref().unwrap().content, b"hello\n");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn batch_read_never_resolves_a_commit_from_another_repository() {
        let (dir_a, repo_a, _) = make_repo();
        let (dir_b, repo_b, _) = make_repo_with_format(GitObjectFormat::Sha1);
        let work_b = dir_b.to_str().unwrap();
        std::fs::write(dir_b.join("secret.txt"), "only in b\n").unwrap();
        run_git(&["-C", work_b, "add", "-A"]);
        run_git(&[
            "-C",
            work_b,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-qm",
            "secret",
        ]);
        let timeout = Duration::from_secs(5);
        let other = resolve_revision(&repo_b, "main", timeout).unwrap().unwrap();
        let paths = vec!["secret.txt".to_owned(), "a.txt".to_owned()];
        fs::write(
            repo_a.join("objects/info/alternates"),
            format!("{}\n", repo_b.join("objects").display()),
        )
        .unwrap();
        let RevisionId::Git(other_oid) = &other;
        assert_eq!(
            resolve_revision(&repo_a, other_oid.as_str(), timeout).unwrap(),
            Some(other.clone()),
            "plain Git must see the alternate for this fixture"
        );
        let local = resolve_revision(&repo_a, "main", timeout).unwrap().unwrap();
        let files = batch_files(
            blobs_at_revision(&repo_a, &local, &paths, 2, MAX_BATCH_BYTES, timeout).unwrap(),
        );
        assert_eq!(files[1].as_ref().unwrap().content, b"he");
        assert_eq!(
            blobs_at_revision(
                &repo_a,
                &other,
                &paths,
                MAX_BLOB_BYTES,
                MAX_BATCH_BYTES,
                timeout
            )
            .unwrap(),
            BatchRead::RevisionNotFound
        );
        assert!(matches!(
            blobs_at_revision(
                &repo_a,
                &other,
                &[],
                MAX_BLOB_BYTES,
                MAX_BATCH_BYTES,
                timeout
            ),
            Err(StorageError::Invalid(_))
        ));
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn local_browse_excludes_symlinked_loose_objects() {
        let (dir, repo, head) = make_repo();
        let (other_dir, other_repo, _) = make_repo();
        let blob_id = run_git(&["-C", dir.to_str().unwrap(), "rev-parse", "HEAD:a.txt"]);
        let (fanout, name) = blob_id.split_at(2);
        let object = Path::new("objects").join(fanout).join(name);
        fs::remove_file(repo.join(&object)).unwrap();
        symlink(other_repo.join(&object), repo.join(&object)).unwrap();
        assert_eq!(
            run_git(&["-C", dir.to_str().unwrap(), "cat-file", "blob", &blob_id]),
            "hello",
        );

        let timeout = Duration::from_secs(5);
        let storage = crate::layout::Storage::open(dir.join("storage")).unwrap();
        let scratch = storage.scratch_dir().unwrap();
        let local = storage
            .local_repository_at(&repo, &scratch, Instant::now() + timeout, true)
            .unwrap();
        assert!(!local.path().join(&object).exists());
        assert!(local.resolve(&head).unwrap().is_some());
        assert_eq!(
            blob(local.path(), &head, "a.txt", 1, timeout).unwrap(),
            None
        );
        assert!(
            blob(local.path(), &head, "docs/guide.md", 1, timeout)
                .unwrap()
                .is_some()
        );
        drop(local);
        fs::remove_dir_all(dir).unwrap();
        fs::remove_dir_all(other_dir).unwrap();
    }

    #[test]
    fn reconciliation_preserves_scratch_between_git_commands() {
        let (dir, repo, head) = make_repo();
        let storage = crate::layout::Storage::open(dir.join("storage")).unwrap();
        let scratch = storage.scratch_dir().unwrap();
        let local = storage
            .local_repository_at(
                &repo,
                &scratch,
                Instant::now() + Duration::from_secs(5),
                true,
            )
            .unwrap();
        let head = local.resolve(&head).unwrap().unwrap();

        let candidates = storage.list_tmp().unwrap();
        assert_eq!(candidates.len(), 2);
        assert_eq!(
            storage.clean_tmp(&candidates, &Default::default()).unwrap(),
            0
        );
        let blob = local.blob(&head, "a.txt", 5, false).unwrap().unwrap();
        assert_eq!(blob.content, b"hello");

        let scratch_path = scratch.path().to_owned();
        drop(local);
        drop(scratch);
        assert!(!scratch_path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cold_object_view_keeps_its_generation_after_a_request_expires() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (dir, repo, head) = make_repo();
            let storage_root = dir.join("storage");
            let scratch_root = storage_root.join("tmp");
            let storage = crate::layout::Storage::open(storage_root).unwrap();
            let id = uuid::Uuid::new_v4();
            let stable_repo = storage.repository_path(id);
            fs::create_dir_all(stable_repo.parent().unwrap()).unwrap();
            fs::rename(repo, &stable_repo).unwrap();

            let generation = storage.lock_browse_generation(id).await.unwrap();
            let cache = storage.local_object_cache();
            let objects = stable_repo.join("objects");
            let stamp = ObjectStoreStamp::read(&objects, None).unwrap();
            // Block publication until the first request has timed out and a
            // competing writer has had a chance to contend for the lock.
            let build = {
                let mut state = cache.state.lock().unwrap();
                let build = cache
                    .start_build(
                        &mut state,
                        &stable_repo,
                        &scratch_root,
                        stamp,
                        Some(generation),
                    )
                    .unwrap();
                assert!(matches!(
                    build.wait(Instant::now() + Duration::from_millis(5)),
                    Err(StorageError::Timeout)
                ));
                assert!(storage.repository_lock(id).try_lock_owned().is_err());
                build
            };

            // Keep the captured generation alive while a simulated push waits.
            let retry = storage.lock_browse_generation(id).await.unwrap();
            let writer = storage.lock_repository(id);
            let mut writer = std::pin::pin!(writer);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(writer.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            let deadline = Instant::now() + Duration::from_secs(5);
            build.wait(deadline).unwrap();
            let cached = Arc::clone(&cache.state.lock().unwrap().entries.front().unwrap().1);
            let scratch = storage.scratch_dir().unwrap();
            let local = storage
                .local_repository(&retry, &scratch, deadline, true)
                .unwrap();
            assert!(Arc::ptr_eq(&cached, &local.objects));
            let head = local.resolve(&head).unwrap().unwrap();
            assert_eq!(
                local
                    .blob(&head, "a.txt", 5, false)
                    .unwrap()
                    .unwrap()
                    .content,
                b"hello"
            );
            drop(local);
            drop(retry);

            let _writer = writer.await.unwrap();
            let new_file = dir.join("incoming");
            fs::write(&new_file, "new object").unwrap();
            run_git(&[
                "--git-dir",
                stable_repo.to_str().unwrap(),
                "hash-object",
                "-w",
                new_file.to_str().unwrap(),
            ]);
            assert!(cached.stamp != ObjectStoreStamp::read(&objects, None).unwrap());
            fs::remove_dir_all(dir).unwrap();
        });
    }

    #[test]
    fn reuses_verified_objects_until_the_store_changes() {
        let (dir, repo, head) = make_repo();
        let storage = crate::layout::Storage::open(dir.join("storage")).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let scratch = storage.scratch_dir().unwrap();
        let first = storage
            .local_repository_at(&repo, &scratch, deadline, true)
            .unwrap();
        let scratch2 = storage.scratch_dir().unwrap();
        let second = storage
            .local_repository_at(&repo, &scratch2, deadline, true)
            .unwrap();
        assert!(Arc::ptr_eq(&first.objects, &second.objects));

        let tmp_entries = storage
            .list_tmp()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.name.starts_with(OBJECT_VIEW_PREFIX))
            .collect::<Vec<_>>();
        assert_eq!(tmp_entries.len(), 1);
        assert_eq!(
            storage
                .clean_tmp(&tmp_entries, &Default::default())
                .unwrap(),
            0
        );

        let original = first.resolve(&head).unwrap().unwrap();
        assert_eq!(
            first
                .blob(&original, "a.txt", 5, false)
                .unwrap()
                .unwrap()
                .content,
            b"hello"
        );
        let work = dir.to_str().unwrap();
        let id = run_git(&["-C", work, "rev-parse", "HEAD:a.txt"]);
        let object = Path::new("objects").join(&id[..2]).join(&id[2..]);
        fs::remove_file(repo.join(&object)).unwrap();
        symlink(first.path().join(&object), repo.join(&object)).unwrap();

        let scratch3 = storage.scratch_dir().unwrap();
        let updated = storage
            .local_repository_at(&repo, &scratch3, deadline, true)
            .unwrap();
        assert!(!Arc::ptr_eq(&first.objects, &updated.objects));
        assert!(
            updated
                .blob(&original, "a.txt", 5, false)
                .unwrap()
                .is_none()
        );
        assert!(first.blob(&original, "a.txt", 5, false).unwrap().is_some());

        drop(updated);
        let idle_view = storage
            .list_tmp()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.name.starts_with(OBJECT_VIEW_PREFIX))
            .collect::<Vec<_>>();
        assert_eq!(
            storage.clean_tmp(&idle_view, &Default::default()).unwrap(),
            1
        );
        assert!(second.blob(&original, "a.txt", 5, false).unwrap().is_some());
        fs::remove_dir_all(dir).unwrap();
    }

    fn large_delta_repo(paths: [&str; 2]) -> (PathBuf, PathBuf, [String; 2], usize) {
        let (dir, repo, _) = make_repo();
        let work = dir.to_str().unwrap();
        let mut content = vec![b'x'; MAX_GIT_ALLOCATION + (1 << 20)];
        // Use matching, varied blocks so Git can find and store a delta.
        for (index, chunk) in content.chunks_mut(4096).enumerate() {
            chunk[..8].copy_from_slice(&(index as u64).to_le_bytes());
        }
        let mut versions = Vec::new();
        for (path, marker) in paths.into_iter().zip(*b"12") {
            if path != paths[0] {
                run_git(&["-C", work, "mv", paths[0], path]);
            }
            content[1234] = marker;
            fs::write(dir.join(path), &content).unwrap();
            run_git(&[
                "-C",
                work,
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@t",
                "commit",
                "-qam",
                "large blob",
            ]);
            versions.push((
                run_git(&["-C", work, "rev-parse", "HEAD"]),
                run_git(&["-C", work, "rev-parse", &format!("HEAD:{path}")]),
            ));
        }
        drop(content);
        run_git(&["-C", work, "-c", "pack.threads=1", "repack", "-adf"]);
        let index = fs::read_dir(repo.join("objects/pack"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "idx"))
            .unwrap();
        let listing = run_git(&["-C", work, "verify-pack", "-v", index.to_str().unwrap()]);
        let delta = versions
            .iter()
            .position(|(_, id)| {
                listing
                    .lines()
                    .any(|line| line.starts_with(id) && line.split_whitespace().count() == 7)
            })
            .expect("the test must exercise a delta-packed blob");
        let commits = versions
            .into_iter()
            .map(|(commit, _)| commit)
            .collect::<Vec<_>>();
        (dir, repo, commits.try_into().unwrap(), delta)
    }

    #[test]
    fn scoped_diff_keeps_large_text_patches_and_line_counts() {
        let (dir, repo, _) = make_repo();
        let work = dir.to_str().unwrap();
        let rest = "a line of text\n".repeat((2 << 20) / 15 + 1);
        let commit = |first_line, message| {
            fs::write(dir.join("large.txt"), format!("{first_line}\n{rest}")).unwrap();
            run_git(&["-C", work, "add", "large.txt"]);
            run_git(&[
                "-C",
                work,
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@t",
                "commit",
                "-qm",
                message,
            ]);
            run_git(&["-C", work, "rev-parse", "HEAD"])
        };
        let base = commit("old marker", "large text");
        let head = commit("new marker", "edit large text");
        let storage = crate::layout::Storage::open(dir.join("storage")).unwrap();
        let scratch = storage.scratch_dir().unwrap();
        let local = storage
            .local_repository_at(
                &repo,
                &scratch,
                Instant::now() + Duration::from_secs(10),
                true,
            )
            .unwrap();
        let base = local.resolve(&base).unwrap().unwrap();
        let head = local.resolve(&head).unwrap().unwrap();
        let detail = local.commit(&head).unwrap().unwrap();
        let comparison = local.compare(scratch.path(), &base, &head).unwrap();
        for files in [detail.files, comparison.files] {
            assert_eq!(files.len(), 1);
            let file = &files[0];
            assert!(!file.binary);
            assert_eq!((file.additions, file.deletions), (1, 1));
            let patch = &file.patch;
            assert!(patch.contains("-old marker\n+new marker\n"), "{patch}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn scoped_diff_caps_packed_blob_reconstruction() {
        // Rename detection has to compare the bytes to score the similarity.
        let (dir, repo, [base, head], _) = large_delta_repo(["a.txt", "moved.txt"]);
        let storage = crate::layout::Storage::open(dir.join("storage")).unwrap();
        let scratch = storage.scratch_dir().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let local = storage
            .local_repository_at(&repo, &scratch, deadline, true)
            .unwrap();
        let base = local.resolve(&base).unwrap().unwrap();
        let head = local.resolve(&head).unwrap().unwrap();
        assert!(matches!(
            local.commit(&head),
            Err(StorageError::MemoryLimit)
        ));
        assert!(matches!(
            local.compare(scratch.path(), &base, &head),
            Err(StorageError::MemoryLimit)
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn subprocess_pipes_do_not_extend_the_deadline_after_git_exits() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 5 &"]);
        let start = Instant::now();
        assert!(matches!(
            run_bounded(command, MAX_OUTPUT_BYTES, Duration::from_millis(250)),
            Err(StorageError::Timeout)
        ));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn comparison_commands_share_an_absolute_deadline() {
        fn delayed_command(_repo: &Path) -> Command {
            let mut command = Command::new("/bin/sh");
            command.args([
                "-c",
                "sleep 0.3; case \"$1\" in merge-base) echo base;; rev-list) echo '0 1';; esac",
                "git",
            ]);
            command
        }
        let commands = BrowseCommands {
            repo: Path::new("."),
            deadline: Instant::now() + Duration::from_millis(750),
            command: delayed_command,
        };
        assert!(matches!(
            compare_impl(commands, Path::new("."), "base".into(), "head".into()),
            Err(StorageError::Timeout)
        ));
    }

    #[test]
    fn batch_read_caps_delta_reconstruction_before_returning_a_prefix() {
        let (dir, repo, commits, delta) = large_delta_repo(["a.txt"; 2]);
        let commit = &commits[delta];
        let timeout = Duration::from_secs(10);
        let revision = RevisionId::Git(commit.parse().unwrap());
        assert!(matches!(
            blobs_at_revision(
                &repo,
                &revision,
                &["a.txt".into()],
                1,
                MAX_BATCH_BYTES,
                timeout
            ),
            Err(StorageError::MemoryLimit)
        ));
        // The other version is stored whole and still streams a one-byte prefix.
        let base = RevisionId::Git(commits[1 - delta].parse().unwrap());
        let files = batch_files(
            blobs_at_revision(&repo, &base, &["a.txt".into()], 1, MAX_BATCH_BYTES, timeout)
                .unwrap(),
        );
        let blob = files[0].as_ref().unwrap();
        assert!(blob.truncated);
        assert_eq!(blob.content, [0]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn single_blob_reads_only_a_prefix_and_honors_its_deadline() {
        let (dir, repo, _) = make_repo();
        let work = dir.to_str().unwrap();
        let size = 2 * MAX_BLOB_BYTES;
        fs::write(dir.join("a.txt"), vec![b'x'; size]).unwrap();
        run_git(&[
            "-C",
            work,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-qam",
            "oversized blob",
        ]);
        let timeout = Duration::from_secs(5);
        let revision = resolve_revision(&repo, "HEAD", timeout).unwrap().unwrap();
        let blob = blob_at_revision(&repo, &revision, "a.txt", 1, timeout)
            .unwrap()
            .unwrap();
        assert!(blob.truncated);
        assert_eq!(blob.size, size as u64);
        assert_eq!(blob.content, b"x");
        assert!(matches!(
            blob_at_revision(&repo, &revision, "a.txt", 1, Duration::ZERO),
            Err(StorageError::Timeout)
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn resolve_rejects_invalid_rev() {
        let (dir, repo, _head) = make_repo();
        assert!(matches!(
            resolve(&repo, "a..b", Duration::from_secs(5)),
            Err(StorageError::Invalid(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn typed_resolution_and_blob_reads_ignore_replacement_refs() {
        let (dir, repo, head) = make_repo();
        let work = dir.to_str().unwrap();
        let timeout = Duration::from_secs(5);
        let old_blob = run_git(&["-C", work, "rev-parse", "HEAD:a.txt"]);
        std::fs::write(dir.join("replacement.txt"), "replacement blob\n").unwrap();
        let new_blob = run_git(&["-C", work, "hash-object", "-w", "replacement.txt"]);
        run_git(&["-C", work, "replace", &old_blob, &new_blob]);
        let revision = resolve_revision(&repo, "main", timeout).unwrap().unwrap();
        let read = || {
            blob_at_revision(&repo, &revision, "a.txt", MAX_BLOB_BYTES, timeout)
                .unwrap()
                .unwrap()
        };
        let original = read();
        assert_eq!(original.id, old_blob);
        assert_eq!(original.size, 6);
        assert_eq!(original.content, b"hello\n");
        assert_eq!(
            blob(&repo, &head, "a.txt", MAX_BLOB_BYTES, timeout)
                .unwrap()
                .unwrap()
                .content,
            b"replacement blob\n"
        );

        std::fs::write(dir.join("a.txt"), "replacement commit\n").unwrap();
        run_git(&[
            "-C",
            work,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-qam",
            "next",
        ]);
        let latest = run_git(&["-C", work, "rev-parse", "HEAD"]);
        run_git(&["-C", work, "replace", &head, &latest]);
        let parent_rev = format!("{head}^");
        assert_eq!(
            resolve(&repo, &parent_rev, timeout).unwrap(),
            Some(head.clone())
        );
        assert_eq!(resolve_revision(&repo, &parent_rev, timeout).unwrap(), None);
        assert_eq!(read(), original);
        assert_eq!(
            blob(&repo, &head, "a.txt", MAX_BLOB_BYTES, timeout)
                .unwrap()
                .unwrap()
                .content,
            b"replacement commit\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn typed_blob_requires_a_direct_commit_object() {
        let (dir, repo, head) = make_repo();
        let work = dir.to_str().unwrap();
        let timeout = Duration::from_secs(5);
        run_git(&[
            "-C",
            work,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "tag",
            "-am",
            "root",
            "v1",
        ]);
        let tag = run_git(&["-C", work, "rev-parse", "v1"]);
        let missing = "b".repeat(40);
        run_git(&[
            "-C",
            work,
            "update-ref",
            &format!("refs/replace/{missing}"),
            &head,
        ]);
        assert_eq!(resolve(&repo, &tag, timeout).unwrap(), Some(head));
        for id in [tag, missing] {
            let revision = format!("git:sha1:{id}").parse().unwrap();
            assert_eq!(
                blob_at_revision(&repo, &revision, "a.txt", MAX_BLOB_BYTES, timeout).unwrap(),
                None
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tree_rejects_invalid_path() {
        let (dir, repo, head) = make_repo();
        assert!(matches!(
            tree(&repo, &head, Some("../bad"), Duration::from_secs(5)),
            Err(StorageError::Invalid(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tree_flags_oversized_listing() {
        let (dir, repo, head) = make_repo();
        assert!(matches!(
            tree_impl(
                BrowseCommands::legacy(&repo, Duration::from_secs(5)),
                &head,
                None,
                8
            ),
            Err(StorageError::TooLarge { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blob_rejects_invalid_path() {
        let (dir, repo, head) = make_repo();
        assert!(matches!(
            blob(&repo, &head, "../bad", 1024, Duration::from_secs(5)),
            Err(StorageError::Invalid(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_rejects_invalid_path() {
        let (dir, repo, head) = make_repo();
        assert!(matches!(
            log(
                &repo,
                &head,
                Some(".."),
                Some(0),
                10,
                Duration::from_secs(5)
            ),
            Err(StorageError::Invalid(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refs_detached_head_has_no_default_branch() {
        let (dir, repo, head) = make_repo();
        run_git(&[
            "--git-dir",
            repo.to_str().unwrap(),
            "update-ref",
            "--no-deref",
            "HEAD",
            &head,
        ]);
        let found = refs(&repo, Duration::from_secs(5)).unwrap();
        assert_eq!(found.default_branch, None);
        assert!(!found.branches.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_commits_rejects_partial_records() {
        assert!(matches!(
            parse_commits(b"abc\0def\0", true),
            Err(StorageError::Invalid(_))
        ));
    }

    #[test]
    fn diff_parsers_reject_truncation_when_not_flagged() {
        assert!(matches!(
            parse_name_status(b"A\0", false),
            Err(StorageError::Invalid(_))
        ));
        assert!(matches!(
            parse_name_status(b"R100\0old\0", false),
            Err(StorageError::Invalid(_))
        ));
        assert!(matches!(
            parse_numstat(b"1", false),
            Err(StorageError::Invalid(_))
        ));
        assert!(matches!(
            parse_numstat(b"1\t0", false),
            Err(StorageError::Invalid(_))
        ));
        assert!(matches!(
            parse_numstat(b"1\t0\t", false),
            Err(StorageError::Invalid(_))
        ));
    }

    #[test]
    fn diff_parsers_drop_partial_records_when_flagged() {
        // A trailing status with no path is dropped.
        assert!(parse_name_status(b"A\0", true).unwrap().is_empty());
        // A trailing rename with only the old path is dropped.
        assert!(parse_name_status(b"R100\0old\0", true).unwrap().is_empty());
        // A trailing numstat record missing its del/path is dropped.
        assert!(parse_numstat(b"1", true).unwrap().is_empty());
        // A trailing rename-style numstat with no paths is dropped.
        assert!(parse_numstat(b"1\t0\t", true).unwrap().is_empty());
    }

    #[test]
    fn stderr_error_prefers_git_message() {
        assert!(matches!(stderr_error(b"boom\n"), StorageError::Git(m) if m == "boom"));
        assert!(matches!(
            stderr_error(b"   "),
            StorageError::Git(m) if m == "git exited non-zero"
        ));
    }

    #[test]
    fn run_reports_failure_and_oversize() {
        fn sh(script: &str) -> Command {
            let mut command = Command::new("sh");
            command.args(["-c", script]);
            command
        }
        let timeout = Duration::from_secs(5);
        assert!(matches!(
            run(sh("echo boom >&2; exit 3"), timeout, 1024),
            Err(StorageError::Git(m)) if m == "boom"
        ));
        assert!(matches!(
            run(sh("exit 3"), timeout, 1024),
            Err(StorageError::Git(m)) if m == "git exited non-zero"
        ));
        assert!(matches!(
            run(sh("printf '0123456789'"), timeout, 4),
            Err(StorageError::TooLarge { .. })
        ));
    }

    #[test]
    fn run_bounded_times_out() {
        let mut command = Command::new("sleep");
        command.arg("5");
        assert!(matches!(
            run_bounded(command, 1024, Duration::from_millis(20)),
            Err(StorageError::Timeout)
        ));
    }

    #[test]
    fn merge_tree_parser_distinguishes_outcomes() {
        assert_eq!(
            parse_merge_tree(Some(0), b"abc\0", b"", false).unwrap(),
            MergeTree::Clean("abc".into())
        );
        assert_eq!(
            parse_merge_tree(Some(1), b"abc\0a.txt\0b/c.txt\0", b"", false).unwrap(),
            MergeTree::Conflicts(vec!["a.txt".into(), "b/c.txt".into()])
        );
        // A tree id with no paths is an empty conflict list, not an error.
        assert_eq!(
            parse_merge_tree(Some(1), b"abc\0", b"", false).unwrap(),
            MergeTree::Conflicts(vec![])
        );
        // Truncated conflict listing is an error, never a partial answer.
        assert!(matches!(
            parse_merge_tree(Some(1), b"abc\0a.txt\0", b"", true),
            Err(StorageError::TooLarge { .. })
        ));
        // Any other exit code is an error carrying stderr.
        assert!(matches!(
            parse_merge_tree(Some(128), b"", b"fatal: boom\n", false),
            Err(StorageError::Git(m)) if m == "fatal: boom"
        ));
        // Killed by a signal (no exit code) is an error, never a wrong answer.
        assert!(matches!(
            parse_merge_tree(None, b"", b"", false),
            Err(StorageError::Git(_))
        ));
    }

    #[test]
    fn left_right_parser_reads_ahead_and_behind() {
        assert_eq!(parse_left_right(b"2\t3\n").unwrap(), (3, 2));
        assert_eq!(parse_left_right(b"0\t0\n").unwrap(), (0, 0));
        assert!(matches!(
            parse_left_right(b""),
            Err(StorageError::Invalid(_))
        ));
        assert!(matches!(
            parse_left_right(b"1"),
            Err(StorageError::Invalid(_))
        ));
        assert!(matches!(
            parse_left_right(b"x\ty"),
            Err(StorageError::Invalid(_))
        ));
    }

    #[test]
    fn changed_files_reports_the_three_dot_diff() {
        let dir = std::env::temp_dir().join(format!("browse-changed-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        run_git(&["init", "-q", "-b", "main", d]);
        std::fs::write(dir.join("base.txt"), "base\n").unwrap();
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "root",
        ]);
        let root = run_git(&["-C", d, "rev-parse", "HEAD"]);
        run_git(&["-C", d, "checkout", "-q", "-b", "feature"]);
        std::fs::write(dir.join("feat.txt"), "feature\n").unwrap();
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "F",
        ]);
        run_git(&["-C", d, "checkout", "-q", "main"]);
        std::fs::write(dir.join("main.txt"), "main\n").unwrap();
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "M",
        ]);
        let repo = dir.join(".git");
        let timeout = Duration::from_secs(10);

        // Three-dot diff (merge base to head) excludes main-only changes.
        let (files, truncated) = changed_files(&repo, "main", "feature", timeout)
            .unwrap()
            .unwrap();
        assert!(!truncated);
        let names: Vec<&str> = files.iter().map(|f| f.new_path.as_str()).collect();
        assert!(names.contains(&"feat.txt"), "{names:?}");
        assert!(!names.contains(&"main.txt"), "{names:?}");

        // The root's own files appear when the merge base is the root itself.
        let (files, _truncated) = changed_files(&repo, "main", &root, timeout)
            .unwrap()
            .unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.new_path.as_str()).collect();
        assert!(!names.contains(&"main.txt"), "{names:?}");

        // Unknown revision is None.
        assert!(
            changed_files(&repo, "main", "nope", timeout)
                .unwrap()
                .is_none()
        );
        // Invalid revision is an error.
        assert!(matches!(
            changed_files(&repo, "a..b", "main", timeout),
            Err(StorageError::Invalid(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn changed_files_reports_a_truncated_diff() {
        let dir =
            std::env::temp_dir().join(format!("browse-changed-trunc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        run_git(&["init", "-q", "-b", "main", d]);
        for name in ["a.txt", "b.txt", "c.txt"] {
            std::fs::write(dir.join(name), "x\n").unwrap();
        }
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "root",
        ]);
        run_git(&["-C", d, "checkout", "-q", "-b", "feature"]);
        for name in ["d.txt", "e.txt", "f.txt"] {
            std::fs::write(dir.join(name), "y\n").unwrap();
        }
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "feature",
        ]);
        let repo = dir.join(".git");
        // A listing cap too small for three records keeps only the complete
        // ones and flags the result as truncated instead of failing.
        let (files, truncated) =
            changed_files_impl(&repo, "main", "feature", Duration::from_secs(10), 15)
                .unwrap()
                .unwrap();
        assert!(truncated);
        assert!(!files.is_empty());
        assert!(files.len() < 3);
        assert!(files.iter().all(|f| f.status == "A"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compare_reports_clean_conflict_up_to_date_and_unrelated() {
        let dir = std::env::temp_dir().join(format!("browse-cmp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let repo = dir.join(".git");
        run_git(&["init", "-q", "-b", "main", d]);
        std::fs::write(dir.join("shared.txt"), "v1\n").unwrap();
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "root",
        ]);
        let root = run_git(&["-C", d, "rev-parse", "HEAD"]);
        run_git(&["-C", d, "checkout", "-q", "-b", "feature"]);
        std::fs::write(dir.join("shared.txt"), "v2f\n").unwrap();
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "F",
        ]);
        run_git(&["-C", d, "checkout", "-q", "main"]);
        std::fs::write(dir.join("shared.txt"), "v2m\n").unwrap();
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "M",
        ]);
        run_git(&["-C", d, "checkout", "-q", "--orphan", "unrelated"]);
        run_git(&["-C", d, "rm", "-qrf", "."]);
        std::fs::write(dir.join("u.txt"), "u\n").unwrap();
        run_git(&["-C", d, "add", "-A"]);
        run_git(&[
            "-C",
            d,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "U",
        ]);
        run_git(&["-C", d, "checkout", "-q", "main"]);
        let main = run_git(&["-C", d, "rev-parse", "main"]);
        let feature = run_git(&["-C", d, "rev-parse", "feature"]);
        let unrelated = run_git(&["-C", d, "rev-parse", "unrelated"]);

        let scratch = dir.join("scratch");
        std::fs::create_dir(&scratch).unwrap();
        let timeout = Duration::from_secs(10);

        // Fast-forward: root is an ancestor of feature.
        let ff = compare(&repo, &scratch, &root, &feature, timeout)
            .unwrap()
            .unwrap();
        assert_eq!(ff.mergeable, Mergeability::Clean);
        assert_eq!((ff.ahead_by, ff.behind_by), (1, 0));

        // Conflicting: both sides changed shared.txt.
        let conflict = compare(&repo, &scratch, &main, &feature, timeout)
            .unwrap()
            .unwrap();
        assert_eq!(
            conflict.mergeable,
            Mergeability::Conflicts(vec!["shared.txt".into()])
        );
        assert_eq!((conflict.ahead_by, conflict.behind_by), (1, 1));

        // Up to date: head is already contained in base.
        let uptodate = compare(&repo, &scratch, &main, &root, timeout)
            .unwrap()
            .unwrap();
        assert_eq!(uptodate.mergeable, Mergeability::UpToDate);
        assert_eq!(uptodate.ahead_by, 0);

        // Unrelated histories.
        let unrelated_cmp = compare(&repo, &scratch, &main, &unrelated, timeout)
            .unwrap()
            .unwrap();
        assert_eq!(unrelated_cmp.mergeable, Mergeability::Unrelated);
        assert_eq!(unrelated_cmp.merge_base, None);

        // Unknown revision is None, invalid revision is an error.
        assert!(
            compare(&repo, &scratch, "main", "nope", timeout)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            compare(&repo, &scratch, "a..b", "main", timeout),
            Err(StorageError::Invalid(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefix_read_stops_the_child_and_reuses_the_deadline() {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut command = Command::new("sh");
        // Keep the pipe open after the prefix until the runner kills the child.
        command.args(["-c", "printf x; exec sleep 30"]);
        assert_eq!(read_prefix(command, 1, deadline).unwrap(), b"x");

        let mut command = Command::new("sleep");
        command.arg("30");
        assert!(matches!(
            read_prefix(command, 1, deadline),
            Err(StorageError::Timeout)
        ));

        let mut command = Command::new("sh");
        command.args(["-c", "printf x"]);
        assert!(matches!(
            read_prefix(command, 1, deadline),
            Err(StorageError::Timeout)
        ));
    }

    #[test]
    fn run_bounded_input_survives_child_exiting_before_reading_stdin() {
        let mut command = Command::new("sh");
        command.args(["-c", "exit 7"]);
        let big = vec![b'x'; 256 * 1024];
        let result = run_bounded_input(command, &big, 1024, Duration::from_secs(5)).unwrap();
        assert!(!result.success);
    }

    #[test]
    fn run_bounded_input_times_out_when_child_never_reads_stdin() {
        // More than a pipe buffer, to a child that neither reads nor exits:
        // the deadline must still fire.
        let mut command = Command::new("sleep");
        command.arg("30");
        let big = vec![b'x'; 1024 * 1024];
        let started = Instant::now();
        assert!(matches!(
            run_bounded_input(command, &big, 1024, Duration::from_millis(300)),
            Err(StorageError::Timeout)
        ));
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
