//! Read-only repository browsing: refs, trees, blobs, commits and diffs.
//!
//! Every Git process runs through the sanitized [`crate::git`] command with
//! its stdout read capped and the caller-supplied deadline enforced by
//! killing the child on overrun. Output is parsed from NUL-separated formats;
//! user-controlled paths and revisions are validated before Git sees them.

use crate::{StorageError, git};
use githearth_core::{ObjectId, RevisionId};
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{Errno, ioctl_fionread, retry_on_intr};
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
use std::path::Path;
use std::process::{ChildStderr, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Largest blob we will ever read into memory.
pub const MAX_BLOB_BYTES: usize = 1 << 20;
/// Diff patch byte cap before the overflow probe.
pub const MAX_PATCH_BYTES: usize = 1 << 20;
/// Largest output of a metadata/listing command.
pub const MAX_OUTPUT_BYTES: usize = 1 << 20;
/// Most files reported per commit diff.
pub const MAX_DIFF_FILES: usize = 300;
/// Largest user-facing log page.
pub const MAX_LOG_LIMIT: usize = 100;
/// Most commits reported by a comparison's commit list.
pub const MAX_COMPARE_COMMITS: usize = 250;
const POST_KILL_CLEANUP_GRACE: Duration = Duration::from_millis(100);
const PIPE_POLL_INTERVAL: Duration = Duration::from_millis(5);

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
        .env("GIT_OPTIONAL_LOCKS", "0");
    c
}

fn immutable_cmd(repo: &Path) -> Command {
    let mut command = cmd(repo);
    command.env("GIT_NO_REPLACE_OBJECTS", "1");
    command
}

// Git reconstructs packed deltas before streaming any bytes. Bound individual
// allocations even on hosts without an enforceable address-space limit, and
// keep pack windows and cached delta bases small.
const MAX_GIT_ALLOCATION: usize = 32 << 20;

fn bounded_git() -> Command {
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

    let mut command = command;
    command
        .env("GIT_NO_LAZY_FETCH", "1")
        // Older supported Git versions can still attempt a promisor fetch.
        .env("GIT_ALLOW_PROTOCOL", "")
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

pub(crate) fn bounded_immutable_cmd(repo: &Path) -> Command {
    let mut command = repo_cmd(bounded_git(), repo);
    command.arg("--no-replace-objects");
    command
}

mod local;
mod local_pack;
pub use local::LocalRepository;

#[derive(Clone, Copy)]
struct BrowseCommands<'a> {
    repo: &'a Path,
    deadline: Instant,
    command: fn(&Path) -> Command,
    local: Option<&'a LocalRepository<'a>>,
    legacy_timeout: Option<Duration>,
}

impl<'a> BrowseCommands<'a> {
    fn legacy(repo: &'a Path, timeout: Duration) -> Self {
        Self {
            repo,
            deadline: Instant::now() + timeout,
            command: cmd,
            local: None,
            legacy_timeout: Some(timeout),
        }
    }

    fn command(self) -> Command {
        (self.command)(self.repo)
    }

    fn run(self, command: Command, cap: usize) -> Result<RunResult, StorageError> {
        match self.legacy_timeout {
            Some(timeout) => run_legacy(command, timeout, cap),
            None => run_bounded_impl(command, None, cap, self.deadline, false),
        }
    }

    fn checked(self, command: Command) -> Result<Vec<u8>, StorageError> {
        let result = self.run(command, MAX_OUTPUT_BYTES)?;
        checked_output(result, MAX_OUTPUT_BYTES, self.legacy_timeout.is_none())
    }

    fn lookup_failed(self, result: &RunResult) -> Result<bool, StorageError> {
        if self.legacy_timeout.is_none() {
            return lookup_failed(result);
        }
        if result.truncated && result.legacy_failed() {
            return Err(legacy_stderr_error(&result.stderr));
        }
        Ok(!result.success && !result.terminated_by_runner)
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

const STDERR_RETAINED_BYTES: usize = 64 * 1024 + 1;
const FATAL_PREFIX: &[u8] = b"fatal:";

struct StderrDiagnostics {
    bytes: Vec<u8>,
    // A matching prefix at the start of the current line, possibly split
    // across reads. None means the line cannot start with "fatal:".
    line_prefix: Option<usize>,
    found_fatal: bool,
}

impl StderrDiagnostics {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            line_prefix: Some(0),
            found_fatal: false,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        let retained = chunk.len().min(STDERR_RETAINED_BYTES - self.bytes.len());
        self.bytes.extend_from_slice(&chunk[..retained]);
        if self.found_fatal {
            return;
        }
        for line in chunk.split_inclusive(|&byte| byte == b'\n') {
            if let Some(matched) = self.line_prefix {
                let remaining = &FATAL_PREFIX[matched..];
                if line.starts_with(remaining) {
                    self.found_fatal = true;
                    return;
                }
                self.line_prefix = remaining.starts_with(line).then_some(matched + line.len());
            }
            if line.ends_with(b"\n") {
                self.line_prefix = Some(0);
            }
        }
    }
}

struct StderrReader {
    cancel: mpsc::Sender<()>,
    worker: Option<JoinHandle<StderrDiagnostics>>,
}

impl StderrReader {
    fn start(mut stderr: ChildStderr) -> std::io::Result<Self> {
        fcntl_setfl(&stderr, fcntl_getfl(&stderr)? | OFlags::NONBLOCK)?;
        let (cancel, cancelled) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut diagnostics = StderrDiagnostics::new();
            let mut buf = [0u8; 8192];
            loop {
                match stderr.read(&mut buf) {
                    Ok(0) => return diagnostics,
                    Ok(n) => diagnostics.push(&buf[..n]),
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        if cancelled.recv_timeout(PIPE_POLL_INTERVAL)
                            != Err(RecvTimeoutError::Timeout)
                        {
                            break;
                        }
                    }
                    Err(_) => return diagnostics,
                }
                if cancelled.try_recv() != Err(TryRecvError::Empty) {
                    break;
                }
            }
            // Scan all bytes queued at cancellation, with a fixed read budget
            // so a surviving helper that keeps writing cannot delay the join.
            let queued = retry_on_intr(|| ioctl_fionread(&stderr)).unwrap_or_default();
            let mut pending = stderr.take(queued);
            loop {
                match pending.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => diagnostics.push(&buf[..n]),
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            diagnostics
        });
        Ok(Self {
            cancel,
            worker: Some(worker),
        })
    }

    fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn finish(&mut self) -> Result<StderrDiagnostics, StorageError> {
        let Some(worker) = self.worker.take() else {
            return Ok(StderrDiagnostics::new());
        };
        let _ = self.cancel.send(());
        worker
            .join()
            .map_err(|_| StorageError::Invalid("git stderr reader panicked".into()))
    }
}

impl Drop for StderrReader {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

pub(crate) struct RunResult {
    pub(crate) success: bool,
    terminated_by_runner: bool,
    pub(crate) code: Option<i32>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    fatal_at_cap: bool,
    pub(crate) truncated: bool,
}

impl RunResult {
    fn legacy_failed(&self) -> bool {
        !self.success && (!self.terminated_by_runner || self.fatal_at_cap)
    }

    fn oversize(&self, limit: usize) -> StorageError {
        StorageError::TooLarge {
            size: self.stdout.len() as u64,
            limit,
        }
    }

    // Tiny legacy lookups interpret under-cap exit statuses at the call site.
    fn check_legacy_metadata(&self) -> Result<(), StorageError> {
        if !self.truncated {
            return Ok(());
        }
        Err(if self.legacy_failed() {
            legacy_stderr_error(&self.stderr)
        } else {
            self.oversize(MAX_OUTPUT_BYTES)
        })
    }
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

pub(crate) fn run_bounded_impl(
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
        terminated_by_runner: false,
        code: status.code(),
        truncated: stdout.len() > max_output,
        stdout,
        stderr,
        fatal_at_cap: false,
    })
}

fn read_prefix(command: Command, bytes: usize, deadline: Instant) -> Result<Vec<u8>, StorageError> {
    Ok(run_bounded_impl(command, None, bytes, deadline, true)?.stdout)
}

#[derive(Clone, Copy)]
enum LegacyOutput {
    Capped,
    Prefix,
}

// Legacy caps stop the child early and inspect stderr for fatal diagnostics.
fn run_legacy_bounded(
    mut command: Command,
    max_output: usize,
    deadline: Instant,
    mode: LegacyOutput,
) -> Result<RunResult, StorageError> {
    remaining(deadline)?;
    let mut child = command
        .stdin(Stdio::null())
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
    let group = Pid::from_child(&child);
    let terminate_group = || -> std::io::Result<bool> {
        // Observe an existing exit without reaping it. Its PID still reserves
        // the process group ID while we signal any helpers holding pipes open.
        let exited = retry_on_intr(|| {
            waitid(
                WaitId::Pid(group),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
            )
        })?
        .is_some();
        match kill_process_group(group, Signal::KILL) {
            Ok(()) => Ok(!exited),
            // macOS can return EPERM while the last member is exiting.
            Err(Errno::SRCH | Errno::PERM) => Ok(false),
            Err(err) => Err(err.into()),
        }
    };
    let mut stderr_reader = match StderrReader::start(stderr) {
        Ok(reader) => reader,
        Err(err) => {
            terminate_group()?;
            child.wait()?;
            return Err(err.into());
        }
    };
    let stdout_thread = std::thread::spawn(move || {
        let bytes = match mode {
            LegacyOutput::Prefix => {
                let mut bytes = vec![0; max_output];
                stdout.read_exact(&mut bytes).map(|()| bytes)
            }
            LegacyOutput::Capped => {
                let mut bytes = Vec::new();
                stdout
                    .by_ref()
                    .take(max_output.saturating_add(1) as u64)
                    .read_to_end(&mut bytes)
                    .map(|_| bytes)
            }
        };
        // Keep the pipe open until the cap signal so a writer cannot get
        // SIGPIPE just because the reader reached its limit.
        (stdout, bytes)
    });

    let timeout = |child: &mut std::process::Child| {
        terminate_group()?;
        child.wait()?;
        Err(StorageError::Timeout)
    };
    while !stdout_thread.is_finished() {
        let Ok(left) = remaining(deadline) else {
            return timeout(&mut child);
        };
        std::thread::sleep(left.min(PIPE_POLL_INTERVAL));
    }
    let (stdout_pipe, stdout) = match stdout_thread.join() {
        Ok(read) => read,
        Err(_) => {
            terminate_group()?;
            child.wait()?;
            return Err(StorageError::Invalid("git reader panicked".into()));
        }
    };
    let capped = matches!(mode, LegacyOutput::Capped)
        && stdout.as_ref().is_ok_and(|bytes| bytes.len() > max_output);
    let prefix = matches!(mode, LegacyOutput::Prefix);
    let output_complete_early = capped || (prefix && stdout.is_ok());
    let sent_kill_to_running_leader = (capped || prefix) && terminate_group()?;
    drop(stdout_pipe);

    let cleanup_deadline = if output_complete_early {
        // Give stderr a short window to drain, then cancel and scan the bytes
        // already queued. Fatal diagnostics captured this way still fail the
        // read. A surviving helper can emit a later fatal diagnostic after we
        // close stderr. Returning the completed output avoids waiting for that
        // helper until the original deadline.
        Instant::now() + POST_KILL_CLEANUP_GRACE
    } else {
        deadline
    };
    let status = loop {
        // Reap only when stderr is done and no group signal can follow.
        if stderr_reader.is_finished()
            && let Some(status) = child.try_wait()?
        {
            break Some(status);
        }
        let Ok(left) = remaining(cleanup_deadline) else {
            if output_complete_early {
                break child.try_wait()?;
            }
            return timeout(&mut child);
        };
        std::thread::sleep(left.min(PIPE_POLL_INTERVAL));
    };
    if status.is_none() {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
    let StderrDiagnostics {
        bytes: stderr,
        found_fatal,
        ..
    } = stderr_reader.finish()?;
    let success = status.is_some_and(|status| status.success());
    let stdout = stdout.map_err(|err| {
        if success || stderr.is_empty() {
            err.into()
        } else {
            stderr_error(&stderr)
        }
    })?;
    if !output_complete_early {
        remaining(deadline)?;
    }
    Ok(RunResult {
        success,
        terminated_by_runner: sent_kill_to_running_leader
            && status.is_none_or(|status| status.signal() == Some(Signal::KILL.as_raw())),
        code: status.and_then(|status| status.code()),
        truncated: stdout.len() > max_output,
        stdout,
        stderr,
        fatal_at_cap: (capped || prefix) && found_fatal,
    })
}

fn run_legacy(
    command: Command,
    timeout: Duration,
    max_output: usize,
) -> Result<RunResult, StorageError> {
    run_legacy_bounded(
        command,
        max_output,
        Instant::now() + timeout,
        LegacyOutput::Capped,
    )
}

/// Run a command that must succeed and fit within `max_output`.
fn run(command: Command, timeout: Duration, max_output: usize) -> Result<Vec<u8>, StorageError> {
    checked_output(run_legacy(command, timeout, max_output)?, max_output, false)
}

pub(crate) fn run_until(
    command: Command,
    input: Option<&[u8]>,
    max_output: usize,
    deadline: Instant,
) -> Result<Vec<u8>, StorageError> {
    let result = run_bounded_impl(command, input, max_output, deadline, false)?;
    checked_output(result, max_output, true)
}

fn checked_output(
    result: RunResult,
    max_output: usize,
    memory_limited: bool,
) -> Result<Vec<u8>, StorageError> {
    let failed = if memory_limited {
        !result.success
    } else {
        result.legacy_failed()
    };
    if failed {
        return Err(if memory_limited {
            stderr_error(&result.stderr)
        } else {
            legacy_stderr_error(&result.stderr)
        });
    }
    if result.truncated {
        return Err(result.oversize(max_output));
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
    resolve_commit_impl(
        command,
        rev,
        |command| run_legacy(command, timeout, MAX_OUTPUT_BYTES),
        false,
    )
}

pub(crate) fn resolve_commit_until(
    command: Command,
    rev: &str,
    deadline: Instant,
) -> Result<Option<ObjectId>, StorageError> {
    resolve_commit_impl(
        command,
        rev,
        |command| run_bounded_impl(command, None, MAX_OUTPUT_BYTES, deadline, false),
        true,
    )
}

fn resolve_commit_impl(
    mut command: Command,
    rev: &str,
    run: impl FnOnce(Command) -> Result<RunResult, StorageError>,
    memory_limited: bool,
) -> Result<Option<ObjectId>, StorageError> {
    if !valid_rev(rev) {
        return Err(StorageError::Invalid("invalid revision".into()));
    }
    command.args(["rev-parse", "--verify", "--quiet", "--end-of-options"]);
    command.arg(format!("{rev}^{{commit}}"));
    let result = run(command)?;
    if !memory_limited {
        result.check_legacy_metadata()?;
    }
    if if memory_limited {
        lookup_failed(&result)?
    } else {
        !result.success
    } {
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

/// Check branch and tag reachability in the normal repository view.
pub fn is_published(
    repo: &Path,
    id: &str,
    immutable: bool,
    timeout: Duration,
) -> Result<bool, StorageError> {
    let mut command = if immutable {
        immutable_cmd(repo)
    } else {
        cmd(repo)
    };
    command.args([
        "for-each-ref",
        "--count=1",
        "--format=%(refname)",
        "--contains",
        id,
        "refs/heads",
        "refs/tags",
    ]);
    Ok(!run(command, timeout, MAX_OUTPUT_BYTES)?.is_empty())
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
        local: None,
        legacy_timeout: None,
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
    if commands.legacy_timeout.is_some() {
        result.check_legacy_metadata()?;
    }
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
    if commands.lookup_failed(&result)? {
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
    legacy_blob(repo, commit, None, path, max_bytes, timeout)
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
    let RevisionId::Git(oid) = revision else {
        return Ok(None);
    };
    legacy_blob(repo, oid.as_str(), Some(oid), path, max_bytes, timeout)
}

fn legacy_blob(
    repo: &Path,
    commit: &str,
    expected_commit: Option<&ObjectId>,
    path: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Option<Blob>, StorageError> {
    if !valid_path(path) {
        return Err(StorageError::Invalid("invalid path".into()));
    }
    let max_bytes = max_bytes.min(MAX_BLOB_BYTES);

    let make_command = || {
        if expected_commit.is_some() {
            immutable_cmd(repo)
        } else {
            cmd(repo)
        }
    };
    if let Some(expected) = expected_commit {
        let Some(RevisionId::Git(resolved)) = resolve_revision(repo, commit, timeout)? else {
            return Ok(None);
        };
        if &resolved != expected {
            return Ok(None);
        }
    }
    let mut command = make_command();
    command.args(["rev-parse", "--verify", "--quiet"]);
    let blob_expression = if expected_commit.is_some() {
        command.arg("--show-object-format");
        format!("{commit}^{{commit}}:{path}")
    } else {
        format!("{commit}:{path}")
    };
    command.arg("--end-of-options").arg(blob_expression);
    let result = run_legacy(command, timeout, MAX_OUTPUT_BYTES)?;
    result.check_legacy_metadata()?;
    if !result.success {
        return Ok(None);
    }
    let output = String::from_utf8_lossy(&result.stdout);
    let id = if let Some(expected) = expected_commit {
        let (repo_format, oid) = output
            .split_once('\n')
            .ok_or_else(|| StorageError::Invalid("missing Git object format".into()))?;
        if repo_format != expected.format().as_str() {
            return Ok(None);
        }
        oid.trim().to_owned()
    } else {
        output.trim().to_owned()
    };

    let mut command = make_command();
    command.args(["cat-file", "-t", &id]);
    let kind = run_legacy(command, timeout, MAX_OUTPUT_BYTES)?;
    kind.check_legacy_metadata()?;
    // A gitlink points at a commit object that need not exist in this
    // repository; a missing or non-blob object is "not found", not an error.
    if !kind.success || String::from_utf8_lossy(&kind.stdout).trim() != "blob" {
        return Ok(None);
    }

    let mut command = make_command();
    command.args(["cat-file", "-s", &id]);
    let size_out = run(command, timeout, MAX_OUTPUT_BYTES)?;
    let size: u64 = String::from_utf8_lossy(&size_out)
        .trim()
        .parse()
        .map_err(|_| StorageError::Invalid("invalid blob size".into()))?;

    let result = read_legacy_blob(make_command(), &id, size, max_bytes, timeout)?;
    let truncated = size > max_bytes as u64 || result.truncated;
    let mut content = result.stdout;
    content.truncate(max_bytes);
    let binary = content.contains(&0);
    Ok(Some(Blob {
        id,
        size,
        binary,
        truncated,
        content,
    }))
}

fn read_legacy_blob(
    mut command: Command,
    id: &str,
    size: u64,
    max_bytes: usize,
    timeout: Duration,
) -> Result<RunResult, StorageError> {
    let mode = if size > max_bytes as u64 {
        command.args(["-c", "core.bigFileThreshold=1m"]);
        LegacyOutput::Prefix
    } else {
        LegacyOutput::Capped
    };
    command.args(["cat-file", "blob", id]);
    let result = run_legacy_bounded(command, max_bytes, Instant::now() + timeout, mode)?;
    if result.legacy_failed() {
        return Err(legacy_stderr_error(&result.stderr));
    }
    Ok(result)
}

fn blob_impl(
    repo: &Path,
    commit: &str,
    path: &str,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Option<Blob>, StorageError> {
    if !valid_path(path) {
        return Err(StorageError::Invalid("invalid path".into()));
    }
    let max_bytes = max_bytes.min(MAX_BLOB_BYTES);
    let mut command = bounded_immutable_cmd(repo);
    command
        .args(["rev-parse", "--verify", "--quiet", "--end-of-options"])
        .arg(format!("{commit}:{path}"));
    let result = run_bounded_impl(command, None, MAX_OUTPUT_BYTES, deadline, false)?;
    if lookup_failed(&result)? {
        return Ok(None);
    }
    let id = utf8(&result.stdout)?.trim().to_owned();

    let mut command = bounded_immutable_cmd(repo);
    command.args(["cat-file", "-t", &id]);
    let kind = run_bounded_impl(command, None, MAX_OUTPUT_BYTES, deadline, false)?;
    // A gitlink points at a commit object that need not exist in this
    // repository; a missing or non-blob object is "not found", not an error.
    if lookup_failed(&kind)? || String::from_utf8_lossy(&kind.stdout).trim() != "blob" {
        return Ok(None);
    }

    let mut command = bounded_immutable_cmd(repo);
    command.args(["cat-file", "-s", &id]);
    let size_out = run_until(command, None, MAX_OUTPUT_BYTES, deadline)?;
    let size: u64 = String::from_utf8_lossy(&size_out)
        .trim()
        .parse()
        .map_err(|_| StorageError::Invalid("invalid blob size".into()))?;

    let command = bounded_immutable_cmd(repo);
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
    let deadline = local.deadline();
    if paths.is_empty() || paths.len() > MAX_BATCH_PATHS || !paths.iter().all(|p| valid_path(p)) {
        return Err(StorageError::Invalid("invalid batch".into()));
    }
    let repo = local.path();
    let max_bytes = max_bytes.clamp(1, MAX_BLOB_BYTES);
    let RevisionId::Git(oid) = revision else {
        return Ok(BatchRead::RevisionNotFound);
    };
    if oid.as_str().len() != local.hash_len()? {
        return Ok(BatchRead::RevisionNotFound);
    }
    let resolved = local.resolve(oid.as_str())?;
    if resolved.as_ref() != Some(oid) {
        return Ok(BatchRead::RevisionNotFound);
    }

    let Some(entries) = local.batch_blob_ids(oid, paths)? else {
        return Ok(BatchRead::RevisionNotFound);
    };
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
            if record.strip_prefix(id) == Some(" missing") {
                return Ok(BatchRead::RevisionNotFound);
            }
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
                .get(p.as_str())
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
    if commands.lookup_failed(&result)? {
        return Ok(None);
    }
    let metadata = if commands.legacy_timeout.is_some() {
        checked_output(result, MAX_OUTPUT_BYTES, false)?
    } else {
        result.stdout
    };
    let summaries = parse_commits(&metadata, false)?;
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

fn run_diff(
    commands: BrowseCommands<'_>,
    left: Option<&str>,
    right: &str,
    flags: &[&str],
    cap: usize,
) -> Result<RunResult, StorageError> {
    let mut command = commands.command();
    command.arg("-c").arg("core.quotePath=false");
    command.args(["diff-tree", "-r", "-M"]);
    if commands.local.is_some() {
        command.args(["--no-ext-diff", "--no-textconv"]);
    }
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
    if commands.local.is_some() && !result.success {
        return Err(stderr_error(&result.stderr));
    }
    if commands.legacy_timeout.is_some() && result.truncated && result.legacy_failed() {
        return Err(legacy_stderr_error(&result.stderr));
    }
    // Match the draining reader's retained prefix, including the overflow byte.
    Ok(result)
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
    if let Some(local) = commands.local {
        local.prepare_diff(left, right)?;
    }
    let diff = |flags: &[&str], cap| run_diff(commands, left, right, flags, cap);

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
    let patch = diff(&["-p", "--no-ext-diff", "--no-textconv"], MAX_PATCH_BYTES)?;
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
    let Some(base_id) = resolve(repo, base, timeout)? else {
        return Ok(None);
    };
    let Some(head_id) = resolve(repo, head, timeout)? else {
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
    if !valid_rev(base) || !valid_rev(head) {
        return Err(StorageError::Invalid("invalid revision".into()));
    }
    let Some(base) = resolve(repo, base, timeout)? else {
        return Ok(None);
    };
    let Some(head) = resolve(repo, head, timeout)? else {
        return Ok(None);
    };
    compare_resolved(repo, scratch, base, head, timeout).map(Some)
}

/// Compare two already resolved commit IDs in the repository's normal Git view.
pub fn compare_resolved(
    repo: &Path,
    scratch: &Path,
    base: String,
    head: String,
    timeout: Duration,
) -> Result<Comparison, StorageError> {
    if [&base, &head]
        .iter()
        .any(|id| id.parse::<ObjectId>().is_err())
    {
        return Err(StorageError::Invalid("invalid resolved commit ID".into()));
    }
    compare_impl(BrowseCommands::legacy(repo, timeout), scratch, base, head)
}

fn merge_base(
    commands: BrowseCommands<'_>,
    base: &str,
    head: &str,
) -> Result<Option<String>, StorageError> {
    let mut command = commands.command();
    command.args(["merge-base", base, head]);
    let result = commands.run(command, MAX_OUTPUT_BYTES)?;
    if commands.legacy_timeout.is_some() {
        result.check_legacy_metadata()?;
    }
    // Exit 1 means the histories share no ancestor.
    if result.success {
        Ok(Some(
            String::from_utf8_lossy(&result.stdout).trim().to_owned(),
        ))
    } else if result.code == Some(1) {
        Ok(None)
    } else if commands.legacy_timeout.is_some() {
        Err(legacy_stderr_error(&result.stderr))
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
    if let Some(local) = commands.local {
        local.prepare_merge(base, head)?;
    }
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
    // Exit 1 is a conflict result. If we killed Git on overflow, there may
    // be no exit code yet, but a fatal diagnostic still takes precedence.
    if commands.legacy_timeout.is_some()
        && result.truncated
        && (result.code == Some(1) || !result.legacy_failed())
    {
        return Err(result.oversize(MAX_OUTPUT_BYTES));
    }
    if commands.legacy_timeout.is_none()
        && !result.success
        && matches!(stderr_error(&result.stderr), StorageError::MemoryLimit)
    {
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
        _ => Err(legacy_stderr_error(stderr)),
    }
}

fn legacy_stderr_error(stderr: &[u8]) -> StorageError {
    let message = String::from_utf8_lossy(stderr);
    let message = message.trim();
    StorageError::Git(if message.is_empty() {
        "git exited non-zero".into()
    } else {
        message.to_owned()
    })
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
    legacy_stderr_error(stderr)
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
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::process::Command as StdCommand;

    pub(super) fn run_git(args: &[&str]) -> String {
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
    pub(super) fn make_repo() -> (std::path::PathBuf, std::path::PathBuf, String) {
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
        let local = storage.local_repository_at(repo, &scratch, Instant::now() + timeout)?;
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
        let RevisionId::Git(other_oid) = &other else {
            panic!("expected a Git revision");
        };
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
        let deadline = Instant::now() + Duration::from_secs(5);
        let storage = crate::layout::Storage::open(dir.join("storage")).unwrap();
        let first_scratch = storage.scratch_dir().unwrap();
        let first = storage
            .local_repository_at(&repo, &first_scratch, deadline)
            .unwrap();
        let head = first.resolve(&head).unwrap().unwrap();
        assert_eq!(
            first.blob(&head, "a.txt", 5).unwrap().unwrap().content,
            b"hello"
        );

        let blob_id = run_git(&["-C", dir.to_str().unwrap(), "rev-parse", "HEAD:a.txt"]);
        let (fanout, name) = blob_id.split_at(2);
        let object = Path::new("objects").join(fanout).join(name);
        fs::remove_file(repo.join(&object)).unwrap();
        symlink(other_repo.join(&object), repo.join(&object)).unwrap();
        assert_eq!(
            run_git(&["-C", dir.to_str().unwrap(), "cat-file", "blob", &blob_id]),
            "hello",
        );

        let scratch = storage.scratch_dir().unwrap();
        let local = storage
            .local_repository_at(&repo, &scratch, deadline)
            .unwrap();
        assert_eq!(local.resolve(head.as_str()).unwrap().as_ref(), Some(&head));
        assert_eq!(local.blob(&head, "a.txt", 1).unwrap(), None);
        assert!(local.blob(&head, "docs/guide.md", 1).unwrap().is_some());
        assert_eq!(
            first.blob(&head, "a.txt", 5).unwrap().unwrap().content,
            b"hello"
        );
        drop((local, first));
        fs::remove_dir_all(dir).unwrap();
        fs::remove_dir_all(other_dir).unwrap();
    }

    #[test]
    fn local_pack_lookup_handles_odd_prefixes_and_rejects_symlinked_packs() {
        for (format, index_version) in
            [(GitObjectFormat::Sha1, "1"), (GitObjectFormat::Sha256, "2")]
        {
            let (dir, repo, head) = make_repo_with_format(format);
            run_git(&[
                "--git-dir",
                repo.to_str().unwrap(),
                "-c",
                &format!("pack.indexVersion={index_version}"),
                "repack",
                "-ad",
            ]);
            let objects = repo.join("objects");
            assert!(!objects.join(&head[..2]).join(&head[2..]).exists());
            let pack = fs::read_dir(objects.join("pack"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.extension().is_some_and(|ext| ext == "pack"))
                .unwrap();
            let storage = crate::layout::Storage::open(dir.join("storage")).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let scratch = storage.scratch_dir().unwrap();
            let local = storage
                .local_repository_at(&repo, &scratch, deadline)
                .unwrap();
            let resolved = local.resolve(&head[..11]).unwrap().unwrap();
            assert_eq!(resolved.as_str(), head);
            assert_eq!(
                local.blob(&resolved, "a.txt", 5).unwrap().unwrap().content,
                b"hello"
            );

            let elsewhere = dir.join("external.pack");
            fs::rename(&pack, &elsewhere).unwrap();
            symlink(elsewhere, pack).unwrap();
            let next_scratch = storage.scratch_dir().unwrap();
            let next = storage
                .local_repository_at(&repo, &next_scratch, deadline)
                .unwrap();
            assert!(next.resolve(&head).unwrap().is_none());
            drop((next, local));
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn reconciliation_preserves_scratch_between_git_commands() {
        let (dir, repo, head) = make_repo();
        let storage = crate::layout::Storage::open(dir.join("storage")).unwrap();
        let scratch = storage.scratch_dir().unwrap();
        let local = storage
            .local_repository_at(&repo, &scratch, Instant::now() + Duration::from_secs(5))
            .unwrap();
        let head = local.resolve(&head).unwrap().unwrap();

        let candidates = storage.list_tmp().unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            storage.clean_tmp(&candidates, &Default::default()).unwrap(),
            0
        );
        let blob = local.blob(&head, "a.txt", 5).unwrap().unwrap();
        assert_eq!(blob.content, b"hello");

        let scratch_path = scratch.path().to_owned();
        drop(local);
        drop(scratch);
        assert!(!scratch_path.exists());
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
            .local_repository_at(&repo, &scratch, Instant::now() + Duration::from_secs(10))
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
            .local_repository_at(&repo, &scratch, deadline)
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
        // Only stderr stays open after the leader exits. Timeout cleanup
        // checks that the leader is still waitable before signalling its group.
        command.args(["-c", "sleep 30 >/dev/null & exit 0"]);
        assert!(matches!(
            run_bounded(command, MAX_OUTPUT_BYTES, Duration::from_secs(1)),
            Err(StorageError::Timeout)
        ));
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
            local: None,
            legacy_timeout: None,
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
    fn capped_tree_listing_stops_the_git_process_group() {
        let pid_file = std::env::temp_dir().join(format!("ghtt-{}.pid", uuid::Uuid::new_v4()));
        let mut commands = BrowseCommands::legacy(&pid_file, Duration::from_secs(5));
        commands.command = |pid_file| {
            let mut command = Command::new("sh");
            command
                .args([
                    "-c",
                    r#"sleep 30 >/dev/null & echo "$!" > "$1"; printf xy; wait"#,
                    "sh",
                ])
                .arg(pid_file);
            command
        };

        let result = tree_impl(commands, "HEAD", None, 1);
        let pid = fs::read_to_string(&pid_file).unwrap();
        fs::remove_file(&pid_file).unwrap();
        let pid = pid.trim();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let status = Command::new("ps")
                .args(["-o", "stat=", "-p", pid])
                .output()
                .unwrap();
            let state = String::from_utf8_lossy(&status.stdout);
            // An exited helper can remain a zombie until its adopter reaps it.
            if state.trim_start().starts_with('Z')
                || (status.status.code() == Some(1) && state.trim().is_empty())
            {
                break;
            }
            let left = remaining(deadline).expect("git helper must exit after the group kill");
            thread::sleep(left.min(PIPE_POLL_INTERVAL));
        }
        assert!(matches!(
            result,
            Err(StorageError::TooLarge { size: 2, limit: 1 })
        ));
    }

    #[test]
    fn capped_tree_listing_joins_stderr_reader_with_live_helper() {
        let root = std::env::temp_dir().join(format!("ghtt-{}", uuid::Uuid::new_v4()));
        let storage = crate::layout::Storage::open(root.clone()).unwrap();
        let scratch = storage.scratch_dir().unwrap();
        let dir = scratch.path();
        let mut commands = BrowseCommands::legacy(dir, Duration::from_secs(10));
        commands.command = |dir| {
            let mut command = Command::new("/bin/bash");
            // Job control puts the stderr holder in its own group. It opens
            // no output pipe other than stderr and probes it after the return.
            command
                .args([
                    "-c",
                    r#"
                        set -m
                        (
                            trap '' PIPE
                            : > "$1/ready"
                            while [ ! -f "$1/probe" ]; do
                                [ -d "$1" ] || exit 1
                                sleep 0.01
                            done
                            # Concurrent forks can briefly inherit the read end
                            # before exec. A leaked reader keeps it open.
                            while dd if=/dev/zero bs=1 count=1 >&2 2>/dev/null; do
                                [ -d "$1" ] || exit 1
                                sleep 0.01
                            done
                            : > "$1/closed"
                        ) >/dev/null &
                        while [ ! -f "$1/ready" ]; do sleep 0.01; done
                        if [ -f "$1/fatal" ]; then echo 'fatal: test failure' >&2; fi
                        printf xy
                        exec sleep 30
                    "#,
                    "bash",
                ])
                .arg(dir);
            command
        };

        for fatal in [false, true] {
            if fatal {
                fs::write(dir.join("fatal"), "").unwrap();
            }
            let result = tree_impl(commands, "HEAD", None, 1);
            assert!(dir.join("ready").is_file());
            fs::write(dir.join("probe"), "").unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !dir.join("closed").is_file() {
                let left = remaining(deadline).expect("stderr reader must release the pipe");
                thread::sleep(left.min(PIPE_POLL_INTERVAL));
            }
            for marker in ["ready", "probe", "closed"] {
                fs::remove_file(dir.join(marker)).unwrap();
            }
            if fatal {
                assert!(matches!(result, Err(StorageError::Git(m)) if m == "fatal: test failure"));
            } else {
                assert!(matches!(
                    result,
                    Err(StorageError::TooLarge { size: 2, limit: 1 })
                ));
            }
        }
        drop(scratch);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn capped_listing_preserves_git_failure() {
        let mut commands = BrowseCommands::legacy(Path::new("."), Duration::from_secs(5));
        commands.command = |_| {
            let mut command = Command::new("/bin/sh");
            // Release the overflow byte only once the leader has exited so
            // the runner cannot race the fixture's deliberate failure.
            command.args([
                "-c",
                r#"
                    printf x
                    sh -c '
                        while :; do
                            case "$(ps -o stat= -p "$1")" in
                                *Z*) printf y; exit ;;
                            esac
                            sleep 0.01
                        done
                    ' sh "$$" &
                    echo 'fatal: test failure' >&2
                    exit 128
                "#,
            ]);
            command
        };
        let result = commands.run(commands.command(), 1).unwrap();
        assert!(result.truncated);
        assert_eq!(result.code, Some(128));
        assert!(!result.success);
        assert!(!result.terminated_by_runner);
        assert!(matches!(
            tree_impl(commands, "HEAD", None, 1),
            Err(StorageError::Git(message)) if message == "fatal: test failure"
        ));
        assert!(matches!(
            checked_output(result, 1, false),
            Err(StorageError::Git(message)) if message == "fatal: test failure"
        ));
    }

    #[test]
    fn capped_listing_preserves_fatal_stderr_when_git_is_killed() {
        let mut commands = BrowseCommands::legacy(Path::new("."), Duration::from_secs(5));
        commands.command = |_| {
            let mut command = Command::new("/bin/sh");
            // Emit stderr before making the overflow byte available so the
            // diagnostic is captured even if the runner kills immediately.
            command.args([
                "-c",
                "printf x; echo 'fatal: test failure' >&2; printf y; exec sleep 30",
            ]);
            command
        };
        let result = commands.run(commands.command(), 1).unwrap();
        assert!(result.truncated && result.terminated_by_runner);
        assert!(matches!(
            tree_impl(commands, "HEAD", None, 1),
            Err(StorageError::Git(message)) if message == "fatal: test failure"
        ));
        assert!(matches!(
            checked_output(result, 1, false),
            Err(StorageError::Git(message)) if message == "fatal: test failure"
        ));
    }

    #[test]
    fn capped_listing_fails_on_fatal_stderr_after_the_retention_limit() {
        let mut commands = BrowseCommands::legacy(Path::new("."), Duration::from_secs(5));
        commands.command = |_| {
            let mut command = Command::new("/bin/sh");
            command.args([
                "-c",
                r#"
                    printf x
                    printf '%-65536s\n' 'warning: test warning' >&2
                    printf 'fatal: test failure\n' >&2
                    printf y
                    exec sleep 30
                "#,
            ]);
            command
        };
        let result = commands.run(commands.command(), 1).unwrap();
        assert!(result.truncated && result.terminated_by_runner);
        assert!(matches!(
            tree_impl(commands, "HEAD", None, 1),
            Err(StorageError::Git(message)) if message == "warning: test warning"
        ));
    }

    #[test]
    fn scoped_under_cap_failure_classifies_only_the_retained_stderr_prefix() {
        let mut command = Command::new("/bin/sh");
        command.args([
            "-c",
            r#"
                printf x
                printf '%-65536s\n' 'warning: test warning' >&2
                printf 'fatal: Out of memory\n' >&2
                exit 128
            "#,
        ]);
        let result = run_bounded(command, 2, Duration::from_secs(5)).unwrap();
        assert_eq!(result.code, Some(128));
        assert_eq!(result.stdout, b"x");
        let mut warnings = b"warning: test warning".to_vec();
        warnings.resize(STDERR_RETAINED_BYTES - 1, b' ');
        warnings.push(b'\n');
        assert!(result.stderr == warnings);
        // The server maps Git errors to HTTP 500 and memory-limit errors to 503.
        assert!(matches!(
            checked_output(result, 2, true),
            Err(StorageError::Git(message)) if message == "warning: test warning"
        ));
    }

    #[test]
    fn stderr_diagnostics_match_split_fatal_line_prefixes_with_bounded_retention() {
        let noise = vec![b'x'; STDERR_RETAINED_BYTES];
        for split in 1..FATAL_PREFIX.len() {
            let mut diagnostics = StderrDiagnostics::new();
            diagnostics.push(&noise);
            diagnostics.push(b"fatal: still on the first line\n");
            assert_eq!(diagnostics.bytes, noise);
            assert!(!diagnostics.found_fatal);

            let fatal = b"fatal: test failure\n";
            diagnostics.push(&fatal[..split]);
            diagnostics.push(&fatal[split..]);
            assert!(diagnostics.found_fatal);
            diagnostics.push(&noise);
            assert_eq!(diagnostics.bytes, noise);
        }
    }

    #[test]
    fn legacy_blob_and_patch_stop_at_their_caps() {
        let (dir, repo, base) = make_repo();
        let work = dir.to_str().unwrap();
        let contents = b"new line for the large patch\n".repeat(MAX_BLOB_BYTES / 8);
        fs::write(dir.join("a.txt"), &contents).unwrap();
        run_git(&[
            "-C",
            work,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-qam",
            "large",
        ]);
        let head = run_git(&["-C", work, "rev-parse", "HEAD"]);
        let timeout = Duration::from_secs(5);
        let commands = BrowseCommands::legacy(&repo, timeout);
        let patch_flags = ["-p", "--no-ext-diff", "--no-textconv"];

        for (left, commit, oversized) in [(None, &base, false), (Some(base.as_str()), &head, true)]
        {
            let id = run_git(&["-C", work, "rev-parse", &format!("{commit}:a.txt")]);
            // Reproduce main's drained stdout with the same Git commands.
            let mut cat = cmd(&repo);
            cat.args(["cat-file", "blob", &id]);
            let drained_blob = run_bounded(cat, MAX_BLOB_BYTES, timeout).unwrap();
            assert!(drained_blob.success);
            let size = if oversized {
                contents.len()
            } else {
                b"hello\n".len()
            } as u64;
            let result = read_legacy_blob(cmd(&repo), &id, size, MAX_BLOB_BYTES, timeout).unwrap();
            assert_eq!(result.terminated_by_runner, oversized);
            let expected_blob = Blob {
                id,
                size,
                binary: false,
                truncated: oversized,
                content: drained_blob.stdout[..drained_blob.stdout.len().min(MAX_BLOB_BYTES)]
                    .to_vec(),
            };
            assert_eq!(
                blob(&repo, commit, "a.txt", MAX_BLOB_BYTES, timeout).unwrap(),
                Some(expected_blob)
            );

            let result = run_diff(commands, left, commit, &patch_flags, MAX_PATCH_BYTES).unwrap();
            assert_eq!(result.terminated_by_runner, oversized);
            let mut patch = cmd(&repo);
            patch
                .args(["-c", "core.quotePath=false", "diff-tree", "-r", "-M"])
                .args(patch_flags)
                .arg("--no-commit-id")
                .arg(left.unwrap_or("--root"))
                .arg(commit);
            let drained_patch = run_bounded(patch, MAX_PATCH_BYTES, timeout).unwrap();
            assert!(drained_patch.success);
            assert_eq!(result.stdout, drained_patch.stdout);
            let expected_patches = split_patch(&String::from_utf8_lossy(&drained_patch.stdout));
            let detail = super::commit(&repo, commit, timeout).unwrap().unwrap();
            assert_eq!(detail.truncated, oversized);
            assert_eq!(
                detail
                    .files
                    .iter()
                    .map(|file| &file.patch)
                    .collect::<Vec<_>>(),
                expected_patches.iter().collect::<Vec<_>>()
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn capped_listing_accepts_exact_cap() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf xy"]);
        let result = run_legacy(command, Duration::from_secs(5), 2).unwrap();
        assert!(result.success);
        assert!(!result.terminated_by_runner);
        assert_eq!(checked_output(result, 2, false).unwrap(), b"xy");
    }

    #[test]
    fn commit_rejects_metadata_truncated_inside_a_multibyte_character() {
        let (dir, repo, head) = make_repo();
        let work = dir.to_str().unwrap();
        let prefix_format = DETAIL_FORMAT.strip_suffix("%B").unwrap();
        let prefix = run_git(&[
            "-C",
            work,
            "log",
            "-1",
            &format!("--format={prefix_format}"),
        ]);
        let message = dir.join("message");
        // The cap plus sentinel lands two bytes into a three-byte character.
        fs::write(
            &message,
            format!(
                "{}€\n",
                "x".repeat(MAX_OUTPUT_BYTES - prefix.len() - head.len() - 1)
            ),
        )
        .unwrap();
        run_git(&[
            "-C",
            work,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "--allow-empty",
            "-q",
            "-F",
            message.to_str().unwrap(),
        ]);
        let commands = BrowseCommands::legacy(&repo, Duration::from_secs(5));
        let mut command = commands.command();
        command.args([
            "log",
            "-1",
            "-z",
            &format!("--format={DETAIL_FORMAT}"),
            "HEAD",
        ]);
        let result = commands.run(command, MAX_OUTPUT_BYTES).unwrap();
        assert!(result.stdout.ends_with(&"€".as_bytes()[..2]));
        assert!(matches!(
            commit(&repo, "HEAD", Duration::from_secs(5)),
            Err(StorageError::TooLarge { size, limit: MAX_OUTPUT_BYTES })
                if size == MAX_OUTPUT_BYTES as u64 + 1
        ));
        fs::remove_dir_all(dir).unwrap();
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
    fn legacy_merge_tree_caps_output_and_preserves_failures() {
        let mut commands = BrowseCommands::legacy(Path::new("."), Duration::from_secs(5));
        commands.command = |_| {
            let mut command = Command::new("/bin/sh");
            command.args([
                "-c",
                r#"
                    case "$7" in
                        clean) printf 'tree\000'; exit 0 ;;
                        conflict) printf 'tree\000path\000'; exit 1 ;;
                    esac
                    head -c "$1" /dev/zero || exit 2
                    case "$7" in
                        failed|conflict-overflow)
                            sh -c '
                                while :; do
                                    case "$(ps -o stat= -p "$1")" in
                                        *Z*) printf x; exit ;;
                                    esac
                                    sleep 0.01
                                done
                            ' sh "$$" &
                            if [ "$7" = conflict-overflow ]; then exit 1; fi
                            echo 'test failure' >&2
                            exit 128
                            ;;
                        fatal) echo 'fatal: test failure' >&2 ;;
                    esac
                    printf x
                    exec sleep 30
                "#,
                "sh",
                &MAX_OUTPUT_BYTES.to_string(),
            ]);
            command
        };
        let merge = |base| run_merge_tree(commands, Path::new("."), base, "head");
        assert!(matches!(merge("clean"), Ok(Mergeability::Clean)));
        assert!(
            matches!(merge("conflict"), Ok(Mergeability::Conflicts(paths)) if paths == ["path"])
        );
        for base in ["overflow", "conflict-overflow"] {
            assert!(matches!(
                merge(base),
                Err(StorageError::TooLarge { size, limit: MAX_OUTPUT_BYTES })
                    if size == MAX_OUTPUT_BYTES as u64 + 1
            ));
        }
        assert!(matches!(merge("failed"), Err(StorageError::Git(m)) if m == "test failure"));
        assert!(matches!(merge("fatal"), Err(StorageError::Git(m)) if m == "fatal: test failure"));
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
        let base = run_git(&["-C", d, "rev-parse", "main"]);
        let head = run_git(&["-C", d, "rev-parse", "feature"]);
        let timeout = Duration::from_secs(10);
        let commands = BrowseCommands::legacy(&repo, timeout);
        for (flag, cap, retained) in [
            ("--name-status", 15, b"A\0d.txt\0A\0e.txt\0".as_slice()),
            ("--numstat", 9, b"1\t0\td.txt\0".as_slice()),
        ] {
            let flags = [flag, "-z"];
            let mut diff = cmd(&repo);
            diff.args(["-c", "core.quotePath=false", "diff-tree", "-r", "-M"])
                .args(flags)
                .args(["--no-commit-id", &base, &head]);
            let drained = run_bounded(diff, cap, timeout).unwrap();
            assert!(drained.success && drained.truncated);
            assert_eq!(drained.stdout, retained);

            let bounded = run_diff(commands, Some(&base), &head, &flags, cap).unwrap();
            assert!(bounded.truncated);
            assert_eq!(bounded.stdout, drained.stdout);
        }

        // A listing cap too small for three records keeps only the complete
        // ones and flags the result as truncated instead of failing.
        let (files, truncated) = changed_files_impl(&repo, "main", "feature", timeout, 15)
            .unwrap()
            .unwrap();
        assert!(truncated);
        assert_eq!(files.len(), 2);
        assert_eq!(files[1].new_path, "e.txt");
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
    fn scoped_prefix_accepts_complete_output_with_fatal_stderr() {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            r#"echo "fatal: Out of memory" >&2; printf x; exec sleep 30"#,
        ]);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(read_prefix(command, 1, deadline).unwrap(), b"x");
    }

    #[test]
    fn legacy_blob_prefix_joins_stderr_reader_with_live_helper() {
        let dir = std::env::temp_dir().join(format!("gh-prefix-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        assert!(
            Command::new("mkfifo")
                .current_dir(&dir)
                .args(["ready", "probe"])
                .status()
                .unwrap()
                .success()
        );
        let mut command = Command::new("/bin/bash");
        command.current_dir(&dir).args([
            "-c",
            r#"
                set -m
                (
                    trap '' PIPE
                    printf 'ready\n' > ready
                    read -r probe < probe
                    if dd if=/dev/zero bs=1 count=1 >&2 2>/dev/null; then
                        echo open
                    else
                        echo closed
                    fi > status
                ) >/dev/null &
                read -r ready < ready || exit 1
                printf x
                wait
            "#,
        ]);
        let result = read_legacy_blob(command, "unused", 2, 1, Duration::from_secs(10));

        // The separate group's helper still owns stderr. A broken pipe
        // confirms the worker has released its read end before return.
        let probe_deadline = Instant::now() + Duration::from_secs(2);
        let mut probe = loop {
            match rustix::fs::open(
                dir.join("probe"),
                OFlags::WRONLY | OFlags::NONBLOCK,
                rustix::fs::Mode::empty(),
            ) {
                Ok(fd) => break fs::File::from(fd),
                Err(Errno::NXIO) => thread::sleep(
                    remaining(probe_deadline)
                        .expect("helper did not open the probe FIFO")
                        .min(PIPE_POLL_INTERVAL),
                ),
                Err(err) => panic!("opening probe FIFO: {err}"),
            }
        };
        writeln!(probe, "probe").unwrap();
        let status = loop {
            match fs::read_to_string(dir.join("status")) {
                Ok(status) if status.ends_with('\n') => break status,
                Ok(_) => (),
                Err(err) if err.kind() == ErrorKind::NotFound => (),
                Err(err) => panic!("reading probe status: {err}"),
            }
            thread::sleep(
                remaining(probe_deadline)
                    .expect("helper did not report the probe status")
                    .min(PIPE_POLL_INTERVAL),
            );
        };
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(status.trim(), "closed");
        assert_eq!(result.unwrap().stdout, b"x");
    }

    #[test]
    fn legacy_blob_prefix_bounds_the_wait_for_helper_fatal_stderr() {
        let dir = std::env::temp_dir().join(format!("gh-prefix-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        assert!(
            Command::new("mkfifo")
                .current_dir(&dir)
                .args(["ready", "leader"])
                .status()
                .unwrap()
                .success()
        );
        let read = |delay| {
            let mut command = Command::new("/bin/bash");
            command.current_dir(&dir).args([
                "-c",
                r#"
                    set -m
                    (
                        if [ "$1" = 0 ]; then
                            printf 'fatal: helper failed\n' >&2 || exit 1
                        fi
                        printf 'ready\n' > ready
                        # EOF arrives when the runner kills the leader.
                        read -r unused < leader
                        if [ "$1" != 0 ]; then
                            sleep "$1"
                            printf 'fatal: helper failed\n' >&2
                        fi
                    ) >/dev/null &
                    # The prefix starts cleanup only after the helper signals readiness.
                    read -r ready < ready || exit 1
                    exec 3> leader
                    printf x
                    wait
                "#,
                "legacy-prefix",
                delay,
            ]);
            read_legacy_blob(command, "unused", 2, 1, Duration::from_secs(5))
        };
        let immediate = read("0");
        let delayed = read("1");
        fs::remove_dir_all(dir).unwrap();

        assert!(matches!(
            immediate,
            Err(StorageError::Git(message)) if message == "fatal: helper failed"
        ));
        assert_eq!(delayed.unwrap().stdout, b"x");
    }

    #[test]
    fn legacy_blob_prefix_preserves_fatal_stderr_after_retention_limit() {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "printf '%-65536s\\n' 'warning: test warning' >&2; \
             echo 'fatal: Out of memory' >&2; printf x; exec sleep 30",
        ]);
        assert!(matches!(
            read_legacy_blob(command, "unused", 2, 1, Duration::from_secs(5)),
            Err(StorageError::Git(message)) if message == "warning: test warning"
        ));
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
