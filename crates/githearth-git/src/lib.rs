//! Durable repository storage (ADR 0003 layout), push journal, and local reads.
//! No network or push service is exposed.
pub mod browse;
pub mod edits;
pub mod journal;
pub mod layout;
pub mod maintenance;
pub mod merge;
pub mod object_store;
pub mod signature;
pub mod suggestion;

use std::{
    error::Error,
    fmt, io,
    process::{Command, Output, Stdio},
};

#[derive(Debug)]
pub enum StorageError {
    Io(io::Error),
    Invalid(String),
    Git(String),
    TooLarge {
        size: u64,
        limit: usize,
    },
    Timeout,
    MemoryLimit,
    RefMoved(String),
    /// Maintenance refused to touch the repository (ADR 0013).
    Deferred(maintenance::Deferred),
    /// A run was stopped at a fault-injection point (ADR 0013); never
    /// constructed outside a run with [`maintenance::Faults`].
    Injected(&'static str),
    /// A fetch into a repository would add (or did add) more bytes than the
    /// caller's cap allows: the fork pull request fetched-bytes cap
    /// (`Storage::mirror_objects`).
    FetchLimit {
        incoming: u64,
        max: u64,
    },
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "filesystem or process error: {e}"),
            Self::Invalid(e) => write!(f, "invalid repository data: {e}"),
            Self::Git(e) => write!(f, "Git failed: {e}"),
            Self::TooLarge { size, limit } => write!(f, "blob is {size} bytes; limit is {limit}"),
            Self::Timeout => write!(f, "git process timed out"),
            Self::MemoryLimit => write!(f, "git process exceeded its memory budget"),
            Self::RefMoved(e) => write!(f, "ref moved: {e}"),
            Self::Deferred(e) => write!(f, "maintenance deferred: {e}"),
            Self::Injected(point) => write!(f, "run interrupted at {point}"),
            Self::FetchLimit { incoming, max } => write!(
                f,
                "fetch would add {incoming} bytes; the fork pull request cap is {max}"
            ),
        }
    }
}
impl Error for StorageError {}
impl From<io::Error> for StorageError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn flock(
    file: &std::fs::File,
    operation: rustix::fs::FlockOperation,
    is_cancelled: Option<&dyn Fn() -> bool>,
) -> io::Result<()> {
    loop {
        if is_cancelled.is_some_and(|check| check()) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "lock wait cancelled",
            ));
        }
        match rustix::fs::flock(file, operation) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::INTR) => continue,
            Err(rustix::io::Errno::WOULDBLOCK) if is_cancelled.is_some() => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn git() -> Command {
    let mut command = Command::new("git");
    configure_git(&mut command);
    command
}

fn configure_git(command: &mut Command) {
    command
        .env_clear()
        // Fixed system locations only (the server environment is not trusted); covers Homebrew too.
        .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null());
}

fn checked(output: Output) -> Result<Vec<u8>, StorageError> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(StorageError::Git(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ))
    }
}
