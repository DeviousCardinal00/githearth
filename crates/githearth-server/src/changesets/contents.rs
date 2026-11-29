use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    time::{Duration, SystemTime},
};

use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(super) fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(super) fn directory(path: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

/// The repository directory is permanent and is its own lock inode.
pub(super) enum Lock {
    Acquired(File),
    Missing,
    Busy,
}

pub(super) fn lock(path: &Path, create: bool) -> io::Result<Lock> {
    if create {
        directory(path)?;
    }
    let dir = match File::open(path) {
        Ok(dir) => dir,
        Err(error) if !create && error.kind() == io::ErrorKind::NotFound => {
            return Ok(Lock::Missing);
        }
        Err(error) => return Err(error),
    };
    match rustix::fs::flock(&dir, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Lock::Acquired(dir)),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(Lock::Busy),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn read(dir: &Path, id: &str) -> io::Result<Vec<u8>> {
    let bytes = fs::read(dir.join(id))?;
    if digest(&bytes) != id {
        return Err(io::Error::other("Scion file digest mismatch"));
    }
    Ok(bytes)
}

pub(super) fn publish(
    dir: &Path,
    guard: &File,
    objects: BTreeMap<String, Vec<u8>>,
) -> io::Result<()> {
    for (id, bytes) in objects {
        let path = dir.join(&id);
        match read(dir, &id) {
            Ok(_) => {
                // A prior attempt may have stopped before syncing the directory.
                // Fresh writes and reused files share the directory sync below.
                File::open(&path)?.sync_all()?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let tmp = dir.join(format!(".tmp-{}", Uuid::new_v4().simple()));
                let mut file = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&tmp)?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                fs::rename(tmp, path)?;
            }
            Err(error) => return Err(error),
        }
    }
    guard.sync_all()?;
    // Also persist the repository entry and the versioned store entry. A
    // previous process may have created either entry without syncing it.
    let store = dir.parent().expect("repository directory has a parent");
    let root = store.parent().expect("store directory has a parent");
    File::open(store)?.sync_all()?;
    File::open(root)?.sync_all()?;
    Ok(())
}

pub(super) fn sweep(
    dir: &Path,
    guard: &File,
    reachable: HashSet<String>,
    grace: Duration,
) -> io::Result<usize> {
    let now = SystemTime::now();
    let mut removed = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let is_content = name.parse::<githearth_core::ChangesetId>().is_ok();
        let is_temporary = name
            .strip_prefix(".tmp-")
            .is_some_and(|suffix| Uuid::parse_str(suffix).is_ok());
        if !entry.file_type()?.is_file()
            || !(is_content || is_temporary)
            || reachable.contains(name)
            || now
                .duration_since(entry.metadata()?.modified()?)
                .map_or(true, |age| age < grace)
        {
            continue;
        }
        fs::remove_file(entry.path())?;
        removed += 1;
    }
    if removed > 0 {
        guard.sync_all()?;
    }
    Ok(removed)
}
