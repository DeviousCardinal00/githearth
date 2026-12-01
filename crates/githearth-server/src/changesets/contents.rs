use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io::{self, Read, Write},
    os::fd::AsFd,
    path::{Component, Path},
    time::{Duration, Instant},
};

use rustix::{
    fs::{
        AtFlags, CWD, Dir, FileType, FlockOperation, Mode, OFlags, Stat, flock, mkdirat, openat,
        renameat, statat, unlinkat,
    },
    io::Errno,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(crate) const STORE: &str = "scion-v1";
const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(super) fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn open_root(path: &Path) -> io::Result<File> {
    let start = if path.is_absolute() { "/" } else { "." };
    let mut dir = File::from(openat(CWD, start, DIRECTORY_FLAGS, Mode::empty())?);
    for component in path.components() {
        match component {
            Component::Normal(_) | Component::ParentDir => {
                dir = File::from(openat(
                    &dir,
                    component.as_os_str(),
                    DIRECTORY_FLAGS,
                    Mode::empty(),
                )?);
            }
            _ => {}
        }
    }
    Ok(dir)
}

pub(super) fn directory(parent: impl AsFd, name: &str, create: bool) -> rustix::io::Result<File> {
    if create {
        match mkdirat(&parent, name, Mode::RWXU) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(error),
        }
    }
    openat(parent, name, DIRECTORY_FLAGS, Mode::empty()).map(File::from)
}

/// Check the actual spelling of retained Git directories along a new ref path.
pub(crate) fn git_ref_directory_conflict(
    root: &File,
    repository: Uuid,
    reference: &str,
) -> rustix::io::Result<bool> {
    let id = repository.simple().to_string();
    let repo = directory(root, "repositories", false)
        .and_then(|repos| directory(repos, &id[..2], false))
        .and_then(|shard| directory(shard, &format!("{id}.git"), false));
    let mut dir = match repo {
        Ok(dir) => dir,
        Err(Errno::NOENT) => return Ok(false),
        Err(error) => return Err(error),
    };
    let mut components = reference.split('/').peekable();
    while let Some(component) = components.next() {
        let mut exact = false;
        for entry in Dir::read_from(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let bytes = name.to_bytes();
            if bytes.eq_ignore_ascii_case(component.as_bytes())
                && FileType::from_raw_mode(statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode)
                    == FileType::Directory
            {
                if bytes != component.as_bytes() || components.peek().is_none() {
                    return Ok(true);
                }
                exact = true;
            }
        }
        if !exact {
            break;
        }
        dir = directory(&dir, component, false)?;
    }
    Ok(false)
}

pub(super) fn init(root: &File) -> io::Result<()> {
    directory(root, STORE, true)?;
    Ok(())
}

/// Remove an erased repository's projected blobs under Hybrid authority.
pub(crate) fn erase_repository_payloads(root: &Path, repository: Uuid) -> io::Result<()> {
    let root = open_root(root)?;
    let name = repository.simple().to_string();
    let store = match directory(&root, STORE, false) {
        Ok(store) => store,
        Err(Errno::NOENT) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    match directory(&store, &name, false) {
        Ok(dir) => {
            for entry in Dir::read_from(&dir)? {
                let entry = entry?;
                let file = entry.file_name();
                if !matches!(file.to_bytes(), b"." | b"..") {
                    unlinkat(&dir, file, AtFlags::empty())?;
                }
            }
            unlinkat(&store, name.as_str(), AtFlags::REMOVEDIR)?;
        }
        Err(Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }
    store.sync_all()
}

/// Keep lock files in place so every opener locks the same inode. NFS
/// requires a writable descriptor for exclusive flock.
pub(super) fn open_lock_file(parent: &File, name: &str) -> io::Result<File> {
    let lock = File::from(openat(
        parent,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    if !lock.metadata()?.is_file() {
        return Err(io::Error::other("Scion lock is not a regular file"));
    }
    Ok(lock)
}

/// A permanent lock file shared by publishers using this storage root.
pub(super) fn try_quota_lock(root: &File, organization: Uuid) -> io::Result<Option<File>> {
    let locks = directory(root, "locks", true)?;
    let quotas = directory(&locks, "scion-quota", true)?;
    let lock = open_lock_file(&quotas, &format!("{}.lock", organization.simple()))?;
    match flock(&lock, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(lock)),
        Err(Errno::WOULDBLOCK) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[derive(Clone, Copy)]
pub(super) enum LockMode {
    Read,
    Publish,
    Sweep,
}

pub(super) struct RepositoryDir {
    dir: File,
    store: File,
    _lock: File,
}

pub(super) enum Lock {
    Acquired(RepositoryDir),
    Missing,
    Busy,
}

pub(super) fn lock(root: &File, repository: Uuid, mode: LockMode) -> io::Result<Lock> {
    let create = matches!(mode, LockMode::Publish);
    let name = repository.simple().to_string();
    let opened = (|| {
        let store = directory(root, STORE, create)?;
        let dir = directory(&store, &name, create)?;
        Ok((dir, store))
    })();
    let (dir, store) = match opened {
        Ok(opened) => opened,
        Err(Errno::NOENT) if !create => return Ok(Lock::Missing),
        Err(error) => return Err(error.into()),
    };
    let locks = directory(root, "locks", true)?;
    let repositories = directory(&locks, "scion-repositories", true)?;
    let lock = open_lock_file(&repositories, &name)?;
    let operation = match mode {
        LockMode::Read => FlockOperation::NonBlockingLockShared,
        LockMode::Publish | LockMode::Sweep => FlockOperation::NonBlockingLockExclusive,
    };
    match flock(&lock, operation) {
        Ok(()) => Ok(Lock::Acquired(RepositoryDir {
            dir,
            store,
            _lock: lock,
        })),
        Err(Errno::WOULDBLOCK) => Ok(Lock::Busy),
        Err(error) => Err(error.into()),
    }
}

fn is_payload(name: &str) -> bool {
    name.parse::<githearth_core::ChangesetId>().is_ok()
        || name
            .strip_prefix(".tmp-")
            .is_some_and(|suffix| Uuid::parse_str(suffix).is_ok())
}

pub(super) fn measure(
    root: &File,
    repository: Uuid,
    uploads: Option<&BTreeMap<String, Vec<u8>>>,
) -> io::Result<u64> {
    let dir = match directory(root, STORE, false)
        .and_then(|store| directory(store, &repository.simple().to_string(), false))
    {
        Ok(dir) => dir,
        Err(Errno::NOENT) if uploads.is_none() => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = 0u64;
    let mut existing = HashSet::new();
    for entry in Dir::read_from(&dir)? {
        let entry = entry?;
        let Some(name) = entry
            .file_name()
            .to_str()
            .ok()
            .filter(|name| is_payload(name))
        else {
            continue;
        };
        let stat = match statat(&dir, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => continue,
            Err(error) => return Err(error.into()),
        };
        if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
            bytes = bytes.saturating_add(stat.st_size as u64);
            if uploads.is_some_and(|uploads| uploads.contains_key(name)) {
                existing.insert(name.to_owned());
            }
        }
    }
    if let Some(uploads) = uploads {
        for (id, payload) in uploads {
            if !existing.contains(id) {
                bytes = bytes.saturating_add(payload.len() as u64);
            }
        }
    }
    Ok(bytes)
}

fn open_object(dir: &File, id: &str) -> io::Result<File> {
    if id.parse::<githearth_core::ChangesetId>().is_err() {
        return Err(io::Error::other("invalid Scion object digest"));
    }
    let file = File::from(openat(
        dir,
        id,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("Scion object is not a regular file"));
    }
    Ok(file)
}

pub(super) fn read_object(dir: &File, id: &str) -> io::Result<(File, Vec<u8>)> {
    let mut file = open_object(dir, id)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    if digest(&bytes) != id {
        return Err(io::Error::other("Scion file digest mismatch"));
    }
    Ok((file, bytes))
}

impl RepositoryDir {
    pub(super) fn verify(&self, id: &str, destination: Option<&mut File>) -> io::Result<()> {
        let mut file = open_object(&self.dir, id)?;
        let mut hasher = Sha256::new();
        if let Some(destination) = destination {
            let mut buffer = [0; 32 * 1024];
            loop {
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                let chunk = &buffer[..count];
                hasher.update(chunk);
                destination.write_all(chunk)?;
            }
            destination.sync_all()?;
        } else {
            io::copy(&mut file, &mut hasher)?;
        }
        if hex::encode(hasher.finalize()) != id {
            return Err(io::Error::other("Scion file digest mismatch"));
        }
        Ok(())
    }

    pub(super) fn read(&self, id: &str) -> io::Result<Vec<u8>> {
        read_object(&self.dir, id).map(|(_, bytes)| bytes)
    }

    // Verify the full object while retaining only the requested prefix.
    pub(super) fn read_prefix(
        &self,
        id: &str,
        limit: usize,
        deadline: Instant,
    ) -> io::Result<(u64, Vec<u8>)> {
        let mut file = open_object(&self.dir, id)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0; 32 * 1024];
        let mut bytes = Vec::new();
        let mut size = 0;
        loop {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Scion read deadline",
                ));
            }
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            size += count as u64;
            hasher.update(&buffer[..count]);
            let keep = count.min(limit - bytes.len());
            bytes.extend_from_slice(&buffer[..keep]);
        }
        if hex::encode(hasher.finalize()) != id {
            return Err(io::Error::other("Scion file digest mismatch"));
        }
        Ok((size, bytes))
    }

    pub(super) fn publish(
        &self,
        root: &File,
        objects: BTreeMap<String, Vec<u8>>,
    ) -> io::Result<()> {
        for (id, bytes) in objects {
            match read_object(&self.dir, &id) {
                // Sync the same file we verified. A prior attempt might have
                // stopped before making the object or its directory durable.
                Ok((file, _)) => file.sync_all()?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let tmp = format!(".tmp-{}", Uuid::new_v4().simple());
                    let mut file = File::from(openat(
                        &self.dir,
                        tmp.as_str(),
                        OFlags::WRONLY
                            | OFlags::CREATE
                            | OFlags::EXCL
                            | OFlags::NOFOLLOW
                            | OFlags::CLOEXEC,
                        Mode::RUSR | Mode::WUSR,
                    )?);
                    file.write_all(&bytes)?;
                    file.sync_all()?;
                    renameat(&self.dir, tmp.as_str(), &self.dir, id.as_str())?;
                }
                Err(error) => return Err(error),
            }
        }
        self.dir.sync_all()?;
        self.store.sync_all()?;
        root.sync_all()?;
        Ok(())
    }

    pub(super) fn sweep(
        &self,
        reachable: HashSet<String>,
        previous: Observations,
        grace: Duration,
        now: impl Fn() -> Instant,
    ) -> io::Result<(usize, Observations)> {
        let mut removed = 0;
        let mut observed = Observations::default();
        for entry in Dir::read_from(&self.dir)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if !is_payload(name) || reachable.contains(name) {
                continue;
            }
            let stat = match statat(&self.dir, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::NOENT) => continue,
                Err(error) => return Err(error.into()),
            };
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                continue;
            }
            let instant = now();
            let first = previous
                .0
                .get(name)
                .filter(|(prior, _)| {
                    prior.st_dev == stat.st_dev
                        && prior.st_ino == stat.st_ino
                        && prior.st_ctime == stat.st_ctime
                        && prior.st_ctime_nsec == stat.st_ctime_nsec
                })
                .map_or(instant, |(_, first)| *first);
            if instant.duration_since(first) >= grace {
                unlinkat(&self.dir, entry.file_name(), AtFlags::empty())?;
                removed += 1;
            } else {
                observed.0.insert(name.to_owned(), (stat, first));
            }
        }
        if removed > 0 {
            self.dir.sync_all()?;
        }
        Ok((removed, observed))
    }
}

#[derive(Default)]
pub(super) struct Observations(HashMap<String, (Stat, Instant)>);

impl Observations {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::{fs::FileTimes, time::SystemTime};

    use super::*;

    #[test]
    fn quota_lock_serializes_independent_openers() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap();
        let first_root = open_root(&path).unwrap();
        let second_root = open_root(&path).unwrap();
        let organization = Uuid::new_v4();

        let first = try_quota_lock(&first_root, organization).unwrap().unwrap();
        assert!(first.metadata().unwrap().is_file());
        assert!(
            rustix::fs::fcntl_getfl(&first)
                .unwrap()
                .contains(OFlags::RDWR)
        );
        assert!(
            try_quota_lock(&second_root, organization)
                .unwrap()
                .is_none()
        );
        assert!(
            try_quota_lock(&second_root, Uuid::new_v4())
                .unwrap()
                .is_some()
        );

        drop(first);
        let second = try_quota_lock(&second_root, organization).unwrap().unwrap();
        assert!(try_quota_lock(&first_root, organization).unwrap().is_none());
        drop(second);
    }

    #[test]
    fn sweep_grace_uses_monotonic_observation_despite_forward_wall_step() {
        let temp = tempfile::tempdir().unwrap();
        let root = open_root(&temp.path().canonicalize().unwrap()).unwrap();
        let repository = Uuid::new_v4();
        let Lock::Acquired(dir) = lock(&root, repository, LockMode::Publish).unwrap() else {
            panic!("new repository lock should be available");
        };
        let bytes = b"abandoned publication";
        let id = digest(bytes);
        dir.publish(&root, BTreeMap::from([(id.clone(), bytes.to_vec())]))
            .unwrap();
        let path = temp
            .path()
            .join(STORE)
            .join(repository.simple().to_string())
            .join(id);
        let grace = Duration::from_secs(60);
        let start = Instant::now();

        // Backdating the mtime simulates a wall clock that jumped ahead
        // immediately after the write, without changing the host clock.
        let wall = SystemTime::now();
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(FileTimes::new().set_modified(wall - 10 * grace))
            .unwrap();
        assert!(
            wall.duration_since(path.metadata().unwrap().modified().unwrap())
                .unwrap()
                > grace
        );

        let (removed, observed) = dir
            .sweep(HashSet::new(), Observations::default(), grace, || start)
            .unwrap();
        assert_eq!(removed, 0);
        let (removed, observed) = dir
            .sweep(HashSet::new(), observed, grace, || {
                start + grace - Duration::from_nanos(1)
            })
            .unwrap();
        assert_eq!(removed, 0);
        assert!(path.exists());
        let (removed, _) = dir
            .sweep(HashSet::new(), observed, grace, || start + grace)
            .unwrap();
        assert_eq!(removed, 1);
        assert!(!path.exists());
    }
}
