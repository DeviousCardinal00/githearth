//! Supply Git with verified repository-local inputs as browse operations need them.
//! Git still reads sizes, streams blobs, and computes diffs and merges.

use super::local_pack::PackIndex;
use super::{
    Blob, BrowseCommands, CommitDetail, CommitSummary, Comparison, MAX_GIT_ALLOCATION,
    MAX_LOG_LIMIT, MAX_OUTPUT_BYTES, TreeEntry, blob_impl, bounded_immutable_cmd,
    bounded_object_cmd, commit_impl, compare_impl, log_impl, lookup_failed, nul_fields, remaining,
    resolve_commit_until, run_bounded_impl, run_until, tree_impl, utf8, valid_path, valid_rev,
};
use crate::{StorageError, layout::ScratchDir};
use flate2::read::ZlibDecoder;
use githearth_core::ObjectId;
use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fstat, linkat, openat, statat};
use rustix::io::Errno;
use std::cell::{OnceCell, RefCell};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Instant;

const MAX_HISTORY_OBJECTS: usize = 1 << 17;
const MAX_MERGE_PAIRS: usize = 1024;
const MAX_DIFF_TREE_ENTRIES: usize = 1 << 16;
const MAX_DIFF_TREE_BYTES: usize = 32 << 20;

// Bound cumulative preparation work and the memory held at any one time.
struct TreeBudget {
    entries: usize,
    bytes: usize,
    scan_bytes: usize,
}

impl TreeBudget {
    fn new() -> Self {
        Self {
            entries: MAX_DIFF_TREE_ENTRIES,
            bytes: MAX_DIFF_TREE_BYTES,
            scan_bytes: MAX_DIFF_TREE_BYTES,
        }
    }

    fn charge_entry(&mut self, name_len: usize, oid_len: usize) -> Result<(), StorageError> {
        // Account for change preparation, including queued subtrees, owned
        // IDs, and names that Git will process when it computes the diff.
        let bytes =
            4 * size_of::<(Option<ObjectId>, Option<ObjectId>)>() + 64 + name_len + 2 * oid_len;
        charge_work(&mut self.entries, 1)?;
        charge_work(&mut self.bytes, bytes)
    }

    fn release_tree(&mut self, data: Vec<u8>) {
        let capacity = data.capacity();
        drop(data);
        self.bytes += capacity;
    }
}

fn open_directory(
    parent: impl AsFd,
    name: impl AsRef<Path>,
) -> Result<Option<OwnedFd>, StorageError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent, name.as_ref(), flags, Mode::empty()) {
        Ok(dir) => Ok(Some(dir)),
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(None),
        Err(error) => Err(io::Error::from(error).into()),
    }
}

fn link_regular(dir: impl AsFd, name: &OsStr, target: &Path) -> Result<bool, StorageError> {
    match statat(dir.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => (),
        Ok(_) | Err(Errno::NOENT) => return Ok(false),
        Err(error) => return Err(io::Error::from(error).into()),
    }
    match linkat(dir, name, CWD, target, AtFlags::empty()) {
        Ok(()) => {
            // Verify the linked entry itself, including when the source was
            // replaced between discovery and linkat.
            if fs::symlink_metadata(target)?.is_file() {
                return Ok(true);
            }
            fs::remove_file(target)?;
            Ok(false)
        }
        Err(Errno::NOENT) => Ok(false),
        Err(error) => Err(io::Error::from(error).into()),
    }
}

struct PackIndexes {
    stamp: Stat,
    names: Vec<String>,
}

fn same_pack_directory(before: &Stat, after: &Stat) -> bool {
    before.st_dev == after.st_dev
        && before.st_ino == after.st_ino
        && before.st_mtime == after.st_mtime
        && before.st_mtime_nsec == after.st_mtime_nsec
        && before.st_ctime == after.st_ctime
        && before.st_ctime_nsec == after.st_ctime_nsec
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Commit,
    Tree,
    Tag,
}

struct TreeItem {
    mode: u32,
    id: ObjectId,
}

impl TreeItem {
    fn is_tree(&self) -> bool {
        self.mode & 0o170000 == 0o040000
    }

    fn is_blob(&self) -> bool {
        !self.is_tree() && self.mode & 0o170000 != 0o160000
    }
}

struct TreeRecord<'a> {
    mode: u32,
    name: &'a [u8],
    id: &'a [u8],
}

impl TreeRecord<'_> {
    fn is_tree(&self) -> bool {
        self.mode & 0o170000 == 0o040000
    }

    fn is_blob(&self) -> bool {
        !self.is_tree() && self.mode & 0o170000 != 0o160000
    }

    fn object_id(&self) -> Result<ObjectId, StorageError> {
        parse_oid(hex::encode(self.id).as_bytes())
    }

    fn cmp_name(&self, other: &Self) -> Ordering {
        // Git sorts a tree as though its name ends in '/' and other
        // entries as though their names end in NUL.
        let key = |tree| if tree { b'/' } else { 0 };
        let common = self.name.len().min(other.name.len());
        self.name[..common]
            .cmp(&other.name[..common])
            .then_with(|| {
                let left = self
                    .name
                    .get(common)
                    .copied()
                    .unwrap_or(key(self.is_tree()));
                let right = other
                    .name
                    .get(common)
                    .copied()
                    .unwrap_or(key(other.is_tree()));
                left.cmp(&right)
            })
    }
}

struct TreeRecords<'a> {
    rest: &'a [u8],
    id_bytes: usize,
}

impl<'a> TreeRecords<'a> {
    fn next(&mut self) -> Result<Option<TreeRecord<'a>>, StorageError> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        let error = || StorageError::Invalid("invalid tree entry".into());
        let end = self
            .rest
            .iter()
            .position(|&byte| byte == 0)
            .ok_or_else(error)?;
        let entry = &self.rest[..end];
        let mid = entry
            .iter()
            .position(|&byte| byte == b' ')
            .ok_or_else(error)?;
        let mode = std::str::from_utf8(&entry[..mid]).map_err(|_| error())?;
        let mode = u32::from_str_radix(mode, 8).map_err(|_| error())?;
        let (id, tail) = self.rest[end + 1..]
            .split_at_checked(self.id_bytes)
            .ok_or_else(error)?;
        self.rest = tail;
        Ok(Some(TreeRecord {
            mode,
            name: &entry[mid + 1..],
            id,
        }))
    }
}

#[derive(Default)]
struct CommitLinks {
    tree: Option<ObjectId>,
    parents: Vec<ObjectId>,
}

/// A request's Git commands share a leased directory. It holds ref metadata,
/// local packs and just the loose objects requested by the operation.
pub struct LocalRepository<'a> {
    path: PathBuf,
    _scratch: &'a ScratchDir,
    deadline: Instant,
    repo: PathBuf,
    source: OwnedFd,
    scoped: bool,
    hash_len: OnceCell<usize>,
    packs: RefCell<Option<PackIndexes>>,
    replacements: OnceCell<HashMap<ObjectId, ObjectId>>,
    shallow: OnceCell<HashSet<ObjectId>>,
}

impl<'a> LocalRepository<'a> {
    pub(crate) fn open(
        repo: &Path,
        scratch: &'a ScratchDir,
        deadline: Instant,
        scoped: bool,
    ) -> Result<Self, StorageError> {
        remaining(deadline)?;
        let repo = repo.canonicalize()?;
        let source = open_directory(CWD, repo.join("objects"))?
            .ok_or_else(|| StorageError::Invalid("invalid object directory".into()))?;
        let path = scratch.path().join("repository");
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        fs::create_dir(path.join("objects"))?;
        // A bare repository needs refs and HEAD even when its object directory
        // is empty. Ref updates are published atomically by Git.
        fs::copy(repo.join("HEAD"), path.join("HEAD"))?;
        for name in [
            "config",
            "refs",
            "packed-refs",
            "reftable",
            "shallow",
            "logs",
        ] {
            symlink(repo.join(name), path.join(name))?;
        }
        remaining(deadline)?;
        Ok(Self {
            path,
            _scratch: scratch,
            deadline,
            repo,
            source,
            scoped,
            hash_len: OnceCell::new(),
            packs: RefCell::new(None),
            replacements: OnceCell::new(),
            shallow: OnceCell::new(),
        })
    }

    pub(super) fn path(&self) -> &Path {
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
                bounded_object_cmd
            },
            local: Some(self),
        }
    }

    fn run(&self, args: &[&str]) -> Result<Vec<u8>, StorageError> {
        let mut command = bounded_immutable_cmd(self.path());
        command.args(args);
        run_until(command, None, MAX_OUTPUT_BYTES, self.deadline)
    }

    pub(super) fn hash_len(&self) -> Result<usize, StorageError> {
        if let Some(&len) = self.hash_len.get() {
            return Ok(len);
        }
        let format = self.run(&["rev-parse", "--show-object-format"])?;
        let len = match utf8(&format)?.trim() {
            "sha1" => 40,
            "sha256" => 64,
            _ => return Err(StorageError::Invalid("unsupported object format".into())),
        };
        let _ = self.hash_len.set(len);
        Ok(len)
    }

    fn read_pack_index_names(
        &self,
        source: &OwnedFd,
        hash_len: usize,
    ) -> Result<Vec<String>, StorageError> {
        let mut names = Vec::new();
        for entry in Dir::read_from(source).map_err(io::Error::from)? {
            self.check_deadline()?;
            let entry = entry.map_err(io::Error::from)?;
            let name = entry.file_name();
            let Ok(path) = name.to_str() else {
                continue;
            };
            let Some(id) = path
                .strip_prefix("pack-")
                .and_then(|path| path.strip_suffix(".idx"))
            else {
                continue;
            };
            if id.len() != hash_len || id.parse::<ObjectId>().is_err() {
                continue;
            }
            names.push(path.to_owned());
        }
        Ok(names)
    }

    // Git can decompress any requested member of the selected pack, including
    // internal delta bases. Keep its index and pack as a verified regular pair.
    fn expose_matching_packs(&self, prefix: &str) -> Result<(), StorageError> {
        let hash_len = self.hash_len()?;
        let dest = self.path.join("objects/pack");
        let mut packs = self.packs.borrow_mut();
        loop {
            self.check_deadline()?;
            let Some(source) = open_directory(&self.source, "pack")? else {
                *packs = None;
                return Ok(());
            };
            let stamp = fstat(&source).map_err(io::Error::from)?;
            if packs
                .as_ref()
                .is_none_or(|packs| !same_pack_directory(&packs.stamp, &stamp))
            {
                let names = self.read_pack_index_names(&source, hash_len)?;
                *packs = Some(PackIndexes { stamp, names });
            }
            let indexes = packs.as_ref().expect("pack index names loaded");
            for name in &indexes.names {
                self.check_deadline()?;
                let target = dest.join(name);
                if !target.is_file() {
                    self.expose_pack(&source, name, hash_len / 2, prefix, &target)?;
                }
            }
            // A repack can retire a matching pair before both links are in
            // place. Search the new directory state before treating it as a
            // miss. Complete pairs already linked remain usable.
            match statat(&self.source, "pack", AtFlags::SYMLINK_NOFOLLOW) {
                Ok(current) if same_pack_directory(&indexes.stamp, &current) => return Ok(()),
                Ok(_) | Err(Errno::NOENT) => *packs = None,
                Err(error) => return Err(io::Error::from(error).into()),
            }
        }
    }

    fn expose_pack(
        &self,
        source: &OwnedFd,
        name: &str,
        hash_bytes: usize,
        prefix: &str,
        target: &Path,
    ) -> Result<(), StorageError> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match openat(source, name, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT | Errno::LOOP) => return Ok(()),
            Err(error) => return Err(io::Error::from(error).into()),
        };
        let checked = file.metadata()?;
        if !checked.is_file() {
            return Ok(());
        }
        let Ok(index) = PackIndex::open(file, hash_bytes) else {
            return Ok(());
        };
        if !index.contains_prefix(prefix).unwrap_or(false) {
            return Ok(());
        }
        let dest = target.parent().expect("pack index has a parent directory");
        fs::create_dir_all(dest)?;
        if !link_regular(source, OsStr::new(name), target)? {
            return Ok(());
        }
        #[cfg(test)]
        if let Some(hook) = tests::BEFORE_PACK_LINK.take() {
            hook();
        }
        let linked = fs::metadata(target)?;
        let pack = target.with_extension("pack");
        if (linked.dev(), linked.ino()) != (checked.dev(), checked.ino())
            || !link_regular(source, pack.file_name().expect("pack filename"), &pack)?
        {
            fs::remove_file(target)?;
        }
        Ok(())
    }

    fn expose(&self, id: &ObjectId) -> Result<Option<PathBuf>, StorageError> {
        if id.as_str().len() != self.hash_len()? {
            return Ok(None);
        }
        let loose = self.expose_loose(id)?;
        if loose.is_none() {
            self.expose_matching_packs(id.as_str())?;
        }
        Ok(loose)
    }

    fn expose_loose(&self, id: &ObjectId) -> Result<Option<PathBuf>, StorageError> {
        self.check_deadline()?;
        let (fanout, name) = id.as_str().split_at(2);
        let dir = self.path.join("objects").join(fanout);
        let target = dir.join(name);
        if target.is_file() {
            return Ok(Some(target));
        }
        let Some(source) = open_directory(&self.source, fanout)? else {
            return Ok(None);
        };
        match fs::create_dir(&dir) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error.into()),
        }
        Ok(link_regular(&source, OsStr::new(name), &target)?.then_some(target))
    }

    fn expose_prefix(&self, prefix: &str) -> Result<(), StorageError> {
        let prefix = prefix.to_ascii_lowercase();
        let Some(source) = open_directory(&self.source, &prefix[..2])? else {
            return Ok(());
        };
        for entry in Dir::read_from(&source).map_err(io::Error::from)? {
            self.check_deadline()?;
            let entry = entry.map_err(io::Error::from)?;
            if let Ok(name) = entry.file_name().to_str()
                && name.starts_with(&prefix[2..])
                && name.len() + 2 == self.hash_len()?
                && let Ok(id) = format!("{}{name}", &prefix[..2]).parse()
            {
                self.expose_loose(&id)?;
            }
        }
        Ok(())
    }

    fn replacements(&self) -> Result<&HashMap<ObjectId, ObjectId>, StorageError> {
        if self.replacements.get().is_none() {
            let output = self.run(&[
                "for-each-ref",
                "--format=%(refname:strip=2) %(objectname)",
                "refs/replace",
            ])?;
            let mut replacements = HashMap::new();
            for line in utf8(&output)?.lines() {
                if let Some((from, to)) = line.split_once(' ')
                    && let (Ok(from), Ok(to)) = (from.parse(), to.parse())
                {
                    replacements.insert(from, to);
                }
            }
            let _ = self.replacements.set(replacements);
        }
        Ok(self.replacements.get().expect("replacement refs loaded"))
    }

    fn data_id(&self, id: &ObjectId, immutable: bool) -> Result<ObjectId, StorageError> {
        self.expose(id)?;
        let mut data = id;
        if !immutable && !self.scoped {
            let replacements = self.replacements()?;
            for _ in 0..5 {
                let Some(next) = replacements.get(data) else {
                    return Ok(data.clone());
                };
                data = next;
                self.expose(data)?;
            }
            return Err(StorageError::Invalid(
                "replacement chain is too deep".into(),
            ));
        }
        Ok(data.clone())
    }

    // Only metadata enters this reader. Loose blobs are opened by Git for
    // size checks and prefix reads, including blobs above Git's memory cap.
    fn metadata(
        &self,
        id: &ObjectId,
        immutable: bool,
        kinds: &[Kind],
    ) -> Result<Option<(Kind, Vec<u8>)>, StorageError> {
        self.metadata_with_limit(id, immutable, kinds, MAX_GIT_ALLOCATION)
    }

    fn metadata_with_limit(
        &self,
        id: &ObjectId,
        immutable: bool,
        kinds: &[Kind],
        max_bytes: usize,
    ) -> Result<Option<(Kind, Vec<u8>)>, StorageError> {
        let id = self.data_id(id, immutable)?;
        if id.as_str().len() != self.hash_len()? {
            return Ok(None);
        }
        if let Some(path) = self.expose_loose(&id)? {
            let mut reader = ZlibDecoder::new(File::open(path)?);
            let mut header = Vec::new();
            for _ in 0..64 {
                let mut byte = [0];
                reader.read_exact(&mut byte)?;
                if byte[0] == 0 {
                    break;
                }
                header.push(byte[0]);
            }
            let mut fields = header.splitn(2, |&byte| byte == b' ');
            let name = fields.next().expect("splitn always yields one field");
            let Some(kind) = metadata_kind(name).filter(|kind| kinds.contains(kind)) else {
                return Ok(None);
            };
            let size = fields
                .next()
                .and_then(|size| std::str::from_utf8(size).ok())
                .and_then(|size| size.parse::<usize>().ok())
                .ok_or_else(|| StorageError::Invalid("invalid object header".into()))?;
            check_metadata_size(size as u64, max_bytes)?;
            let mut content = Vec::new();
            let mut chunk = [0; 8192];
            loop {
                self.check_deadline()?;
                let count = reader.read(&mut chunk)?;
                if count == 0 {
                    break;
                }
                if content.len() + count > size {
                    return Err(StorageError::Invalid("invalid object length".into()));
                }
                content.extend_from_slice(&chunk[..count]);
            }
            if content.len() != size {
                return Err(StorageError::Invalid("invalid object length".into()));
            }
            return Ok(Some((kind, content)));
        }

        // Ask for the kind and uncompressed size without reading contents.
        // Git can otherwise hit its allocation limit before we see any bytes.
        let mut command = bounded_immutable_cmd(self.path());
        command.args(["cat-file", "--batch-check=%(objecttype) %(objectsize)"]);
        let input = format!("{id}\n");
        let result = run_bounded_impl(
            command,
            Some(input.as_bytes()),
            MAX_OUTPUT_BYTES,
            self.deadline,
            false,
        )?;
        if lookup_failed(&result)? {
            return Ok(None);
        }
        let output = utf8(&result.stdout)?;
        let (name, size) = output
            .trim_end()
            .split_once(' ')
            .ok_or_else(|| StorageError::Invalid("invalid object metadata".into()))?;
        let Some(kind) = metadata_kind(name.as_bytes()).filter(|kind| kinds.contains(kind)) else {
            return Ok(None);
        };
        let size = size
            .parse()
            .map_err(|_| StorageError::Invalid("invalid object size".into()))?;
        check_metadata_size(size, max_bytes)?;
        let mut command = bounded_immutable_cmd(self.path());
        command.args(["cat-file", name, id.as_str()]);
        let content = run_until(command, None, max_bytes, self.deadline)?;
        Ok(Some((kind, content)))
    }

    fn tree_id(&self, id: &ObjectId, immutable: bool) -> Result<Option<ObjectId>, StorageError> {
        let Some((_, content)) = self.metadata(id, immutable, &[Kind::Commit])? else {
            return Ok(None);
        };
        commit_tree(&content, id)
    }

    fn ancestors(&self, id: &ObjectId, immutable: bool) -> Result<CommitLinks, StorageError> {
        let Some((_, content)) = self.metadata(id, immutable, &[Kind::Commit])? else {
            return Ok(CommitLinks::default());
        };
        let Some(tree) = commit_tree(&content, id)? else {
            return Ok(CommitLinks::default());
        };
        let mut parents = Vec::new();
        if !self.is_shallow(id)? {
            let mut budget = MAX_HISTORY_OBJECTS;
            for parent in raw_parents(&content) {
                self.check_deadline()?;
                charge_work(&mut budget, 1)?;
                parents.push(commit_link(parent, id)?);
            }
        }
        Ok(CommitLinks {
            tree: Some(tree),
            parents,
        })
    }

    fn nth_parent(&self, id: &ObjectId, index: usize) -> Result<Option<ObjectId>, StorageError> {
        let Some((_, content)) = self.metadata(id, true, &[Kind::Commit])? else {
            return Ok(None);
        };
        if self.is_shallow(id)? {
            return Ok(None);
        }
        raw_parents(&content)
            .nth(index - 1)
            .map(|parent| commit_link(parent, id))
            .transpose()
    }

    fn is_shallow(&self, id: &ObjectId) -> Result<bool, StorageError> {
        if self.shallow.get().is_none() {
            let mut shallow = HashSet::new();
            match File::open(self.path.join("shallow")) {
                Ok(file) => {
                    let mut reader = BufReader::new(file);
                    let mut line = String::new();
                    let mut budget = MAX_HISTORY_OBJECTS;
                    loop {
                        self.check_deadline()?;
                        line.clear();
                        // A SHA-256 ID and CRLF take at most 66 bytes.
                        if reader.by_ref().take(67).read_line(&mut line)? == 0 {
                            break;
                        }
                        charge_work(&mut budget, 1)?;
                        shallow.insert(parse_oid(line.trim_end_matches(['\r', '\n']).as_bytes())?);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
            let _ = self.shallow.set(shallow);
        }
        Ok(self
            .shallow
            .get()
            .is_some_and(|shallow| shallow.contains(id)))
    }

    fn peel(&self, mut id: ObjectId) -> Result<Option<ObjectId>, StorageError> {
        let tip = id.clone();
        loop {
            match self.metadata(&id, true, &[Kind::Commit, Kind::Tag])? {
                Some((Kind::Commit, _)) if id == tip => return Ok(Some(id)),
                Some((Kind::Commit, _)) => {
                    // Check the tag's declared object types with Git now
                    // that all of its targets are accessible.
                    return resolve_commit_until(
                        bounded_immutable_cmd(self.path()),
                        tip.as_str(),
                        self.deadline,
                    );
                }
                Some((Kind::Tag, data)) => {
                    let target = data
                        .split(|&byte| byte == b'\n')
                        .next()
                        .and_then(|line| line.strip_prefix(b"object "))
                        .ok_or_else(|| StorageError::Invalid("invalid tag".into()))?;
                    id = parse_oid(target)?;
                }
                _ => return Ok(None),
            }
        }
    }

    pub fn resolve_local(&self, rev: &str) -> Result<Option<ObjectId>, StorageError> {
        if !valid_rev(rev) {
            return Err(StorageError::Invalid("invalid revision".into()));
        }
        let suffix = rev.find(['^', '~']).unwrap_or(rev.len());
        let base = &rev[..suffix];
        let atom = base.split("@{").next().unwrap_or(base);
        let hash_len = self.hash_len()?;
        if (4..=hash_len).contains(&atom.len()) && atom.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            let atom = atom.to_ascii_lowercase();
            if atom.len() == hash_len {
                self.expose(&parse_oid(atom.as_bytes())?)?;
            } else {
                self.expose_prefix(&atom)?;
                self.expose_matching_packs(&atom)?;
                // The commit peel lets Git disambiguate a commit prefix from
                // a colliding blob prefix.
                let command = bounded_immutable_cmd(self.path());
                if let Some(id) = resolve_commit_until(command, rev, self.deadline)? {
                    return Ok(Some(id));
                }
            }
        }
        let mut command = bounded_immutable_cmd(self.path());
        command.args(["rev-parse", "--verify", "--quiet", "--end-of-options", base]);
        let result = run_bounded_impl(command, None, MAX_OUTPUT_BYTES, self.deadline, false)?;
        if lookup_failed(&result)? {
            return Ok(None);
        }
        let start = parse_oid(utf8(&result.stdout)?.trim().as_bytes())?;
        let Some(commit) = self.peel(start)? else {
            return Ok(None);
        };
        if suffix == rev.len() {
            return resolve_commit_until(
                bounded_immutable_cmd(self.path()),
                commit.as_str(),
                self.deadline,
            );
        }
        let resolve =
            || resolve_commit_until(bounded_immutable_cmd(self.path()), rev, self.deadline);
        // A linked pack may already contain the entire requested ancestry.
        if self.path.join("objects/pack").is_dir()
            && let Some(id) = resolve()?
        {
            return Ok(Some(id));
        }
        if !self.expose_revision_ancestry(rev, suffix, commit)? {
            return Ok(None);
        }
        resolve()
    }

    fn expose_revision_ancestry(
        &self,
        rev: &str,
        mut offset: usize,
        mut commit: ObjectId,
    ) -> Result<bool, StorageError> {
        let mut budget = MAX_HISTORY_OBJECTS;
        while let Some(operator) = rev.as_bytes().get(offset).copied() {
            self.check_deadline()?;
            offset += 1;
            let tail = &rev[offset..];
            if operator == b'^' && tail.starts_with('{') {
                if tail.starts_with("{/") {
                    // An explicit message search can require all history
                    // reachable from this commit, including any suffix after
                    // the search. Let Git parse the search and its suffix.
                    self.walk(vec![commit], true, &mut budget, |_, _| Ok(false))?;
                    return Ok(true);
                }
                let Some(end) = tail.find('}') else {
                    return Ok(false);
                };
                if !matches!(&tail[1..end], "" | "commit" | "object" | "tag") {
                    return Ok(false);
                }
                offset += end + 1;
                // Git validates type peels and the complete expression.
                continue;
            }
            if !matches!(operator, b'^' | b'~') {
                return Ok(false);
            }
            let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
            let number = if digits == 0 {
                1
            } else if let Ok(number) = tail[..digits].parse::<i32>() {
                number as usize
            } else {
                return Ok(false);
            };
            offset += digits;
            let (steps, parent) = if operator == b'~' {
                (number, 1)
            } else {
                (usize::from(number != 0), number)
            };
            for _ in 0..steps {
                charge_work(&mut budget, 1)?;
                let Some(next) = self.nth_parent(&commit, parent)? else {
                    return Ok(false);
                };
                self.expose(&next)?;
                commit = next;
            }
        }
        Ok(true)
    }

    pub fn resolve(&self, rev: &str) -> Result<Option<ObjectId>, StorageError> {
        let Some(id) = self.resolve_local(rev)? else {
            return Ok(None);
        };
        Ok(self.is_published(&id)?.then_some(id))
    }

    /// Enable the repository's configured alternates for legacy GETs once
    /// every requested revision is reachable from a branch or tag.
    pub fn resolve_published_with_alternates<const N: usize>(
        &self,
        revs: &[String; N],
    ) -> Result<Option<[ObjectId; N]>, StorageError> {
        let objects = self.repo.join("objects");
        if self.scoped || !objects.join("info/alternates").try_exists()? {
            return Ok(None);
        }
        let mut ids = Vec::with_capacity(N);
        for rev in revs {
            let Some(id) =
                resolve_commit_until(bounded_immutable_cmd(&self.repo), rev, self.deadline)?
            else {
                return Ok(None);
            };
            let mut command = bounded_immutable_cmd(&self.repo);
            command.args([
                "for-each-ref",
                "--count=1",
                "--format=%(refname)",
                "--contains",
                id.as_str(),
                "refs/heads",
                "refs/tags",
            ]);
            if run_until(command, None, MAX_OUTPUT_BYTES, self.deadline)?.is_empty() {
                return Ok(None);
            }
            ids.push(id);
        }
        // Let Git follow nested and relative alternates from the real object
        // directory. The fixed relative path also handles arbitrary repo paths.
        symlink(objects, self.path.join("source-objects"))?;
        let info = self.path.join("objects/info");
        fs::create_dir(&info)?;
        fs::write(info.join("alternates"), "../source-objects\n")?;
        Ok(Some(ids.try_into().expect("one ID per revision")))
    }

    pub fn is_published(&self, id: &ObjectId) -> Result<bool, StorageError> {
        let output = self.run(&[
            "for-each-ref",
            "--format=%(objectname)",
            "refs/heads",
            "refs/tags",
        ])?;
        let tips: Vec<ObjectId> = utf8(&output)?
            .lines()
            .map(|line| parse_oid(line.as_bytes()))
            .collect::<Result<_, _>>()?;
        if tips.contains(id) {
            return Ok(true);
        }
        let mut commits = Vec::new();
        for tip in tips {
            if let Some(commit) = self.peel(tip)? {
                if &commit == id {
                    return Ok(true);
                }
                commits.push(commit);
            }
        }
        if commits.is_empty() {
            return Ok(false);
        }

        // Use only the captured public tips. With incomplete history Git may
        // emit a result alongside diagnostics, so use it only on a clean exit.
        let mut input = format!("{id}\n");
        for tip in &commits {
            writeln!(input, "^{tip}").expect("writing to a String");
        }
        let mut command = bounded_immutable_cmd(self.path());
        command.args(["rev-list", "--count", "--max-count=1", "--stdin"]);
        let result = run_bounded_impl(
            command,
            Some(input.as_bytes()),
            MAX_OUTPUT_BYTES,
            self.deadline,
            false,
        )?;
        if !lookup_failed(&result)? && result.stderr.is_empty() {
            match result.stdout.as_slice() {
                b"0\n" => return Ok(true),
                b"1\n" => return Ok(false),
                _ => (),
            }
        }
        let mut budget = MAX_HISTORY_OBJECTS;
        self.walk(commits, true, &mut budget, |_, links| {
            Ok(links.parents.contains(id))
        })
    }

    // Pack indexes can cover a whole history once its tips have been
    // requested. Let Git traverse it in one call; mixed storage may need
    // additional loose parents or packs, found by walking the graph.
    fn history_available(&self, tips: &[&ObjectId]) -> Result<bool, StorageError> {
        for id in tips {
            self.data_id(id, false)?;
        }
        let mut command = self.commands().command();
        command
            .args(["rev-list", "--quiet"])
            .args(tips.iter().map(|id| id.as_str()));
        let result = run_bounded_impl(command, None, MAX_OUTPUT_BYTES, self.deadline, false)?;
        Ok(!lookup_failed(&result)? && result.stderr.is_empty())
    }

    fn walk(
        &self,
        tips: Vec<ObjectId>,
        immutable: bool,
        budget: &mut usize,
        mut visit: impl FnMut(&ObjectId, &CommitLinks) -> Result<bool, StorageError>,
    ) -> Result<bool, StorageError> {
        let mut pending = VecDeque::new();
        let mut seen = HashSet::new();
        let mut enqueue = |id: ObjectId, pending: &mut VecDeque<_>| -> Result<(), StorageError> {
            if !seen.contains(&id) {
                charge_work(budget, 1)?;
                seen.insert(id.clone());
                pending.push_back(id);
            }
            Ok(())
        };
        for tip in tips {
            enqueue(tip, &mut pending)?;
        }
        while let Some(id) = pending.pop_front() {
            self.check_deadline()?;
            let links = self.ancestors(&id, immutable)?;
            if visit(&id, &links)? {
                return Ok(true);
            }
            for parent in links.parents {
                enqueue(parent, &mut pending)?;
            }
        }
        Ok(false)
    }

    fn selected_entries(
        &self,
        tree: &ObjectId,
        immutable: bool,
        names: &[&str],
    ) -> Result<Option<HashMap<Vec<u8>, TreeItem>>, StorageError> {
        let id = self.data_id(tree, immutable)?;
        let mut entries = HashMap::new();
        // Keep argv within platform limits even for maximum-length paths.
        for names in names.chunks(16) {
            let mut command = bounded_immutable_cmd(self.path());
            command
                .args([
                    "--literal-pathspecs",
                    "ls-tree",
                    "-z",
                    "--full-tree",
                    id.as_str(),
                    "--",
                ])
                .args(names);
            let result = run_bounded_impl(command, None, MAX_OUTPUT_BYTES, self.deadline, false)?;
            if lookup_failed(&result)? {
                return Ok(None);
            }
            for record in nul_fields(&result.stdout) {
                let mut entry = record.splitn(2, |&byte| byte == b'\t');
                let meta = entry.next().expect("splitn always yields an entry");
                let Some(name) = entry
                    .next()
                    .filter(|name| names.iter().any(|part| part.as_bytes() == *name))
                else {
                    continue;
                };
                let meta = utf8(meta)?;
                let mut fields = meta.split_whitespace();
                let (Some(mode), Some(_), Some(id)) = (fields.next(), fields.next(), fields.next())
                else {
                    return Err(StorageError::Invalid("invalid ls-tree entry".into()));
                };
                let mode = u32::from_str_radix(mode, 8)
                    .map_err(|_| StorageError::Invalid("invalid tree mode".into()))?;
                entries.insert(
                    name.to_vec(),
                    TreeItem {
                        mode,
                        id: parse_oid(id.as_bytes())?,
                    },
                );
            }
        }
        Ok(Some(entries))
    }

    fn path_item(
        &self,
        mut tree: ObjectId,
        path: &str,
        immutable: bool,
    ) -> Result<Option<TreeItem>, StorageError> {
        if !valid_path(path) {
            return Err(StorageError::Invalid("invalid path".into()));
        }
        let mut segments = path.split('/').peekable();
        while let Some(segment) = segments.next() {
            let Some(item) = self
                .selected_entries(&tree, immutable, &[segment])?
                .and_then(|mut entries| entries.remove(segment.as_bytes()))
            else {
                return Ok(None);
            };
            if segments.peek().is_none() {
                return Ok(Some(item));
            }
            if !item.is_tree() {
                return Ok(None);
            }
            tree = item.id;
        }
        Ok(None)
    }

    pub(super) fn batch_blob_ids<'path>(
        &self,
        commit: &ObjectId,
        paths: &'path [String],
    ) -> Result<Option<HashMap<&'path str, String>>, StorageError> {
        let mut blobs = HashMap::new();
        let Some(root) = self.tree_id(commit, true)? else {
            return Ok(None);
        };
        let mut pending = vec![(
            root,
            paths
                .iter()
                .map(|path| (path.as_str(), path.as_str()))
                .collect::<Vec<_>>(),
        )];
        while let Some((tree, paths)) = pending.pop() {
            let mut requests = HashMap::<_, Vec<_>>::new();
            for (path, rest) in paths {
                let (name, tail) = rest
                    .split_once('/')
                    .map_or((rest, None), |(name, tail)| (name, Some(tail)));
                requests.entry(name).or_default().push((path, tail));
            }
            let names = requests.keys().copied().collect::<Vec<_>>();
            let Some(mut entries) = self.selected_entries(&tree, true, &names)? else {
                return Ok(None);
            };
            for (name, paths) in requests {
                let Some(item) = entries.remove(name.as_bytes()) else {
                    continue;
                };
                if item.is_tree() {
                    let children = paths
                        .into_iter()
                        .filter_map(|(path, tail)| Some((path, tail?)))
                        .collect::<Vec<_>>();
                    if !children.is_empty() {
                        pending.push((item.id, children));
                    }
                } else if item.is_blob() && paths.iter().any(|(_, tail)| tail.is_none()) {
                    self.expose(&item.id)?;
                    for (path, _) in paths.into_iter().filter(|(_, tail)| tail.is_none()) {
                        blobs.insert(path, item.id.to_string());
                    }
                }
            }
        }
        Ok(Some(blobs))
    }

    pub fn tree(
        &self,
        id: &ObjectId,
        path: Option<&str>,
    ) -> Result<Option<Vec<TreeEntry>>, StorageError> {
        let Some(mut tree) = self.tree_id(id, false)? else {
            return Ok(None);
        };
        if let Some(path) = path {
            let Some(item) = self.path_item(tree, path, false)?.filter(TreeItem::is_tree) else {
                return Ok(None);
            };
            tree = item.id;
        }
        let Some((_, data)) =
            self.metadata_with_limit(&tree, false, &[Kind::Tree], MAX_OUTPUT_BYTES)?
        else {
            return Ok(None);
        };
        let id_bytes = tree.as_str().len() / 2;
        let mut records = TreeRecords {
            rest: &data,
            id_bytes,
        };
        let mut listing_bytes = 0;
        while let Some(entry) = records.next()? {
            self.check_deadline()?;
            // A Git ls-tree -l record has a six-digit mode, a type of
            // at least four bytes, a hex ID, a size field of at least
            // seven bytes, three spaces, a tab and a NUL terminator.
            listing_bytes += 22 + 2 * id_bytes + entry.name.len();
            if listing_bytes > MAX_OUTPUT_BYTES {
                return Err(StorageError::TooLarge {
                    size: listing_bytes as u64,
                    limit: MAX_OUTPUT_BYTES,
                });
            }
        }
        let mut records = TreeRecords {
            rest: &data,
            id_bytes,
        };
        while let Some(entry) = records.next()? {
            self.check_deadline()?;
            if entry.is_blob() {
                self.data_id(&entry.object_id()?, false)?;
            }
        }
        tree_impl(self.commands(), tree.as_str(), None, MAX_OUTPUT_BYTES)
    }

    pub fn blob(
        &self,
        id: &ObjectId,
        path: &str,
        max_bytes: usize,
        immutable: bool,
    ) -> Result<Option<Blob>, StorageError> {
        let immutable = self.scoped || immutable;
        let Some(tree) = self.tree_id(id, immutable)? else {
            return Ok(None);
        };
        let Some(item) = self.path_item(tree, path, immutable)? else {
            return Ok(None);
        };
        if !item.is_blob() {
            return Ok(None);
        }
        self.data_id(&item.id, immutable)?;
        blob_impl(
            self.path(),
            id.as_str(),
            immutable,
            path,
            max_bytes,
            self.deadline,
        )
    }

    pub fn log(
        &self,
        id: &ObjectId,
        path: Option<&str>,
        after: Option<u64>,
        count: usize,
    ) -> Result<Vec<CommitSummary>, StorageError> {
        let read_log = || log_impl(self.commands(), id.as_str(), path, after, count);
        self.data_id(id, false)?;
        if path.is_none() {
            match read_log() {
                Err(StorageError::Git(_)) => (),
                result => return result,
            }
        }

        // A log page needs only enough history for Git to return that page.
        // Retry after small groups of newly resolved commits.
        let mut visited = 0;
        let mut page = None;
        let mut history_budget = MAX_HISTORY_OBJECTS;
        let mut tree_budget = TreeBudget::new();
        let mut seen_trees = HashSet::new();
        self.walk(vec![id.clone()], false, &mut history_budget, |_, links| {
            if let (Some(path), Some(tree)) = (path, &links.tree)
                && let Some(item) = self.path_item(tree.clone(), path, false)?
                && item.is_tree()
            {
                self.expose_trees(item.id, &mut seen_trees, &mut tree_budget)?;
            }
            visited += 1;
            if visited % MAX_LOG_LIMIT != 0 {
                return Ok(false);
            }
            match read_log() {
                Ok(commits) => {
                    page = Some(commits);
                    Ok(true)
                }
                Err(StorageError::Git(_)) => Ok(false),
                Err(error) => Err(error),
            }
        })?;
        page.map_or_else(read_log, Ok)
    }

    pub fn commit(&self, id: &ObjectId) -> Result<Option<CommitDetail>, StorageError> {
        for parent in self.ancestors(id, false)?.parents {
            self.data_id(&parent, false)?;
        }
        commit_impl(self.commands(), id.as_str(), MAX_OUTPUT_BYTES)
    }

    pub fn compare(
        &self,
        scratch: &Path,
        base: &ObjectId,
        head: &ObjectId,
    ) -> Result<Comparison, StorageError> {
        if !self.history_available(&[base, head])? {
            let mut budget = MAX_HISTORY_OBJECTS;
            self.walk(
                vec![base.clone(), head.clone()],
                false,
                &mut budget,
                |_, _| Ok(false),
            )?;
        }
        compare_impl(self.commands(), scratch, base.to_string(), head.to_string())
    }

    pub(super) fn prepare_diff(&self, left: Option<&str>, right: &str) -> Result<(), StorageError> {
        let left = left
            .map(|id| self.tree_id(&parse_oid(id.as_bytes())?, false))
            .transpose()?
            .flatten();
        let right = self.tree_id(&parse_oid(right.as_bytes())?, false)?;
        for tree in left.iter().chain(right.iter()) {
            self.data_id(tree, false)?;
        }
        self.expose_changes(left, right, &mut TreeBudget::new())
    }

    fn expose_changes(
        &self,
        left: Option<ObjectId>,
        right: Option<ObjectId>,
        budget: &mut TreeBudget,
    ) -> Result<(), StorageError> {
        let mut pending = vec![(left, right)];
        let id_bytes = self.hash_len()? / 2;
        while let Some((left, right)) = pending.pop() {
            if left == right {
                continue;
            }
            let left_data = self.diff_tree_data(left.as_ref(), budget)?;
            let right_data = self.diff_tree_data(right.as_ref(), budget)?;
            let mut left = TreeRecords {
                rest: &left_data,
                id_bytes,
            };
            let mut right = TreeRecords {
                rest: &right_data,
                id_bytes,
            };
            let mut old = left.next()?;
            let mut new = right.next()?;
            while old.is_some() || new.is_some() {
                self.check_deadline()?;
                let order = match (&old, &new) {
                    (Some(old), Some(new)) => old.cmp_name(new),
                    (Some(_), None) => Ordering::Less,
                    (None, _) => Ordering::Greater,
                };
                let old_entry = if order != Ordering::Greater {
                    std::mem::replace(&mut old, left.next()?)
                } else {
                    None
                };
                let new_entry = if order != Ordering::Less {
                    std::mem::replace(&mut new, right.next()?)
                } else {
                    None
                };
                if let (Some(old), Some(new)) = (&old_entry, &new_entry)
                    && old.id == new.id
                    && old.mode == new.mode
                {
                    self.expose_attributes(old)?;
                } else {
                    let old = self.expose_change(old_entry, budget)?;
                    let new = self.expose_change(new_entry, budget)?;
                    if old.is_some() || new.is_some() {
                        pending.push((old, new));
                    }
                }
            }
            budget.release_tree(left_data);
            budget.release_tree(right_data);
        }
        Ok(())
    }

    fn diff_tree_data(
        &self,
        tree: Option<&ObjectId>,
        budget: &mut TreeBudget,
    ) -> Result<Vec<u8>, StorageError> {
        let Some(tree) = tree else {
            return Ok(Vec::new());
        };
        charge_work(&mut budget.entries, 1)?;
        // Include Vec growth, the old allocation during a resize, and
        // the extra byte used to detect truncation for packed trees.
        let limit = (budget.bytes / 3).saturating_sub(1).min(budget.scan_bytes);
        let data = match self.metadata_with_limit(tree, false, &[Kind::Tree], limit) {
            Err(StorageError::TooLarge { .. }) => return Err(StorageError::MemoryLimit),
            result => result?,
        };
        let (_, data) = data
            .ok_or_else(|| StorageError::Invalid("tree missing from local object store".into()))?;
        charge_work(&mut budget.scan_bytes, data.len())?;
        charge_work(&mut budget.bytes, data.capacity())?;
        Ok(data)
    }

    fn expose_attributes(&self, entry: &TreeRecord<'_>) -> Result<(), StorageError> {
        if entry.name == b".gitattributes" && entry.is_blob() {
            self.data_id(&entry.object_id()?, false)?;
        }
        Ok(())
    }

    fn expose_change(
        &self,
        entry: Option<TreeRecord<'_>>,
        budget: &mut TreeBudget,
    ) -> Result<Option<ObjectId>, StorageError> {
        let Some(entry) = entry else {
            return Ok(None);
        };
        budget.charge_entry(entry.name.len(), 2 * entry.id.len())?;
        if entry.is_blob() {
            self.data_id(&entry.object_id()?, false)?;
        } else if entry.is_tree() {
            return entry.object_id().map(Some);
        }
        Ok(None)
    }

    fn expose_trees(
        &self,
        tree: ObjectId,
        seen: &mut HashSet<ObjectId>,
        budget: &mut TreeBudget,
    ) -> Result<(), StorageError> {
        let mut pending = Vec::new();
        let mut enqueue = |tree: ObjectId, budget: &mut TreeBudget, pending: &mut Vec<_>| {
            if !seen.contains(&tree) {
                budget.charge_entry(0, self.hash_len()?)?;
                seen.insert(tree.clone());
                pending.push(tree);
            }
            Ok::<_, StorageError>(())
        };
        enqueue(tree, budget, &mut pending)?;
        let id_bytes = self.hash_len()? / 2;
        while let Some(tree) = pending.pop() {
            let data = self.diff_tree_data(Some(&tree), budget)?;
            let mut records = TreeRecords {
                rest: &data,
                id_bytes,
            };
            while let Some(entry) = records.next()? {
                self.check_deadline()?;
                if entry.is_tree() {
                    enqueue(entry.object_id()?, budget, &mut pending)?;
                } else {
                    self.expose_attributes(&entry)?;
                }
            }
            budget.release_tree(data);
        }
        Ok(())
    }

    pub(super) fn prepare_merge(&self, base: &str, head: &str) -> Result<(), StorageError> {
        let base = parse_oid(base.as_bytes())?;
        let head = parse_oid(head.as_bytes())?;
        let mut pending = vec![merge_base_pairs(vec![base, head])];
        let mut pair_budget = MAX_MERGE_PAIRS - 1;
        let mut tree_budget = TreeBudget::new();
        let mut seen_pairs = HashSet::new();
        let mut seen_trees = HashSet::new();
        while let Some(pairs) = pending.last_mut() {
            self.check_deadline()?;
            let Some((base, head)) = pairs.next() else {
                pending.pop();
                continue;
            };
            if !seen_pairs.insert((base.clone(), head.clone())) {
                continue;
            }
            let mut command = self.commands().command();
            command.args(["merge-base", "--all", base.as_str(), head.as_str()]);
            let result = self.commands().run(command, MAX_OUTPUT_BYTES)?;
            let bases = if result.code == Some(1) && result.stderr.is_empty() {
                Vec::new()
            } else {
                if !result.success {
                    return Err(super::stderr_error(&result.stderr));
                }
                if result.truncated {
                    return Err(StorageError::MemoryLimit);
                }
                let output = utf8(&result.stdout)?;
                let lines = output.lines();
                let count = lines.clone().count();
                // Reserve all candidates, including duplicates, before
                // loading their trees or scheduling any recursive work.
                let pairs = count.saturating_mul(count.saturating_sub(1)) / 2;
                charge_work(&mut pair_budget, pairs)?;
                lines
                    .map(|line| parse_oid(line.as_bytes()))
                    .collect::<Result<Vec<_>, _>>()?
            };
            let left = self.tree_id(&base, false)?;
            let right = self.tree_id(&head, false)?;
            let mut ancestors = Vec::new();
            for id in &bases {
                ancestors.push(self.tree_id(id, false)?);
            }
            if ancestors.is_empty() {
                ancestors.push(None);
            }
            // Merge-ort compares both sides to the base. It needs trees for
            // the result and contents for changed blobs, including renames.
            for ancestor in &ancestors {
                self.expose_changes(ancestor.clone(), left.clone(), &mut tree_budget)?;
                self.expose_changes(ancestor.clone(), right.clone(), &mut tree_budget)?;
            }
            for tree in left
                .into_iter()
                .chain(right)
                .chain(ancestors.into_iter().flatten())
            {
                self.expose_trees(tree, &mut seen_trees, &mut tree_budget)?;
            }
            // With multiple bases Git can recursively merge those bases
            // into a virtual base before merging the requested pair.
            if bases.len() > 1 {
                pending.push(merge_base_pairs(bases));
            }
        }
        Ok(())
    }
}

fn check_metadata_size(size: u64, limit: usize) -> Result<(), StorageError> {
    if size <= limit as u64 {
        return Ok(());
    }
    Err(if limit == MAX_GIT_ALLOCATION {
        StorageError::MemoryLimit
    } else {
        StorageError::TooLarge { size, limit }
    })
}

fn commit_link(link: &[u8], id: &ObjectId) -> Result<ObjectId, StorageError> {
    let link = parse_oid(link)?;
    if link.format() != id.format() {
        return Err(StorageError::Invalid(
            "commit link uses the wrong object format".into(),
        ));
    }
    Ok(link)
}

fn commit_tree(content: &[u8], id: &ObjectId) -> Result<Option<ObjectId>, StorageError> {
    content
        .split(|&byte| byte == b'\n')
        .next()
        .and_then(|line| line.strip_prefix(b"tree "))
        .map(|tree| commit_link(tree, id))
        .transpose()
}

fn raw_parents(content: &[u8]) -> impl Iterator<Item = &[u8]> {
    content
        .split(|&byte| byte == b'\n')
        .skip(1)
        .map_while(|line| line.strip_prefix(b"parent "))
}

fn charge_work(budget: &mut usize, work: usize) -> Result<(), StorageError> {
    *budget = budget.checked_sub(work).ok_or(StorageError::MemoryLimit)?;
    Ok(())
}

fn merge_base_pairs(bases: Vec<ObjectId>) -> impl Iterator<Item = (ObjectId, ObjectId)> {
    let count = bases.len();
    (0..count)
        .flat_map(move |first| (first + 1..count).map(move |second| (first, second)))
        .map(move |(first, second)| (bases[first].clone(), bases[second].clone()))
}

fn metadata_kind(name: &[u8]) -> Option<Kind> {
    match name {
        b"commit" => Some(Kind::Commit),
        b"tree" => Some(Kind::Tree),
        b"tag" => Some(Kind::Tag),
        _ => None,
    }
}

fn parse_oid(bytes: &[u8]) -> Result<ObjectId, StorageError> {
    utf8(bytes)?
        .parse()
        .map_err(|_| StorageError::Invalid("invalid object ID".into()))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{make_repo, run_git};
    use super::*;
    use crate::browse::{BatchRead, MAX_BATCH_BYTES, blobs_at_revision, cmd};
    use crate::layout::Storage;
    use githearth_core::RevisionId;
    use std::io::Write as _;
    use std::process::Command;
    use std::sync::Barrier;
    use std::thread;
    use std::time::Duration;

    thread_local! {
        pub(super) static BEFORE_PACK_LINK: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
    }

    fn git_input(repo: &Path, args: &[&str], input: impl AsRef<[u8]>) -> String {
        let mut command = cmd(repo);
        command.args(args);
        let output = run_until(
            command,
            Some(input.as_ref()),
            MAX_OUTPUT_BYTES,
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap();
        utf8(&output).unwrap().trim().to_owned()
    }

    fn make_commit(repo: &Path, tree: &str, parent: &str) -> ObjectId {
        git_input(
            repo,
            &[
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@t",
                "commit-tree",
                tree,
                "-p",
                parent,
            ],
            tree,
        )
        .parse()
        .unwrap()
    }

    fn loose_object_path(repo: &Path, id: &str) -> PathBuf {
        repo.join("objects").join(&id[..2]).join(&id[2..])
    }

    #[test]
    fn concurrent_wide_tree_listings_fail_before_exposing_blobs() {
        let (dir, repo, root) = make_repo();
        let blob = run_git(&["-C", dir.to_str().unwrap(), "rev-parse", "HEAD:a.txt"]);
        let raw_id = hex::decode(&blob).unwrap();
        let storage = Storage::open(dir.join("storage")).unwrap();
        // The smaller raw tree fits the cap, but its ls-tree records do
        // not. The larger raw tree must be rejected before decompression.
        for count in [20_000, 900_000] {
            let mut data = Vec::with_capacity(count * (15 + raw_id.len()));
            for index in 0..count {
                write!(data, "100644 {index:06}\0").unwrap();
                data.extend_from_slice(&raw_id);
            }
            let tree = git_input(
                &repo,
                &["hash-object", "-t", "tree", "-w", "--stdin"],
                &data,
            );
            drop(data);
            let commit = make_commit(&repo, &tree, &root);
            let start = Barrier::new(4);
            thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| {
                        let scratch = storage.scratch_dir().unwrap();
                        let local = storage
                            .local_repository_at(
                                &repo,
                                &scratch,
                                Instant::now() + Duration::from_secs(15),
                                true,
                            )
                            .unwrap();
                        start.wait();
                        assert!(matches!(
                            local.tree(&commit, None),
                            Err(StorageError::TooLarge {
                                limit: MAX_OUTPUT_BYTES,
                                ..
                            })
                        ));
                        assert!(!loose_object_path(local.path(), &blob).exists());
                    });
                }
            });
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn one_file_change_in_wide_tree_compares_cleanly() {
        let (dir, repo, root) = make_repo();
        let blob = run_git(&["-C", dir.to_str().unwrap(), "rev-parse", "HEAD:a.txt"]);
        let edited = git_input(&repo, &["hash-object", "-w", "--stdin"], "edited\n");
        let padding = "x".repeat(94);
        let target = format!("target{padding}");
        let make_tree = |last: &str| {
            let mut input = String::new();
            for index in 0..39_999 {
                writeln!(input, "100644 blob {blob}\t{index:06}{padding}").unwrap();
            }
            writeln!(input, "100644 blob {last}\t{target}").unwrap();
            git_input(&repo, &["mktree"], &input)
        };
        let base = make_commit(&repo, &make_tree(&blob), &root);
        let head = make_commit(&repo, &make_tree(&edited), base.as_str());
        let storage = Storage::open(dir.join("storage")).unwrap();
        let scratch = storage.scratch_dir().unwrap();
        let local = storage
            .local_repository_at(
                &repo,
                &scratch,
                Instant::now() + Duration::from_secs(15),
                true,
            )
            .unwrap();
        let comparison = local.compare(scratch.path(), &base, &head).unwrap();
        assert_eq!(comparison.mergeable, super::super::Mergeability::Clean);
        assert!(!comparison.truncated);
        let [file] = comparison.files.as_slice() else {
            panic!("expected one changed file");
        };
        assert_eq!(file.new_path, target);
        assert!(file.patch.contains("+edited"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn revision_suffixes_expose_only_selected_loose_ancestry() {
        let (dir, repo, root) = make_repo();
        let work = dir.to_str().unwrap();
        let tree = run_git(&["-C", work, "rev-parse", "HEAD^{tree}"]);
        let side = make_commit(&repo, &tree, &root).to_string();
        let count = 2_500;
        let mut input = String::new();
        for index in 0..count {
            input.push_str(
                "commit refs/heads/main\ncommitter T <t@t> 1234567890 +0000\ndata 4\nstep\n",
            );
            if index == 0 {
                writeln!(input, "from {root}").unwrap();
            }
            if index == count - 1 {
                writeln!(input, "merge {side}").unwrap();
            }
            input.push('\n');
        }
        git_input(&repo, &["fast-import", "--quiet", "--force"], input);
        // Unpack the imported chain so linking one commit cannot make the
        // rest of the history available in the request repository.
        for entry in fs::read_dir(repo.join("objects/pack")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|ext| ext == "pack") {
                let pack = dir.join(path.file_name().unwrap());
                fs::rename(&path, &pack).unwrap();
                fs::remove_file(path.with_extension("idx")).unwrap();
                assert!(
                    cmd(&repo)
                        .args(["unpack-objects", "-q"])
                        .stdin(File::open(pack).unwrap())
                        .status()
                        .unwrap()
                        .success()
                );
            }
        }
        let first_parent = run_git(&["-C", work, "rev-parse", "main^1"]);
        let storage = Storage::open(dir.join("storage")).unwrap();
        for (revision, unvisited) in [
            ("main~2", side.as_str()),
            ("main^2", first_parent.as_str()),
            ("main^{commit}~1^1", side.as_str()),
            ("main^2^{/root}", first_parent.as_str()),
        ] {
            let expected = run_git(&["-C", work, "rev-parse", revision]);
            assert!(loose_object_path(&repo, &expected).is_file());
            let scratch = storage.scratch_dir().unwrap();
            let local = storage
                .local_repository_at(
                    &repo,
                    &scratch,
                    Instant::now() + Duration::from_secs(15),
                    true,
                )
                .unwrap();
            assert_eq!(
                local.resolve_local(revision).unwrap().unwrap().as_str(),
                expected
            );
            assert!(!loose_object_path(local.path(), unvisited).exists());
            if expected != root {
                assert!(!loose_object_path(local.path(), &root).exists());
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    fn assert_single_file(local: &LocalRepository<'_>, revision: &RevisionId) {
        let BatchRead::Files(files) =
            blobs_at_revision(local, revision, &["a.txt".into()], 5, MAX_BATCH_BYTES).unwrap()
        else {
            panic!("expected a batch of files");
        };
        let [Some(blob)] = files.as_slice() else {
            panic!("expected one blob");
        };
        assert_eq!(blob.content, b"hello");
        assert_eq!(blob.size, 6);
        assert!(blob.truncated);
    }

    #[test]
    fn concurrent_local_comparisons_bound_wide_diff_preparation() {
        let (dir, repo, root) = make_repo();
        let blob = run_git(&["-C", dir.to_str().unwrap(), "rev-parse", "HEAD:a.txt"]);
        let storage = Storage::open(dir.join("storage")).unwrap();
        // Short names exercise the entry limit. Long names exercise the
        // byte limit even though the combined entry count fits.
        let long_name = "x".repeat(80);
        for (count, padding) in [(40_000, ""), (30_000, long_name.as_str())] {
            let make_tree = |suffix| {
                let mut input = String::new();
                for index in 0..count {
                    writeln!(input, "100644 blob {blob}\t{index:06}{padding}{suffix}").unwrap();
                }
                git_input(&repo, &["mktree"], &input)
            };
            let left = make_tree("a");
            let right = make_tree("b");
            let base = make_commit(&repo, &left, &root);
            let head = make_commit(&repo, &right, base.as_str());
            if !padding.is_empty() {
                let work = dir.to_str().unwrap();
                run_git(&["-C", work, "update-ref", "refs/heads/wide", head.as_str()]);
                run_git(&["-C", work, "repack", "-ad"]);
            }
            // Each side fits by itself. The diff must share its budget across
            // additions and deletions even when requests run in parallel.
            let scratch = storage.scratch_dir().unwrap();
            let deadline = || Instant::now() + Duration::from_secs(20);
            let local = storage
                .local_repository_at(&repo, &scratch, deadline(), true)
                .unwrap();
            for tree in [&left, &right] {
                local
                    .expose_changes(None, Some(tree.parse().unwrap()), &mut TreeBudget::new())
                    .unwrap();
            }
            let start = Barrier::new(4);
            thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| {
                        start.wait();
                        let scratch = storage.scratch_dir().unwrap();
                        let local = storage
                            .local_repository_at(&repo, &scratch, deadline(), true)
                            .unwrap();
                        assert!(matches!(
                            local.compare(scratch.path(), &base, &head),
                            Err(StorageError::MemoryLimit)
                        ));
                    });
                }
            });
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_compare_bounds_preparation_with_many_merge_bases() {
        let (dir, repo, root) = make_repo();
        let work = dir.to_str().unwrap();
        let import_commit = |input: &mut String, branch: &str, mark, parent: &str| {
            write!(
                input,
                "commit refs/heads/{branch}\nmark :{mark}\ncommitter T <t@t> 1234567890 +0000\n\
                 data 0\nfrom {parent}\n"
            )
            .unwrap();
        };
        let mut input = String::new();
        let count = 1500;
        for mark in 1..=count {
            // Give sibling commits distinct messages and a shared tree.
            write!(
                input,
                "commit refs/heads/leaves\nmark :{mark}\ncommitter T <t@t> 1234567890 +0000\n\
                 data {}\n{mark}\nfrom {root}\n\n",
                mark.to_string().len(),
            )
            .unwrap();
        }
        for (index, branch, parents) in [
            (1, "large-base", count),
            (2, "large-head", count),
            (3, "small-base", 3),
            (4, "small-head", 3),
        ] {
            let first = if index % 2 == 1 { 1 } else { parents };
            import_commit(&mut input, branch, count + index, &format!(":{first}"));
            for parent in (1..=parents).filter(|&parent| parent != first) {
                writeln!(input, "merge :{parent}").unwrap();
            }
            input.push('\n');
        }
        git_input(&repo, &["fast-import", "--quiet", "--force"], &input);
        run_git(&["-C", work, "repack", "-ad"]);
        assert_eq!(
            run_git(&[
                "-C",
                work,
                "merge-base",
                "--all",
                "large-base",
                "large-head",
            ])
            .lines()
            .count(),
            count
        );
        let storage = Storage::open(dir.join("storage")).unwrap();
        let scratch = storage.scratch_dir().unwrap();
        let local = storage
            .local_repository_at(
                &repo,
                &scratch,
                Instant::now() + Duration::from_secs(15),
                true,
            )
            .unwrap();
        let base = local.resolve("large-base").unwrap().unwrap();
        let head = local.resolve("large-head").unwrap().unwrap();
        assert!(matches!(
            local.compare(scratch.path(), &base, &head),
            Err(StorageError::MemoryLimit)
        ));
        let base = local.resolve("small-base").unwrap().unwrap();
        let head = local.resolve("small-head").unwrap().unwrap();
        let comparison = local.compare(scratch.path(), &base, &head).unwrap();
        assert_eq!(comparison.mergeable, super::super::Mergeability::Clean);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_one_file_reads_bound_pack_index_descriptors() {
        const CHILD: &str = "GITHEARTH_PACK_FD_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // Limit only the isolated test process so parallel tests can
            // keep their own descriptor limits.
            let output = Command::new("/bin/sh")
                .args(["-c", "ulimit -n 64 && exec \"$@\"", "sh"])
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    concat!(
                        module_path!(),
                        "::concurrent_one_file_reads_bound_pack_index_descriptors"
                    )
                    .split_once("::")
                    .unwrap()
                    .1,
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }

        let (dir, repo, head) = make_repo();
        run_git(&["--git-dir", repo.to_str().unwrap(), "repack", "-ad"]);
        let pack = repo.join("objects/pack/pack");
        for number in 0..80 {
            let id = git_input(&repo, &["hash-object", "-w", "--stdin"], number.to_string());
            git_input(&repo, &["pack-objects", pack.to_str().unwrap()], &id);
        }
        let revision = RevisionId::Git(head.parse().unwrap());
        let storage = Storage::open(dir.join("storage")).unwrap();
        let start = Barrier::new(4);
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    start.wait();
                    let scratch = storage.scratch_dir().unwrap();
                    let local = storage
                        .local_repository_at(
                            &repo,
                            &scratch,
                            Instant::now() + Duration::from_secs(15),
                            true,
                        )
                        .unwrap();
                    assert_single_file(&local, &revision);
                });
            }
        });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn batch_read_retries_when_repack_removes_a_selected_pack() {
        let (dir, repo, head) = make_repo();
        let work = dir.to_str().unwrap();
        run_git(&["-C", work, "repack", "-ad"]);
        let old_index = fs::read_dir(repo.join("objects/pack"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "idx"))
            .unwrap();
        fs::write(dir.join("a.txt"), "new content\n").unwrap();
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
        let revision = RevisionId::Git(head.parse().unwrap());
        let storage = Storage::open(dir.join("storage")).unwrap();
        let scratch = storage.scratch_dir().unwrap();
        let local = storage
            .local_repository_at(
                &repo,
                &scratch,
                Instant::now() + Duration::from_secs(10),
                true,
            )
            .unwrap();
        let pinned_index = local
            .path()
            .join("objects/pack")
            .join(old_index.file_name().unwrap());
        let linked_index = pinned_index.clone();
        let work = work.to_owned();
        BEFORE_PACK_LINK.set(Some(Box::new(move || {
            assert!(linked_index.is_file());
            run_git(&["-C", &work, "repack", "-adf"]);
            assert!(!old_index.exists());
        })));
        assert_single_file(&local, &revision);
        assert!(!pinned_index.exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
