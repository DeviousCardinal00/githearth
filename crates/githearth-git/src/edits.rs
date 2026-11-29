//! Build an edit in scratch storage and package it for native receive-pack.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use githearth_core::ObjectId;
use unicase::UniCase;

use crate::StorageError;
use crate::browse::{
    MAX_OUTPUT_BYTES, bounded_immutable_cmd, resolve_commit_until, run_bounded_impl, run_until,
    utf8, valid_path,
};
use crate::merge::{Identity, configure_commit_tree, with_scratch};

pub enum Edit {
    Add {
        path: String,
        content: Vec<u8>,
        executable: bool,
    },
    Modify {
        path: String,
        content: Vec<u8>,
    },
    Delete {
        path: String,
    },
    Rename {
        from: String,
        to: String,
    },
}

pub struct Request {
    pub base: ObjectId,
    pub expected_target: ObjectId,
    pub reference: String,
    pub message: String,
    pub edits: Vec<Edit>,
}

pub struct Prepared {
    pub commit: ObjectId,
    pub rpc: Vec<u8>,
}

fn invalid(message: &str) -> StorageError {
    StorageError::Invalid(message.into())
}

/// Capture a branch's exact tip and, for a new branch, require a published base.
fn validate_base(repo: &Path, request: &Request, deadline: Instant) -> Result<(), StorageError> {
    if !request.reference.starts_with("refs/heads/")
        || request.reference.len() > 1024
        || request.reference.contains('\0')
    {
        return Err(invalid("invalid target branch"));
    }
    let command = || bounded_immutable_cmd(repo);
    let mut check = command();
    check.args(["check-ref-format", &request.reference]);
    if !run_bounded_impl(check, None, MAX_OUTPUT_BYTES, deadline, false)?.success {
        return Err(invalid("invalid target branch"));
    }

    let mut refs = command();
    refs.args([
        "for-each-ref",
        "--count=1",
        "--format=%(refname) %(objectname) %(symref)",
        &request.reference,
    ]);
    let output = run_until(refs, None, MAX_OUTPUT_BYTES, deadline)?;
    let mut fields = utf8(&output)?;
    if fields.ends_with('\n') {
        fields.pop();
    }
    let tip = fields
        .split_once(' ')
        .filter(|(reference, _)| *reference == request.reference)
        .and_then(|(_, info)| info.split_once(' '));
    let creating = request.expected_target.as_str().bytes().all(|b| b == b'0');
    if !creating && request.base != request.expected_target {
        return Err(invalid("base must match the expected target tip"));
    }
    match tip {
        Some((oid, "")) if oid == request.expected_target.as_str() => {}
        None if creating && fields.is_empty() => {
            // for-each-ref can omit a dangling symbolic ref. Git must not
            // resolve the requested branch name to another ref on creation.
            let mut symbolic = command();
            symbolic.args(["symbolic-ref", "--quiet", &request.reference]);
            let result = run_bounded_impl(symbolic, None, MAX_OUTPUT_BYTES, deadline, false)?;
            if result.success {
                return Err(StorageError::RefMoved(request.reference.clone()));
            }
        }
        _ => return Err(StorageError::RefMoved(request.reference.clone())),
    }

    let resolved = resolve_commit_until(command(), request.base.as_str(), deadline)?;
    if resolved.as_ref() != Some(&request.base) {
        return Err(invalid("base must be a published commit"));
    }
    if creating {
        let mut published = command();
        published.args([
            "for-each-ref",
            "--count=1",
            "--format=%(refname)",
            "--contains",
            request.base.as_str(),
            "refs/heads",
            "refs/tags",
        ]);
        if run_until(published, None, MAX_OUTPUT_BYTES, deadline)?.is_empty() {
            return Err(invalid("base must be a published commit"));
        }
    }
    Ok(())
}

fn validate_paths(edits: &[Edit]) -> Result<(), StorageError> {
    let mut paths = HashSet::new();
    for edit in edits {
        let paths_for_edit = match edit {
            Edit::Add { path, .. } | Edit::Modify { path, .. } | Edit::Delete { path } => {
                [Some(path.as_str()), None]
            }
            Edit::Rename { from, to } => [Some(from.as_str()), Some(to.as_str())],
        };
        for path in paths_for_edit.into_iter().flatten() {
            if !valid_path(path)
                || path
                    .split('/')
                    .any(|part| part.eq_ignore_ascii_case(".git"))
                || !paths.insert(path)
            {
                return Err(invalid("invalid or repeated edit path"));
            }
        }
    }
    if paths.iter().any(|path| {
        path.match_indices('/')
            .any(|(i, _)| paths.contains(&path[..i]))
    }) {
        return Err(invalid("overlapping edit paths"));
    }
    Ok(())
}

struct Entry {
    mode: String,
    kind: String,
    oid: String,
}

impl Entry {
    fn blob(mode: &str, oid: String) -> Self {
        Self {
            mode: mode.into(),
            kind: "blob".into(),
            oid,
        }
    }
}

// Rewrite only directories that contain an edit, keeping every original
// entry by its raw Git name (including non-UTF-8 names and empty trees).
type Entries = HashMap<Vec<u8>, Entry>;
const MAX_TREE_ENTRIES: usize = 65_536;

struct Directory<'a> {
    parent: Option<(usize, &'a str)>,
    entries: Entries,
    new_names: Vec<&'a str>,
    children: HashMap<&'a str, usize>,
}

struct Tree<'a> {
    directories: Vec<Directory<'a>>,
    read_bytes_left: usize,
    entries_left: usize,
}

impl<'a> Tree<'a> {
    fn open(
        command: &impl Fn() -> Command,
        base: &ObjectId,
        deadline: Instant,
    ) -> Result<Self, StorageError> {
        let mut tree = Self {
            directories: Vec::new(),
            read_bytes_left: 32 * MAX_OUTPUT_BYTES,
            entries_left: MAX_TREE_ENTRIES,
        };
        let entries = tree.read(command, base.as_str(), deadline)?;
        tree.directories.push(Directory {
            parent: None,
            entries,
            new_names: Vec::new(),
            children: HashMap::new(),
        });
        Ok(tree)
    }

    fn read(
        &mut self,
        command: &impl Fn() -> Command,
        tree: &str,
        deadline: Instant,
    ) -> Result<Entries, StorageError> {
        let mut list = command();
        list.args(["ls-tree", "-z", tree]);
        let bytes = run_until(
            list,
            None,
            self.read_bytes_left.min(8 * MAX_OUTPUT_BYTES),
            deadline,
        )?;
        self.read_bytes_left -= bytes.len();
        let records = bytes.split_inclusive(|&byte| byte == 0);
        let count = records.clone().count();
        if count > self.entries_left {
            return Err(StorageError::TooLarge {
                size: (MAX_TREE_ENTRIES - self.entries_left + count) as u64,
                limit: MAX_TREE_ENTRIES,
            });
        }
        self.entries_left -= count;
        let mut entries = HashMap::with_capacity(count);
        for record in records {
            let record = record
                .strip_suffix(&[0])
                .ok_or_else(|| invalid("unterminated tree entry"))?;
            let tab = record
                .iter()
                .position(|&b| b == b'\t')
                .ok_or_else(|| invalid("invalid tree entry"))?;
            let metadata = std::str::from_utf8(&record[..tab])
                .map_err(|_| invalid("invalid tree metadata"))?;
            let mut fields = metadata.split(' ');
            let (Some(mode), Some(kind), Some(oid)) = (fields.next(), fields.next(), fields.next())
            else {
                return Err(invalid("invalid tree entry"));
            };
            entries.insert(
                record[tab + 1..].to_vec(),
                Entry {
                    mode: mode.into(),
                    kind: kind.into(),
                    oid: oid.into(),
                },
            );
        }
        Ok(entries)
    }

    fn parent(
        &mut self,
        command: &impl Fn() -> Command,
        path: &'a str,
        deadline: Instant,
    ) -> Result<(&mut Directory<'a>, &'a str), StorageError> {
        let mut cursor = 0;
        let mut components = path.split('/').peekable();
        while let Some(component) = components.next() {
            if components.peek().is_none() {
                return Ok((&mut self.directories[cursor], component));
            }
            let directory = &self.directories[cursor];
            if let Some(&child) = directory.children.get(component) {
                cursor = child;
                continue;
            }
            let original = directory.entries.get(component.as_bytes());
            let entries = match original {
                Some(entry) if entry.kind == "tree" => {
                    let oid = entry.oid.clone();
                    self.read(command, &oid, deadline)?
                }
                Some(_) => return Err(invalid("an edit path has a non-directory ancestor")),
                None => HashMap::new(),
            };
            let child = self.directories.len();
            self.directories[cursor].children.insert(component, child);
            self.directories.push(Directory {
                parent: Some((cursor, component)),
                entries,
                new_names: Vec::new(),
                children: HashMap::new(),
            });
            cursor = child;
        }
        Err(invalid("invalid edit path"))
    }

    fn write(
        mut self,
        command: &impl Fn() -> Command,
        deadline: Instant,
    ) -> Result<String, StorageError> {
        // A node is created after its parent. Walking backwards writes each
        // new subtree before the entry that points to it.
        while let Some(directory) = self.directories.pop() {
            if let Some((parent, name)) = directory.parent.as_ref()
                && directory.entries.is_empty()
            {
                self.directories[*parent].entries.remove(name.as_bytes());
                continue;
            }
            directory.check_new_names()?;
            let mut input = Vec::new();
            for (name, entry) in directory.entries {
                input.extend_from_slice(
                    format!("{} {} {}\t", entry.mode, entry.kind, entry.oid).as_bytes(),
                );
                input.extend_from_slice(&name);
                input.push(0);
            }
            let mut write = command();
            write.args(["mktree", "-z"]);
            let oid = utf8(&run_until(write, Some(&input), MAX_OUTPUT_BYTES, deadline)?)?
                .trim()
                .to_owned();
            let Some((parent, name)) = directory.parent else {
                return Ok(oid);
            };
            let directory = &mut self.directories[parent];
            if !directory.entries.contains_key(name.as_bytes()) {
                directory.new_names.push(name);
            }
            directory.entries.insert(
                name.as_bytes().to_vec(),
                Entry {
                    mode: "040000".into(),
                    kind: "tree".into(),
                    oid,
                },
            );
        }
        Err(invalid("missing root tree"))
    }
}

fn take_leaf(entries: &mut Entries, name: &[u8]) -> Result<Entry, StorageError> {
    match entries.remove(name) {
        Some(entry) if entry.kind != "tree" => Ok(entry),
        _ => Err(invalid("edit source is absent or names a directory")),
    }
}

impl<'a> Directory<'a> {
    fn put_leaf(&mut self, name: &'a str, entry: Entry) -> Result<(), StorageError> {
        if self.entries.contains_key(name.as_bytes()) {
            return Err(invalid("edit destination already exists at base"));
        }
        self.entries.insert(name.as_bytes().to_vec(), entry);
        self.new_names.push(name);
        Ok(())
    }

    fn check_new_names(&self) -> Result<(), StorageError> {
        if self.new_names.is_empty() {
            return Ok(());
        }
        let mut folded = HashMap::with_capacity(self.new_names.len());
        let collision = || invalid("edit introduces a case-fold collision");
        for &name in &self.new_names {
            if folded.insert(UniCase::new(name), name).is_some() {
                return Err(collision());
            }
        }
        for name in self
            .entries
            .keys()
            .filter_map(|name| std::str::from_utf8(name).ok())
        {
            if let Some(&added) = folded.get(&UniCase::new(name))
                && added != name
            {
                return Err(collision());
            }
        }
        Ok(())
    }
}

/// Build one commit without changing the repository's objects or refs.
pub fn prepare(
    repo: &Path,
    scratch: &Path,
    request: Request,
    identity: &Identity,
    rpc_limit: usize,
    deadline: Instant,
) -> Result<Prepared, StorageError> {
    validate_paths(&request.edits)?;
    validate_base(repo, &request, deadline)?;

    let objects = scratch.join("objects");
    std::fs::create_dir(&objects)?;
    let command = || {
        let mut command = bounded_immutable_cmd(repo);
        with_scratch(&mut command, repo, Some(&objects));
        command
    };
    let hash_blob = |content: &[u8]| {
        let mut hash = command();
        hash.args(["hash-object", "-w", "--stdin"]);
        let oid = utf8(&run_until(hash, Some(content), MAX_OUTPUT_BYTES, deadline)?)?;
        Ok::<_, StorageError>(oid.trim().to_owned())
    };
    let mut tree = Tree::open(&command, &request.base, deadline)?;
    for edit in &request.edits {
        match edit {
            Edit::Add {
                path,
                content,
                executable,
            } => {
                let (directory, name) = tree.parent(&command, path, deadline)?;
                let mode = if *executable { "100755" } else { "100644" };
                directory.put_leaf(name, Entry::blob(mode, hash_blob(content)?))?;
            }
            Edit::Modify { path, content } => {
                let (directory, name) = tree.parent(&command, path, deadline)?;
                let mut entry = take_leaf(&mut directory.entries, name.as_bytes())?;
                if entry.kind != "blob" {
                    return Err(invalid("modify requires a file or symlink at base"));
                }
                entry.oid = hash_blob(content)?;
                directory.entries.insert(name.as_bytes().to_vec(), entry);
            }
            Edit::Delete { path } => {
                let (directory, name) = tree.parent(&command, path, deadline)?;
                take_leaf(&mut directory.entries, name.as_bytes())?;
            }
            Edit::Rename { from, to } => {
                let (directory, name) = tree.parent(&command, from, deadline)?;
                let entry = take_leaf(&mut directory.entries, name.as_bytes())?;
                let (directory, name) = tree.parent(&command, to, deadline)?;
                directory.put_leaf(name, entry)?;
            }
        }
    }

    let tree = tree.write(&command, deadline)?;
    let mut commit = command();
    configure_commit_tree(
        &mut commit,
        &tree,
        &[request.base.as_str()],
        identity,
        identity,
    );
    let commit = utf8(&run_until(
        commit,
        Some(request.message.as_bytes()),
        MAX_OUTPUT_BYTES,
        deadline,
    )?)?
    .trim()
    .parse::<ObjectId>()
    .map_err(|_| invalid("invalid commit-tree output"))?;

    // This is the same single-ref stateless RPC that a Git client would send.
    let capabilities = if commit.as_str().len() == 64 {
        "report-status object-format=sha256"
    } else {
        "report-status"
    };
    let command_line = format!(
        "{} {commit} {}\0{capabilities}\n",
        request.expected_target, request.reference
    );
    let mut rpc = format!("{:04x}{command_line}0000", command_line.len() + 4).into_bytes();
    let mut pack = command();
    pack.args(["pack-objects", "--stdout", "--revs", "--window=0"]);
    let revisions = format!("{commit}\n^{}\n", request.base);
    rpc.extend(run_until(
        pack,
        Some(revisions.as_bytes()),
        rpc_limit.saturating_sub(rpc.len()),
        deadline,
    )?);
    Ok(Prepared { commit, rpc })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browse::{cmd, run_bounded_input};
    use std::time::Duration;

    #[test]
    fn small_edit_rejects_packed_trees_over_entry_or_allocation_limits() {
        let root = std::env::temp_dir().join(format!("githearth-edits-{}", uuid::Uuid::new_v4()));
        let storage = crate::layout::Storage::open(&root).unwrap();
        let repo = storage
            .create(
                uuid::Uuid::new_v4(),
                uuid::Uuid::new_v4(),
                crate::layout::ObjectFormat::Sha1,
            )
            .unwrap();
        let git = |args: &[&str], input: &[u8]| {
            let mut command = cmd(&repo);
            command.args(args);
            let result = run_bounded_input(command, input, 4096, Duration::from_secs(30)).unwrap();
            assert!(
                result.success,
                "{args:?}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            utf8(&result.stdout).unwrap().trim().to_owned()
        };
        let blob = hex::decode(git(&["hash-object", "-w", "--stdin"], b"base")).unwrap();
        let identity = Identity {
            name: "Test".into(),
            email: "test@example.com".into(),
            time: 1,
            offset: "+0000".into(),
        };

        for (entries, padding) in [(MAX_TREE_ENTRIES + 1, 0), (32_768, 1024)] {
            let mut raw = Vec::new();
            let padding = "x".repeat(padding);
            for index in 0..entries {
                raw.extend_from_slice(format!("100644 file-{index:06}{padding}\0").as_bytes());
                raw.extend_from_slice(&blob);
            }
            let tree = git(&["hash-object", "-t", "tree", "-w", "--stdin"], &raw);
            drop(raw);
            let pack_prefix = repo.join("objects/pack/pack");
            git(
                &["pack-objects", pack_prefix.to_str().unwrap()],
                tree.as_bytes(),
            );
            std::fs::remove_file(repo.join("objects").join(&tree[..2]).join(&tree[2..])).unwrap();
            let base = git(
                &[
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.com",
                    "commit-tree",
                    &tree,
                    "-m",
                    "Packed tree",
                ],
                b"",
            )
            .parse::<ObjectId>()
            .unwrap();
            git(&["update-ref", "refs/heads/main", base.as_str()], b"");

            let scratch = storage.scratch_dir().unwrap();
            let result = prepare(
                &repo,
                scratch.path(),
                Request {
                    base: base.clone(),
                    expected_target: base,
                    reference: "refs/heads/main".into(),
                    message: "Add one file".into(),
                    edits: vec![Edit::Add {
                        path: "new-file".into(),
                        content: vec![0],
                        executable: false,
                    }],
                },
                &identity,
                8 * MAX_OUTPUT_BYTES,
                Instant::now() + Duration::from_secs(15),
            );
            if padding.is_empty() {
                assert!(
                    matches!(
                        result,
                        Err(StorageError::TooLarge {
                            limit: MAX_TREE_ENTRIES,
                            ..
                        })
                    ),
                    "{:?}",
                    result.err()
                );
            } else {
                assert!(
                    matches!(result, Err(StorageError::MemoryLimit)),
                    "{:?}",
                    result.err()
                );
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
