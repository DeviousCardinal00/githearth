//! Build an edit in scratch storage and package it for native receive-pack.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use githearth_core::ObjectId;

use crate::StorageError;
use crate::browse::{self, MAX_OUTPUT_BYTES, cmd, nul_fields, run_bounded_input, utf8};
use crate::merge::{Identity, commit_tree, with_scratch};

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

fn remaining(deadline: Instant) -> Result<Duration, StorageError> {
    deadline
        .checked_duration_since(Instant::now())
        .ok_or(StorageError::Timeout)
}

fn run(
    command: Command,
    input: &[u8],
    max: usize,
    deadline: Instant,
) -> Result<Vec<u8>, StorageError> {
    let result = run_bounded_input(command, input, max, remaining(deadline)?)?;
    if !result.success {
        return Err(browse::stderr_error(&result.stderr));
    }
    if result.truncated {
        return Err(StorageError::TooLarge {
            size: result.stdout.len() as u64,
            limit: max,
        });
    }
    Ok(result.stdout)
}

/// Capture a branch's exact tip and, for a new branch, require a published base.
fn validate_base(repo: &Path, request: &Request, deadline: Instant) -> Result<(), StorageError> {
    if !request.reference.starts_with("refs/heads/")
        || request.reference.len() > 1024
        || request.reference.contains('\0')
    {
        return Err(invalid("invalid target branch"));
    }
    let mut check = cmd(repo);
    check.args(["check-ref-format", &request.reference]);
    if !browse::run_bounded(check, MAX_OUTPUT_BYTES, remaining(deadline)?)?.success {
        return Err(invalid("invalid target branch"));
    }

    let mut refs = cmd(repo);
    refs.args([
        "for-each-ref",
        "--count=1",
        "--format=%(refname) %(objectname) %(symref)",
        &request.reference,
    ]);
    let output = run(refs, b"", MAX_OUTPUT_BYTES, deadline)?;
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
            let mut symbolic = cmd(repo);
            symbolic.args(["symbolic-ref", "--quiet", &request.reference]);
            let result = browse::run_bounded(symbolic, MAX_OUTPUT_BYTES, remaining(deadline)?)?;
            if result.success {
                return Err(StorageError::RefMoved(request.reference.clone()));
            }
        }
        _ => return Err(StorageError::RefMoved(request.reference.clone())),
    }

    let resolved = browse::resolve_revision(repo, request.base.as_str(), remaining(deadline)?)?;
    if resolved != Some(githearth_core::RevisionId::Git(request.base.clone()))
        || (creating
            && !browse::is_published(repo, request.base.as_str(), true, remaining(deadline)?)?)
    {
        return Err(invalid("base must be a published commit"));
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
            if !browse::valid_path(path)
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

struct Directory<'a> {
    parent: Option<(usize, &'a str)>,
    entries: Entries,
    children: HashMap<&'a str, usize>,
}

struct Tree<'a> {
    directories: Vec<Directory<'a>>,
    read_bytes_left: usize,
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
        };
        let entries = tree.read(command, base.as_str(), deadline)?;
        tree.directories.push(Directory {
            parent: None,
            entries,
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
        let bytes = run(
            list,
            b"",
            self.read_bytes_left.min(8 * MAX_OUTPUT_BYTES),
            deadline,
        )?;
        self.read_bytes_left -= bytes.len();
        let mut entries = HashMap::new();
        for record in nul_fields(&bytes) {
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
    ) -> Result<(&mut Entries, &'a [u8]), StorageError> {
        let mut cursor = 0;
        let mut components = path.split('/').peekable();
        while let Some(component) = components.next() {
            if components.peek().is_none() {
                return Ok((&mut self.directories[cursor].entries, component.as_bytes()));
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
            let oid = utf8(&run(write, &input, MAX_OUTPUT_BYTES, deadline)?)?
                .trim()
                .to_owned();
            let Some((parent, name)) = directory.parent else {
                return Ok(oid);
            };
            self.directories[parent].entries.insert(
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

fn put_leaf(entries: &mut Entries, name: &[u8], entry: Entry) -> Result<(), StorageError> {
    if entries.contains_key(name) {
        return Err(invalid("edit destination already exists at base"));
    }
    entries.insert(name.to_vec(), entry);
    Ok(())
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
        let mut command = cmd(repo);
        with_scratch(&mut command, repo, Some(&objects));
        command
    };
    let hash_blob = |content: &[u8]| {
        let mut hash = command();
        hash.args(["hash-object", "-w", "--stdin"]);
        let oid = utf8(&run(hash, content, MAX_OUTPUT_BYTES, deadline)?)?;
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
                let (entries, name) = tree.parent(&command, path, deadline)?;
                let mode = if *executable { "100755" } else { "100644" };
                put_leaf(entries, name, Entry::blob(mode, hash_blob(content)?))?;
            }
            Edit::Modify { path, content } => {
                let (entries, name) = tree.parent(&command, path, deadline)?;
                let mut entry = take_leaf(entries, name)?;
                if entry.kind != "blob" {
                    return Err(invalid("modify requires a file or symlink at base"));
                }
                entry.oid = hash_blob(content)?;
                entries.insert(name.to_vec(), entry);
            }
            Edit::Delete { path } => {
                let (entries, name) = tree.parent(&command, path, deadline)?;
                take_leaf(entries, name)?;
            }
            Edit::Rename { from, to } => {
                let (entries, name) = tree.parent(&command, from, deadline)?;
                let entry = take_leaf(entries, name)?;
                let (entries, name) = tree.parent(&command, to, deadline)?;
                put_leaf(entries, name, entry)?;
            }
        }
    }

    let tree = tree.write(&command, deadline)?;
    let commit = commit_tree(
        repo,
        Some(&objects),
        &tree,
        &[request.base.as_str()],
        request.message.as_bytes(),
        identity,
        identity,
        remaining(deadline)?,
    )?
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
    rpc.extend(run(
        pack,
        revisions.as_bytes(),
        rpc_limit.saturating_sub(rpc.len()),
        deadline,
    )?);
    Ok(Prepared { commit, rpc })
}
