use crate::{
    ApiError, ApiResult,
    changesets::{FileEntry, cutover::Payloads, valid_edit_path},
};
use anyhow::{Context, Result, bail, ensure};
use axum::http::StatusCode;
use githearth_core::ObjectId;
use githearth_git::{layout, merge::Identity};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::{self, File},
    io::{Seek, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub(super) struct Repository<'a> {
    path: &'a Path,
    projection_source: Option<PathBuf>,
    protect_paths: bool,
}

const SIGNED_TAG_REF_PREFIX: &str = "refs/githearth/signed-tags/";
const RETAINED_OBJECT_REF_PREFIX: &str = "refs/githearth/cutover-objects/";

pub(super) fn verify_recovery_store(
    path: &Path,
    revisions: &BTreeMap<String, String>,
    signed: &BTreeMap<String, String>,
    other_objects: BTreeSet<&str>,
) -> Result<()> {
    ensure!(
        !path.join("objects/info/alternates").try_exists()?,
        "cutover store {} uses an alternate object database",
        path.display()
    );
    let repo = Repository::new(path);
    repo.verify()?;
    let mut input = Vec::new();
    for oid in revisions.keys() {
        ensure!(
            crate::pushes::valid_oid(oid),
            "invalid mapped Git object ID"
        );
        writeln!(input, "{oid}")?;
    }
    let output = repo.run(
        &["cat-file", "--batch-check=%(objectname) %(objecttype)"],
        &input,
    )?;
    let mut lines = std::str::from_utf8(&output)?.lines();
    for oid in revisions.keys() {
        let found = lines.next().and_then(|line| line.split_once(' '));
        ensure!(
            found == Some((oid.as_str(), "commit")),
            "mapped Git commit {oid} is missing from {}",
            path.display()
        );
    }
    let refs = repo.run(
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            layout::CUTOVER_REF_PREFIX,
            SIGNED_TAG_REF_PREFIX,
            RETAINED_OBJECT_REF_PREFIX,
        ],
        b"",
    )?;
    let refs: HashMap<_, _> = std::str::from_utf8(&refs)?
        .lines()
        .filter_map(|line| line.split_once(' '))
        .collect();
    let expect_ref = |prefix: &str, name: &str, oid: &str| {
        let reference = format!("{prefix}{name}");
        ensure!(
            refs.get(reference.as_str()) == Some(&oid),
            "cutover retention ref {reference} is missing or does not point to {oid}"
        );
        Ok(())
    };
    for (oid, revision) in revisions {
        expect_ref(layout::CUTOVER_REF_PREFIX, revision, oid)?;
    }
    for (oid, digest) in signed {
        ensure!(
            crate::pushes::valid_oid(oid),
            "invalid signed Git object ID"
        );
        ensure!(
            repo.object_digest(oid)
                .with_context(|| format!("cannot read retained signed Git object {oid}"))?
                == *digest,
            "retained signed Git object {oid} differs"
        );
        if !revisions.contains_key(oid) {
            expect_ref(SIGNED_TAG_REF_PREFIX, oid, oid)?;
        }
    }
    for oid in other_objects {
        expect_ref(RETAINED_OBJECT_REF_PREFIX, oid, oid)?;
    }
    Ok(())
}

fn sync_repository_tree(path: &Path) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            sync_repository_tree(&path)?;
        } else {
            ensure!(
                kind.is_file(),
                "invalid cutover storage entry {}",
                path.display()
            );
            File::open(path)?.sync_all()?;
        }
    }
    File::open(path)?.sync_all()?;
    Ok(())
}

pub(crate) fn validate_edit(
    revision: &str,
    message: &str,
    identity: &Identity,
    files: BTreeMap<String, FileEntry>,
    objects: &BTreeMap<String, Vec<u8>>,
) -> ApiResult<()> {
    let unavailable = |_| {
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "Git edit validation unavailable",
        )
    };
    let scratch = tempfile::tempdir().map_err(|error| unavailable(error.into()))?;
    let repo = Repository {
        path: scratch.path(),
        projection_source: None,
        protect_paths: true,
    };
    repo.init(layout::ObjectFormat::Sha1).map_err(unavailable)?;
    let invalid = |_| {
        ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "edit cannot be replayed to Hybrid",
        )
    };
    // Imported trees passed fsck. Validate every new or renamed entry, with
    // its full path and actual blob, without copying the inherited snapshot.
    // Scion checks the combined tree for file/directory conflicts separately.
    repo.replay_commit(
        revision,
        &[],
        (message, identity),
        files,
        |digest| {
            objects
                .get(digest)
                .map(|bytes| Cow::Borrowed(bytes.as_slice()))
                .context("missing Scion edit object")
        },
        &mut BTreeMap::new(),
    )
    .map_err(invalid)?;
    repo.run(
        &[
            "fsck",
            "--strict",
            "--full",
            "--no-reflogs",
            "--no-dangling",
        ],
        b"",
    )
    .map_err(invalid)?;
    Ok(())
}

pub(super) struct Commit {
    pub parents: Vec<String>,
    pub message: String,
    pub signature_digest: Option<String>,
}

impl<'a> Repository<'a> {
    pub fn new(path: &'a Path) -> Self {
        Self {
            path,
            projection_source: None,
            protect_paths: false,
        }
    }

    pub fn init(&self, format: layout::ObjectFormat) -> Result<()> {
        self.run(
            &[
                "init",
                "--bare",
                "--template=",
                &format!("--object-format={}", format.as_str()),
            ],
            b"",
        )?;
        Ok(())
    }

    /// Combine the retained history and current Git history for projection.
    /// Only the offline side-store reader uses this temporary alternate.
    pub fn projection(&self, served: &Self) -> Self {
        Self {
            projection_source: Some(served.path.to_owned()),
            ..Self::new(self.path)
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new("git");
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("LC_ALL", "C")
            .arg("--git-dir")
            .arg(self.path)
            .args(["-c", "core.fsync=all", "-c", "core.hooksPath=/dev/null"]);
        if self.protect_paths {
            command.args(["-c", "core.protectHFS=true", "-c", "core.protectNTFS=true"]);
        }
        if let Some(served) = &self.projection_source {
            command
                .current_dir(served)
                .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", "objects");
        }
        command
    }

    fn run(&self, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
        let mut command = self.command();
        command.args(args);
        if input.is_empty() {
            command.stdin(Stdio::null());
        } else {
            // A file keeps large ref/tree lists from filling both pipes.
            let mut file = tempfile::tempfile()?;
            file.write_all(input)?;
            file.rewind()?;
            command.stdin(file);
        }
        let output = command.output()?;
        ensure!(
            output.status.success(),
            "{}: git {} failed: {}",
            self.path.display(),
            args[0],
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(output.stdout)
    }

    pub fn verify(&self) -> Result<()> {
        self.run(&["fsck", "--full", "--no-reflogs", "--no-dangling"], b"")?;
        Ok(())
    }

    pub fn sync(&self) -> Result<()> {
        let sync = || -> Result<()> {
            sync_repository_tree(self.path)?;
            File::open(
                self.path
                    .parent()
                    .context("side repository has no parent")?,
            )?
            .sync_all()?;
            Ok(())
        };
        sync().with_context(|| format!("cannot sync cutover store {}", self.path.display()))
    }

    pub fn sync_existing_packs(&self) -> Result<()> {
        let objects = self.path.join("objects");
        let packs = objects.join("pack");
        if packs.try_exists()? {
            sync_repository_tree(&packs)?;
        }
        File::open(objects)?.sync_all()?;
        Ok(())
    }

    /// Transfer complete object closures without fetch negotiation or ref writes.
    pub fn copy_from<'b>(
        &self,
        source: &Self,
        roots: impl IntoIterator<Item = &'b str>,
        previous: Option<&str>,
    ) -> Result<()> {
        let mut input = Vec::new();
        for oid in roots {
            ensure!(crate::pushes::valid_oid(oid), "invalid Git object ID");
            writeln!(input, "{oid}")?;
        }
        if input.is_empty() {
            return Ok(());
        }
        let checked = self.run(&["cat-file", "--batch-check=%(objectname)"], &input)?;
        input.clear();
        for line in std::str::from_utf8(&checked)?.lines() {
            if let Some(oid) = line.strip_suffix(" missing") {
                writeln!(input, "{oid}")?;
            }
        }
        if input.is_empty() {
            return Ok(());
        }
        if let Some(oid) = previous {
            writeln!(input, "^{oid}")?;
        }

        let mut roots = tempfile::tempfile()?;
        roots.write_all(&input)?;
        roots.rewind()?;
        let mut pack = tempfile::tempfile()?;
        let output = source
            .command()
            .args(["pack-objects", "--stdout", "--revs"])
            .stdin(roots)
            .stdout(pack.try_clone()?)
            .output()?;
        ensure!(
            output.status.success(),
            "cannot pack Git objects from {}: {}",
            source.path.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        pack.rewind()?;
        let indexed = self
            .command()
            .args(["index-pack", "--stdin"])
            .stdin(pack)
            .output()?;
        ensure!(
            indexed.status.success(),
            "cannot store Git objects in {}: {}",
            self.path.display(),
            String::from_utf8_lossy(&indexed.stderr)
        );
        let hash = std::str::from_utf8(&indexed.stdout)?
            .trim_end()
            .strip_prefix("pack\t")
            .filter(|hash| crate::pushes::valid_oid(hash))
            .context("index-pack did not report a pack ID")?;
        let objects = self.path.join("objects");
        let packs = objects.join("pack");
        for extension in ["pack", "idx", "rev"] {
            let file = File::open(packs.join(format!("pack-{hash}.{extension}")));
            match file {
                Ok(file) => file.sync_all()?,
                Err(error)
                    if extension == "rev" && error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        File::open(packs)?.sync_all()?;
        File::open(objects)?.sync_all()?;
        Ok(())
    }

    pub fn refs(&self) -> Result<HashMap<String, ObjectId>> {
        Ok(layout::read_refs(self.path)?)
    }

    pub fn ref_oids(&self) -> Result<BTreeMap<String, String>> {
        Ok(self
            .refs()?
            .into_iter()
            .map(|(name, oid)| (name, oid.to_string()))
            .collect())
    }

    pub fn is_ancestor(&self, old: &str, new: &str) -> Result<bool> {
        let output = self
            .command()
            .args(["merge-base", "--is-ancestor", old, new])
            .output()?;
        match output.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => bail!(
                "cannot check Git ancestry: {}",
                String::from_utf8_lossy(&output.stderr)
            ),
        }
    }

    pub fn has_commit(&self, oid: &str) -> Result<bool> {
        ensure!(
            crate::pushes::valid_oid(oid),
            "invalid linked Git object ID"
        );
        let kind = self.run(&["cat-file", "--batch-check=%(objecttype)"], oid.as_bytes())?;
        Ok(kind == b"commit\n")
    }

    pub fn peel(&self, oid: &str, signed: &mut BTreeMap<String, String>) -> Result<Option<String>> {
        let mut oid = oid.to_owned();
        loop {
            let kind = self.run(&["cat-file", "-t", &oid], b"")?;
            match kind.as_slice() {
                b"commit\n" => return Ok(Some(oid)),
                b"blob\n" | b"tree\n" => return Ok(None),
                b"tag\n" => {
                    let bytes = self.run(&["cat-file", "tag", &oid], b"")?;
                    if bytes.split(|byte| *byte == b'\n').any(|line| {
                        matches!(
                            line,
                            b"-----BEGIN PGP SIGNATURE-----"
                                | b"-----BEGIN SSH SIGNATURE-----"
                                | b"-----BEGIN SIGNED MESSAGE-----"
                                | b"-----BEGIN PGP MESSAGE-----"
                        )
                    }) {
                        signed.insert(oid.clone(), hex::encode(Sha256::digest(&bytes)));
                    }
                    oid = std::str::from_utf8(
                        bytes
                            .split(|byte| *byte == b'\n')
                            .next()
                            .unwrap_or_default(),
                    )?
                    .strip_prefix("object ")
                    .filter(|value| crate::pushes::valid_oid(value))
                    .context("invalid annotated tag target")?
                    .to_owned();
                }
                _ => bail!("unsupported Git object type"),
            }
        }
    }

    pub fn object_digest(&self, oid: &str) -> Result<String> {
        let bytes = self.run(&["cat-file", "-p", oid], b"")?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }

    pub fn ancestry(&self, tips: &BTreeSet<String>) -> Result<Vec<String>> {
        if tips.is_empty() {
            return Ok(Vec::new());
        }
        let mut input = Vec::new();
        for tip in tips {
            writeln!(input, "{tip}")?;
        }
        Ok(String::from_utf8(self.run(
            &["rev-list", "--topo-order", "--reverse", "--stdin"],
            &input,
        )?)?
        .lines()
        .map(str::to_owned)
        .collect())
    }

    pub fn commit(&self, oid: &str) -> Result<Commit> {
        let raw = self.run(&["cat-file", "commit", oid], b"")?;
        let boundary = raw
            .windows(2)
            .position(|pair| pair == b"\n\n")
            .context("Git commit has no header terminator")?;
        let mut parents = Vec::new();
        let mut signed = false;
        for line in raw[..boundary].split(|byte| *byte == b'\n') {
            if let Some(parent) = line.strip_prefix(b"parent ") {
                parents.push(std::str::from_utf8(parent)?.to_owned());
            }
            signed |= line.starts_with(b"gpgsig ") || line.starts_with(b"gpgsig-sha256 ");
        }
        Ok(Commit {
            parents,
            message: String::from_utf8_lossy(&raw[boundary + 2..]).into_owned(),
            signature_digest: signed.then(|| hex::encode(Sha256::digest(&raw))),
        })
    }

    pub fn snapshot(
        &self,
        oid: &str,
        payloads: &Payloads,
        blobs: &mut BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, FileEntry>> {
        let listing = self.run(&["ls-tree", "-r", "-t", "-z", oid], b"")?;
        let mut directories = Vec::new();
        let mut files = BTreeMap::new();
        if listing.is_empty() {
            return Ok(files);
        }
        let listing = listing
            .strip_suffix(&[0])
            .context("unterminated Git tree listing")?;
        for record in listing.split(|byte| *byte == 0) {
            let (header, path) = std::str::from_utf8(record)?
                .split_once('\t')
                .context("invalid Git tree entry")?;
            let (mode_and_type, blob) =
                header.rsplit_once(' ').context("invalid Git tree object")?;
            let executable = match mode_and_type {
                "040000 tree" => {
                    directories.push(format!("{path}/"));
                    continue;
                }
                "100644 blob" => false,
                "100755 blob" => true,
                _ => bail!("Git commit {oid} has an unsupported {mode_and_type} entry at {path}"),
            };
            ensure!(
                valid_edit_path(path),
                "Git commit {oid} has an unsupported path {path:?}"
            );
            let digest = match blobs.entry(blob.to_owned()) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(payloads.put(self.run(&["cat-file", "blob", blob], b"")?)?)
                }
            };
            files.insert(
                path.to_owned(),
                FileEntry {
                    sha256: digest.clone(),
                    executable,
                },
            );
        }
        for directory in directories {
            ensure!(
                files
                    .range(directory.clone()..)
                    .next()
                    .is_some_and(|(path, _)| path.starts_with(&directory)),
                "Git commit {oid} has an empty directory at {directory}"
            );
        }
        Ok(files)
    }

    pub fn replay_commit<'b>(
        &self,
        revision: &str,
        parents: &[String],
        (message, identity): (&str, &Identity),
        files: BTreeMap<String, FileEntry>,
        mut read_blob: impl FnMut(&str) -> Result<Cow<'b, [u8]>>,
        blobs: &mut BTreeMap<String, String>,
    ) -> Result<String> {
        let staging = tempfile::tempdir()?;
        let index = staging.path().join("index");
        let mut entries = Vec::new();
        for (path, entry) in files {
            let oid = match blobs.entry(entry.sha256.clone()) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(blob) => {
                    let bytes = read_blob(&entry.sha256)?;
                    blob.insert(
                        String::from_utf8(self.run(&["hash-object", "-w", "--stdin"], &bytes)?)?
                            .trim_end()
                            .to_owned(),
                    )
                }
            };
            let mode = if entry.executable { "100755" } else { "100644" };
            write!(entries, "{mode} {oid}\t{path}\0")?;
        }
        let mut input = tempfile::tempfile()?;
        input.write_all(&entries)?;
        input.rewind()?;
        let updated = self
            .command()
            .env("GIT_INDEX_FILE", &index)
            .args(["update-index", "-z", "--index-info"])
            .stdin(input)
            .output()?;
        // Git can report an ignored path while exiting successfully.
        ensure!(
            updated.status.success() && updated.stderr.is_empty(),
            "cannot build Git replay index: {}",
            String::from_utf8_lossy(&updated.stderr)
        );
        let tree = self
            .command()
            .env("GIT_INDEX_FILE", &index)
            .arg("write-tree")
            .output()?;
        ensure!(
            tree.status.success(),
            "cannot write Git replay tree: {}",
            String::from_utf8_lossy(&tree.stderr)
        );
        let mut raw = Vec::new();
        writeln!(
            raw,
            "tree {}",
            std::str::from_utf8(&tree.stdout)?.trim_end()
        )?;
        for parent in parents {
            writeln!(raw, "parent {parent}")?;
        }
        ensure!(
            [&identity.name, &identity.email]
                .into_iter()
                .all(|value| { !value.contains(['<', '>', '\n', '\r', '\0']) }),
            "invalid Git publication identity for Scion revision {revision}"
        );
        let signature = format!(
            "{} <{}> {} {}",
            identity.name, identity.email, identity.time, identity.offset
        );
        write!(
            raw,
            "author {signature}\ncommitter {signature}\n\n{message}\n\nScion-Revision: {revision}\n"
        )?;
        Ok(
            String::from_utf8(self.run(&["hash-object", "-w", "-t", "commit", "--stdin"], &raw)?)?
                .trim_end()
                .to_owned(),
        )
    }

    pub fn retain<'b>(
        &self,
        revisions: impl IntoIterator<Item = (&'b str, &'b str)>,
        signed_tags: impl IntoIterator<Item = &'b str>,
        other_objects: impl IntoIterator<Item = &'b str>,
    ) -> Result<()> {
        let mut updates = Vec::new();
        for (revision, oid) in revisions {
            writeln!(
                updates,
                "update {}{revision} {oid}",
                layout::CUTOVER_REF_PREFIX
            )?;
        }
        for oid in signed_tags {
            writeln!(updates, "update {SIGNED_TAG_REF_PREFIX}{oid} {oid}")?;
        }
        for oid in other_objects {
            writeln!(updates, "update {RETAINED_OBJECT_REF_PREFIX}{oid} {oid}")?;
        }
        if !updates.is_empty() {
            self.run(&["update-ref", "--stdin"], &updates)?;
        }
        Ok(())
    }

    pub fn retained_commit(&self, revision: &str) -> Result<Option<String>> {
        let reference = format!("{}{revision}", layout::CUTOVER_REF_PREFIX);
        let output = self.run(
            &[
                "for-each-ref",
                "--format=%(objectname) %(refname)",
                &reference,
            ],
            b"",
        )?;
        for line in std::str::from_utf8(&output)?.lines() {
            if let Some((oid, name)) = line.split_once(' ')
                && name == reference
                && self.has_commit(oid)?
            {
                return Ok(Some(oid.to_owned()));
            }
        }
        Ok(None)
    }

    pub fn update(&self, reference: &str, old: &str, new: &str) -> Result<()> {
        self.run(&["update-ref", reference, new, old], b"")?;
        Ok(())
    }
}
