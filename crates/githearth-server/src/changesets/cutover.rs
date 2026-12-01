//! Offline use of the native manifest, index and verified payload formats.

use super::*;
use anyhow::{Context, Result, ensure};

pub(crate) struct Payloads {
    root: File,
    guard: RepositoryDir,
}

impl Payloads {
    pub(crate) fn open(root: &Path, repository: Uuid) -> Result<Self> {
        let root = contents::open_root(root)?;
        contents::init(&root)?;
        let Lock::Acquired(guard) = contents::lock(&root, repository, LockMode::Publish)? else {
            anyhow::bail!("Scion payload directory for {repository} is busy");
        };
        Ok(Self { root, guard })
    }

    pub(crate) fn put(&self, bytes: Vec<u8>) -> Result<String> {
        let digest = contents::digest(&bytes);
        self.guard
            .publish(&self.root, BTreeMap::from([(digest.clone(), bytes)]))?;
        Ok(digest)
    }
}

/// Cutover holds the offline authority or binding lease. Open the payload
/// directory without creating files in the storage root being verified.
pub(crate) fn replay_payloads(
    root: &Path,
    repository: Uuid,
) -> Result<impl Fn(&str) -> Result<Vec<u8>> + use<>> {
    let root = contents::open_root(root)?;
    let store = contents::directory(&root, contents::STORE, false)?;
    let dir = contents::directory(&store, &repository.simple().to_string(), false)?;
    Ok(move |digest: &str| Ok(contents::read_object(&dir, digest)?.1))
}

#[derive(Deserialize)]
pub(crate) struct ReplayManifest {
    pub(crate) message: String,
    pub(crate) parents: Vec<String>,
    changes: PathChanges,
    actor_kind: String,
    actor: Uuid,
}

impl ReplayManifest {
    pub(crate) fn legacy_identity(&self) -> (String, String) {
        let name = self.actor.to_string();
        let domain = match self.actor_kind.as_str() {
            "account" => "users",
            "service_account" => "services",
            "run" => "runs",
            _ => "system",
        };
        let email = format!("{name}@{domain}.noreply.githearth.invalid");
        (name, email)
    }
}

pub(crate) fn decode(repository: Uuid, revision: &str, bytes: &[u8]) -> Result<ReplayManifest> {
    index::IndexManifest::decode(repository, revision, bytes)
        .map_err(|error| anyhow::anyhow!("invalid manifest {repository}/{revision}: {error:?}"))?;
    Ok(serde_json::from_slice(bytes)?)
}

pub(crate) async fn files(
    conn: &mut PgConnection,
    repository: Uuid,
    revision: &str,
) -> Result<BTreeMap<String, FileEntry>> {
    ChangesetStore::files(conn, repository, revision)
        .await
        .map_err(|error| {
            anyhow::anyhow!("cannot read files for {repository}/{revision}: {error:?}")
        })
}

pub(crate) fn import_manifest(
    repository: Uuid,
    oid: &str,
    parents: &[String],
    message: &str,
    mut base: BTreeMap<String, FileEntry>,
    snapshot: &BTreeMap<String, FileEntry>,
) -> Result<(String, Vec<u8>)> {
    let mut changes = PathChanges::new();
    for (path, entry) in snapshot {
        if base.remove(path).as_ref() != Some(entry) {
            changes.insert(path.clone(), Some((entry.sha256.clone(), entry.executable)));
        }
    }
    changes.extend(base.into_keys().map(|path| (path, None)));

    // Git provenance distinguishes commits with identical trees, parents and
    // messages. The namespace is fixed and the full Git OID also enters the
    // manifest, so conversion is deterministic across rehearsals.
    let provenance = format!("Git-Commit: {oid}\n\n{message}");
    let bytes = serde_json::to_vec(&Manifest {
        version: 1,
        repository,
        operation: Uuid::nil(),
        actor_kind: "system",
        actor: Uuid::nil(),
        parents,
        target: None,
        message: &provenance,
        changes: &changes,
    })?;
    ensure!(
        bytes.len() <= index::MANIFEST_PAGE_BYTES as usize,
        "Git commit {oid} exceeds the supported Scion manifest size"
    );
    Ok((contents::digest(&bytes), bytes))
}

pub(crate) async fn persist_import(
    conn: &mut PgConnection,
    repository: Uuid,
    revision: &str,
    bytes: Vec<u8>,
    parents: &[String],
    snapshot: BTreeMap<String, FileEntry>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO scion_changesets (repository_id, revision, manifest) VALUES ($1, $2, $3)",
    )
    .bind(repository)
    .bind(revision)
    .bind(bytes)
    .execute(&mut *conn)
    .await?;
    ChangesetStore::write_parents(conn, repository, revision, parents)
        .await
        .map_err(|error| anyhow::anyhow!("cannot index converted ancestry: {error:?}"))?;
    ChangesetStore::write_files(conn, repository, revision, snapshot.clone())
        .await
        .map_err(|error| anyhow::anyhow!("cannot index converted files: {error:?}"))?;
    ensure!(
        files(conn, repository, revision).await? == snapshot,
        "converted file index differs for {repository}/{revision}"
    );
    Ok(())
}

pub(crate) fn scratch() -> Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix(".cutover-dry-run-")
        .tempdir()
        .context("create isolated dry-run payload directory")
}

pub(crate) async fn replay_files(
    conn: &mut PgConnection,
    repository: Uuid,
    revision: &str,
    manifest: &ReplayManifest,
) -> Result<BTreeMap<String, FileEntry>> {
    let mut snapshot = match manifest.parents.first() {
        Some(parent) => files(conn, repository, parent).await?,
        None => BTreeMap::new(),
    };
    apply_changes(&mut snapshot, manifest.changes.clone())
        .map_err(|_| anyhow::anyhow!("invalid Scion snapshot {repository}/{revision}"))?;
    ensure!(
        files(conn, repository, revision).await? == snapshot,
        "Scion index differs from manifest {repository}/{revision}; rebuild it before reversing"
    );
    Ok(snapshot)
}
