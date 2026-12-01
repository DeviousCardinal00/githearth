//! Native snapshot inventory. Canonical manifests also cover objects when
//! the source index is fenced for reconstruction.

use super::{contents, index::IndexManifest};
use anyhow::{Context, Result, bail};
use futures_util::TryStreamExt;
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub repositories: u64,
    pub revisions_sha256: String,
    pub objects: BTreeSet<(Uuid, String)>,
}

/// Coordinate offline commands with the backup gate across processes. HTTP
/// writers and scheduled sweeps are drained by the maintenance controller.
#[doc(hidden)]
pub fn command_lock(root: &Path, snapshot: bool) -> Result<File> {
    let directory = contents::open_root(root)?;
    let locks = contents::directory(&directory, "locks", true)?;
    let lock = contents::open_lock_file(&locks, "scion-snapshot.lock")
        .context("cannot open the Scion snapshot lock")?;
    let operation = if snapshot {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::NonBlockingLockShared
    };
    flock(&lock, operation).context("another Scion storage operation holds the snapshot lock")?;
    Ok(lock)
}

pub(crate) async fn inventory(conn: &mut PgConnection) -> Result<Inventory> {
    let repositories: i64 = sqlx::query_scalar("SELECT count(*) FROM repositories")
        .fetch_one(&mut *conn)
        .await?;
    let mut rows = sqlx::query_as::<_, (Uuid, String, Vec<u8>)>(
        "SELECT repository_id, revision, manifest FROM scion_changesets ORDER BY repository_id, revision COLLATE \"C\"",
    )
    .fetch(conn);
    let mut objects = BTreeSet::new();
    let mut revisions = Sha256::new();
    while let Some((repository, revision, bytes)) = rows.try_next().await? {
        add_manifest_objects(&mut objects, repository, &revision, &bytes)?;
        hash_revision(&mut revisions, repository, &revision);
    }
    Ok(Inventory {
        repositories: repositories as u64,
        revisions_sha256: hex::encode(revisions.finalize()),
        objects,
    })
}

pub(crate) fn hash_revision(digest: &mut Sha256, repository: Uuid, revision: &str) {
    digest.update(repository.as_bytes());
    digest.update(revision.as_bytes());
}

pub(crate) fn add_manifest_objects(
    objects: &mut BTreeSet<(Uuid, String)>,
    repository: Uuid,
    revision: &str,
    bytes: &[u8],
) -> Result<()> {
    let manifest = IndexManifest::decode(repository, revision, bytes)
        .map_err(|_| anyhow::anyhow!("invalid Scion manifest {repository}/{revision}"))?;
    objects.extend(
        manifest
            .changes
            .into_values()
            .flatten()
            .map(|(digest, _)| (repository, digest)),
    );
    Ok(())
}

pub(crate) const CONTENT_DIRECTORY: &str = contents::STORE;

pub(crate) fn payload_path(repository: Uuid, digest: &str) -> String {
    format!("{CONTENT_DIRECTORY}/{}/{digest}", repository.simple())
}

pub(crate) fn verify_objects(root: &Path, expected: &Inventory) -> Result<()> {
    verify_objects_at(&contents::open_root(root)?, expected)
}

pub(crate) fn verify_objects_at(directory: &File, expected: &Inventory) -> Result<()> {
    visit_objects_at(directory, &expected.objects, None)
}

pub(crate) fn visit_objects(
    root: &Path,
    objects: &BTreeSet<(Uuid, String)>,
    destination: Option<&Path>,
) -> Result<()> {
    let directory = contents::open_root(root)?;
    visit_objects_at(&directory, objects, destination)
}

fn visit_objects_at(
    directory: &File,
    objects: &BTreeSet<(Uuid, String)>,
    destination: Option<&Path>,
) -> Result<()> {
    let target = destination.map(|path| path.join(contents::STORE));
    if let Some(target) = &target {
        fs::create_dir(target)?;
    }
    let mut current = None;
    for (repository, digest) in objects {
        // Validate before joining the digest to any destination path.
        digest
            .parse::<githearth_core::ChangesetId>()
            .map_err(|_| anyhow::anyhow!("invalid Scion file digest"))?;
        if current.as_ref().is_none_or(|(id, _)| id != repository) {
            let contents::Lock::Acquired(guard) =
                contents::lock(directory, *repository, contents::LockMode::Read)?
            else {
                bail!(
                    "cannot open Scion objects for repository {repository}; quiesce writers and check storage"
                );
            };
            if let Some(target) = &target {
                fs::create_dir(target.join(repository.simple().to_string()))?;
            }
            current = Some((*repository, guard));
        }
        let mut output = target
            .as_ref()
            .map(|target| {
                fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(target.join(repository.simple().to_string()).join(digest))
            })
            .transpose()?;
        current
            .as_ref()
            .unwrap()
            .1
            .verify(digest, output.as_mut())
            .with_context(|| format!("invalid Scion object {repository}/{digest}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::{fs::OFlags, io::Errno};

    #[test]
    fn snapshot_and_offline_commands_serialize_independent_openers() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let snapshot = command_lock(&root, true).unwrap();
        assert!(snapshot.metadata().unwrap().is_file());
        assert!(
            rustix::fs::fcntl_getfl(&snapshot)
                .unwrap()
                .contains(OFlags::RDWR)
        );

        for snapshot_mode in [true, false] {
            let error = command_lock(&root, snapshot_mode).unwrap_err();
            assert_eq!(error.downcast_ref::<Errno>(), Some(&Errno::WOULDBLOCK));
        }
        drop(snapshot);

        let first = command_lock(&root, false).unwrap();
        let second = command_lock(&root, false).unwrap();
        drop(first);
        let error = command_lock(&root, true).unwrap_err();
        assert_eq!(error.downcast_ref::<Errno>(), Some(&Errno::WOULDBLOCK));
        drop(second);
        command_lock(&root, true).unwrap();
    }
}
