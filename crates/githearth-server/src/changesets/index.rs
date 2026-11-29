//! Rebuild the resolved files and ordered parent edges from immutable manifests.

use std::collections::VecDeque;

use super::*;

#[derive(Deserialize)]
struct IndexManifest {
    version: u8,
    repository: Uuid,
    parents: Vec<String>,
    changes: PathChanges,
}

impl ChangesetStore {
    /// Replace one repository's entire projection in a transaction. The row
    /// lock excludes publication and collection. Readers see one complete
    /// generation through their repeatable-read snapshots.
    pub async fn rebuild_index(&self, repository: Uuid) -> ApiResult<usize> {
        let mut tx = self.pool.begin().await?;
        // Allow the staging operator to rebuild repositories larger than the
        // request statement budget. The row-lock timeout still applies.
        sqlx::query("SET LOCAL statement_timeout = 0")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SET LOCAL synchronous_commit = on")
            .execute(&mut *tx)
            .await?;
        repositories::lock_row(&mut tx, repository, true)
            .await?
            .ok_or(NOT_FOUND)?;
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT revision, manifest FROM scion_changesets WHERE repository_id = $1",
        )
        .bind(repository)
        .fetch_all(&mut *tx)
        .await?;

        let count = rows.len();
        let mut manifests = HashMap::with_capacity(count);
        let mut children = HashMap::<String, Vec<String>>::new();
        let mut ready = VecDeque::new();
        for (revision, bytes) in rows {
            let manifest: IndexManifest = serde_json::from_slice(&bytes).map_err(storage_error)?;
            if manifest.version != 1
                || manifest.repository != repository
                || contents::digest(&bytes) != revision
            {
                return Err(storage_error("invalid Scion manifest"));
            }
            let remaining = manifest.parents.len();
            if remaining == 0 {
                ready.push_back(revision.clone());
            }
            for parent in &manifest.parents {
                children
                    .entry(parent.clone())
                    .or_default()
                    .push(revision.clone());
            }
            manifests.insert(revision, (manifest, remaining));
        }

        for statement in [
            "DELETE FROM scion_changeset_files WHERE repository_id = $1",
            "DELETE FROM scion_changeset_parents WHERE repository_id = $1",
        ] {
            sqlx::query(statement)
                .bind(repository)
                .execute(&mut *tx)
                .await?;
        }
        while let Some(revision) = ready.pop_front() {
            let (manifest, _) = manifests.remove(&revision).expect("queued manifest");
            let mut files = match manifest.parents.first() {
                Some(parent) => Self::files(&mut tx, repository, parent).await?,
                None => BTreeMap::new(),
            };
            apply_changes(&mut files, manifest.changes)
                .map_err(|_| storage_error("invalid Scion snapshot"))?;
            Self::write_index(&mut tx, repository, &revision, &manifest.parents, files).await?;
            for child in children.remove(&revision).unwrap_or_default() {
                let (_, remaining) = manifests.get_mut(&child).expect("pending child");
                *remaining -= 1;
                if *remaining == 0 {
                    ready.push_back(child);
                }
            }
        }
        if !manifests.is_empty() {
            return Err(storage_error(
                "Scion manifest ancestry is incomplete or cyclic",
            ));
        }
        tx.commit().await?;
        Ok(count)
    }
}
