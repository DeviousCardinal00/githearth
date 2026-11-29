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

impl IndexManifest {
    fn decode(repository: Uuid, revision: &str, bytes: &[u8]) -> ApiResult<Self> {
        let manifest: Self = serde_json::from_slice(bytes).map_err(storage_error)?;
        if manifest.version != 1
            || manifest.repository != repository
            || contents::digest(bytes) != revision
        {
            return Err(storage_error("invalid Scion manifest"));
        }
        Ok(manifest)
    }
}

impl ChangesetStore {
    pub(super) async fn require_index(conn: &mut PgConnection, repository: Uuid) -> ApiResult<()> {
        let rebuilding: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scion_index_rebuilds WHERE repository_id = $1)",
        )
        .bind(repository)
        .fetch_one(conn)
        .await?;
        if rebuilding {
            return Err(ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "Scion index rebuild pending",
            ));
        }
        Ok(())
    }

    // Project the first-parent history from the authoritative manifests. The
    // newest edit of each path wins, including deletions.
    pub(super) async fn manifest_files(
        conn: &mut PgConnection,
        repository: Uuid,
        base: &str,
    ) -> ApiResult<BTreeMap<String, FileEntry>> {
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "WITH RECURSIVE lineage(revision, manifest) AS (
                 SELECT revision, manifest FROM scion_changesets
                 WHERE repository_id = $1 AND revision = $2
                 UNION
                 SELECT c.revision, c.manifest FROM lineage l JOIN scion_changesets c
                   ON c.repository_id = $1
                  AND c.revision = (convert_from(l.manifest, 'UTF8')::jsonb)->'parents'->>0
             )
             SELECT revision, manifest FROM lineage",
        )
        .bind(repository)
        .bind(base)
        .fetch_all(conn)
        .await?;
        let mut manifests: HashMap<_, _> = rows.into_iter().collect();
        let mut revision = base.to_owned();
        let mut paths = HashSet::new();
        let mut files = BTreeMap::new();
        loop {
            let bytes = manifests
                .remove(&revision)
                .ok_or_else(|| storage_error("Scion manifest ancestry is incomplete or cyclic"))?;
            let manifest = IndexManifest::decode(repository, &revision, &bytes)?;
            for (path, change) in manifest.changes {
                if paths.insert(path.clone())
                    && let Some((sha256, executable)) = change
                {
                    files.insert(path, FileEntry { sha256, executable });
                }
            }
            let Some(parent) = manifest.parents.into_iter().next() else {
                return Ok(files);
            };
            revision = parent;
        }
    }

    /// Drop and rebuild the projection under the publication lock. Commit
    /// the drop with a durable fence so a restart can safely resume it.
    pub async fn rebuild_index(&self, repository: Uuid) -> ApiResult<usize> {
        let guard = Arc::new(self.wait_for_lock(repository, LockMode::Publish).await?);
        let mut tx = self.index_transaction(repository).await?;
        sqlx::query(
            "INSERT INTO scion_index_rebuilds (repository_id) VALUES ($1)
             ON CONFLICT DO NOTHING",
        )
        .bind(repository)
        .execute(&mut *tx)
        .await?;
        for statement in [
            "DELETE FROM scion_changeset_files WHERE repository_id = $1",
            "DELETE FROM scion_changeset_parents WHERE repository_id = $1",
        ] {
            sqlx::query(statement)
                .bind(repository)
                .execute(&mut *tx)
                .await?;
        }
        repositories::commit_with_repository_lock(tx, guard.clone()).await?;

        let mut tx = self.index_transaction(repository).await?;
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
            let manifest = IndexManifest::decode(repository, &revision, &bytes)?;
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
        sqlx::query("DELETE FROM scion_index_rebuilds WHERE repository_id = $1")
            .bind(repository)
            .execute(&mut *tx)
            .await?;
        repositories::commit_with_repository_lock(tx, guard).await?;
        Ok(count)
    }

    async fn index_transaction(
        &self,
        repository: Uuid,
    ) -> ApiResult<sqlx::Transaction<'static, sqlx::Postgres>> {
        let mut tx = self.pool.begin().await?;
        // Rebuilds can exceed the request statement budget.
        sqlx::query("SET LOCAL statement_timeout = 0")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SET LOCAL synchronous_commit = on")
            .execute(&mut *tx)
            .await?;
        repositories::lock_row(&mut tx, repository, true)
            .await?
            .ok_or(NOT_FOUND)?;
        Ok(tx)
    }
}
