//! Rebuild the resolved files and ordered parent edges from immutable manifests.

use super::*;

// Enough for a maximum-sized publication even with JSON string escaping.
pub(super) const MANIFEST_PAGE_BYTES: i64 = 2 * 1024 * 1024;
const MANIFEST_PAGE_ROWS: i64 = 64;

#[derive(Deserialize)]
pub(super) struct IndexManifest {
    version: u8,
    repository: Uuid,
    pub(super) parents: Vec<String>,
    pub(super) changes: PathChanges,
}

impl IndexManifest {
    pub(super) fn decode(repository: Uuid, revision: &str, bytes: &[u8]) -> ApiResult<Self> {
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
        // Store the pending graph in PostgreSQL and keep manifest pages bounded
        // by both row count and encoded size. Parent edges are staged in the
        // fenced projection and are invisible until the final commit.
        sqlx::query(
            "CREATE TEMP TABLE scion_rebuild_work (
                 revision text PRIMARY KEY, remaining integer NOT NULL
             ) ON COMMIT DROP",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query("CREATE INDEX ON scion_rebuild_work (revision) WHERE remaining = 0")
            .execute(&mut *tx)
            .await?;
        let mut count = 0;
        let mut after = String::new();
        loop {
            let page: Vec<(String, Option<Vec<u8>>)> = sqlx::query_as(
                "WITH candidates AS MATERIALIZED (
                     SELECT revision, octet_length(manifest) AS bytes FROM scion_changesets
                     WHERE repository_id = $1 AND revision > $2 ORDER BY revision LIMIT $3
                 ), sized AS (
                     SELECT revision, sum(bytes) OVER (ORDER BY revision) AS total,
                            row_number() OVER (ORDER BY revision) AS position
                     FROM candidates
                 )
                 SELECT s.revision, CASE WHEN s.total <= $4 THEN c.manifest END
                 FROM sized s JOIN scion_changesets c
                   ON c.repository_id = $1 AND c.revision = s.revision
                 WHERE s.total <= $4 OR s.position = 1 ORDER BY s.revision",
            )
            .bind(repository)
            .bind(&after)
            .bind(MANIFEST_PAGE_ROWS)
            .bind(MANIFEST_PAGE_BYTES)
            .fetch_all(&mut *tx)
            .await?;
            if page.is_empty() {
                break;
            }
            for (revision, bytes) in page {
                let bytes =
                    bytes.ok_or_else(|| storage_error("Scion manifest exceeds rebuild budget"))?;
                let manifest = IndexManifest::decode(repository, &revision, &bytes)?;
                Self::write_parents(&mut tx, repository, &revision, &manifest.parents).await?;
                sqlx::query("INSERT INTO scion_rebuild_work VALUES ($1, $2)")
                    .bind(&revision)
                    .bind(manifest.parents.len() as i32)
                    .execute(&mut *tx)
                    .await?;
                after = revision;
                count += 1;
            }
        }

        for _ in 0..count {
            let revision: String = sqlx::query_scalar(
                "SELECT revision FROM scion_rebuild_work WHERE remaining = 0 ORDER BY revision LIMIT 1",
            )
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| storage_error("Scion manifest ancestry is cyclic"))?;
            let bytes: Vec<u8> = sqlx::query_scalar(
                "SELECT manifest FROM scion_changesets
                 WHERE repository_id = $1 AND revision = $2 AND octet_length(manifest) <= $3",
            )
            .bind(repository)
            .bind(&revision)
            .bind(MANIFEST_PAGE_BYTES)
            .fetch_one(&mut *tx)
            .await?;
            let manifest = IndexManifest::decode(repository, &revision, &bytes)?;
            let mut files = match manifest.parents.first() {
                Some(parent) => Self::files(&mut tx, repository, parent).await?,
                None => BTreeMap::new(),
            };
            apply_changes(&mut files, manifest.changes)
                .map_err(|_| storage_error("invalid Scion snapshot"))?;
            Self::write_files(&mut tx, repository, &revision, files).await?;
            sqlx::query("DELETE FROM scion_rebuild_work WHERE revision = $1")
                .bind(&revision)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "UPDATE scion_rebuild_work w SET remaining = remaining - 1
                 FROM scion_changeset_parents p
                 WHERE p.repository_id = $1 AND p.parent = $2 AND w.revision = p.revision",
            )
            .bind(repository)
            .bind(&revision)
            .execute(&mut *tx)
            .await?;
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
