//! Source queries over a consistent, authorized view of the derived index.

use githearth_git::browse::{self, Blob, CommitSummary, EntryKind, FileDiff, TreeEntry};
use sqlx::{Postgres, Transaction};

use crate::{AppState, fairness::GitPermit};

use super::*;

const TOO_LARGE: ApiError = ApiError(StatusCode::PAYLOAD_TOO_LARGE, "response too large");
const BATCH_OVER_BUDGET: ApiError = ApiError(StatusCode::PAYLOAD_TOO_LARGE, "batch over budget");
const REVISION_NOT_FOUND: ApiError = ApiError(StatusCode::NOT_FOUND, "revision not found");

pub(crate) struct Source<'a> {
    store: &'a ChangesetStore,
    state: &'a AppState,
    organization: Uuid,
    tx: Transaction<'static, Postgres>,
    repository: Uuid,
    deadline: Instant,
}

impl ChangesetStore {
    pub(crate) async fn source<'a>(
        &'a self,
        state: &'a AppState,
        actor: &Actor,
        repository: Uuid,
        deadline: Instant,
    ) -> ApiResult<Source<'a>> {
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(storage_error("Scion read deadline"));
        }
        let millis = remaining.as_millis().clamp(1, 5000);
        sqlx::query("SELECT set_config('statement_timeout', $1, true)")
            .bind(format!("{millis}ms"))
            .execute(&mut *tx)
            .await?;
        let organization = self.read_authorized(&mut tx, actor, repository).await?;
        Self::require_index(&mut tx, repository).await?;
        Ok(Source {
            store: self,
            state,
            organization,
            tx,
            repository,
            deadline,
        })
    }

    async fn verify_objects<T: Send + 'static>(
        &self,
        repository: Uuid,
        deadline: Instant,
        permit: GitPermit,
        work: impl FnOnce(RepositoryDir) -> ApiResult<T> + Send + 'static,
    ) -> ApiResult<T> {
        let guard = tokio::time::timeout_at(
            deadline.into(),
            self.wait_for_lock(repository, LockMode::Read),
        )
        .await
        .map_err(storage_error)??;
        tokio::task::spawn_blocking(move || {
            // Keep the shared Git slot until verification finishes, even if
            // the HTTP request is cancelled.
            let _permit = permit;
            work(guard)
        })
        .await
        .map_err(storage_error)?
    }
}

impl Source<'_> {
    pub(crate) async fn resolve(&mut self, value: &str) -> ApiResult<RevisionId> {
        if value.starts_with("scion:") {
            let revision = value.parse().map_err(|_| crate::invalid())?;
            self.require_revision(&revision).await?;
            return Ok(revision);
        }
        let reference = if value.starts_with("refs/heads/") {
            value.to_owned()
        } else {
            format!("refs/heads/{value}")
        };
        if !valid_ref(&reference) {
            return Err(crate::invalid());
        }
        let tip: String = sqlx::query_scalar(
            "SELECT revision FROM scion_refs WHERE repository_id = $1 AND name = $2",
        )
        .bind(self.repository)
        .bind(reference)
        .fetch_optional(&mut *self.tx)
        .await?
        .ok_or(REVISION_NOT_FOUND)?;
        typed(tip)
    }

    pub(crate) async fn require_revision(&mut self, revision: &RevisionId) -> ApiResult<()> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scion_changesets WHERE repository_id = $1 AND revision = $2)",
        ).bind(self.repository).bind(raw(revision)?).fetch_one(&mut *self.tx).await?;
        if exists {
            Ok(())
        } else {
            Err(REVISION_NOT_FOUND)
        }
    }

    pub(crate) async fn refs(&mut self) -> ApiResult<Vec<(String, RevisionId)>> {
        // The row cap includes one extra entry to detect overflow even when
        // every name is short. On overflow SQL returns a single NULL row.
        let rows: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
            "WITH listing AS (
                SELECT name, revision FROM scion_refs WHERE repository_id = $1
                ORDER BY name COLLATE \"C\" LIMIT ($2::bigint / 128 + 1)
             ), budgeted AS (
                SELECT *, sum(octet_length(name) + 128) OVER () <= $2 AS fits,
                       row_number() OVER (ORDER BY name COLLATE \"C\") AS position
                FROM listing
             )
             SELECT CASE WHEN fits THEN name END, CASE WHEN fits THEN revision END
             FROM budgeted WHERE fits OR position = 1 ORDER BY position",
        )
        .bind(self.repository)
        .bind(browse::MAX_OUTPUT_BYTES as i64)
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|(name, revision)| {
                Ok((name.ok_or(TOO_LARGE)?, typed(revision.ok_or(TOO_LARGE)?)?))
            })
            .collect()
    }

    pub(crate) async fn entries(
        &mut self,
        revision: &RevisionId,
        paths: &[String],
    ) -> ApiResult<BTreeMap<String, FileEntry>> {
        let rows: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT path, digest, executable FROM scion_changeset_files
             WHERE repository_id = $1 AND revision = $2 AND path = ANY($3)",
        )
        .bind(self.repository)
        .bind(raw(revision)?)
        .bind(paths)
        .fetch_all(&mut *self.tx)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(path, sha256, executable)| (path, FileEntry { sha256, executable }))
            .collect())
    }

    pub(crate) async fn batch(
        mut self,
        revision: &RevisionId,
        paths: &[String],
        limit: usize,
    ) -> ApiResult<Vec<Option<Blob>>> {
        self.require_revision(revision).await?;
        if !paths.iter().all(|path| valid_path(path)) {
            return Err(crate::invalid());
        }
        let entries = self.entries(revision, paths).await?;
        let ids: Vec<_> = paths
            .iter()
            .map(|path| entries.get(path).map(|entry| entry.sha256.clone()))
            .collect();
        self.tx.commit().await?;
        if entries.is_empty() {
            return Ok(vec![None; paths.len()]);
        }
        let permit = crate::browse::acquire_permit(self.state, self.organization).await?;
        let deadline = self.deadline;
        self.store
            .verify_objects(self.repository, deadline, permit, move |guard| {
                batch_blobs(ids, limit, |id, prefix| {
                    guard
                        .read_prefix(id, prefix, deadline)
                        .map_err(storage_error)
                })
            })
            .await
    }

    pub(crate) async fn tree(
        &mut self,
        revision: &RevisionId,
        path: Option<&str>,
    ) -> ApiResult<Vec<TreeEntry>> {
        if path.is_some_and(|path| !valid_path(path)) {
            return Err(crate::invalid());
        }
        let prefix = path.map(|path| format!("{path}/")).unwrap_or_default();
        let end = path.map(|path| format!("{path}0"));
        let rows: Vec<(Option<String>, Option<String>, Option<bool>)> = sqlx::query_as(
            "WITH listing AS (
                SELECT child, max(digest) FILTER (WHERE is_file) AS digest,
                       bool_or(executable) FILTER (WHERE is_file) AS executable
                FROM (
                    SELECT split_part(substr(path, length($3) + 1), '/', 1) AS child,
                           strpos(substr(path, length($3) + 1), '/') = 0 AS is_file,
                           digest, executable
                    FROM scion_changeset_files
                    WHERE repository_id = $1 AND revision = $2
                      AND path COLLATE \"C\" >= $3 AND ($5::text IS NULL OR path COLLATE \"C\" < $5)
                ) entries GROUP BY child ORDER BY child COLLATE \"C\" LIMIT ($4::bigint / 128 + 1)
             ), budgeted AS (
                SELECT *, sum(octet_length(child) + 128) OVER () <= $4 AS fits,
                       row_number() OVER (ORDER BY child COLLATE \"C\") AS position
                FROM listing
             )
             SELECT CASE WHEN fits THEN child END, CASE WHEN fits THEN digest END,
                    CASE WHEN fits THEN executable END
             FROM budgeted WHERE fits OR position = 1 ORDER BY position",
        )
        .bind(self.repository)
        .bind(raw(revision)?)
        .bind(&prefix)
        .bind(browse::MAX_OUTPUT_BYTES as i64)
        .bind(end)
        .fetch_all(&mut *self.tx)
        .await?;
        if path.is_some() && rows.is_empty() {
            return Err(NOT_FOUND);
        }
        let revision = revision.to_string();
        rows.into_iter()
            .map(|(name, digest, executable)| {
                let name = name.ok_or(TOO_LARGE)?;
                let (kind, mode, id) = match digest {
                    Some(id) => (
                        EntryKind::Blob,
                        if executable == Some(true) {
                            "100755"
                        } else {
                            "100644"
                        },
                        id,
                    ),
                    None => (EntryKind::Tree, "040000", revision.clone()),
                };
                Ok(TreeEntry {
                    name,
                    kind,
                    mode: mode.to_owned(),
                    id,
                    size: None,
                })
            })
            .collect()
    }

    pub(crate) async fn history(
        &mut self,
        revision: &RevisionId,
        path: Option<&str>,
        after: u64,
        limit: usize,
        exclude: Option<&RevisionId>,
    ) -> ApiResult<Vec<CommitSummary>> {
        if path.is_some_and(|path| !valid_path(path)) {
            return Err(crate::invalid());
        }
        // Budget the selected page using field lengths before sending any
        // summaries. Like Git log, an oversized page (including lookahead)
        // fails as a whole. The first row carries a NULL message on overflow.
        let rows: Vec<SummaryRow<Option<String>>> = sqlx::query_as(
            "WITH RECURSIVE ancestry(revision) AS (
                SELECT $2::text
                UNION
                SELECT p.parent FROM ancestry a JOIN scion_changeset_parents p
                  ON p.repository_id = $1 AND p.revision = a.revision
             ), excluded(revision) AS (
                SELECT $6::text WHERE $6 IS NOT NULL
                UNION
                SELECT p.parent FROM excluded a JOIN scion_changeset_parents p
                  ON p.repository_id = $1 AND p.revision = a.revision
             ), page AS MATERIALIZED (
             SELECT c.revision, c.created_at
             FROM ancestry a JOIN scion_changesets c
               ON c.repository_id = $1 AND c.revision = a.revision
             LEFT JOIN scion_changeset_parents first
               ON first.repository_id = $1 AND first.revision = a.revision AND first.position = 0
             WHERE NOT EXISTS (SELECT 1 FROM excluded e WHERE e.revision = a.revision)
               AND ($3::text IS NULL OR EXISTS (
                SELECT 1 FROM (
                    SELECT path, digest, executable FROM scion_changeset_files
                    WHERE repository_id = $1 AND revision = a.revision
                      AND path COLLATE \"C\" >= $3 AND path COLLATE \"C\" < $3 || '0'
                      AND (path = $3 OR path COLLATE \"C\" >= $3 || '/')
                ) current_files FULL JOIN (
                    SELECT path, digest, executable FROM scion_changeset_files
                    WHERE repository_id = $1 AND revision = first.parent
                      AND path COLLATE \"C\" >= $3 AND path COLLATE \"C\" < $3 || '0'
                      AND (path = $3 OR path COLLATE \"C\" >= $3 || '/')
                ) previous_files USING (path)
                WHERE (current_files.digest, current_files.executable)
                      IS DISTINCT FROM (previous_files.digest, previous_files.executable)
             ))
             ORDER BY c.created_at DESC, c.revision COLLATE \"C\" DESC OFFSET $4 LIMIT $5
             ), metadata AS MATERIALIZED (
                 SELECT c.revision,
                        row_number() OVER (ORDER BY page.created_at DESC, c.revision COLLATE \"C\" DESC) AS position,
                        decoded.manifest->>'actor' AS actor, decoded.manifest->>'actor_kind' AS kind,
                        extract(epoch FROM page.created_at)::bigint AS time,
                        octet_length('scion:sha256:' || c.revision) AS id_bytes,
                        octet_length(split_part(decoded.manifest->>'message', chr(10), 1)) AS message_bytes,
                        ARRAY(SELECT parent FROM scion_changeset_parents p
                              WHERE p.repository_id = $1 AND p.revision = c.revision ORDER BY p.position) AS parents
                 FROM page JOIN scion_changesets c ON c.repository_id = $1 AND c.revision = page.revision
                 CROSS JOIN LATERAL (SELECT convert_from(c.manifest, 'UTF8')::jsonb AS manifest) decoded
             ), budgeted AS (
                 SELECT *, sum(id_bytes + (id_bytes + 1) * cardinality(parents) - (cardinality(parents) > 0)::int
                               + 2 * (octet_length(actor) + octet_length(kind) + 1 + length(time::text))
                               + message_bytes + 9) OVER () <= $7 AS fits
                 FROM metadata
             )
             SELECT b.revision, b.actor, b.kind,
                    CASE WHEN b.fits THEN split_part(convert_from(c.manifest, 'UTF8')::jsonb->>'message', chr(10), 1) END,
                    b.time, b.parents
             FROM budgeted b JOIN scion_changesets c ON c.repository_id = $1 AND c.revision = b.revision
             WHERE b.fits OR b.position = 1 ORDER BY b.position",
        )
        .bind(self.repository)
        .bind(raw(revision)?)
        .bind(path)
        .bind(after as i64)
        .bind(limit as i64)
        .bind(exclude.map(raw).transpose()?)
        .bind(browse::MAX_OUTPUT_BYTES as i64)
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|(id, actor, kind, message, time, parents)| {
                summary((id, actor, kind, message.ok_or(TOO_LARGE)?, time, parents))
                    .map(|(commit, _)| commit)
            })
            .collect()
    }

    pub(crate) async fn detail(
        &mut self,
        revision: &RevisionId,
    ) -> ApiResult<(CommitSummary, String)> {
        let row: SummaryRow = sqlx::query_as(
            "SELECT revision, (convert_from(manifest, 'UTF8')::jsonb)->>'actor',
                    (convert_from(manifest, 'UTF8')::jsonb)->>'actor_kind',
                    (convert_from(manifest, 'UTF8')::jsonb)->>'message',
                    extract(epoch FROM created_at)::bigint,
                    ARRAY(SELECT parent FROM scion_changeset_parents p
                          WHERE p.repository_id = $1 AND p.revision = $2 ORDER BY position)
             FROM scion_changesets WHERE repository_id = $1 AND revision = $2",
        )
        .bind(self.repository)
        .bind(raw(revision)?)
        .fetch_one(&mut *self.tx)
        .await?;
        summary(row)
    }

    pub(crate) async fn relation(
        &mut self,
        base: &RevisionId,
        head: &RevisionId,
    ) -> ApiResult<(Option<RevisionId>, u64, u64)> {
        let (ancestor, ahead, behind): (Option<String>, i64, i64) = sqlx::query_as(
            "WITH RECURSIVE ancestry(side, revision) AS (
                VALUES (0, $2::text), (1, $3::text)
                UNION
                SELECT a.side, p.parent FROM ancestry a JOIN scion_changeset_parents p
                  ON p.repository_id = $1 AND p.revision = a.revision
             ), sides AS (
                SELECT revision, sum(side) AS side, count(*) AS occurrences
                FROM ancestry GROUP BY revision
             )
             SELECT (SELECT c.revision FROM sides s JOIN scion_changesets c
                      ON c.repository_id = $1 AND c.revision = s.revision
                      WHERE occurrences = 2 AND NOT EXISTS (
                        SELECT 1 FROM scion_changeset_parents p JOIN sides child
                          ON child.revision = p.revision AND child.occurrences = 2
                        WHERE p.repository_id = $1 AND p.parent = c.revision
                      ) ORDER BY
                      c.created_at DESC, c.revision COLLATE \"C\" DESC LIMIT 1),
                    count(*) FILTER (WHERE occurrences = 1 AND side = 1),
                    count(*) FILTER (WHERE occurrences = 1 AND side = 0)
             FROM sides",
        )
        .bind(self.repository)
        .bind(raw(base)?)
        .bind(raw(head)?)
        .fetch_one(&mut *self.tx)
        .await?;
        Ok((
            ancestor.map(typed).transpose()?,
            ahead as u64,
            behind as u64,
        ))
    }

    pub(crate) async fn diff(
        self,
        base: Option<&RevisionId>,
        head: &RevisionId,
    ) -> ApiResult<(Vec<FileDiff>, bool)> {
        let mut this = self;
        let rows: Vec<DiffRow> = sqlx::query_as(
            "SELECT path, old.digest, old.executable, new.digest, new.executable
             FROM (SELECT path, digest, executable FROM scion_changeset_files
                   WHERE repository_id = $1 AND revision = $2) old
             FULL JOIN (SELECT path, digest, executable FROM scion_changeset_files
                        WHERE repository_id = $1 AND revision = $3) new USING (path)
             WHERE (old.digest, old.executable) IS DISTINCT FROM (new.digest, new.executable)
             ORDER BY path COLLATE \"C\" LIMIT $4",
        )
        .bind(this.repository)
        .bind(base.map(raw).transpose()?)
        .bind(raw(head)?)
        .bind((browse::MAX_LOG_LIMIT + 1) as i64)
        .fetch_all(&mut *this.tx)
        .await?;
        this.tx.commit().await?;
        if rows.is_empty() {
            return Ok((vec![], false));
        }
        let permit = crate::browse::acquire_permit(this.state, this.organization).await?;
        let deadline = this.deadline;
        this.store
            .verify_objects(this.repository, deadline, permit, move |guard| {
                let mut files = Vec::new();
                let mut budget = browse::MAX_PATCH_BYTES;
                for (path, old, old_mode, new, new_mode) in rows {
                    if files.len() == browse::MAX_LOG_LIMIT {
                        return Ok((files, true));
                    }
                    let mut read = |id: Option<&str>| -> ApiResult<Option<Vec<u8>>> {
                        let Some(id) = id else {
                            return Ok(Some(Vec::new()));
                        };
                        let (size, content) = guard
                            .read_prefix(id, budget, deadline)
                            .map_err(storage_error)?;
                        if size > budget as u64 {
                            return Ok(None);
                        }
                        budget -= content.len();
                        Ok(Some(content))
                    };
                    let (Some(left), Some(right)) = (read(old.as_deref())?, read(new.as_deref())?)
                    else {
                        return Ok((files, true));
                    };
                    let file = file_diff(path, old_mode, new_mode, &left, &right);
                    let Some(remaining) = budget.checked_sub(file.patch.len()) else {
                        return Ok((files, true));
                    };
                    budget = remaining;
                    files.push(file);
                }
                Ok((files, false))
            })
            .await
    }
}

fn batch_blobs(
    ids: Vec<Option<String>>,
    limit: usize,
    mut verify: impl FnMut(&str, usize) -> ApiResult<(u64, Vec<u8>)>,
) -> ApiResult<Vec<Option<Blob>>> {
    let mut remaining = browse::MAX_BATCH_BYTES;
    let mut verified = HashMap::<String, Blob>::new();
    ids.into_iter()
        .map(|id| {
            let Some(id) = id else {
                return Ok(None);
            };
            let blob = match verified.entry(id) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    // Later occurrences have no more budget than the first.
                    let (size, content) = verify(entry.key(), limit.min(remaining + 1))?;
                    let blob = Blob {
                        id: entry.key().clone(),
                        size,
                        binary: content.contains(&0),
                        truncated: size > content.len() as u64,
                        content,
                    };
                    entry.insert(blob)
                }
            };
            remaining = remaining
                .checked_sub(blob.content.len())
                .ok_or(BATCH_OVER_BUDGET)?;
            Ok(Some(blob.clone()))
        })
        .collect()
}

type SummaryRow<Message = String> = (String, String, String, Message, i64, Vec<String>);
type DiffRow = (
    String,
    Option<String>,
    Option<bool>,
    Option<String>,
    Option<bool>,
);

fn summary(
    (id, actor, kind, message, time, parents): SummaryRow,
) -> ApiResult<(CommitSummary, String)> {
    let name = format!("{kind}:{actor}");
    Ok((
        CommitSummary {
            id: typed(id)?.to_string(),
            parents: parents
                .into_iter()
                .map(|id| typed(id).map(|id| id.to_string()))
                .collect::<ApiResult<_>>()?,
            author_name: name.clone(),
            committer_name: name,
            author_email: String::new(),
            committer_email: String::new(),
            author_time: time,
            committer_time: time,
            summary: message.lines().next().unwrap_or_default().to_owned(),
        },
        message,
    ))
}

fn file_diff(
    path: String,
    old: Option<bool>,
    new: Option<bool>,
    left: &[u8],
    right: &[u8],
) -> FileDiff {
    use std::fmt::Write as _;

    // Quote filenames with control characters so they cannot inject patch lines.
    let label = |prefix: &str| {
        let name = format!("{prefix}/{path}");
        if name
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '"' | '\\'))
        {
            format!("{name:?}")
        } else {
            name
        }
    };
    let (a, b) = (label("a"), label("b"));
    let mut patch = format!("diff --git {a} {b}\n");
    let mode = |executable| if executable { "100755" } else { "100644" };
    let status = match (old, new) {
        (None, Some(executable)) => {
            let _ = writeln!(patch, "new file mode {}", mode(executable));
            "A"
        }
        (Some(executable), None) => {
            let _ = writeln!(patch, "deleted file mode {}", mode(executable));
            "D"
        }
        (Some(old), Some(new)) if old != new => {
            let _ = writeln!(patch, "old mode {}\nnew mode {}", mode(old), mode(new));
            "M"
        }
        _ => "M",
    };
    let mut additions = 0;
    let mut deletions = 0;
    let texts = (std::str::from_utf8(left), std::str::from_utf8(right));
    let binary = left.contains(&0) || right.contains(&0) || texts.0.is_err() || texts.1.is_err();
    if left != right {
        if let (false, (Ok(left), Ok(right))) = (binary, texts) {
            deletions = left.split_inclusive('\n').count() as u64;
            additions = right.split_inclusive('\n').count() as u64;
            let from = if old.is_some() { &a } else { "/dev/null" };
            let to = if new.is_some() { &b } else { "/dev/null" };
            let _ = writeln!(patch, "--- {from}\n+++ {to}");
            let _ = writeln!(
                patch,
                "@@ -{},{deletions} +{},{additions} @@",
                u8::from(deletions > 0),
                u8::from(additions > 0)
            );
            for (prefix, text) in [('-', left), ('+', right)] {
                for line in text.split_inclusive('\n') {
                    patch.push(prefix);
                    patch.push_str(line);
                    if !line.ends_with('\n') {
                        patch.push_str("\n\\ No newline at end of file\n");
                    }
                }
            }
        } else {
            let _ = writeln!(patch, "Binary files {a} and {b} differ");
        }
    }
    FileDiff {
        old_path: path.clone(),
        new_path: path,
        status: status.to_owned(),
        additions,
        deletions,
        binary,
        patch,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_large_blob_is_verified_once_and_charged_per_response() {
        let bytes = vec![0xab; 4 << 20];
        let id = contents::digest(&bytes);
        let ids = vec![Some(id.clone()); browse::MAX_BATCH_PATHS];
        let mut verifications = 0;
        let blobs = batch_blobs(ids.clone(), 1, |digest, limit| {
            verifications += 1;
            assert_eq!(contents::digest(&bytes), digest);
            Ok((bytes.len() as u64, bytes[..limit].to_vec()))
        })
        .unwrap();
        assert_eq!(verifications, 1);
        assert_eq!(blobs.len(), browse::MAX_BATCH_PATHS);
        for blob in blobs.into_iter().flatten() {
            assert_eq!(blob.id, id);
            assert_eq!(blob.size, bytes.len() as u64);
            assert_eq!(blob.content, [0xab]);
            assert!(blob.truncated);
        }

        let error = batch_blobs(ids, browse::MAX_BLOB_BYTES, |_, limit| {
            Ok((bytes.len() as u64, bytes[..limit].to_vec()))
        })
        .unwrap_err();
        assert_eq!(error.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
