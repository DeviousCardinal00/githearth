//! Git object accounting and incremental, checkpointed journal accounting.

use anyhow::Context;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::AppState;

/// Storage charged to the target repository and to the rest of its organization.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OrganizationStorage {
    pub repository: u64,
    pub other_repositories: u64,
}

impl OrganizationStorage {
    pub fn organization_total(self) -> u64 {
        self.repository.saturating_add(self.other_repositories)
    }

    pub fn refusal(self, repository_limit: u64, organization_limit: u64) -> Option<String> {
        let organization = self.organization_total();
        if repository_limit > 0 && self.repository > repository_limit {
            Some(format!(
                "repository storage quota exceeded: {} of {repository_limit} bytes",
                self.repository
            ))
        } else if organization_limit > 0 && organization > organization_limit {
            Some(format!(
                "organization storage quota exceeded: {organization} of {organization_limit} bytes"
            ))
        } else {
            None
        }
    }

    pub fn with_journal(self, journal: Self, growth: u64) -> Self {
        Self {
            repository: self
                .repository
                .saturating_add(journal.repository)
                .saturating_add(growth),
            other_repositories: self
                .other_repositories
                .saturating_add(journal.other_repositories),
        }
    }
}

/// Measures [`OrganizationStorage`] for `repository` in `organization`.
///
/// Returns `Err` when the repository list cannot be read or a tree cannot be
/// walked; every caller refuses the write on an error, so an unmeasurable
/// organization cannot spend free quota.
pub(crate) async fn measure(
    state: &AppState,
    organization: Uuid,
    repository: Uuid,
) -> anyhow::Result<OrganizationStorage> {
    let objects = measure_objects(state, organization, repository).await?;
    let mut conn = state.pool.acquire().await?;
    let journal = journal_usage(&mut conn, repository, true).await?;
    Ok(objects.with_journal(journal, 0))
}

pub(crate) async fn measure_objects(
    state: &AppState,
    organization: Uuid,
    repository: Uuid,
) -> anyhow::Result<OrganizationStorage> {
    measure_inner(state, organization, repository, false).await
}

pub(crate) async fn publication_objects(
    state: &AppState,
    repository: Uuid,
) -> Result<OrganizationStorage, crate::pushes::ReplayError> {
    if state.config.organization_quota_bytes == 0 {
        if state.config.repository_quota_bytes == 0 {
            return Ok(OrganizationStorage::default());
        }
        let path = state.storage.repository_path(repository);
        let repository = tokio::task::spawn_blocking(move || objects_bytes(&path))
            .await
            .context("storage accounting task panicked")
            .and_then(|result| result.map_err(anyhow::Error::msg))
            .map_err(accounting_error)?;
        return Ok(OrganizationStorage {
            repository,
            other_repositories: 0,
        });
    }
    let organization = sqlx::query_scalar("SELECT organization_id FROM repositories WHERE id = $1")
        .bind(repository)
        .fetch_one(&state.pool)
        .await?;
    measure_objects(state, organization, repository)
        .await
        .map_err(accounting_error)
}

fn accounting_error(error: anyhow::Error) -> crate::pushes::ReplayError {
    match error.downcast::<sqlx::Error>() {
        Ok(error) => error.into(),
        Err(error) => crate::pushes::ReplayError::Storage(githearth_git::StorageError::Io(
            std::io::Error::other(error),
        )),
    }
}

/// Bytes of every repository in the organization except `repository`, for the
/// push hook: the hook measures the target's own `objects/` (and quarantine)
/// itself, so walking it twice would only slow the push down.
pub(crate) async fn other_repositories(
    state: &AppState,
    organization: Uuid,
    repository: Uuid,
) -> anyhow::Result<u64> {
    if state.config.organization_quota_bytes == 0 {
        return Ok(0);
    }
    measure_inner(state, organization, repository, true)
        .await
        .map(|storage| storage.other_repositories)
}

async fn measure_inner(
    state: &AppState,
    organization: Uuid,
    repository: Uuid,
    skip_repository: bool,
) -> anyhow::Result<OrganizationStorage> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM repositories WHERE organization_id = $1 AND status <> 'deleted'",
    )
    .bind(organization)
    .fetch_all(&state.pool)
    .await
    .context("cannot list repositories for storage accounting")?;

    let storage = state.storage.clone();
    tokio::task::spawn_blocking(move || {
        let mut repository_bytes = 0;
        let mut other_repositories = 0;
        for id in ids {
            if skip_repository && id == repository {
                continue;
            }
            let bytes = objects_bytes(&storage.repository_path(id)).map_err(anyhow::Error::msg)?;
            if id == repository {
                repository_bytes = bytes;
            } else {
                other_repositories += bytes;
            }
        }
        Ok(OrganizationStorage {
            repository: repository_bytes,
            other_repositories,
        })
    })
    .await
    .context("storage accounting task panicked")?
}

/// Journal charges come from the durable checkpoint, including a recoverable
/// final frame that has yet to reach disk. Repository status and file moves
/// leave the charge unchanged.
pub(crate) async fn journal_usage(
    conn: &mut PgConnection,
    repository: Uuid,
    include_organization: bool,
) -> Result<OrganizationStorage, sqlx::Error> {
    let (repository_bytes, other_repositories): (Option<i64>, Option<i64>) = if include_organization
    {
        sqlx::query_as(
                "SELECT MAX(h.journal_bytes + h.reserved_bytes) FILTER (WHERE r.id = $1), \
                 CASE WHEN count(*) FILTER (WHERE h.journal_bytes IS NULL) = 0 THEN \
                     COALESCE(SUM(h.journal_bytes + h.reserved_bytes) FILTER (WHERE r.id <> $1), 0)::bigint \
                 END FROM repositories r JOIN repository_journal_heads h ON h.repository_id = r.id \
                 WHERE r.organization_id = (SELECT organization_id FROM repositories WHERE id = $1)",
            )
            .bind(repository)
            .fetch_one(conn)
            .await?
    } else {
        sqlx::query_as(
            "SELECT journal_bytes + reserved_bytes, 0::bigint FROM repository_journal_heads \
                 WHERE repository_id = $1",
        )
        .bind(repository)
        .fetch_one(conn)
        .await?
    };
    Ok(OrganizationStorage {
        repository: repository_bytes.ok_or_else(uninitialized)? as u64,
        other_repositories: other_repositories.ok_or_else(uninitialized)? as u64,
    })
}

fn uninitialized() -> sqlx::Error {
    sqlx::Error::Protocol("journal quota accounting has not been initialized".into())
}

/// Size of one repository's `objects/` tree. A repository that does not exist
/// yet is zero; any other filesystem error is returned so the caller refuses
/// the write instead of treating unmeasurable bytes as free.
fn objects_bytes(repository: &std::path::Path) -> Result<u64, String> {
    let objects = repository.join("objects");
    match std::fs::symlink_metadata(&objects) {
        Ok(meta) if meta.is_dir() => githearth_git::layout::dir_size(&objects, None)
            .map_err(|e| format!("cannot measure repository storage: {e}")),
        Ok(_) => Err("cannot measure repository storage: objects is not a directory".to_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(format!("cannot measure repository storage: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_repository_directory_is_zero_and_a_present_one_is_summed() {
        let root = std::env::temp_dir().join(format!("githearth-quota-{}", Uuid::new_v4()));
        std::fs::create_dir_all(root.join("objects/a/b")).unwrap();
        assert_eq!(objects_bytes(&root).unwrap(), 0, "empty tree has no bytes");
        std::fs::write(root.join("objects/a/b/blob"), vec![0u8; 4096]).unwrap();
        assert_eq!(objects_bytes(&root).unwrap(), 4096);
        std::fs::write(root.join("objects/top"), vec![0u8; 10]).unwrap();
        assert_eq!(objects_bytes(&root).unwrap(), 4106);
        let _ = std::fs::remove_dir_all(&root);

        let absent = std::env::temp_dir().join(format!("githearth-quota-{}", Uuid::new_v4()));
        assert_eq!(
            objects_bytes(&absent).unwrap(),
            0,
            "a missing repository counts zero"
        );
    }

    #[test]
    fn the_organization_total_adds_both_figures() {
        let storage = OrganizationStorage {
            repository: 10,
            other_repositories: 25,
        };
        assert_eq!(storage.organization_total(), 35);
    }
}
