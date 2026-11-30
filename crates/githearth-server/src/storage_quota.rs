//! Git object accounting and incremental, checkpointed journal accounting.

use anyhow::Context;
use sqlx::{Executor, Postgres};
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
    publication_usage(state, &state.pool, repository, Some(organization), None).await
}

pub(crate) fn accounting_error(error: anyhow::Error) -> crate::pushes::ReplayError {
    match error.downcast::<sqlx::Error>() {
        Ok(error) => error.into(),
        Err(error) => crate::pushes::ReplayError::Storage(githearth_git::StorageError::Io(
            std::io::Error::other(error),
        )),
    }
}

/// Read committed journal charges and reservations in one snapshot, before
/// walking objects. An active object projection covers both permanent and
/// incoming bytes. It is cleared only after Git has migrated quarantine, so
/// the walk can neither miss incoming bytes nor count them twice.
pub(crate) async fn publication_usage<'c>(
    state: &AppState,
    executor: impl Executor<'c, Database = Postgres>,
    repository: Uuid,
    organization: Option<Uuid>,
    target_objects: Option<u64>,
) -> anyhow::Result<OrganizationStorage> {
    let rows: Vec<(Uuid, bool, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT r.id, r.status <> 'deleted', \
         h.journal_bytes + h.reserved_bytes + COALESCE(q.journal_bytes, 0), q.object_bytes \
         FROM repositories r JOIN repository_journal_heads h ON h.repository_id = r.id \
         LEFT JOIN repository_quota_reservations q ON q.repository_id = r.id AND r.id <> $1 \
             AND q.expires_at > statement_timestamp() \
         WHERE r.id = $1 OR r.organization_id = $2",
    )
    .bind(repository)
    .bind(organization)
    .fetch_all(executor)
    .await?;

    let storage = state.storage.clone();
    tokio::task::spawn_blocking(move || {
        let mut usage = OrganizationStorage::default();
        let mut found_target = false;
        for (id, has_objects, journal, projected_objects) in rows {
            let journal = journal.ok_or_else(uninitialized)? as u64;
            let objects = match (id == repository, target_objects, projected_objects) {
                (true, Some(bytes), _) => bytes,
                (_, _, Some(bytes)) if has_objects => bytes as u64,
                _ if has_objects => {
                    objects_bytes(&storage.repository_path(id)).map_err(anyhow::Error::msg)?
                }
                _ => 0,
            };
            let total = objects.saturating_add(journal);
            if id == repository {
                found_target = true;
                usage.repository = total;
            } else {
                usage.other_repositories = usage.other_repositories.saturating_add(total);
            }
        }
        found_target
            .then_some(usage)
            .ok_or_else(|| sqlx::Error::RowNotFound.into())
    })
    .await
    .context("storage accounting task panicked")?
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
        Ok(meta) if meta.is_dir() => githearth_git::layout::permanent_objects_size(&objects)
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

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
    async fn quota_uses_only_live_sibling_projections_and_requires_initialized_charges() {
        let database = crate::test_database::DisposableDatabase::fresh("gh_quota").await;
        let directory = tempfile::tempdir().unwrap();
        let config = crate::config::Config {
            database_url: database.url.clone(),
            storage_root: directory.path().to_owned(),
            ..Default::default()
        };
        let pool = crate::connect(&config).await.unwrap();
        crate::MIGRATOR.run(&pool).await.unwrap();
        let state = AppState::new(pool.clone(), config).await.unwrap();
        let owner = Uuid::new_v4();
        let organization = Uuid::new_v4();
        let target = Uuid::new_v4();
        let sibling = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO accounts (id, username, password_hash) VALUES ($1, 'quota', 'unused')",
        )
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO organizations (id, slug, name) VALUES ($1, 'quota', 'Quota')")
            .bind(organization)
            .execute(&pool)
            .await
            .unwrap();
        for (repository, name) in [(target, "target"), (sibling, "sibling")] {
            sqlx::query(
                "INSERT INTO repositories (id, organization_id, name, created_by, operation_id, status, visibility)
                 VALUES ($1, $2, $3, $4, $5, 'active', 'private')",
            )
            .bind(repository)
            .bind(organization)
            .bind(name)
            .bind(owner)
            .bind(Uuid::new_v4())
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO repository_quota_reservations
                 (repository_id, operation_id, object_bytes, journal_bytes, expires_at)
                 VALUES ($1, $2, 70, 20, now() + interval '1 hour')",
            )
            .bind(repository)
            .bind(Uuid::new_v4())
            .execute(&pool)
            .await
            .unwrap();
        }
        let objects = state.storage.repository_path(sibling).join("objects");
        std::fs::create_dir_all(&objects).unwrap();
        std::fs::write(objects.join("pack"), [0; 9]).unwrap();
        let usage = || publication_usage(&state, &pool, target, Some(organization), Some(15));
        assert_eq!(
            usage().await.unwrap(),
            OrganizationStorage {
                repository: 15,
                other_repositories: 90,
            }
        );

        sqlx::query("UPDATE repository_journal_heads SET journal_bytes = 12, reserved_bytes = 5 WHERE repository_id = $1")
            .bind(sibling)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE repository_quota_reservations SET expires_at = now() - interval '1 second' WHERE repository_id = $1")
            .bind(sibling)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(usage().await.unwrap().other_repositories, 12 + 5 + 9);
        for status in ["deleting", "deleted"] {
            sqlx::query("UPDATE repositories SET status = $2 WHERE id = $1")
                .bind(sibling)
                .bind(status)
                .execute(&pool)
                .await
                .unwrap();
        }
        assert_eq!(usage().await.unwrap().other_repositories, 12 + 5);

        sqlx::query(
            "UPDATE repository_journal_heads SET journal_bytes = NULL WHERE repository_id = $1",
        )
        .bind(sibling)
        .execute(&pool)
        .await
        .unwrap();
        assert!(matches!(
            accounting_error(usage().await.unwrap_err()),
            crate::pushes::ReplayError::Database(sqlx::Error::Protocol(message))
                if message.contains("has not been initialized")
        ));
        assert!(matches!(
            publication_usage(&state, &pool, Uuid::new_v4(), None, None)
                .await
                .unwrap_err()
                .downcast::<sqlx::Error>(),
            Ok(sqlx::Error::RowNotFound)
        ));
        pool.close().await;
    }
}
