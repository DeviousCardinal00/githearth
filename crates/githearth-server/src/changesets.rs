//! Authoritative history for the Scion-only preview storage backend.

mod contents;
pub(crate) mod cutover;
pub(crate) use contents::{
    STORE as ROOT_DIR, erase_repository_payloads, open_root as open_storage_root,
};
mod index;
pub mod operations;
pub(crate) mod source;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use githearth_authz::{Action, Engine, Ref, Resource};
use githearth_core::{ChangesetId, RepositoryStatus, RevisionId};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{
    Actor, ApiError, ApiResult, AuditActor, Credential, config::InstallationMode, facts,
    protection, repositories,
};
pub(crate) use contents::git_ref_directory_conflict;
use contents::{Lock, LockMode, Observations, RepositoryDir};

/// An internal preview backend for an explicitly marked Scion-only data root.
pub struct ChangesetStore {
    pool: PgPool,
    authz: Engine,
    root: Arc<File>,
    observations: Arc<Mutex<HashMap<Uuid, Observations>>>,
    repository_quota: u64,
    organization_quota: u64,
}

#[derive(Debug, Clone)]
pub enum FileChange {
    Put { bytes: Vec<u8>, executable: bool },
    Delete,
}

#[derive(Debug, Clone)]
pub struct RefUpdate {
    pub name: String,
    /// None requires the named ref to be absent.
    pub expected_tip: Option<RevisionId>,
}

#[derive(Debug, Clone)]
pub struct Publication {
    pub operation_id: Uuid,
    /// The first parent supplies the base snapshot. Additional parents
    /// record merge ancestry in caller order.
    pub parents: Vec<RevisionId>,
    pub target: Option<RefUpdate>,
    pub message: String,
    pub changes: BTreeMap<String, FileChange>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Receipt {
    pub operation_id: Uuid,
    pub revision: RevisionId,
    pub reference: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub sha256: String,
    pub executable: bool,
}

pub(crate) struct EditAdmission<'a> {
    pub credential: &'a Credential,
    pub deadline: Instant,
    pub requested_path: (&'a str, &'a str),
    pub renamed: BTreeMap<String, FileEntry>,
    pub byte_limit: usize,
    pub body_over_limit: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub parents: Vec<RevisionId>,
    pub files: BTreeMap<String, FileEntry>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Sweep {
    Busy,
    Removed(usize),
}

#[derive(Serialize)]
struct Manifest<'a> {
    version: u8,
    repository: Uuid,
    operation: Uuid,
    actor_kind: &'a str,
    actor: Uuid,
    parents: &'a [String],
    target: Option<(&'a str, Option<String>)>,
    message: &'a str,
    changes: &'a PathChanges,
}

const NOT_FOUND: ApiError = ApiError(StatusCode::NOT_FOUND, "not found");
const DENIED: ApiError = ApiError(StatusCode::FORBIDDEN, "not permitted");
const STALE: ApiError = ApiError(StatusCode::CONFLICT, "stale expected tip");
const EDIT_BINDING_CONFLICT: ApiError = ApiError(
    StatusCode::CONFLICT,
    "idempotency key is bound to another repository",
);
pub(crate) const EDIT_TOO_LARGE: ApiError =
    ApiError(StatusCode::PAYLOAD_TOO_LARGE, "edit request exceeds limit");
pub(crate) const PUBLICATION_TIMEOUT: ApiError = ApiError(
    StatusCode::REQUEST_TIMEOUT,
    "Scion publication lock deadline exceeded",
);
// Leave room for the repository UUID, revision digest, and index tuple overhead.
const MAX_PATH_BYTES: usize = 2048;
const MAX_PATH_COMPONENTS: usize = 128;

pub(crate) fn storage_error(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "Scion content storage operation failed");
    ApiError(StatusCode::SERVICE_UNAVAILABLE, "Scion storage unavailable")
}

fn raw(revision: &RevisionId) -> ApiResult<&str> {
    match revision {
        RevisionId::Scion(id) => Ok(id.as_str()),
        RevisionId::Git(_) => Err(crate::invalid()),
    }
}

fn typed(digest: String) -> ApiResult<RevisionId> {
    digest
        .parse::<ChangesetId>()
        .map(RevisionId::Scion)
        .map_err(storage_error)
}

fn valid_path(path: &str) -> bool {
    githearth_git::browse::valid_path(path)
        && !path
            .split('/')
            .any(|name| name.eq_ignore_ascii_case(".git"))
}

pub(crate) fn valid_edit_path(path: &str) -> bool {
    path.len() <= MAX_PATH_BYTES
        && path.split('/').count() <= MAX_PATH_COMPONENTS
        && valid_path(path)
}

pub(crate) fn valid_ref(name: &str) -> bool {
    name.len() <= 1024
        && name
            .strip_prefix("refs/heads/")
            .is_some_and(protection::valid_segments)
}

impl ChangesetStore {
    /// Opens a pre-provisioned preview installation. The data root must have
    /// been marked Scion only before entering this storage path.
    pub fn open(pool: PgPool, mode: InstallationMode, root: &Path) -> anyhow::Result<Self> {
        anyhow::ensure!(
            mode == InstallationMode::ScionOnly,
            "Scion-only storage is disabled"
        );
        let directory = contents::open_root(root)?;
        anyhow::ensure!(
            mode.check_storage_at(&directory, root)?,
            "Scion-only storage requires an installation marker"
        );
        contents::init(&directory)?;
        let config = crate::config::Config::default();
        Ok(Self {
            pool,
            authz: Engine::new()?,
            root: Arc::new(directory),
            observations: Arc::default(),
            repository_quota: config.repository_quota_bytes,
            organization_quota: config.organization_quota_bytes,
        })
    }

    pub fn with_quotas(mut self, repository: u64, organization: u64) -> Self {
        self.repository_quota = repository;
        self.organization_quota = organization;
        self
    }

    /// Publish a new revision and its optional ref update, or replay the
    /// original result for the same repository, principal and operation.
    pub async fn publish(
        &self,
        actor: &Actor,
        repository: Uuid,
        request: Publication,
    ) -> ApiResult<Receipt> {
        self.publish_inner(actor, repository, request, None).await
    }

    pub(crate) async fn authorize_edit(
        &self,
        actor: &Actor,
        credential: &Credential,
        repo: &repositories::RepositoryRow,
        reference: &str,
        exists: bool,
    ) -> ApiResult<()> {
        if !valid_ref(reference) {
            return Err(crate::invalid());
        }
        let branch = publication_branch(repo.id, Some(reference), exists);
        let mut tx = self.pool.begin().await?;
        self.authorize_publication(&mut tx, actor, Some(credential), repo, &branch)
            .await
    }

    pub(crate) async fn publish_authenticated(
        &self,
        actor: &Actor,
        repository: Uuid,
        request: Publication,
        admission: EditAdmission<'_>,
    ) -> ApiResult<Receipt> {
        self.publish_inner(actor, repository, request, Some(admission))
            .await
    }

    pub(crate) async fn has_authorized_edit_receipt(
        &self,
        actor: &Actor,
        credential: &Credential,
        repository: Uuid,
        operation: Uuid,
    ) -> ApiResult<bool> {
        // Check repository-level admission in the same snapshot as the receipt.
        // Publication still checks the actual ref and fingerprint under lock.
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let repo = repositories::get(&mut tx, repository)
            .await?
            .ok_or(NOT_FOUND)?;
        let branch = publication_branch(repository, None, true);
        self.authorize_publication(&mut tx, actor, Some(credential), &repo, &branch)
            .await?;
        let author = actor.audit_actor();
        let exists = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scion_operations
             WHERE repository_id = $1 AND operation_id = $2 AND actor_kind = $3 AND actor_id = $4)",
        )
        .bind(repository)
        .bind(operation)
        .bind(author.kind)
        .bind(author.id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(exists)
    }

    pub(crate) async fn edit_repository(
        conn: &mut PgConnection,
        author: AuditActor,
        (org, name): (&str, &str),
        operation: Uuid,
    ) -> ApiResult<Option<Uuid>> {
        Ok(sqlx::query_scalar(
            "SELECT repository_id FROM scion_edit_bindings
             WHERE actor_kind = $1 AND actor_id = $2 AND organization_slug = $3
               AND repository_name = lower($4) AND operation_id = $5",
        )
        .bind(author.kind)
        .bind(author.id)
        .bind(org)
        .bind(name)
        .bind(operation)
        .fetch_optional(conn)
        .await?)
    }

    async fn publish_inner(
        &self,
        actor: &Actor,
        repository: Uuid,
        request: Publication,
        admission: Option<EditAdmission<'_>>,
    ) -> ApiResult<Receipt> {
        let Publication {
            operation_id,
            parents,
            target,
            message,
            changes,
        } = request;
        let credential = admission.as_ref().map(|admission| admission.credential);
        let deadline = admission.as_ref().map(|admission| admission.deadline);
        let renamed = admission.as_ref().map(|admission| &admission.renamed);
        let paths = changes
            .keys()
            .chain(renamed.into_iter().flat_map(|files| files.keys()));
        if paths.clone().any(|path| {
            path.len() > MAX_PATH_BYTES || path.split('/').count() > MAX_PATH_COMPONENTS
        }) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "Scion paths may contain at most 2048 bytes and 128 components",
            ));
        }
        if operation_id.is_nil()
            || message.len() > 64 * 1024
            || message.trim().is_empty()
            || message.contains('\0')
            || parents.len() > 100
            || paths.clone().count() > 100
            || !paths.clone().all(|path| valid_path(path))
            || renamed.is_some_and(|files| files.keys().any(|path| changes.contains_key(path)))
            || target
                .as_ref()
                .is_some_and(|target| !valid_ref(&target.name))
        {
            return Err(crate::invalid());
        }
        let parents: Vec<String> = parents
            .iter()
            .map(|id| raw(id).map(str::to_owned))
            .collect::<Result<_, _>>()?;
        if parents.iter().collect::<HashSet<_>>().len() != parents.len() {
            return Err(crate::invalid());
        }
        let expected = target
            .as_ref()
            .and_then(|target| target.expected_tip.as_ref())
            .map(raw)
            .transpose()?;
        let reference = target.as_ref().map(|target| target.name.as_str());
        let mut objects = BTreeMap::new();
        let mut inline_bytes = 0;
        let mut edits: BTreeMap<_, _> = changes
            .into_iter()
            .map(|(path, change)| {
                let entry = match change {
                    FileChange::Put { bytes, executable } => {
                        inline_bytes += bytes.len();
                        let digest = contents::digest(&bytes);
                        objects.insert(digest.clone(), bytes);
                        Some((digest, executable))
                    }
                    FileChange::Delete => None,
                };
                (path, entry)
            })
            .collect();
        if let Some(renamed) = renamed {
            // A rename's manifest entry uses the digest already in the base.
            // This gives the same receipt fingerprint without reading the object.
            edits.extend(
                renamed.iter().map(|(path, file)| {
                    (path.clone(), Some((file.sha256.clone(), file.executable)))
                }),
            );
        }
        let author = actor.audit_actor();
        let manifest = serde_json::to_vec(&Manifest {
            version: 1,
            repository,
            operation: operation_id,
            actor_kind: author.kind,
            actor: author.id,
            parents: &parents,
            target: reference.map(|name| (name, expected.map(str::to_owned))),
            message: &message,
            changes: &edits,
        })
        .map_err(storage_error)?;
        let revision = contents::digest(&manifest);
        let receipt = Receipt {
            operation_id,
            revision: typed(revision.clone())?,
            reference: reference.map(str::to_owned),
        };

        let lock = async {
            let guard = Arc::new(self.wait_for_lock(repository, LockMode::Publish).await?);
            let mut tx = self
                .pool
                .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
                .await?;
            sqlx::query("SET LOCAL synchronous_commit = on")
                .execute(&mut *tx)
                .await?;
            crate::locks::audit_actor(&mut tx, author).await?;
            // This row lock also fences COMMIT if its acknowledgement was lost.
            let repo = repositories::lock_row(&mut tx, repository, true)
                .await?
                .ok_or(NOT_FOUND)?;
            Ok::<_, ApiError>((guard, tx, repo))
        };
        let (guard, mut tx, repo) = if let Some(deadline) = deadline {
            let locked = tokio::time::timeout_at(deadline.into(), lock)
                .await
                .map_err(|_| PUBLICATION_TIMEOUT)??;
            if Instant::now() >= deadline {
                return Err(PUBLICATION_TIMEOUT);
            }
            locked
        } else {
            lock.await?
        };
        let branch = publication_branch(repository, reference, expected.is_some());
        self.authorize_publication(&mut tx, actor, credential, &repo, &branch)
            .await?;
        Self::require_index(&mut tx, repository).await?;

        if let Some(admission) = &admission
            && Self::edit_repository(&mut tx, author, admission.requested_path, operation_id)
                .await?
                .is_some_and(|bound| bound != repository)
        {
            return Err(EDIT_BINDING_CONFLICT);
        }
        let prior: Option<(String, Uuid, String, Option<String>)> = sqlx::query_as(
            "SELECT actor_kind, actor_id, revision, ref_name FROM scion_operations WHERE repository_id = $1 AND operation_id = $2",
        ).bind(repository).bind(operation_id).fetch_optional(&mut *tx).await?;
        if let Some((kind, id, prior_revision, reference)) = prior {
            if credential.is_some() {
                self.authorize_publication(&mut tx, actor, credential, &repo, &branch)
                    .await?;
            }
            return if kind == author.kind && id == author.id && prior_revision == revision {
                Ok(Receipt {
                    reference,
                    ..receipt
                })
            } else {
                Err(ApiError(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "operation ID reused",
                ))
            };
        }
        let rename_uploads = match admission {
            Some(admission) => {
                if admission.body_over_limit {
                    return Err(EDIT_TOO_LARGE);
                }
                let (org, name) = admission.requested_path;
                if !repo.name.eq_ignore_ascii_case(name) {
                    return Err(NOT_FOUND);
                }
                let budget = admission
                    .byte_limit
                    .checked_sub(inline_bytes)
                    .ok_or(EDIT_TOO_LARGE)?;
                // The unique key also fences concurrent attempts that resolved different repos.
                let bound = sqlx::query(
                    "INSERT INTO scion_edit_bindings
                         (actor_kind, actor_id, organization_slug, repository_name, operation_id, repository_id)
                     VALUES ($1, $2, $3, lower($4), $5, $6)
                     ON CONFLICT DO NOTHING",
                )
                .bind(author.kind)
                .bind(author.id)
                .bind(org)
                .bind(name)
                .bind(operation_id)
                .bind(repository)
                .execute(&mut *tx)
                .await?;
                if bound.rows_affected() == 0 {
                    return Err(EDIT_BINDING_CONFLICT);
                }
                Some((admission.renamed, budget, admission.deadline))
            }
            None => None,
        };
        let converted: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM cutover_site)")
            .fetch_one(&mut *tx)
            .await?;
        if let Some(name) = reference {
            let rules = protection::load_rules(&mut tx, repository).await?;
            if protection::matching_rule(&rules, name).is_some() {
                return Err(DENIED);
            }
            let tip: Option<String> = sqlx::query_scalar(
                "SELECT revision FROM scion_refs WHERE repository_id = $1 AND name = $2",
            )
            .bind(repository)
            .bind(name)
            .fetch_optional(&mut *tx)
            .await?;
            if tip.as_deref() != expected {
                return Err(STALE);
            }
            if converted && tip.is_none() {
                crate::cutover::check_new_scion_branch(&self.root, &mut tx, repository, name)
                    .await?;
            }
            if expected.is_some() && parents.first().map(String::as_str) != expected {
                return Err(crate::invalid());
            }
        }
        let known: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM scion_changesets WHERE repository_id = $1 AND revision = ANY($2)",
        )
        .bind(repository)
        .bind(&parents)
        .fetch_one(&mut *tx)
        .await?;
        if known != parents.len() as i64 {
            return Err(ApiError(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unknown changeset parent",
            ));
        }
        let mut files = if let Some(base) = parents.first() {
            Self::files(&mut tx, repository, base).await?
        } else {
            BTreeMap::new()
        };
        let replay_files = converted.then(|| {
            edits
                .iter()
                .filter_map(|(path, entry)| {
                    let (sha256, executable) = entry.as_ref()?;
                    Some((
                        path.clone(),
                        FileEntry {
                            sha256: sha256.clone(),
                            executable: *executable,
                        },
                    ))
                })
                .collect()
        });
        apply_changes(&mut files, edits)?;

        let identity = crate::edits::identity(actor);
        let organization_quota = self.organization_quota;
        let repository_quota = self.repository_quota;
        let writes_payload = !objects.is_empty() || rename_uploads.is_some();
        let (quota_lock, peers): (_, Vec<Uuid>) = if organization_quota != 0 && writes_payload {
            // Keep the storage lock alive even when PostgreSQL times out the
            // publication transaction or the request is cancelled.
            let organization = repo.organization_id;
            let lock_deadline = Instant::now() + Duration::from_secs(3);
            let lock = tokio::time::timeout_at(
                deadline
                    .map_or(lock_deadline, |end| end.min(lock_deadline))
                    .into(),
                async {
                    loop {
                        let root = self.root.clone();
                        let lock = tokio::task::spawn_blocking(move || {
                            contents::try_quota_lock(&root, organization)
                        })
                        .await
                        .map_err(storage_error)?
                        .map_err(storage_error)?;
                        if let Some(lock) = lock {
                            return Ok::<_, ApiError>(lock);
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                },
            )
            .await
            .map_err(|_| {
                if deadline.is_some_and(|end| Instant::now() >= end) {
                    PUBLICATION_TIMEOUT
                } else {
                    storage_error("Scion organization quota lock timeout")
                }
            })??;
            let peers = sqlx::query_scalar(
                "SELECT id FROM repositories WHERE organization_id = $1 AND id <> $2 AND status <> 'deleted'",
            )
            .bind(organization)
            .bind(repository)
            .fetch_all(&mut *tx)
            .await?;
            (Some(lock), peers)
        } else {
            (None, Vec::new())
        };
        let (mut tx, quota_lock, identity) = tokio::task::spawn_blocking({
            let guard = guard.clone();
            let root = self.root.clone();
            let revision = revision.clone();
            move || {
                if let Some((renamed, mut budget, deadline)) = rename_uploads {
                    for entry in renamed.into_values() {
                        let (size, bytes) = guard
                            .read_prefix(&entry.sha256, budget, deadline)
                            .map_err(storage_error)?;
                        if size > budget as u64 {
                            return Err(EDIT_TOO_LARGE);
                        }
                        budget -= bytes.len();
                        objects.insert(entry.sha256, bytes);
                    }
                }
                if let Some(files) = replay_files {
                    crate::cutover::validate_edit(&revision, &message, &identity, files, &objects)?;
                }
                if writes_payload && (repository_quota != 0 || organization_quota != 0) {
                    let own = contents::measure(&root, repository, Some(&objects))
                        .map_err(storage_error)?;
                    if repository_quota != 0 && own > repository_quota {
                        return Err(ApiError(
                            StatusCode::INSUFFICIENT_STORAGE,
                            "repository storage quota exceeded",
                        ));
                    }
                    if organization_quota != 0 {
                        let total = peers
                            .into_iter()
                            .try_fold(own, |total, id| {
                                contents::measure(&root, id, None)
                                    .map(|bytes| total.saturating_add(bytes))
                            })
                            .map_err(storage_error)?;
                        if total > organization_quota {
                            return Err(ApiError(
                                StatusCode::INSUFFICIENT_STORAGE,
                                "organization storage quota exceeded",
                            ));
                        }
                    }
                }
                if writes_payload && organization_quota != 0 {
                    tokio::runtime::Handle::current()
                        .block_on(crate::testseam::hold("SCION_QUOTA_BEFORE_WRITE"));
                }
                guard.publish(&root, objects).map_err(storage_error)?;
                Ok((tx, quota_lock, identity))
            }
        })
        .await
        .map_err(storage_error)??;

        sqlx::query(
            "INSERT INTO scion_changesets
             (repository_id, revision, manifest, publication_name, publication_email)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(repository)
        .bind(&revision)
        .bind(manifest)
        .bind(identity.name)
        .bind(identity.email)
        .execute(&mut *tx)
        .await?;
        Self::write_parents(&mut tx, repository, &revision, &parents).await?;
        Self::write_files(&mut tx, repository, &revision, files).await?;

        if credential.is_some() {
            self.authorize_publication(&mut tx, actor, credential, &repo, &branch)
                .await?;
        }

        if let Some(name) = reference {
            sqlx::query(
                "INSERT INTO scion_refs (repository_id, name, revision) VALUES ($1, $2, $3)
                 ON CONFLICT (repository_id, name) DO UPDATE SET revision = EXCLUDED.revision",
            )
            .bind(repository)
            .bind(name)
            .bind(&revision)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "INSERT INTO scion_operations
             (repository_id, operation_id, actor_kind, actor_id, revision, ref_name, previous_revision, run_account_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(repository)
        .bind(operation_id)
        .bind(author.kind)
        .bind(author.id)
        .bind(&revision)
        .bind(reference)
        .bind(expected)
        .bind(author.account.filter(|_| author.kind == "run"))
        .execute(&mut *tx)
        .await?;
        crate::event_with_actor(&mut tx, Some(repo.organization_id), author, "scion.changeset.published",
            json!({"repository_id": repository, "operation_id": operation_id, "revision": receipt.revision.to_string(),
                "ref": reference, "previous_revision": target.and_then(|t| t.expected_tip).map(|id| id.to_string())}),
        ).await?;
        repositories::commit_with_repository_lock(tx, (guard, quota_lock)).await?;
        Ok(receipt)
    }

    pub async fn resolve(
        &self,
        actor: &Actor,
        repository: Uuid,
        revision: &RevisionId,
    ) -> ApiResult<Snapshot> {
        let revision = raw(revision)?;
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        self.read_authorized(&mut tx, actor, repository).await?;
        Self::require_index(&mut tx, repository).await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scion_changesets WHERE repository_id = $1 AND revision = $2)",
        ).bind(repository).bind(revision).fetch_one(&mut *tx).await?;
        if !exists {
            return Err(NOT_FOUND);
        }
        let parents: Vec<String> = sqlx::query_scalar(
            "SELECT parent FROM scion_changeset_parents WHERE repository_id = $1 AND revision = $2 ORDER BY position",
        ).bind(repository).bind(revision).fetch_all(&mut *tx).await?;
        let files = Self::files(&mut tx, repository, revision).await?;
        tx.commit().await?;
        Ok(Snapshot {
            parents: parents.into_iter().map(typed).collect::<Result<_, _>>()?,
            files,
        })
    }

    pub async fn read_file(
        &self,
        actor: &Actor,
        repository: Uuid,
        revision: &RevisionId,
        path: &str,
    ) -> ApiResult<Vec<u8>> {
        let revision = raw(revision)?;
        if !valid_path(path) {
            return Err(crate::invalid());
        }
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        self.read_authorized(&mut tx, actor, repository).await?;
        Self::require_index(&mut tx, repository).await?;
        let digest: String = sqlx::query_scalar(
            "SELECT digest FROM scion_changeset_files WHERE repository_id = $1 AND revision = $2 AND path = $3",
        ).bind(repository).bind(revision).bind(path).fetch_optional(&mut *tx).await?.ok_or(NOT_FOUND)?;
        tx.commit().await?;
        let guard = self.wait_for_lock(repository, LockMode::Read).await?;
        tokio::task::spawn_blocking(move || guard.read(&digest))
            .await
            .map_err(storage_error)?
            .map_err(storage_error)
    }

    pub async fn tip(
        &self,
        actor: &Actor,
        repository: Uuid,
        reference: &str,
    ) -> ApiResult<Option<RevisionId>> {
        if !valid_ref(reference) {
            return Err(crate::invalid());
        }
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        self.read_authorized(&mut tx, actor, repository).await?;
        let tip: Option<String> = sqlx::query_scalar(
            "SELECT revision FROM scion_refs WHERE repository_id = $1 AND name = $2",
        )
        .bind(repository)
        .bind(reference)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        tip.map(typed).transpose()
    }

    /// Operator sweep. A busy repository is deferred to the next sweep.
    /// Active repositories keep every accepted revision. Deleted repositories
    /// keep only the history reachable from live pins after the grace period.
    /// Keep this store open across sweeps to accumulate the observation interval.
    pub async fn sweep(&self, repository: Uuid, grace: Duration) -> ApiResult<Sweep> {
        let guard = match self.try_lock(repository, LockMode::Sweep).await? {
            Lock::Acquired(guard) => Arc::new(guard),
            Lock::Missing => return Ok(Sweep::Removed(0)),
            Lock::Busy => return Ok(Sweep::Busy),
        };
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        let repo = repositories::lock_row(&mut tx, repository, true)
            .await?
            .ok_or(NOT_FOUND)?;
        let (live, grace) = if repo.status == RepositoryStatus::Deleted {
            let retained: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM cutover_site)")
                .fetch_one(&mut *tx)
                .await?;
            if retained {
                return Ok(Sweep::Removed(0));
            }
            let expired: bool = sqlx::query_scalar(
                "SELECT coalesce(deleted_at <= clock_timestamp() - make_interval(secs => $2), false)
                 FROM repositories WHERE id = $1",
            )
            .bind(repository)
            .bind(grace.as_secs_f64())
            .fetch_one(&mut *tx)
            .await?;
            if !expired {
                return Ok(Sweep::Removed(0));
            }
            let live = Self::prune_deleted_history(&mut tx, repository).await?;
            // A crash after this transaction can leave only unreferenced files.
            sqlx::query("SET LOCAL synchronous_commit = on")
                .execute(&mut *tx)
                .await?;
            (live, Duration::ZERO)
        } else if repo.status == RepositoryStatus::Active {
            Self::require_index(&mut tx, repository).await?;
            let live = sqlx::query_scalar(
                "SELECT DISTINCT digest FROM scion_changeset_files WHERE repository_id = $1",
            )
            .bind(repository)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();
            (live, grace)
        } else {
            return Ok(Sweep::Removed(0));
        };
        // Both paths retain the repository lock across commit and removal.
        let tx = if repo.status == RepositoryStatus::Deleted {
            repositories::commit_with_repository_lock(tx, guard.clone()).await?;
            None
        } else {
            Some(tx)
        };
        let observations = self.observations.clone();
        let (guard, removed) = tokio::task::spawn_blocking(move || {
            let previous = observations
                .lock()
                .unwrap()
                .remove(&repository)
                .unwrap_or_default();
            let (removed, observed) = guard.sweep(live, previous, grace, Instant::now)?;
            if !observed.is_empty() {
                observations.lock().unwrap().insert(repository, observed);
            }
            Ok::<_, std::io::Error>((guard, removed))
        })
        .await
        .map_err(storage_error)?
        .map_err(storage_error)?;
        if let Some(tx) = tx {
            tx.commit().await?;
        }
        drop(guard);
        Ok(Sweep::Removed(removed))
    }

    async fn prune_deleted_history(
        conn: &mut PgConnection,
        repository: Uuid,
    ) -> ApiResult<HashSet<String>> {
        let roots: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT c.revision FROM pinned_commits p
             JOIN scion_changesets c ON c.repository_id = p.repository_id AND c.revision = p.commit_oid
             WHERE p.repository_id = $1 AND (p.retain_until IS NULL OR p.retain_until > statement_timestamp())",
        )
        .bind(repository)
        .fetch_all(&mut *conn)
        .await?;
        // Rebuilds can leave the indexes empty. Walk authoritative manifests
        // and keep every payload they name, including superseded file versions.
        let mut kept: HashSet<_> = roots.iter().cloned().collect();
        let mut pending = roots;
        let mut live = HashSet::new();
        while !pending.is_empty() {
            let batch = pending.split_off(pending.len().saturating_sub(64));
            let manifests: Vec<(String, Vec<u8>)> = sqlx::query_as(
                "SELECT revision, manifest FROM scion_changesets WHERE repository_id = $1 AND revision = ANY($2)",
            )
            .bind(repository)
            .bind(&batch)
            .fetch_all(&mut *conn)
            .await?;
            if manifests.len() != batch.len() {
                return Err(storage_error(
                    "missing ancestor of a pinned Scion changeset",
                ));
            }
            for (revision, bytes) in manifests {
                let manifest = index::IndexManifest::decode(repository, &revision, &bytes)?;
                pending.extend(
                    manifest
                        .parents
                        .into_iter()
                        .filter(|id| kept.insert(id.clone())),
                );
                live.extend(manifest.changes.into_values().flatten().map(|(id, _)| id));
            }
        }

        sqlx::query("DELETE FROM scion_edit_bindings WHERE repository_id = $1")
            .bind(repository)
            .execute(&mut *conn)
            .await?;
        let kept: Vec<_> = kept.into_iter().collect();
        for table in [
            "scion_operations",
            "scion_refs",
            "scion_changeset_parents",
            "scion_changeset_files",
            "scion_changesets",
        ] {
            sqlx::query(&format!(
                "DELETE FROM {table} WHERE repository_id = $1 AND revision <> ALL($2)"
            ))
            .bind(repository)
            .bind(&kept)
            .execute(&mut *conn)
            .await?;
        }
        if kept.is_empty() {
            sqlx::query("DELETE FROM scion_index_rebuilds WHERE repository_id = $1")
                .bind(repository)
                .execute(conn)
                .await?;
        }
        Ok(live)
    }

    async fn try_lock(&self, repository: Uuid, mode: LockMode) -> ApiResult<Lock> {
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || contents::lock(&root, repository, mode))
            .await
            .map_err(storage_error)?
            .map_err(storage_error)
    }

    async fn wait_for_lock(&self, repository: Uuid, mode: LockMode) -> ApiResult<RepositoryDir> {
        loop {
            match self.try_lock(repository, mode).await? {
                Lock::Acquired(guard) => return Ok(guard),
                Lock::Missing => {
                    return Err(storage_error(
                        "Scion repository object directory is missing",
                    ));
                }
                // Leave blocking threads available for the task holding the lock.
                Lock::Busy => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    }

    async fn read_authorized(
        &self,
        conn: &mut PgConnection,
        actor: &Actor,
        repository: Uuid,
    ) -> ApiResult<Uuid> {
        let repo = repositories::get(conn, repository)
            .await?
            .ok_or(NOT_FOUND)?;
        self.authorize(conn, actor, &repo).await?;
        Ok(repo.organization_id)
    }

    async fn authorize_publication(
        &self,
        conn: &mut PgConnection,
        actor: &Actor,
        credential: Option<&Credential>,
        repo: &repositories::RepositoryRow,
        branch: &Ref,
    ) -> ApiResult<()> {
        let fresh;
        let actor = if let Some(credential) = credential {
            fresh = crate::revalidate_api_credential(conn, credential).await?;
            let original = actor.audit_actor();
            let current = fresh.audit_actor();
            if current.kind != original.kind || current.id != original.id {
                return Err(crate::unauthorized());
            }
            &fresh
        } else {
            actor
        };
        let auth = self.authorize(conn, actor, repo).await?;
        let resource = repositories::authz_repository(repo);
        if !self
            .authz
            .authorize(&auth.request(Action::RefPush, Resource::Ref(&resource, branch), None))
            .is_allowed()
        {
            return Err(DENIED);
        }
        Ok(())
    }

    async fn authorize(
        &self,
        conn: &mut PgConnection,
        actor: &Actor,
        repo: &repositories::RepositoryRow,
    ) -> ApiResult<facts::Facts> {
        if repo.status != RepositoryStatus::Active {
            return Err(NOT_FOUND);
        }
        let facts = facts::load_actor_in_transaction(conn, actor, repo.organization_id)
            .await?
            .ok_or(NOT_FOUND)?;
        if !self
            .authz
            .authorize(&facts.request(
                Action::RepositoryRead,
                Resource::Repository(&repositories::authz_repository(repo)),
                None,
            ))
            .is_allowed()
        {
            return Err(NOT_FOUND);
        }
        Ok(facts)
    }

    async fn write_parents(
        conn: &mut PgConnection,
        repository: Uuid,
        revision: &str,
        parents: &[String],
    ) -> ApiResult<()> {
        sqlx::query(
            "INSERT INTO scion_changeset_parents (repository_id, revision, position, parent)
             SELECT $1, $2, (ordinal - 1)::integer, parent
             FROM unnest($3::text[]) WITH ORDINALITY AS p(parent, ordinal)",
        )
        .bind(repository)
        .bind(revision)
        .bind(parents)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    async fn write_files(
        conn: &mut PgConnection,
        repository: Uuid,
        revision: &str,
        files: BTreeMap<String, FileEntry>,
    ) -> ApiResult<()> {
        let mut paths = Vec::with_capacity(files.len());
        let mut digests = Vec::with_capacity(files.len());
        let mut modes = Vec::with_capacity(files.len());
        for (path, file) in files {
            paths.push(path);
            digests.push(file.sha256);
            modes.push(file.executable);
        }
        sqlx::query(
            "INSERT INTO scion_changeset_files (repository_id, revision, path, digest, executable)
             SELECT $1, $2, path, digest, executable
             FROM unnest($3::text[], $4::text[], $5::boolean[]) AS f(path, digest, executable)",
        )
        .bind(repository)
        .bind(revision)
        .bind(&paths)
        .bind(&digests)
        .bind(&modes)
        .execute(&mut *conn)
        .await?;

        Ok(())
    }

    async fn files(
        conn: &mut PgConnection,
        repository: Uuid,
        revision: &str,
    ) -> ApiResult<BTreeMap<String, FileEntry>> {
        let rows: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT path, digest, executable FROM scion_changeset_files WHERE repository_id = $1 AND revision = $2",
        ).bind(repository).bind(revision).fetch_all(conn).await?;
        Ok(rows
            .into_iter()
            .map(|(path, sha256, executable)| (path, FileEntry { sha256, executable }))
            .collect())
    }
}

type PathChanges = BTreeMap<String, Option<(String, bool)>>;

fn publication_branch(repository: Uuid, reference: Option<&str>, exists: bool) -> Ref {
    Ref {
        repository,
        name: reference
            .unwrap_or("refs/heads/githearth-admission")
            .to_owned(),
        protection: None,
        exists,
    }
}

fn apply_changes(files: &mut BTreeMap<String, FileEntry>, edits: PathChanges) -> ApiResult<()> {
    for (path, entry) in edits {
        if let Some((sha256, executable)) = entry {
            files.insert(path, FileEntry { sha256, executable });
        } else if files.remove(&path).is_none() {
            return Err(crate::invalid());
        }
    }
    if files.keys().any(|path| {
        path.match_indices('/')
            .any(|(index, _)| files.contains_key(&path[..index]))
    }) {
        return Err(crate::invalid());
    }
    Ok(())
}
