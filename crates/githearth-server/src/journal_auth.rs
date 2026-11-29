//! PostgreSQL is the trust root for journal bytes. Git must wait for the
//! preparation checkpoint before publishing refs.

use anyhow::Context;

use crate::AppState;
use crate::pushes::ReplayError;
use crate::storage_quota::{self, OrganizationStorage};
use githearth_git::journal::{Frame, Journal, JournalError, Record};
use serde::{Deserialize, Serialize};
use sqlx::{Executor, PgConnection, PgPool, Postgres, pool::PoolConnection};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::time::{Instant, timeout, timeout_at};
use uuid::Uuid;

// An empty committed/aborted frame, including a recovery target and
// maximum-width sequence fields, fits in this reservation.
const OUTCOME_RESERVE_BYTES: i64 = 512;
const LIVE_JOURNAL_LIMIT: u64 = 4 * 1024 * 1024;
const DATABASE_DEADLINE: Duration = Duration::from_secs(8);

fn database_timeout() -> ReplayError {
    sqlx::Error::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "journal checkpoint PostgreSQL deadline exceeded",
    ))
    .into()
}

/// Checkpoint SQL must be able to run while merge status writers wait on
/// the publication fence using the general pool.
pub(crate) fn checkpoint_pool(pool: &PgPool) -> PgPool {
    pool.options()
        .clone()
        .min_connections(0)
        .max_connections(4)
        .connect_lazy_with((*pool.connect_options()).clone())
}

struct CheckpointConnection(Option<PoolConnection<Postgres>>);

impl CheckpointConnection {
    async fn reserve(pool: &PgPool) -> Result<Self, sqlx::Error> {
        let connection = timeout(DATABASE_DEADLINE, pool.acquire())
            .await
            .map_err(|_| sqlx::Error::PoolTimedOut)??;
        Ok(Self(Some(connection)))
    }
}

impl Drop for CheckpointConnection {
    fn drop(&mut self) {
        if let Some(mut connection) = self.0.take() {
            // Bound SQLx's return-to-pool health check.
            tokio::spawn(timeout(DATABASE_DEADLINE, connection.return_to_pool()));
        }
    }
}

// Own the reserved slot across filesystem recovery. Any early exit, including
// cancellation or an unacknowledged COMMIT, closes the socket without waiting
// for PostgreSQL to answer a rollback or a pool health check.
struct CheckpointTransaction {
    connection: Option<CheckpointConnection>,
    deadline: Instant,
}

impl CheckpointTransaction {
    async fn begin(
        connection: CheckpointConnection,
        deadline: Instant,
    ) -> Result<Self, ReplayError> {
        let mut tx = Self {
            connection: Some(connection),
            deadline,
        };
        before_deadline(deadline, async {
            tx.connection()
                .execute(
                    "BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL synchronous_commit = on; \
                     SET LOCAL statement_timeout = '5s'; SET LOCAL lock_timeout = '3s'; \
                     SET LOCAL idle_in_transaction_session_timeout = '10s'",
                )
                .await?;
            Ok(())
        })
        .await?;
        Ok(tx)
    }

    fn connection(&mut self) -> &mut PgConnection {
        self.connection
            .as_mut()
            .and_then(|connection| connection.0.as_mut())
            .expect("checkpoint transaction open")
    }

    async fn commit(mut self) -> Result<(), ReplayError> {
        before_deadline(self.deadline, async {
            self.connection().execute("COMMIT").await?;
            Ok(())
        })
        .await?;
        drop(self.connection.take());
        Ok(())
    }
}

async fn before_deadline<T>(
    deadline: Instant,
    operation: impl Future<Output = Result<T, ReplayError>>,
) -> Result<T, ReplayError> {
    if Instant::now() >= deadline {
        return Err(database_timeout());
    }
    timeout_at(deadline, operation)
        .await
        .map_err(|_| database_timeout())?
}

impl Drop for CheckpointTransaction {
    fn drop(&mut self) {
        if let Some(connection) = self
            .connection
            .as_mut()
            .and_then(|connection| connection.0.take())
        {
            drop(connection.detach());
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub sequence: u64,
    pub digest: [u8; 32],
}

impl Checkpoint {
    fn add(&mut self, repository: Uuid, frame: &Frame) -> Result<(), JournalError> {
        if self.sequence.checked_add(1) != Some(frame.record().sequence) {
            return Err(unauthenticated(frame.record().sequence));
        }
        self.sequence = frame.record().sequence;
        self.digest = frame.chain_digest(repository, self.digest);
        Ok(())
    }
}

fn unauthenticated(sequence: u64) -> JournalError {
    JournalError::Unauthenticated { sequence }
}

impl From<JournalError> for ReplayError {
    fn from(error: JournalError) -> Self {
        Self::Journal(error)
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct Head {
    pub legacy: bool,
    sequence: i64,
    digest: Vec<u8>,
    last_frame: Option<Vec<u8>>,
}

impl Head {
    pub(crate) fn checkpoint(&self) -> Result<Checkpoint, ReplayError> {
        Ok(Checkpoint {
            sequence: self.sequence as u64,
            digest: self
                .digest
                .as_slice()
                .try_into()
                .map_err(|_| ReplayError::Invalid("invalid PostgreSQL checkpoint digest"))?,
        })
    }
}

pub(crate) async fn read_head(
    conn: &mut PgConnection,
    repository: Uuid,
    lock: bool,
) -> Result<Head, ReplayError> {
    let query = if lock {
        "SELECT legacy, sequence, digest, last_frame FROM repository_journal_heads \
         WHERE repository_id = $1 FOR UPDATE"
    } else {
        "SELECT legacy, sequence, digest, last_frame FROM repository_journal_heads \
         WHERE repository_id = $1"
    };
    Ok(sqlx::query_as(query)
        .bind(repository)
        .fetch_one(conn)
        .await?)
}

async fn prefix(
    conn: &mut PgConnection,
    repository: Uuid,
    sequence: u64,
) -> Result<Checkpoint, ReplayError> {
    if sequence == 0 {
        return Ok(Checkpoint::default());
    }
    let digest: Vec<u8> = sqlx::query_scalar(
        "SELECT digest FROM repository_journal_prefixes WHERE repository_id = $1 AND sequence = $2",
    )
    .bind(repository)
    .bind(sequence as i64)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| unauthenticated(sequence))?;
    Ok(Checkpoint {
        sequence,
        digest: digest
            .try_into()
            .map_err(|_| ReplayError::Invalid("invalid PostgreSQL prefix digest"))?,
    })
}

fn verify_chain<'a>(
    repository: Uuid,
    frames: impl IntoIterator<Item = &'a Frame>,
    mut checkpoint: Checkpoint,
    expected: Checkpoint,
) -> Result<(), JournalError> {
    for frame in frames {
        checkpoint.add(repository, frame)?;
    }
    if checkpoint != expected {
        return Err(unauthenticated(expected.sequence.max(checkpoint.sequence)));
    }
    Ok(())
}

pub(crate) fn verify_snapshot(
    path: &Path,
    repository: Uuid,
    checkpoint: Checkpoint,
) -> Result<Journal, JournalError> {
    let mut journal = Journal::inspect(path, false)?;
    if let Some(offset) = journal.torn_tail() {
        return Err(JournalError::TornTail { offset });
    }
    authenticate_snapshot(&mut journal, repository, checkpoint, None)?;
    Ok(journal)
}

fn authenticate_snapshot(
    journal: &mut Journal,
    repository: Uuid,
    checkpoint: Checkpoint,
    missing: Option<&Frame>,
) -> Result<i64, JournalError> {
    let archives = journal.all_archived_frames()?;
    verify_chain(
        repository,
        archives.iter().chain(journal.live_frames()).chain(missing),
        Checkpoint::default(),
        checkpoint,
    )?;
    let bytes = archives
        .iter()
        .chain(journal.live_frames())
        .chain(missing)
        .map(|frame| frame.bytes().len() as i64)
        .sum();
    journal.use_verified_archive(archives);
    Ok(bytes)
}

fn missing_frame(head: &Head, last: u64, expected: u64) -> Result<Option<Frame>, JournalError> {
    match expected.checked_sub(last) {
        Some(0) => Ok(None),
        Some(1) => Frame::decode(
            head.last_frame
                .as_deref()
                .ok_or_else(|| unauthenticated(expected))?,
        )
        .map(Some),
        _ => Err(unauthenticated(last.max(expected))),
    }
}

fn repair_tail(journal: &mut Journal, missing: Option<Frame>) -> Result<(), JournalError> {
    journal.discard_torn_tail()?;
    if let Some(frame) = missing {
        journal.append_frame(frame)?;
    }
    Ok(())
}

/// Repair under the drained backup fence using its exported head.
pub(crate) fn repair_snapshot(
    path: &Path,
    repository: Uuid,
    head: &Head,
    checkpoint: Checkpoint,
) -> Result<u64, JournalError> {
    let (journal, _) = repair_snapshot_and_measure(path, repository, head, checkpoint)?;
    Ok(journal.last_sequence())
}

fn repair_snapshot_and_measure(
    path: &Path,
    repository: Uuid,
    head: &Head,
    checkpoint: Checkpoint,
) -> Result<(Journal, i64), JournalError> {
    let mut journal = Journal::inspect(path, true)?;
    let missing = missing_frame(head, journal.last_sequence(), checkpoint.sequence)?;
    let bytes = authenticate_snapshot(&mut journal, repository, checkpoint, missing.as_ref())?;
    repair_tail(&mut journal, missing)?;
    journal.sync_live()?;
    Ok((journal, bytes))
}

async fn inspect(path: PathBuf) -> Result<Journal, ReplayError> {
    tokio::task::spawn_blocking(move || {
        if !path.join("githearth").is_dir() {
            return Err(JournalError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "repository journal directory is missing",
            )));
        }
        Journal::inspect(&path, true)
    })
    .await
    .map_err(|_| ReplayError::Invalid("journal read task panicked"))?
    .map_err(Into::into)
}

async fn open_locked(
    mut tx: CheckpointTransaction,
    journal: Journal,
    repository: Uuid,
    head: &Head,
    applied: u64,
    include_marker_targets: bool,
) -> Result<(CheckpointTransaction, Journal, Option<Frame>), ReplayError> {
    if head.legacy {
        return Err(ReplayError::Invalid(
            "legacy journal requires first-start re-anchoring",
        ));
    }
    let checkpoint = head.checkpoint()?;
    if applied > checkpoint.sequence {
        return Err(unauthenticated(applied).into());
    }
    let missing = missing_frame(head, journal.last_sequence(), checkpoint.sequence)?;
    let live = journal.live_frames().iter().chain(missing.as_ref());
    let first = live
        .clone()
        .next()
        .map_or(1, |frame| frame.record().sequence);
    if first > applied + 1 {
        return Err(unauthenticated(applied + 1).into());
    }
    let start = if include_marker_targets {
        live.filter(|frame| frame.record().sequence > applied)
            .filter_map(|frame| frame.record().prepared_sequence)
            .filter(|&sequence| sequence > 0 && sequence < first)
            .min()
            .unwrap_or(first)
    } else {
        first
    };
    let prior =
        before_deadline(tx.deadline, prefix(tx.connection(), repository, start - 1)).await?;
    let (journal, missing) = tokio::task::spawn_blocking(move || {
        let mut journal = journal;
        let archives = journal.archived_frames_from(start)?;
        verify_chain(
            repository,
            archives
                .iter()
                .chain(journal.live_frames())
                .chain(missing.as_ref()),
            prior,
            checkpoint,
        )?;
        journal.use_verified_archive(archives);
        Ok::<_, JournalError>((journal, missing))
    })
    .await
    .map_err(|_| ReplayError::Invalid("journal verification task panicked"))??;
    Ok((tx, journal, missing))
}

async fn load_locked(
    tx: &mut CheckpointTransaction,
    repository: Uuid,
) -> Result<(Head, u64), ReplayError> {
    before_deadline(tx.deadline, async {
        #[derive(sqlx::FromRow)]
        struct LockedHead {
            #[sqlx(flatten)]
            head: Head,
            journal_applied: i64,
        }
        let LockedHead {
            head,
            journal_applied,
        } = sqlx::query_as(
            "SELECT h.legacy, h.sequence, h.digest, h.last_frame, r.journal_applied \
             FROM repository_journal_heads h JOIN repositories r ON r.id = h.repository_id \
             WHERE h.repository_id = $1 FOR UPDATE OF h",
        )
        .bind(repository)
        .fetch_one(tx.connection())
        .await?;
        let applied = journal_applied as u64;
        Ok((head, applied))
    })
    .await
}

pub(crate) async fn open_replay(
    state: &AppState,
    repository: Uuid,
) -> Result<(u64, Journal), ReplayError> {
    repair_checkpoint(
        &state.checkpoint_pool,
        state.storage.repository_path(repository),
        repository,
    )
    .await
}

/// Restore the recoverable final frame before moving the directory. The caller
/// holds the repository guard across repair and any subsequent rename.
pub(crate) async fn repair_checkpoint(
    pool: &PgPool,
    path: PathBuf,
    repository: Uuid,
) -> Result<(u64, Journal), ReplayError> {
    let journal = inspect(path).await?;
    let deadline = Instant::now() + DATABASE_DEADLINE;
    let connection = CheckpointConnection::reserve(pool).await?;
    let mut tx = CheckpointTransaction::begin(connection, deadline).await?;
    let (head, applied) = load_locked(&mut tx, repository).await?;
    let (tx, mut journal, missing) =
        open_locked(tx, journal, repository, &head, applied, true).await?;
    // Replay can be cancelled. Apply the exceptional disk repair while the
    // caller still owns its maintenance permit and repository lock.
    repair_tail(&mut journal, missing)?;
    tx.commit().await?;
    Ok((applied, journal))
}

async fn checkpoint_frame(
    pool: &PgPool,
    path: PathBuf,
    repository: Uuid,
    mut record: Record,
    durable_sequence: Option<u64>,
    write_guards: Option<Arc<dyn Send + Sync>>,
    quota: Option<(&crate::config::Config, OrganizationStorage)>,
) -> Result<(Journal, Frame), ReplayError> {
    let journal = inspect(path).await?;
    let deadline = Instant::now() + DATABASE_DEADLINE;
    let connection = CheckpointConnection::reserve(pool).await?;
    let mut tx = CheckpointTransaction::begin(connection, deadline).await?;
    // The head row lock makes an earlier ambiguous COMMIT settle before we
    // pick a sequence. Recover its frame before checkpointing anything new.
    // A failed prepare stays denied, even if its COMMIT actually succeeded.
    let (head, applied) = load_locked(&mut tx, repository).await?;
    let (tx, mut journal, missing) =
        open_locked(tx, journal, repository, &head, applied, false).await?;
    let prepare = move || {
        let repaired = missing.is_some() || journal.torn_tail().is_some();
        repair_tail(&mut journal, missing)?;
        // Acknowledged frames within this publication are already durable.
        // Otherwise a prior writer could have died before syncing its tail.
        if repaired || durable_sequence != Some(journal.last_sequence()) {
            journal.sync_live()?;
        }
        journal.rotate(LIVE_JOURNAL_LIMIT, applied)?;
        Ok::<_, JournalError>((tx, journal))
    };
    let (mut tx, journal) = if let Some(guards) = write_guards {
        tokio::task::spawn_blocking(move || {
            let _guards = guards;
            prepare()
        })
        .await
        .map_err(|_| ReplayError::Invalid("journal recovery task panicked"))??
    } else {
        // The recovery marker caller holds the guards across this write.
        prepare()?
    };
    let mut checkpoint = head.checkpoint()?;
    record.sequence = checkpoint.sequence + 1;
    let sequence = i64::try_from(record.sequence)
        .map_err(|_| ReplayError::Invalid("journal sequence exhausted"))?;
    let frame = Frame::encode(record)?;
    checkpoint.add(repository, &frame)?;
    let reserved = outcome_reservation(Some(&frame));
    before_deadline(tx.deadline, async {
        if let Some((config, objects)) = quota {
            check_publication_quota(
                tx.connection(),
                repository,
                config,
                objects,
                frame.bytes().len() as u64 + reserved as u64,
            )
            .await?;
        }
        sqlx::query(
            "WITH prefix AS ( \
                 INSERT INTO repository_journal_prefixes (repository_id, sequence, digest) \
                 VALUES ($1, $2, $3) \
             ) UPDATE repository_journal_heads SET sequence = $2, digest = $3, last_frame = $4, \
                 journal_bytes = journal_bytes + octet_length($4::bytea), reserved_bytes = $5 \
             WHERE repository_id = $1",
        )
        .bind(repository)
        .bind(sequence)
        .bind(checkpoint.digest.as_slice())
        .bind(frame.bytes())
        .bind(reserved)
        .execute(tx.connection())
        .await?;
        Ok(())
    })
    .await?;
    tx.commit().await?;
    Ok((journal, frame))
}

fn outcome_reservation(frame: Option<&Frame>) -> i64 {
    if frame.is_some_and(|frame| frame.record().kind == githearth_git::journal::Kind::Prepared) {
        OUTCOME_RESERVE_BYTES
    } else {
        0
    }
}

async fn check_publication_quota(
    conn: &mut PgConnection,
    repository: Uuid,
    config: &crate::config::Config,
    objects: OrganizationStorage,
    growth: u64,
) -> Result<(), ReplayError> {
    let organization_limited = config.organization_quota_bytes > 0;
    if organization_limited {
        // Serialize competing preparations only through the checkpoint commit.
        // The read after this lock sees the previous preparation's commit.
        // Outcomes replace their reservation with a smaller charge.
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended(organization_id::text, 72)) \
             FROM repositories WHERE id = $1",
        )
        .bind(repository)
        .execute(&mut *conn)
        .await?;
    }
    let journal = storage_quota::journal_usage(conn, repository, organization_limited).await?;
    match objects.with_journal(journal, growth).refusal(
        config.repository_quota_bytes,
        config.organization_quota_bytes,
    ) {
        Some(reason) => Err(ReplayError::Quota(reason)),
        None => Ok(()),
    }
}

pub(crate) async fn append_recovery_marker(
    pool: &PgPool,
    path: PathBuf,
    repository: Uuid,
    record: Record,
) -> Result<(), ReplayError> {
    let (mut journal, frame) =
        checkpoint_frame(pool, path, repository, record, None, None, None).await?;
    // Replay owns the repository guard. Finish this exceptional write inline
    // so cancellation cannot leave an unguarded filesystem task behind.
    journal.append_frame(frame)?;
    Ok(())
}

async fn write_head(
    conn: &mut PgConnection,
    repository: Uuid,
    checkpoint: Checkpoint,
    last: Option<&Frame>,
    bytes: i64,
) -> Result<(), ReplayError> {
    sqlx::query(
        "UPDATE repository_journal_heads SET legacy = false, sequence = $2, digest = $3, last_frame = $4, \
             journal_bytes = $5, reserved_bytes = $6 WHERE repository_id = $1",
    )
    .bind(repository)
    .bind(checkpoint.sequence as i64)
    .bind(checkpoint.digest.as_slice())
    .bind(last.map(Frame::bytes))
    .bind(bytes)
    .bind(outcome_reservation(last))
    .execute(conn)
    .await?;
    Ok(())
}

/// Refuse cutover if a legacy server can still hand out write operations.
pub async fn require_legacy_cutover(
    pool: &PgPool,
    storage_root: &Path,
    legacy_writers_stopped: bool,
) -> anyhow::Result<()> {
    let run = storage_root.join("run");
    match std::fs::read_dir(&run) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with("hook-") && name.ends_with(".sock") {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(1),
                        tokio::net::UnixStream::connect(entry.path()),
                    )
                    .await
                    {
                        Ok(Err(error))
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::NotFound
                                    | std::io::ErrorKind::ConnectionRefused
                            ) => {}
                        _ => anyhow::bail!(
                            "cannot fence legacy hook service at {}",
                            entry.path().display()
                        ),
                    }
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let pending: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM repository_journal_heads WHERE legacy)")
            .fetch_one(pool)
            .await?;
    if pending && !legacy_writers_stopped {
        anyhow::bail!(
            "legacy journals require an offline cutover; stop all legacy writers and Git children, \
             then run serve --legacy-writers-stopped (ADR 0017)"
        );
    }
    Ok(())
}

/// Trust legacy bytes once, before the upgraded server accepts traffic.
/// Eligibility lives in PostgreSQL and cannot be reset by editing files.
pub async fn anchor_legacy_journals(
    state: &AppState,
    legacy_writers_stopped: bool,
) -> anyhow::Result<()> {
    require_legacy_cutover(
        &state.pool,
        &state.config.storage_root,
        legacy_writers_stopped,
    )
    .await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT repository_id FROM repository_journal_heads \
         WHERE legacy OR journal_bytes IS NULL ORDER BY repository_id",
    )
    .fetch_all(&state.pool)
    .await?;
    for repository in ids {
        let _guard = state.storage.lock_repository(repository).await?;
        let path = state.storage.repository_path(repository);
        let path = if path.is_dir() {
            Some(path)
        } else if let Some(path) = state.storage.retained_journal(repository)? {
            Some(path)
        } else {
            state
                .storage
                .find_trash(repository)?
                .map(|entry| entry.path)
        };
        let mut tx = state.pool.begin().await?;
        sqlx::query("SET LOCAL synchronous_commit = on")
            .execute(&mut *tx)
            .await?;
        let head = read_head(&mut tx, repository, true).await?;
        if !head.legacy {
            let uninitialized: bool = sqlx::query_scalar(
                "SELECT journal_bytes IS NULL FROM repository_journal_heads WHERE repository_id = $1",
            )
            .bind(repository)
            .fetch_one(&mut *tx)
            .await?;
            if uninitialized {
                let path = path.context("cannot initialize journal quota: storage missing")?;
                let checkpoint = head.checkpoint()?;
                let (journal, bytes) = tokio::task::spawn_blocking(move || {
                    repair_snapshot_and_measure(&path, repository, &head, checkpoint)
                })
                .await??;
                sqlx::query(
                    "UPDATE repository_journal_heads SET journal_bytes = $2, reserved_bytes = $3 \
                     WHERE repository_id = $1",
                )
                .bind(repository)
                .bind(bytes)
                .bind(outcome_reservation(journal.live_frames().last()))
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
            }
            continue;
        }
        let (status, applied, max_push): (String, i64, i64) = sqlx::query_as(
            "SELECT status, journal_applied, COALESCE((
                SELECT max(journal_sequence) FROM repository_pushes WHERE repository_id = $1
            ), 0) FROM repositories WHERE id = $1",
        )
        .bind(repository)
        .fetch_one(&mut *tx)
        .await?;
        if status == "active" && !state.storage.repository_path(repository).is_dir() {
            anyhow::bail!("cannot re-anchor active repository {repository}: storage missing");
        }
        if let Some(path) = path {
            anchor_legacy(&mut tx, path, repository, applied, max_push)
                .await
                .map_err(|error| {
                    anyhow::anyhow!("cannot re-anchor repository {repository}: {error}")
                })?;
        } else {
            write_head(&mut tx, repository, Checkpoint::default(), None, 0).await?;
        }
        tx.commit().await?;
        tracing::info!(repository_id = %repository, "anchored legacy push journal");
    }
    Ok(())
}

async fn anchor_legacy(
    conn: &mut PgConnection,
    path: PathBuf,
    repository: Uuid,
    applied: i64,
    max_push: i64,
) -> Result<(), ReplayError> {
    let (journal, sequences, digests, checkpoint, bytes) = tokio::task::spawn_blocking(move || {
        let mut journal = Journal::inspect(&path, true)?;
        let first = journal
            .live_frames()
            .first()
            .map_or(1, |frame| frame.record().sequence);
        if first > applied as u64 + 1 || journal.last_sequence() < applied.max(max_push) as u64 {
            return Err(unauthenticated(journal.last_sequence()));
        }
        journal.sync_live()?;
        let archives = journal.recover_legacy_archives()?;
        let mut checkpoint = Checkpoint::default();
        let mut sequences = Vec::new();
        let mut digests = Vec::new();
        let mut bytes = 0;
        for frame in archives.iter().chain(journal.live_frames()) {
            checkpoint.add(repository, frame)?;
            sequences.push(checkpoint.sequence as i64);
            digests.push(checkpoint.digest.to_vec());
            bytes += frame.bytes().len() as i64;
        }
        journal.discard_torn_tail()?;
        Ok((journal, sequences, digests, checkpoint, bytes))
    })
    .await
    .map_err(|_| ReplayError::Invalid("journal upgrade task panicked"))??;
    for (sequences, digests) in sequences.chunks(4096).zip(digests.chunks(4096)) {
        sqlx::query(
            "INSERT INTO repository_journal_prefixes (repository_id, sequence, digest) \
             SELECT $1, sequence, digest FROM unnest($2::bigint[], $3::bytea[]) AS frames(sequence, digest)",
        )
        .bind(repository)
        .bind(sequences)
        .bind(digests)
        .execute(&mut *conn)
        .await?;
    }
    write_head(
        conn,
        repository,
        checkpoint,
        journal.live_frames().last(),
        bytes,
    )
    .await
}

/// An unguessable, operation-scoped capability held by the Git child.
#[doc(hidden)]
pub struct Publication {
    repository: Uuid,
    operation: Uuid,
    actor: Uuid,
    principal: Option<githearth_git::journal::Principal>,
    origin: Option<githearth_git::journal::Origin>,
    object_usage: Arc<OnceLock<OrganizationStorage>>,
    quota_refusal: OnceLock<String>,
    closed: AtomicBool,
    transaction: tokio::sync::Mutex<TransactionState>,
    // An in-flight hook can outlive its Git child on timeout. The callback
    // owns both the repository lock and maintenance permit through its writes.
    write_guards: Arc<dyn Send + Sync>,
}

pub(crate) enum PublicationFinish {
    Drained(Option<ReplayError>),
    TimedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayDisposition {
    Inline,
    Reconcile,
}

#[derive(Default)]
struct TransactionState {
    durable_sequence: Option<u64>,
    pending: Option<Vec<githearth_git::journal::Update>>,
    prepared_error: Option<ReplayError>,
}

impl Publication {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn register(
        state: &AppState,
        repository: Uuid,
        operation: Uuid,
        actor: Uuid,
        principal: Option<githearth_git::journal::Principal>,
        origin: Option<githearth_git::journal::Origin>,
        write_guards: Arc<dyn Send + Sync>,
        object_usage: Arc<OnceLock<OrganizationStorage>>,
    ) -> (crate::git_http::HookTokenGuard, Arc<Self>) {
        let token = crate::git_http::new_hook_token();
        let publication = Arc::new(Self {
            repository,
            operation,
            actor,
            principal,
            origin,
            object_usage,
            quota_refusal: OnceLock::new(),
            closed: AtomicBool::new(false),
            transaction: tokio::sync::Mutex::new(TransactionState::default()),
            write_guards,
        });
        state
            .hook_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                token.clone(),
                crate::git_http::HookCapability::Journal(publication.clone()),
            );
        (
            crate::git_http::HookTokenGuard::new(state.hook_tokens.clone(), token),
            publication,
        )
    }

    pub(crate) fn quota_refusal(&self) -> Option<&str> {
        self.quota_refusal.get().map(String::as_str)
    }

    pub(crate) async fn close(&self) -> PublicationFinish {
        self.closed.store(true, Ordering::Release);
        match timeout(DATABASE_DEADLINE, self.transaction.lock()).await {
            Ok(mut transaction) => PublicationFinish::Drained(transaction.prepared_error.take()),
            Err(_) => {
                // The callback still holds the repository lock and the
                // maintenance permit through its last write.
                tracing::warn!(
                    repository_id = %self.repository,
                    operation_id = %self.operation,
                    "journal callback still running; reconciler will replay"
                );
                PublicationFinish::TimedOut
            }
        }
    }

    pub(crate) async fn journal(
        &self,
        state: &AppState,
        kind: githearth_git::journal::Kind,
        updates: Vec<githearth_git::journal::Update>,
    ) -> Result<(), String> {
        use githearth_git::journal::Kind;
        if updates.is_empty()
            || updates.iter().any(|update| {
                !crate::pushes::valid_ref_name(&update.reference)
                    || !crate::pushes::valid_oid(&update.old)
                    || !crate::pushes::valid_oid(&update.new)
            })
        {
            return Err("invalid journal ref updates".into());
        }
        let mut transaction = self.transaction.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err("expired journal token".into());
        }
        let (actor, principal, origin, record_updates) = if kind == Kind::Prepared {
            if transaction.pending.is_some() {
                return Err("previous ref transaction has no outcome".into());
            }
            (
                Some(self.actor),
                self.principal,
                self.origin,
                updates.clone(),
            )
        } else {
            match transaction.pending.as_ref() {
                Some(prepared) if prepared == &updates => {}
                None if kind == Kind::Aborted => return Ok(()),
                _ => return Err("outcome does not match the prepared ref transaction".into()),
            }
            (None, None, None, Vec::new())
        };
        let result = self
            .append(
                state,
                transaction.durable_sequence,
                Record {
                    sequence: 0,
                    operation: self.operation,
                    kind,
                    prepared_sequence: None,
                    actor,
                    principal,
                    origin,
                    updates: record_updates,
                },
            )
            .await;
        transaction.durable_sequence = match result {
            Ok(sequence) => Some(sequence),
            Err(error) => {
                let message = error.to_string();
                if let ReplayError::Quota(reason) = &error {
                    let _ = self.quota_refusal.set(reason.clone());
                }
                if kind == Kind::Prepared {
                    transaction.prepared_error = Some(error);
                }
                return Err(message);
            }
        };
        transaction.pending = (kind == Kind::Prepared).then_some(updates);
        Ok(())
    }

    async fn append(
        &self,
        state: &AppState,
        durable_sequence: Option<u64>,
        record: Record,
    ) -> Result<u64, ReplayError> {
        let quota = if record.kind == githearth_git::journal::Kind::Prepared
            && (state.config.repository_quota_bytes > 0
                || state.config.organization_quota_bytes > 0)
        {
            let objects = self
                .object_usage
                .get()
                .ok_or(ReplayError::Invalid("missing object usage"))?;
            Some((&state.config, *objects))
        } else {
            None
        };
        let (mut journal, frame) = checkpoint_frame(
            &state.checkpoint_pool,
            state.storage.repository_path(self.repository),
            self.repository,
            record,
            durable_sequence,
            Some(self.write_guards.clone()),
            quota,
        )
        .await?;
        if frame.record().kind == githearth_git::journal::Kind::Committed {
            crate::testseam::hold("JOURNAL_COMMITTED_CHECKPOINT").await;
        }
        // Reuse the verified journal under the repository guard after the
        // checkpoint commits. A crash here leaves a recoverable final frame.
        let guards = self.write_guards.clone();
        tokio::task::spawn_blocking(move || {
            let _guards = guards;
            journal.append_frame(frame)
        })
        .await
        .map_err(|_| ReplayError::Invalid("journal write task panicked"))?
        .map_err(Into::into)
    }
}

/// Publish a server-created ref update through the same checkpointed Git hook
/// as receive-pack. Run on a blocking worker with the held repository and write guards.
#[allow(clippy::too_many_arguments)]
pub fn update_ref_expected(
    state: &AppState,
    repository: Uuid,
    reference: &str,
    new_oid: &str,
    expected_old_oid: &str,
    operation: Uuid,
    actor: Uuid,
    origin: githearth_git::journal::Origin,
    timeout: std::time::Duration,
    write_guards: Arc<dyn Send + Sync>,
) -> Result<ReplayDisposition, ReplayError> {
    let objects = tokio::runtime::Handle::current()
        .block_on(storage_quota::publication_objects(state, repository))?;
    update_ref_expected_with_objects(
        state,
        repository,
        reference,
        new_oid,
        expected_old_oid,
        operation,
        actor,
        origin,
        timeout,
        write_guards,
        objects,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn update_ref_expected_with_objects(
    state: &AppState,
    repository: Uuid,
    reference: &str,
    new_oid: &str,
    expected_old_oid: &str,
    operation: Uuid,
    actor: Uuid,
    origin: githearth_git::journal::Origin,
    timeout: std::time::Duration,
    write_guards: Arc<dyn Send + Sync>,
    objects: OrganizationStorage,
) -> Result<ReplayDisposition, ReplayError> {
    let (journal, _) = Publication::register(
        state,
        repository,
        operation,
        actor,
        None,
        Some(origin),
        write_guards,
        Arc::new(OnceLock::from(objects)),
    );
    let result = githearth_git::merge::update_ref_expected_with_journal(
        &state.storage.repository_path(repository),
        &state.config.storage_root.join("hooks"),
        reference,
        new_oid,
        expected_old_oid,
        operation,
        actor,
        origin,
        timeout,
        Some((&state.hook_socket_path, journal.token())),
    );
    match tokio::runtime::Handle::current().block_on(journal.finish()) {
        PublicationFinish::Drained(prepared_error) => result
            .map(|()| ReplayDisposition::Inline)
            .map_err(|error| prepared_error.unwrap_or(ReplayError::Storage(error))),
        PublicationFinish::TimedOut => result
            .map(|()| ReplayDisposition::Reconcile)
            .map_err(|_| database_timeout()),
    }
}
