//! PostgreSQL is the trust root for journal bytes. Git must wait for the
//! preparation checkpoint before publishing refs.

use anyhow::Context;

use crate::AppState;
use crate::pushes::ReplayError;
use crate::storage_quota;
use githearth_git::journal::{Frame, Journal, JournalError, Kind, Record, Update};
use serde::{Deserialize, Serialize};
use sqlx::{Executor, PgConnection, PgPool, Postgres, pool::PoolConnection};
use std::collections::HashMap;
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
// Separate, per-repository headroom for reachability-reducing pushes while
// over quota. Existing journals do not consume this allowance at cutover.
const DELETION_BUDGET_BYTES: u64 = 4 * 1024 * 1024;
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
    pub erased: bool,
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
        "SELECT legacy, erased, sequence, digest, last_frame FROM repository_journal_heads \
         WHERE repository_id = $1 FOR UPDATE"
    } else {
        "SELECT legacy, erased, sequence, digest, last_frame FROM repository_journal_heads \
         WHERE repository_id = $1"
    };
    Ok(sqlx::query_as(query)
        .bind(repository)
        .fetch_one(conn)
        .await?)
}

pub(crate) async fn retire_erased(conn: &mut PgConnection, repository: Uuid) -> sqlx::Result<()> {
    sqlx::query_scalar::<_, Uuid>(
        "UPDATE repository_journal_heads SET erased = true, legacy = false, sequence = 0, \
         digest = DEFAULT, last_frame = NULL, journal_bytes = 0, reserved_bytes = 0, deletion_bytes = 0 \
         WHERE repository_id = $1 RETURNING repository_id",
    )
    .bind(repository)
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM repository_journal_prefixes WHERE repository_id = $1")
        .bind(repository)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM repository_quota_reservations WHERE repository_id = $1")
        .bind(repository)
        .execute(conn)
        .await?;
    Ok(())
}

// Format-5 archives can predate the erased flag. Restore verifies the dump
// before running any migrations on it.
pub(crate) async fn read_pre_erasure_head(
    conn: &mut PgConnection,
    repository: Uuid,
) -> Result<Head, ReplayError> {
    Ok(sqlx::query_as(
        "SELECT legacy, false AS erased, sequence, digest, last_frame \
         FROM repository_journal_heads WHERE repository_id = $1",
    )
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

/// Authenticate the complete replay view without repairing the storage copy.
pub(crate) fn inspect_recovery_records(
    path: &Path,
    repository: Uuid,
    head: &Head,
) -> Result<Vec<Record>, ReplayError> {
    let checkpoint = head.checkpoint()?;
    let mut journal = Journal::inspect(path, false)?;
    let missing = missing_frame(head, journal.last_sequence(), checkpoint.sequence)?;
    authenticate_snapshot(&mut journal, repository, checkpoint, missing.as_ref())?;
    Ok(journal
        .records_after(0)
        .cloned()
        .chain(missing.map(|frame| frame.record().clone()))
        .collect())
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
    verified: Option<Checkpoint>,
) -> Result<(CheckpointTransaction, Journal, Option<Frame>), ReplayError> {
    if head.legacy {
        return Err(ReplayError::Invalid(
            "legacy journal requires first-start re-anchoring",
        ));
    }
    if head.erased {
        return Err(ReplayError::Invalid("repository journal has been erased"));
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
    if !include_marker_targets && verified == Some(checkpoint) && missing.is_none() {
        return Ok((tx, journal, None));
    }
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
            "SELECT h.legacy, h.erased, h.sequence, h.digest, h.last_frame, r.journal_applied \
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
        open_locked(tx, journal, repository, &head, applied, true, None).await?;
    // Replay can be cancelled. Apply the exceptional disk repair while the
    // caller still owns its maintenance permit and repository lock.
    repair_tail(&mut journal, missing)?;
    tx.commit().await?;
    Ok((applied, journal))
}

struct AuthenticatedJournal {
    checkpoint: Checkpoint,
    journal: Journal,
}

async fn checkpoint_frame(
    pool: &PgPool,
    path: PathBuf,
    repository: Uuid,
    mut record: Record,
    previous: Option<AuthenticatedJournal>,
    write_guards: Option<Arc<dyn Send + Sync>>,
    quota: Option<(QuotaCharge, i64)>,
) -> Result<(AuthenticatedJournal, Frame), ReplayError> {
    let previous = if let Some(mut previous) = previous {
        tokio::task::spawn_blocking(move || {
            // Changed files go through full verification and tail recovery.
            Ok::<_, JournalError>(previous.journal.reopen_unchanged()?.then_some(previous))
        })
        .await
        .map_err(|_| ReplayError::Invalid("journal read task panicked"))??
    } else {
        None
    };
    let (journal, verified) = match previous {
        Some(previous) => (previous.journal, Some(previous.checkpoint)),
        None => (inspect(path).await?, None),
    };
    let deadline = Instant::now() + DATABASE_DEADLINE;
    let connection = CheckpointConnection::reserve(pool).await?;
    let mut tx = CheckpointTransaction::begin(connection, deadline).await?;
    // The head row lock makes an earlier ambiguous COMMIT settle before we
    // pick a sequence. Recover its frame before checkpointing anything new.
    // A failed prepare stays denied, even if its COMMIT actually succeeded.
    let (head, applied) = load_locked(&mut tx, repository).await?;
    let mut checkpoint = head.checkpoint()?;
    let (tx, mut journal, missing) =
        open_locked(tx, journal, repository, &head, applied, false, verified).await?;
    let already_durable = verified == Some(checkpoint);
    let prepare = move || {
        let repaired = missing.is_some() || journal.torn_tail().is_some();
        repair_tail(&mut journal, missing)?;
        // Acknowledged frames within this publication are already durable.
        // Otherwise a prior writer could have died before syncing its tail.
        if repaired || !already_durable {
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
    record.sequence = checkpoint.sequence + 1;
    let sequence = i64::try_from(record.sequence)
        .map_err(|_| ReplayError::Invalid("journal sequence exhausted"))?;
    let frame = Frame::encode(record)?;
    checkpoint.add(repository, &frame)?;
    let reserved = outcome_reservation(Some(&frame));
    before_deadline(tx.deadline, async {
        let deletion_charge = quota.map(|(charge, _)| match charge {
            QuotaCharge::Standard => 0,
            QuotaCharge::Deletion => frame.bytes().len() as i64 + reserved,
        });
        let result = sqlx::query(
            "WITH consumed AS ( \
                 UPDATE repository_quota_reservations SET journal_bytes = journal_bytes - $7, object_bytes = NULL \
                 WHERE repository_id = $1 AND operation_id = $8 AND expires_at > statement_timestamp() \
                   AND journal_bytes > $7 AND $7 >= octet_length($4::bytea) + $5::bigint \
                 RETURNING repository_id \
             ), exhausted AS ( \
                 DELETE FROM repository_quota_reservations \
                 WHERE repository_id = $1 AND operation_id = $8 AND expires_at > statement_timestamp() \
                   AND journal_bytes = $7 AND $7 >= octet_length($4::bytea) + $5::bigint \
                 RETURNING repository_id \
             ), prefix AS ( \
                 INSERT INTO repository_journal_prefixes (repository_id, sequence, digest) \
                 VALUES ($1, $2, $3) \
             ) UPDATE repository_journal_heads SET sequence = $2, digest = $3, last_frame = $4, \
                 journal_bytes = journal_bytes + octet_length($4::bytea), reserved_bytes = $5, \
                 deletion_bytes = CASE WHEN $6::bigint IS NULL THEN deletion_bytes \
                     WHEN $6 = 0 THEN 0 ELSE deletion_bytes + $6 END \
             WHERE repository_id = $1 AND ($7::bigint IS NULL OR EXISTS (SELECT 1 FROM consumed) \
                 OR EXISTS (SELECT 1 FROM exhausted))",
        )
        .bind(repository)
        .bind(sequence)
        .bind(checkpoint.digest.as_slice())
        .bind(frame.bytes())
        .bind(reserved)
        .bind(deletion_charge)
        .bind(quota.map(|(_, bytes)| bytes))
        .bind(frame.record().operation)
        .execute(tx.connection())
        .await?;
        if result.rows_affected() != 1 {
            return Err(ReplayError::Invalid("missing, expired or insufficient quota reservation"));
        }
        Ok(())
    })
    .await?;
    tx.commit().await?;
    Ok((
        AuthenticatedJournal {
            checkpoint,
            journal,
        },
        frame,
    ))
}

fn outcome_reservation(frame: Option<&Frame>) -> i64 {
    if frame.is_some_and(|frame| frame.record().kind == githearth_git::journal::Kind::Prepared) {
        OUTCOME_RESERVE_BYTES
    } else {
        0
    }
}

#[derive(Clone, Copy)]
enum QuotaCharge {
    Standard,
    Deletion,
}

struct QuotaReservation {
    // Git may prepare each ref separately or batch refs in one transaction.
    // Keep the unconsumed updates so every prepare is covered exactly once.
    updates: HashMap<String, (Update, i64)>,
    charge: QuotaCharge,
}

pub(crate) async fn append_checkpointed_record(
    pool: &PgPool,
    path: PathBuf,
    repository: Uuid,
    record: Record,
) -> Result<u64, ReplayError> {
    let (mut authenticated, frame) =
        checkpoint_frame(pool, path, repository, record, None, None, None).await?;
    // Replay owns the repository guard. Finish this exceptional write inline
    // so cancellation cannot leave an unguarded filesystem task behind.
    Ok(authenticated.journal.append_frame(frame)?)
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
        "SELECT h.repository_id FROM repository_journal_heads h \
         JOIN repositories r ON r.id = h.repository_id \
         JOIN organizations o ON o.id = r.organization_id \
         WHERE (h.legacy OR h.journal_bytes IS NULL) AND o.deleted_at IS NULL \
         ORDER BY h.repository_id",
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
        if head.erased {
            continue;
        }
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
    quota_refusal: OnceLock<String>,
    frame_too_large: AtomicBool,
    checkpoint_pool: PgPool,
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
    journal: Option<AuthenticatedJournal>,
    pending: Option<Vec<Update>>,
    quota: Option<QuotaReservation>,
    quota_cleanup_pending: bool,
    prepared_error: Option<ReplayError>,
}

impl Publication {
    pub(crate) fn register(
        state: &AppState,
        repository: Uuid,
        operation: Uuid,
        actor: Uuid,
        principal: Option<githearth_git::journal::Principal>,
        origin: Option<githearth_git::journal::Origin>,
        write_guards: Arc<dyn Send + Sync>,
    ) -> (crate::git_http::HookTokenGuard, Arc<Self>) {
        let token = crate::git_http::new_hook_token();
        let publication = Arc::new(Self {
            repository,
            operation,
            actor,
            principal,
            origin,
            quota_refusal: OnceLock::new(),
            frame_too_large: AtomicBool::new(false),
            checkpoint_pool: state.checkpoint_pool.clone(),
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

    pub(crate) fn operation(&self) -> Uuid {
        self.operation
    }

    pub(crate) fn quota_refusal(&self) -> Option<&str> {
        self.quota_refusal.get().map(String::as_str)
    }

    pub(crate) fn frame_too_large(&self) -> bool {
        self.frame_too_large.load(Ordering::Acquire)
    }

    pub(crate) async fn reserve_receive(
        &self,
        state: &AppState,
        organization: Uuid,
        object_bytes: u64,
        incoming_bytes: u64,
        updates: &[(Update, bool)],
    ) -> Result<(), String> {
        self.reserve(
            state,
            Some((organization, object_bytes, incoming_bytes)),
            updates,
        )
        .await
        .map_err(|error| {
            if let ReplayError::Quota(reason) = &error {
                let _ = self.quota_refusal.set(reason.clone());
            }
            error.to_string()
        })
    }

    async fn reserve(
        &self,
        state: &AppState,
        receive: Option<(Uuid, u64, u64)>,
        updates: &[(Update, bool)],
    ) -> Result<(), ReplayError> {
        if !quota_enabled(state) {
            return Ok(());
        }
        let deadline = Instant::now() + DATABASE_DEADLINE;
        before_deadline(deadline, async {
            let mut transaction = self.transaction.lock().await;
            if self.closed.load(Ordering::Acquire) || transaction.quota.is_some() {
                return Err(ReplayError::Invalid("publication cannot reserve quota"));
            }

            if updates.iter().any(|(update, _)| {
                !crate::pushes::valid_oid(&update.old) || !crate::pushes::valid_oid(&update.new)
            }) {
                return Err(ReplayError::Invalid("invalid journal object ids"));
            }
            // The widest possible sequence gives a safe upper bound for
            // any split into Git transactions, each with its own outcome.
            let mut prepared = self.prepared_record(Vec::new());
            prepared.sequence = i64::MAX as u64;
            let mut growth = 0i64;
            let mut reserved_updates = HashMap::with_capacity(updates.len());
            for (update, _) in updates {
                prepared.updates.push(update.clone());
                let bytes = Frame::encoded_len(&prepared) as i64 + OUTCOME_RESERVE_BYTES;
                let update = prepared.updates.pop().expect("one prepared update");
                growth += bytes;
                reserved_updates.insert(update.reference.clone(), (update, bytes));
            }
            if reserved_updates.len() != updates.len() {
                return Err(ReplayError::Invalid("duplicate ref updates in quota reservation"));
            }

            let organization = if state.config.organization_quota_bytes == 0 {
                None
            } else if let Some((organization, _, _)) = receive {
                Some(organization)
            } else {
                Some(
                    sqlx::query_scalar("SELECT organization_id FROM repositories WHERE id = $1")
                        .bind(self.repository)
                        .fetch_one(&state.checkpoint_pool)
                        .await?,
                )
            };
            let incoming = receive.map_or(0, |(_, _, incoming)| incoming);
            let target_objects = receive.map(|(_, bytes, _)| bytes);
            let projected_objects = target_objects
                .filter(|_| incoming > 0)
                .map(i64::try_from)
                .transpose()
                .map_err(|_| ReplayError::Invalid("object quota reservation exceeds bigint"))?;

            let mut deletion_allowed = false;
            loop {
                let connection = CheckpointConnection::reserve(&state.checkpoint_pool).await?;
                let mut tx = CheckpointTransaction::begin(connection, deadline).await?;
                if let Some(organization) = organization {
                    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 72))")
                        .bind(organization)
                        .execute(tx.connection())
                        .await?;
                }

                let mut usage = storage_quota::publication_usage(
                    state, tx.connection(), self.repository, organization, target_objects,
                )
                .await
                .map_err(storage_quota::accounting_error)?;
                usage.repository = usage.repository.saturating_add(growth as u64);
                let charge = match usage.refusal(
                    state.config.repository_quota_bytes,
                    state.config.organization_quota_bytes,
                ) {
                    None => QuotaCharge::Standard,
                    Some(reason) => {
                        if incoming != 0 {
                            tx.commit().await?;
                            return Err(ReplayError::Quota(reason));
                        }
                        let spent: i64 = sqlx::query_scalar(
                            "SELECT deletion_bytes FROM repository_journal_heads WHERE repository_id = $1",
                        )
                        .bind(self.repository)
                        .fetch_one(tx.connection())
                        .await?;
                        if spent as u64 + growth as u64 > DELETION_BUDGET_BYTES {
                            tx.commit().await?;
                            return Err(ReplayError::Quota(reason));
                        }
                        if !deletion_allowed {
                            tx.commit().await?;
                            if !reduces_reachability(state, self.repository, updates).await? {
                                return Err(ReplayError::Quota(reason));
                            }
                            deletion_allowed = true;
                            continue;
                        }
                        QuotaCharge::Deletion
                    }
                };
                if self.closed.load(Ordering::Acquire) {
                    return Err(ReplayError::Invalid("publication closed before quota reservation"));
                }

                // The repository guard lets a new publication replace a stale
                // reservation left by a failed or interrupted publication.
                sqlx::query(
                    "INSERT INTO repository_quota_reservations \
                         (repository_id, operation_id, object_bytes, journal_bytes, expires_at) \
                     VALUES ($1, $2, $3, $4, clock_timestamp() + make_interval(secs => $5)) \
                     ON CONFLICT (repository_id) DO UPDATE SET operation_id = EXCLUDED.operation_id, \
                         object_bytes = EXCLUDED.object_bytes, journal_bytes = EXCLUDED.journal_bytes, \
                         expires_at = EXCLUDED.expires_at",
                )
                .bind(self.repository)
                .bind(self.operation)
                .bind(projected_objects)
                .bind(growth)
                // Leave time for Git's deadline and for the final callback to drain.
                .bind((state.config.git_timeout_seconds + 2 * DATABASE_DEADLINE.as_secs()) as f64)
                .execute(tx.connection())
                .await?;
                transaction.quota_cleanup_pending = true;
                tx.commit().await?;
                transaction.quota = Some(QuotaReservation { updates: reserved_updates, charge });
                break;
            }
            Ok(())
        })
        .await
    }

    fn prepared_record(&self, updates: Vec<Update>) -> Record {
        Record {
            sequence: 0,
            operation: self.operation,
            kind: Kind::Prepared,
            prepared_sequence: None,
            actor: Some(self.actor),
            principal: self.principal,
            origin: self.origin,
            updates,
        }
    }

    pub(crate) async fn close(&self) -> PublicationFinish {
        self.closed.store(true, Ordering::Release);
        match timeout(DATABASE_DEADLINE, self.transaction.lock()).await {
            Ok(mut transaction) => {
                if transaction.quota_cleanup_pending {
                    let deadline = Instant::now() + DATABASE_DEADLINE;
                    let cleanup = before_deadline(deadline, async {
                        let connection =
                            CheckpointConnection::reserve(&self.checkpoint_pool).await?;
                        let mut tx = CheckpointTransaction::begin(connection, deadline).await?;
                        sqlx::query(
                            "DELETE FROM repository_quota_reservations WHERE repository_id = $1 AND operation_id = $2",
                        )
                        .bind(self.repository)
                        .bind(self.operation)
                        .execute(tx.connection())
                        .await?;
                        tx.commit().await
                    });
                    if let Err(error) = cleanup.await {
                        tracing::warn!(repository_id = %self.repository, operation_id = %self.operation,
                            %error, "quota reservation cleanup failed; reservation will expire");
                    }
                }
                transaction.quota = None;
                transaction.journal = None;
                PublicationFinish::Drained(transaction.prepared_error.take())
            }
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
        kind: Kind,
        updates: Vec<Update>,
    ) -> Result<(), String> {
        if updates.is_empty()
            || updates.iter().any(|update| {
                !crate::pushes::valid_ref_name(&update.reference)
                    || !crate::pushes::valid_oid(&update.old)
                    || !crate::pushes::valid_oid(&update.new)
            })
        {
            return Err("invalid journal ref updates".into());
        }
        if kind == Kind::Prepared && self.origin.is_some() {
            let updates = updates
                .iter()
                .cloned()
                .map(|update| (update, true))
                .collect::<Vec<_>>();
            if let Err(error) = self.reserve(state, None, &updates).await {
                let message = error.to_string();
                self.transaction.lock().await.prepared_error = Some(error);
                return Err(message);
            }
        }
        let mut transaction = self.transaction.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err("expired journal token".into());
        }
        let (record, charge) = if kind == Kind::Prepared {
            if transaction.pending.is_some() {
                return Err("previous ref transaction has no outcome".into());
            }
            let charge = if quota_enabled(state) {
                let reservation = transaction
                    .quota
                    .as_ref()
                    .ok_or("missing quota reservation")?;
                let bytes = updates.iter().try_fold(0, |bytes, update| {
                    match reservation.updates.get(&update.reference) {
                        Some((reserved, allocated)) if reserved == update => Ok(bytes + allocated),
                        _ => Err("ref transaction does not match its quota reservation"),
                    }
                })?;
                Some((reservation.charge, bytes))
            } else {
                None
            };
            (self.prepared_record(updates.clone()), charge)
        } else {
            match transaction.pending.as_ref() {
                Some(prepared) if prepared == &updates => {}
                None if kind == Kind::Aborted => return Ok(()),
                _ => return Err("outcome does not match the prepared ref transaction".into()),
            }
            (
                Record {
                    sequence: 0,
                    operation: self.operation,
                    kind,
                    prepared_sequence: None,
                    actor: None,
                    principal: None,
                    origin: None,
                    updates: Vec::new(),
                },
                None,
            )
        };
        let result = self
            .append(state, transaction.journal.take(), record, charge)
            .await;
        transaction.journal = match result {
            Ok(journal) => Some(journal),
            Err(error) => {
                let message = error.to_string();
                transaction.quota = None;
                if kind == Kind::Prepared {
                    if matches!(error, ReplayError::Journal(JournalError::TooLarge { .. })) {
                        self.frame_too_large.store(true, Ordering::Release);
                    }
                    transaction.prepared_error = Some(error);
                }
                return Err(message);
            }
        };
        if let Some(reservation) = transaction.quota.as_mut() {
            if kind == Kind::Prepared {
                for update in &updates {
                    reservation.updates.remove(&update.reference);
                }
                // The checkpoint deletes the row when it consumes the final allocation.
                if reservation.updates.is_empty() {
                    transaction.quota_cleanup_pending = false;
                }
            } else if reservation.updates.is_empty() {
                transaction.quota = None;
            }
        }
        transaction.pending = (kind == Kind::Prepared).then_some(updates);
        Ok(())
    }

    async fn append(
        &self,
        state: &AppState,
        previous: Option<AuthenticatedJournal>,
        record: Record,
        charge: Option<(QuotaCharge, i64)>,
    ) -> Result<AuthenticatedJournal, ReplayError> {
        let (mut authenticated, frame) = checkpoint_frame(
            &state.checkpoint_pool,
            state.storage.repository_path(self.repository),
            self.repository,
            record,
            previous,
            Some(self.write_guards.clone()),
            charge,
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
            authenticated.journal.append_frame(frame)?;
            Ok::<_, JournalError>(authenticated)
        })
        .await
        .map_err(|_| ReplayError::Invalid("journal write task panicked"))?
        .map_err(Into::into)
    }
}

fn quota_enabled(state: &AppState) -> bool {
    state.config.repository_quota_bytes > 0 || state.config.organization_quota_bytes > 0
}

async fn reduces_reachability(
    state: &AppState,
    repository: Uuid,
    updates: &[(Update, bool)],
) -> Result<bool, ReplayError> {
    let mut destinations = Vec::new();
    for (update, fast_forward) in updates {
        if update.new.bytes().all(|b| b == b'0') {
            continue;
        }
        if *fast_forward || update.old.bytes().all(|b| b == b'0') {
            return Ok(false);
        }
        destinations.push(update.new.clone());
    }
    if destinations.is_empty() {
        return Ok(true);
    }
    let path = state.storage.repository_path(repository);
    tokio::task::spawn_blocking(move || {
        githearth_git::layout::objects_already_reachable(&path, &destinations, DATABASE_DEADLINE)
    })
    .await
    .map_err(|_| ReplayError::Invalid("reachability check task panicked"))?
    .map_err(ReplayError::Storage)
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
    let (journal, _) = Publication::register(
        state,
        repository,
        operation,
        actor,
        None,
        Some(origin),
        write_guards,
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

#[cfg(test)]
mod tests {
    use super::*;

    async fn fixture() -> (
        crate::test_database::TestDb,
        tempfile::TempDir,
        AppState,
        Uuid,
        Uuid,
        Uuid,
    ) {
        let db = crate::test_database::TestDb::new().await;
        let directory = tempfile::tempdir().unwrap();
        let config = crate::config::Config {
            database_url: db.url.clone(),
            storage_root: directory.path().to_owned(),
            repository_quota_bytes: 0,
            organization_quota_bytes: 1024 * 1024,
            ..Default::default()
        };
        let state = AppState::new(db.pool.clone(), config).await.unwrap();
        let owner = sqlx::query_scalar(
            "INSERT INTO accounts (id, username, password_hash)
             VALUES (gen_random_uuid(), 'owner', 'unused') RETURNING id",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        let organization = sqlx::query_scalar(
            "INSERT INTO organizations (id, slug, name)
             VALUES (gen_random_uuid(), 'org', 'Organization') RETURNING id",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        let repository = sqlx::query_scalar(
            "INSERT INTO repositories (id, organization_id, name, created_by, operation_id, status, visibility)
             VALUES (gen_random_uuid(), $1, 'repo', $2, gen_random_uuid(), 'active', 'private') RETURNING id",
        )
        .bind(organization)
        .bind(owner)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        (db, directory, state, owner, organization, repository)
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
    async fn cutover_fences_legacy_hooks_and_authenticates_quota_backfill() {
        let (db, directory, state, owner, _, repository) = fixture().await;
        let legacy_socket = directory.path().join("run/hook-fixture.sock");
        let hook = tokio::net::UnixListener::bind(&legacy_socket).unwrap();
        let error = require_legacy_cutover(&db.pool, directory.path(), true)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot fence legacy hook service")
        );
        drop(hook);

        sqlx::query("UPDATE repository_journal_heads SET legacy = true WHERE repository_id = $1")
            .bind(repository)
            .execute(&db.pool)
            .await
            .unwrap();
        let error = anchor_legacy_journals(&state, false).await.unwrap_err();
        assert!(error.to_string().contains("offline cutover"));
        let error = anchor_legacy_journals(&state, true).await.unwrap_err();
        assert!(error.to_string().contains("storage missing"));

        let path = state
            .storage
            .create(
                repository,
                Uuid::new_v4(),
                githearth_git::layout::ObjectFormat::Sha1,
            )
            .unwrap();
        let update = Update {
            old: "0".repeat(40),
            new: "1".repeat(40),
            reference: "refs/heads/main".into(),
        };
        let mut journal = Journal::open(&path).unwrap();
        let operation = Uuid::new_v4();
        journal
            .append_prepared(operation, Some(owner), vec![update], None)
            .unwrap();
        journal.append_marker(operation, Kind::Committed).unwrap();
        let prepared = journal.live_frames()[0].bytes().to_vec();
        // Leave the live file intact as if the legacy writer stopped during rotation.
        let overlap = path.join("githearth/journal.1");
        std::fs::write(&overlap, &prepared[..prepared.len() / 2]).unwrap();
        anchor_legacy_journals(&state, true).await.unwrap();
        assert!(!overlap.exists());

        let log = path.join("githearth/journal");
        let complete = std::fs::read(&log).unwrap();
        let quota = || {
            sqlx::query_as::<_, (bool, i64, Option<i64>, i64)>(
                "SELECT legacy, sequence, journal_bytes, reserved_bytes
                 FROM repository_journal_heads WHERE repository_id = $1",
            )
            .bind(repository)
            .fetch_one(&db.pool)
        };
        assert_eq!(
            quota().await.unwrap(),
            (false, 2, Some(complete.len() as i64), 0)
        );

        // Simulate an authenticated head from before quota accounting and a
        // publication whose final frame only made it to PostgreSQL.
        sqlx::query(
            "UPDATE repository_journal_heads SET journal_bytes = NULL WHERE repository_id = $1",
        )
        .bind(repository)
        .execute(&db.pool)
        .await
        .unwrap();
        let torn = &complete[..complete.len() - 1];
        std::fs::write(&log, []).unwrap();
        let error = anchor_legacy_journals(&state, false).await.unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(JournalError::Unauthenticated { sequence: 2 })
        ));
        assert_eq!(quota().await.unwrap(), (false, 2, None, 0));
        assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);

        std::fs::write(&log, torn).unwrap();
        anchor_legacy_journals(&state, false).await.unwrap();
        assert_eq!(std::fs::read(&log).unwrap(), complete);
        assert_eq!(
            quota().await.unwrap(),
            (false, 2, Some(complete.len() as i64), 0)
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
    async fn expired_quota_cannot_advance_a_checkpoint_and_retry_releases_unused_bytes() {
        let (db, _directory, state, owner, organization, repository) = fixture().await;
        let path = state
            .storage
            .create(
                repository,
                Uuid::new_v4(),
                githearth_git::layout::ObjectFormat::Sha1,
            )
            .unwrap();
        let _guard = state.storage.lock_repository(repository).await.unwrap();
        let updates = ["first", "second"].map(|name| Update {
            old: "0".repeat(40),
            new: "1".repeat(40),
            reference: format!("refs/heads/{name}"),
        });
        let reservations = updates.clone().map(|update| (update, true));
        let register = || {
            Publication::register(
                &state,
                repository,
                Uuid::new_v4(),
                owner,
                None,
                None,
                Arc::new(()),
            )
        };
        let (_token, publication) = register();
        let duplicate = [reservations[0].clone(), reservations[0].clone()];
        assert!(
            publication
                .reserve_receive(&state, organization, 20, 10, &duplicate)
                .await
                .unwrap_err()
                .contains("duplicate ref updates")
        );
        publication
            .reserve_receive(&state, organization, 20, 10, &reservations)
            .await
            .unwrap();
        let changed = Update {
            new: "2".repeat(40),
            ..updates[0].clone()
        };
        assert!(
            publication
                .journal(&state, Kind::Prepared, vec![changed])
                .await
                .unwrap_err()
                .contains("does not match its quota reservation")
        );
        sqlx::query(
            "UPDATE repository_quota_reservations SET expires_at = now() - interval '1 day'
             WHERE repository_id = $1",
        )
        .bind(repository)
        .execute(&db.pool)
        .await
        .unwrap();
        assert!(
            publication
                .journal(&state, Kind::Prepared, vec![updates[0].clone()])
                .await
                .unwrap_err()
                .contains("expired or insufficient quota reservation")
        );
        let journal_state = || {
            sqlx::query_as::<_, (i64, i64, i64, i64)>(
                "SELECT sequence, journal_bytes, reserved_bytes,
                    (SELECT count(*) FROM repository_journal_prefixes WHERE repository_id = $1)
                 FROM repository_journal_heads WHERE repository_id = $1",
            )
            .bind(repository)
            .fetch_one(&db.pool)
        };
        assert_eq!(journal_state().await.unwrap(), (0, 0, 0, 0));
        assert_eq!(Journal::open(&path).unwrap().last_sequence(), 0);
        assert!(matches!(
            publication.close().await,
            PublicationFinish::Drained(Some(ReplayError::Invalid(_)))
        ));

        let (_retry_token, retry) = register();
        retry
            .reserve_receive(&state, organization, 20, 10, &reservations)
            .await
            .unwrap();
        retry
            .journal(&state, Kind::Prepared, vec![updates[0].clone()])
            .await
            .unwrap();
        let (projected, remaining): (Option<i64>, i64) = sqlx::query_as(
            "SELECT object_bytes, journal_bytes FROM repository_quota_reservations WHERE repository_id = $1",
        )
        .bind(repository)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(projected, None);
        assert!(remaining > OUTCOME_RESERVE_BYTES);
        let (_, bytes, reserved, prefixes) = journal_state().await.unwrap();
        assert!(bytes > 0);
        assert_eq!((reserved, prefixes), (OUTCOME_RESERVE_BYTES, 1));
        retry
            .journal(&state, Kind::Aborted, vec![updates[0].clone()])
            .await
            .unwrap();
        assert!(matches!(
            retry.close().await,
            PublicationFinish::Drained(None)
        ));
        let reservation_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM repository_quota_reservations WHERE repository_id = $1)",
        )
        .bind(repository)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert!(!reservation_exists);
        let journal = Journal::open(&path).unwrap();
        assert_eq!(journal.last_sequence(), 2);
        let bytes = journal
            .live_frames()
            .iter()
            .map(|frame| frame.bytes().len() as i64)
            .sum();
        assert_eq!(journal_state().await.unwrap(), (2, bytes, 0, 2));
    }

    #[test]
    fn snapshot_repair_requires_an_authenticated_final_frame() {
        let directory = tempfile::tempdir().unwrap();
        let storage = githearth_git::layout::Storage::open(directory.path()).unwrap();
        let repository = Uuid::new_v4();
        let path = storage
            .create(
                repository,
                Uuid::new_v4(),
                githearth_git::layout::ObjectFormat::Sha1,
            )
            .unwrap();
        let operation = Uuid::new_v4();
        let mut journal = Journal::open(&path).unwrap();
        journal
            .append_prepared(
                operation,
                Some(Uuid::new_v4()),
                vec![Update {
                    old: "0".repeat(40),
                    new: "1".repeat(40),
                    reference: "refs/heads/main".into(),
                }],
                None,
            )
            .unwrap();
        journal.append_marker(operation, Kind::Committed).unwrap();
        let mut checkpoint = Checkpoint::default();
        for frame in journal.live_frames() {
            checkpoint.add(repository, frame).unwrap();
        }
        let mut head = Head {
            legacy: false,
            erased: false,
            sequence: checkpoint.sequence as i64,
            digest: checkpoint.digest.to_vec(),
            last_frame: None,
        };
        let log = path.join("githearth/journal");
        let complete = std::fs::read(&log).unwrap();
        let torn = &complete[..complete.len() - 1];
        std::fs::write(&log, torn).unwrap();
        assert!(matches!(
            verify_snapshot(&path, repository, checkpoint),
            Err(JournalError::TornTail { .. })
        ));
        assert!(matches!(
            repair_snapshot(&path, repository, &head, checkpoint),
            Err(JournalError::Unauthenticated { sequence: 2 })
        ));

        head.last_frame = Some(journal.live_frames()[1].bytes().to_vec());
        assert!(matches!(
            repair_snapshot(&path, Uuid::new_v4(), &head, checkpoint),
            Err(JournalError::Unauthenticated { sequence: 2 })
        ));
        assert_eq!(std::fs::read(&log).unwrap(), torn);
        assert_eq!(
            repair_snapshot(&path, repository, &head, checkpoint).unwrap(),
            2
        );
        assert_eq!(std::fs::read(&log).unwrap(), complete);
        assert_eq!(
            verify_snapshot(&path, repository, checkpoint)
                .unwrap()
                .last_sequence(),
            2
        );

        std::fs::write(&log, []).unwrap();
        assert!(matches!(
            repair_snapshot(&path, repository, &head, checkpoint),
            Err(JournalError::Unauthenticated { sequence: 2 })
        ));
        assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);
    }
}
