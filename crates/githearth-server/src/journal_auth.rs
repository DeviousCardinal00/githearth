//! PostgreSQL is the trust root for journal bytes. Git must wait for the
//! preparation checkpoint before publishing refs.

use crate::AppState;
use crate::pushes::ReplayError;
use githearth_git::journal::{Frame, Journal, JournalError, Record};
use serde::{Deserialize, Serialize};
use sqlx::{Executor, PgConnection, PgPool, Postgres, pool::PoolConnection};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::time::{Instant, timeout, timeout_at};
use uuid::Uuid;

const LIVE_JOURNAL_LIMIT: u64 = 4 * 1024 * 1024;
const DATABASE_DEADLINE: Duration = Duration::from_secs(8);

fn database_timeout() -> ReplayError {
    sqlx::Error::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "journal checkpoint PostgreSQL deadline exceeded",
    ))
    .into()
}

/// Keep one pool slot across Git's preparation and outcome callbacks.
pub(crate) struct CheckpointConnection(Option<PoolConnection<Postgres>>);

impl CheckpointConnection {
    pub(crate) async fn reserve(pool: &PgPool) -> Result<Self, sqlx::Error> {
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
                    "BEGIN; SET LOCAL synchronous_commit = on; \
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

    async fn commit(mut self) -> Result<CheckpointConnection, ReplayError> {
        before_deadline(self.deadline, async {
            self.connection().execute("COMMIT").await?;
            Ok(())
        })
        .await?;
        Ok(self.connection.take().expect("checkpoint transaction open"))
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
) -> Result<(), JournalError> {
    let archives = journal.all_archived_frames()?;
    verify_chain(
        repository,
        archives.iter().chain(journal.live_frames()).chain(missing),
        Checkpoint::default(),
        checkpoint,
    )?;
    journal.use_verified_archive(archives);
    Ok(())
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
    let mut journal = Journal::inspect(path, true)?;
    let missing = missing_frame(head, journal.last_sequence(), checkpoint.sequence)?;
    authenticate_snapshot(&mut journal, repository, checkpoint, missing.as_ref())?;
    repair_tail(&mut journal, missing)?;
    journal.sync_live()?;
    Ok(journal.last_sequence())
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
    path: PathBuf,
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
    let journal = inspect(path).await?;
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
        let conn = tx.connection();
        let head = read_head(conn, repository, true).await?;
        let applied = crate::pushes::applied_through(conn, repository).await?;
        Ok((head, applied))
    })
    .await
}

pub(crate) async fn open_replay(
    state: &AppState,
    repository: Uuid,
) -> Result<(u64, Journal), ReplayError> {
    repair_checkpoint(
        &state.pool,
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
    let deadline = Instant::now() + DATABASE_DEADLINE;
    let connection = CheckpointConnection::reserve(pool).await?;
    let mut tx = CheckpointTransaction::begin(connection, deadline).await?;
    let (head, applied) = load_locked(&mut tx, repository).await?;
    let (tx, mut journal, missing) =
        open_locked(tx, path, repository, &head, applied, true).await?;
    // Replay can be cancelled. Apply the exceptional disk repair while the
    // caller still owns its maintenance permit and repository lock.
    repair_tail(&mut journal, missing)?;
    tx.commit().await?;
    Ok((applied, journal))
}

async fn checkpoint_frame(
    connection: CheckpointConnection,
    deadline: Instant,
    path: PathBuf,
    repository: Uuid,
    mut record: Record,
    write_guards: Option<Arc<dyn Send + Sync>>,
) -> Result<(CheckpointConnection, Journal, Frame), ReplayError> {
    let mut tx = CheckpointTransaction::begin(connection, deadline).await?;
    // The head row lock makes an earlier ambiguous COMMIT settle before we
    // pick a sequence. Recover its frame before checkpointing anything new.
    // A failed prepare stays denied, even if its COMMIT actually succeeded.
    let (head, applied) = load_locked(&mut tx, repository).await?;
    let (tx, mut journal, missing) =
        open_locked(tx, path, repository, &head, applied, false).await?;
    let prepare = move || {
        repair_tail(&mut journal, missing)?;
        // A complete frame or a new journal directory entry can survive a
        // process crash in cache. Sync both before replacing recovery bytes.
        journal.sync_live()?;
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
    before_deadline(tx.deadline, async {
        let conn = tx.connection();
        sqlx::query(
            "INSERT INTO repository_journal_prefixes (repository_id, sequence, digest) VALUES ($1, $2, $3)",
        )
        .bind(repository)
        .bind(sequence)
        .bind(checkpoint.digest.as_slice())
        .execute(&mut *conn)
        .await?;
        write_head(conn, repository, checkpoint, Some(&frame)).await
    })
    .await?;
    let connection = tx.commit().await?;
    Ok((connection, journal, frame))
}

pub(crate) async fn append_recovery_marker(
    pool: &PgPool,
    path: PathBuf,
    repository: Uuid,
    record: Record,
) -> Result<(), ReplayError> {
    let deadline = Instant::now() + DATABASE_DEADLINE;
    let connection = CheckpointConnection::reserve(pool).await?;
    let (_, mut journal, frame) =
        checkpoint_frame(connection, deadline, path, repository, record, None).await?;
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
) -> Result<(), ReplayError> {
    sqlx::query(
        "UPDATE repository_journal_heads SET legacy = false, sequence = $2, digest = $3, last_frame = $4 \
         WHERE repository_id = $1",
    )
    .bind(repository)
    .bind(checkpoint.sequence as i64)
    .bind(checkpoint.digest.as_slice())
    .bind(last.map(Frame::bytes))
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
        "SELECT repository_id FROM repository_journal_heads WHERE legacy ORDER BY repository_id",
    )
    .fetch_all(&state.pool)
    .await?;
    for repository in ids {
        let _guard = state.storage.lock_repository(repository).await?;
        let path = state.storage.repository_path(repository);
        let path = if path.is_dir() {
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
            write_head(&mut tx, repository, Checkpoint::default(), None).await?;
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
    let (journal, sequences, digests, checkpoint) = tokio::task::spawn_blocking(move || {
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
        for frame in archives.iter().chain(journal.live_frames()) {
            checkpoint.add(repository, frame)?;
            sequences.push(checkpoint.sequence as i64);
            digests.push(checkpoint.digest.to_vec());
        }
        journal.discard_torn_tail()?;
        Ok((journal, sequences, digests, checkpoint))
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
    write_head(conn, repository, checkpoint, journal.live_frames().last()).await
}

/// An unguessable, operation-scoped capability held by the Git child.
#[doc(hidden)]
pub struct Publication {
    repository: Uuid,
    operation: Uuid,
    actor: Uuid,
    principal: Option<githearth_git::journal::Principal>,
    origin: Option<githearth_git::journal::Origin>,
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
    connection: Option<CheckpointConnection>,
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
        connection: Option<CheckpointConnection>,
    ) -> crate::git_http::HookTokenGuard {
        let token = crate::git_http::new_hook_token();
        state
            .hook_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                token.clone(),
                crate::git_http::HookCapability::Journal(Arc::new(Self {
                    repository,
                    operation,
                    actor,
                    principal,
                    origin,
                    closed: AtomicBool::new(false),
                    transaction: tokio::sync::Mutex::new(TransactionState {
                        connection,
                        ..TransactionState::default()
                    }),
                    write_guards,
                })),
            );
        crate::git_http::HookTokenGuard::new(state.hook_tokens.clone(), token)
    }

    /// Receive-pack calls this at the end of pre-receive, after admission
    /// queries and before Git takes any ref transaction locks.
    pub(crate) async fn reserve(&self, pool: &PgPool) -> Result<(), String> {
        let mut transaction = self.transaction.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err("expired journal token".into());
        }
        transaction.connection = Some(CheckpointConnection::reserve(pool).await.map_err(|error| {
            tracing::warn!(repository_id = %self.repository, %error, "cannot reserve push checkpoint connection");
            "cannot reserve checkpoint connection".to_owned()
        })?);
        Ok(())
    }

    pub(crate) async fn close(&self) -> PublicationFinish {
        self.closed.store(true, Ordering::Release);
        match timeout(DATABASE_DEADLINE, self.transaction.lock()).await {
            Ok(mut transaction) => {
                transaction.connection.take();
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
                &mut transaction.connection,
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
        if let Err(error) = result {
            let message = error.to_string();
            if kind == Kind::Prepared {
                transaction.prepared_error = Some(error);
            }
            return Err(message);
        }
        transaction.pending = (kind == Kind::Prepared).then_some(updates);
        Ok(())
    }

    async fn append(
        &self,
        state: &AppState,
        connection: &mut Option<CheckpointConnection>,
        record: Record,
    ) -> Result<(), ReplayError> {
        let reserved = connection
            .take()
            .ok_or(ReplayError::Invalid("checkpoint connection is unavailable"))?;
        let (reserved, mut journal, frame) = checkpoint_frame(
            reserved,
            Instant::now() + DATABASE_DEADLINE,
            state.storage.repository_path(self.repository),
            self.repository,
            record,
            Some(self.write_guards.clone()),
        )
        .await?;
        *connection = Some(reserved);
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
        .map_err(|_| ReplayError::Invalid("journal write task panicked"))??;
        Ok(())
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
    let connection =
        tokio::runtime::Handle::current().block_on(CheckpointConnection::reserve(&state.pool))?;
    update_ref_expected_reserved(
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
        connection,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn update_ref_expected_reserved(
    state: &AppState,
    repository: Uuid,
    reference: &str,
    new_oid: &str,
    expected_old_oid: &str,
    operation: Uuid,
    actor: Uuid,
    origin: githearth_git::journal::Origin,
    timeout: Duration,
    write_guards: Arc<dyn Send + Sync>,
    connection: CheckpointConnection,
) -> Result<ReplayDisposition, ReplayError> {
    let journal = Publication::register(
        state,
        repository,
        operation,
        actor,
        None,
        Some(origin),
        write_guards,
        Some(connection),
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
