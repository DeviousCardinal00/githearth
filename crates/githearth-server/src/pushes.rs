use githearth_core::ObjectId;
use githearth_git::journal::{Kind, Origin, Outcome, Principal, Record, classify};
use sqlx::{Connection, PgConnection};
use std::collections::{HashMap, HashSet};
use std::fmt;
use uuid::Uuid;

#[derive(Debug)]
pub enum PushError {
    Invalid(&'static str),
    Database(sqlx::Error),
}

impl fmt::Display for PushError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PushError::Invalid(msg) => write!(f, "invalid push record: {msg}"),
            PushError::Database(err) => write!(f, "database error: {err}"),
        }
    }
}

impl std::error::Error for PushError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PushError::Database(err) => Some(err),
            PushError::Invalid(_) => None,
        }
    }
}

impl From<sqlx::Error> for PushError {
    fn from(err: sqlx::Error) -> Self {
        PushError::Database(err)
    }
}

pub(crate) fn valid_oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn valid_ref_name(s: &str) -> bool {
    if let Some(tail) = s.strip_prefix("refs/heads/") {
        !tail.is_empty()
    } else if let Some(tail) = s.strip_prefix("refs/tags/") {
        !tail.is_empty()
    } else {
        false
    }
}

/// Records a committed push. Idempotent, and it never moves `journal_applied`: sequences are
/// not one-per-push (markers, interleaved pushes), so only the reconciler's in-order pass may
/// call [`advance`].
pub async fn apply_committed(
    conn: &mut PgConnection,
    repository_id: Uuid,
    prepared: &Record,
) -> Result<(bool, Vec<Uuid>), PushError> {
    if prepared.kind != Kind::Prepared {
        return Err(PushError::Invalid("kind must be Prepared"));
    }
    if prepared.updates.is_empty() {
        return Err(PushError::Invalid("updates must not be empty"));
    }
    let actor_id = prepared
        .actor
        .ok_or(PushError::Invalid("actor is required"))?;
    let actor = match prepared.principal {
        None => crate::AuditActor::account(actor_id),
        Some(Principal::ServiceAccount) => crate::AuditActor::service_account(actor_id),
        Some(Principal::Run { account }) => crate::AuditActor::run(actor_id, account),
    };
    for u in &prepared.updates {
        if !valid_oid(&u.old) {
            return Err(PushError::Invalid("invalid old OID"));
        }
        if !valid_oid(&u.new) {
            return Err(PushError::Invalid("invalid new OID"));
        }
        if u.old.len() != u.new.len() {
            return Err(PushError::Invalid("old and new OIDs differ in length"));
        }
        if !valid_ref_name(&u.reference) {
            return Err(PushError::Invalid(
                "ref must start with refs/heads/ or refs/tags/",
            ));
        }
    }

    let mut tx = conn.begin().await?;
    crate::locks::audit_actor(&mut tx, actor).await?;
    let rows_affected = sqlx::query(
        "INSERT INTO repository_pushes (repository_id, journal_sequence, operation_id, actor_id)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING",
    )
    .bind(repository_id)
    .bind(prepared.sequence as i64)
    .bind(prepared.operation)
    .bind(actor.id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let inserted = rows_affected > 0;
    let mut retargeted = Vec::new();

    if inserted {
        for u in &prepared.updates {
            sqlx::query(
                "INSERT INTO ref_updates (repository_id, journal_sequence, ref_name, old_oid, new_oid)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(repository_id)
            .bind(prepared.sequence as i64)
            .bind(&u.reference)
            .bind(&u.old)
            .bind(&u.new)
            .execute(&mut *tx)
            .await?;
        }
        // Lock affected pulls across all branches before changing auto-merges.
        let branches: Vec<&str> = prepared
            .updates
            .iter()
            .filter_map(|u| u.reference.strip_prefix("refs/heads/"))
            .collect();
        let locked_pulls = if branches.is_empty() {
            Vec::new()
        } else {
            crate::workflows::source_pushed(&mut tx, repository_id, &branches, None).await?
        };

        // A push to a pull request's source branch re-targets or cancels any
        // auto-merge on it (see `auto_merge::apply_source_update`). The re-targeted ids are
        // returned so the caller can re-drive their auto-merge afterward.
        let mut cancelled = Vec::new();
        for u in &prepared.updates {
            let update = crate::auto_merge::apply_source_update(
                &mut tx,
                &locked_pulls,
                repository_id,
                &u.reference,
                &u.old,
                &u.new,
                actor,
            )
            .await?;
            retargeted.extend(update.retargeted);
            cancelled.extend(update.cancelled);
        }

        crate::auto_merge::enqueue_source_rechecks(&mut tx, &mut retargeted, actor.id).await?;
        // A branch push may move the source branch of open pull requests, so
        // re-request reviews from the changed files' code owners.
        if !branches.is_empty() {
            // The source branch lives in `source_repository_id` (the repository
            // itself for a same-repository pull, the fork for a cross-repository
            // one), so a push there is what can move an open pull's head. Each
            // pull is scoped to its own (target) repository's organization, not
            // the repository that received the push.
            let pulls: Vec<(Uuid, Uuid)> = sqlx::query_as(
                "SELECT pr.id, r.organization_id FROM pull_requests pr \
                 JOIN repositories r ON r.id = pr.repository_id \
                 WHERE pr.source_repository_id = $1 AND pr.state = 'open' AND NOT pr.draft \
                   AND pr.source_branch = ANY($2) ORDER BY pr.id",
            )
            .bind(repository_id)
            .bind(&branches)
            .fetch_all(&mut *tx)
            .await?;
            for (pull_id, org_id) in pulls {
                crate::jobs::enqueue(
                    &mut tx,
                    Some(org_id),
                    "codeowners.request_reviews",
                    serde_json::json!({ "pull_request_id": pull_id }),
                    &pull_id.to_string(),
                    None,
                )
                .await?;
            }
        }
        let organization: Uuid =
            sqlx::query_scalar("SELECT organization_id FROM repositories WHERE id = $1")
                .bind(repository_id)
                .fetch_one(&mut *tx)
                .await?;
        crate::locks::audit_chains(
            &mut tx,
            std::iter::once(organization).chain(cancelled.iter().map(|&(_, org)| org)),
        )
        .await?;
        crate::auto_merge::audit_source_cancellations(&mut tx, cancelled, actor).await?;
        let audit_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO audit_events (id, organization_id, actor_id, actor_kind, actor_account_id, kind)
             VALUES ($1, $5, $2, $3, $4, 'repository.pushed')",
        )
        .bind(audit_id)
        .bind(actor.id)
        .bind(actor.kind)
        .bind(actor.account)
        .bind(organization)
        .execute(&mut *tx)
        .await?;
        let credential: Option<(String, Option<Uuid>)> = sqlx::query_as(
            "SELECT credential_kind, credential_id FROM push_credentials WHERE operation_id = $1",
        )
        .bind(prepared.operation)
        .fetch_optional(&mut *tx)
        .await?;
        let (credential_kind, credential_id) = match credential {
            Some((kind, id)) => (Some(kind), id),
            None => (None, None),
        };
        sqlx::query(
            "INSERT INTO outbox_events (id, organization_id, kind, payload)
             VALUES ($1, $3, 'repository.pushed', $2)",
        )
        .bind(audit_id)
        .bind(serde_json::json!({
            "repository_id": repository_id,
            "journal_sequence": prepared.sequence,
            "operation_id": prepared.operation,
            "actor_id": actor.id,
            "actor_kind": actor.kind,
            "actor_account_id": actor.account,
            "credential_kind": credential_kind,
            "credential_id": credential_id,
            "updates": prepared.updates.iter().map(|u| serde_json::json!({
                "ref": u.reference,
                "old": u.old,
                "new": u.new,
            })).collect::<Vec<_>>(),
        }))
        .bind(organization)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok((inserted, retargeted))
}

/// Declares every journal record up to `sequence` resolved. Reconciler only, in journal order.
pub async fn advance(
    conn: &mut PgConnection,
    repository_id: Uuid,
    sequence: u64,
) -> Result<(), PushError> {
    sqlx::query(
        "UPDATE repositories SET journal_applied = GREATEST(journal_applied, $1) WHERE id = $2",
    )
    .bind(sequence as i64)
    .bind(repository_id)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn applied_through(
    conn: &mut PgConnection,
    repository_id: Uuid,
) -> Result<u64, sqlx::Error> {
    let val: i64 = sqlx::query_scalar("SELECT journal_applied FROM repositories WHERE id = $1")
        .bind(repository_id)
        .fetch_one(conn)
        .await?;
    Ok(val as u64)
}

/// Deletes `push_credentials` rows older than one day whose push has already
/// been applied. Safety comes from the EXISTS(repository_pushes.operation_id =
/// push_credentials.operation_id) guard, which keeps any not-yet-applied
/// push's credential regardless of age. Rows without an applied push (a
/// refused or still-pending push) are kept.
pub async fn sweep_credentials(conn: &mut PgConnection) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        "DELETE FROM push_credentials
         WHERE created_at < now() - interval '1 day'
           AND EXISTS (
             SELECT 1 FROM repository_pushes p
             WHERE p.operation_id = push_credentials.operation_id
           )",
    )
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

// ---------------------------------------------------------------------------
// Journal replay (ADR 0003 "Recovery")
// ---------------------------------------------------------------------------

/// Resolve explicit and adjacent markers before considering legacy late markers.
fn journal_markers(
    records: &[Record],
    archived: usize,
    applied_through: u64,
) -> Result<HashMap<usize, usize>, githearth_git::journal::JournalError> {
    use githearth_git::journal::JournalError::InvalidMarker;

    let mut markers = HashMap::new();
    let mut late = Vec::new();
    let mut crosses_rotation = HashMap::new();
    for (index, record) in records.iter().enumerate() {
        let invalid = |reason| InvalidMarker {
            sequence: record.sequence,
            reason,
        };
        if record.kind == Kind::Prepared {
            if record.prepared_sequence.is_some() {
                return Err(invalid("a preparation cannot name another preparation"));
            }
            continue;
        }
        let prepared = if let Some(sequence) = record.prepared_sequence {
            if sequence == 0 || sequence >= record.sequence {
                return Err(invalid("invalid prepared sequence"));
            }
            if sequence < records[0].sequence {
                if index < archived || record.sequence <= applied_through {
                    // The preparation is before the suffix needed to verify
                    // the live markers that are still pending.
                    continue;
                }
                return Err(invalid("prepared sequence is missing"));
            }
            let prepared = records[..index]
                .binary_search_by_key(&sequence, |record| record.sequence)
                .map_err(|_| invalid("prepared sequence is missing"))?;
            if records[prepared].kind != Kind::Prepared
                || records[prepared].operation != record.operation
            {
                return Err(invalid("prepared sequence does not match the marker"));
            }
            if prepared < archived && index >= archived {
                crosses_rotation.insert(prepared, index);
                late.push((index, Some(prepared)));
            }
            prepared
        } else if index > 0
            && records[index - 1].kind == Kind::Prepared
            && records[index - 1].operation == record.operation
        {
            index - 1
        } else {
            late.push((index, None));
            continue;
        };
        if markers.insert(prepared, index).is_some() {
            return Err(invalid("multiple markers name the same preparation"));
        }
    }

    // An ordinary hook marker belongs to the adjacent preparation. A legacy
    // late marker may belong to any preceding attempt without such a marker
    // or a sequence-bound marker. Keep earlier candidates in the count even
    // after a legacy match, since old replay could append the same marker again.
    // A cross-rotation binding must also account for any earlier legacy
    // outcome of its archived preparation.
    let mut candidates: HashMap<_, HashSet<_>> = HashMap::new();
    let mut scanned = 0;
    for (marker, bound_preparation) in late {
        for (index, record) in records.iter().enumerate().take(marker).skip(scanned) {
            if record.kind == Kind::Prepared
                && (!markers.contains_key(&index) || crosses_rotation.contains_key(&index))
            {
                candidates
                    .entry(record.operation)
                    .or_default()
                    .insert(index);
            }
        }
        scanned = marker + 1;
        let record = &records[marker];
        let Some(candidates) = candidates.get_mut(&record.operation) else {
            // An orphan marker can follow a rotated preparation or a failed
            // hook that aborted before writing a preparation.
            continue;
        };
        if let Some(prepared) = bound_preparation {
            // A live bound marker ends the interval during which an older
            // legacy marker could have resolved its archived preparation.
            candidates.remove(&prepared);
            continue;
        }
        let mut pending = candidates.iter();
        let Some(&prepared) = pending.next() else {
            continue;
        };
        if pending.next().is_some() {
            return Err(InvalidMarker {
                sequence: record.sequence,
                reason: "ambiguous legacy outcome marker for multiple preparations with the same operation",
            });
        }
        if let Some(&bound) = crosses_rotation.get(&prepared) {
            return Err(InvalidMarker {
                sequence: records[bound].sequence,
                reason: "multiple markers name the same preparation",
            });
        }
        let first = *markers.entry(prepared).or_insert(marker);
        if records[first].kind != record.kind {
            return Err(InvalidMarker {
                sequence: record.sequence,
                reason: "conflicting legacy outcome markers for the same preparation",
            });
        }
    }
    Ok(markers)
}

type JournalOutcomes = HashMap<usize, (Outcome, Option<usize>)>;

/// Resolve preparations and verify the retained history of any ref with a
/// sequence-bound, late, or inferred outcome, starting at its first retained
/// old value and ending at the live ref. Aborts leave the current value in place.
pub(crate) fn journal_outcomes(
    journal: &githearth_git::journal::Journal,
    records: &[Record],
    refs_now: &HashMap<String, ObjectId>,
    repository: Uuid,
    applied_through: u64,
) -> Result<JournalOutcomes, ReplayError> {
    let mut archived = Vec::new();
    if let Some(first) = records.first()
        && let Some(target) = records
            .iter()
            .filter(|record| record.sequence > applied_through)
            .filter_map(|record| record.prepared_sequence)
            .filter(|&sequence| sequence > 0 && sequence < first.sequence)
            .min()
    {
        archived = journal
            .archived_records_from(target)
            .map_err(ReplayError::Journal)?;
    }
    let live_start = archived.len();
    let history = if live_start == 0 {
        records
    } else {
        archived.extend_from_slice(records);
        &archived
    };
    let markers =
        journal_markers(history, live_start, applied_through).map_err(ReplayError::Journal)?;
    let mut outcomes = HashMap::new();
    let mut history_outcomes = Vec::new();
    let mut history_refs = HashMap::new();
    for (index, record) in history.iter().enumerate() {
        if record.kind != Kind::Prepared {
            continue;
        }
        let marker = markers.get(&index).copied();
        if index < live_start && marker.is_none() {
            continue;
        }
        let adjacent = marker.filter(|&position| position == index + 1);
        let outcome = classify(
            record,
            marker.map(|position| history[position].kind),
            refs_now,
        );
        if marker.is_some_and(|position| {
            position >= live_start
                && (position != index + 1 || history[position].prepared_sequence.is_some())
        }) || matches!(
            outcome,
            Outcome::CommittedMarkerLost | Outcome::AbortedMarkerLost
        ) {
            for update in &record.updates {
                history_refs
                    .entry(update.reference.as_str())
                    .or_insert((record.sequence, None));
            }
        }
        history_outcomes.push((record, outcome));
        if index >= live_start {
            outcomes.insert(
                index - live_start,
                (outcome, adjacent.map(|position| position - live_start)),
            );
        }
    }

    if history_refs.is_empty() {
        return Ok(outcomes);
    }
    for (record, outcome) in history_outcomes {
        for update in &record.updates {
            let Some((sequence, tip)) = history_refs.get_mut(update.reference.as_str()) else {
                continue;
            };
            if *tip.get_or_insert(update.old.as_str()) != update.old || outcome == Outcome::Diverged
            {
                return Err(ReplayError::Diverged {
                    repository,
                    sequence: *sequence,
                });
            }
            if matches!(outcome, Outcome::Committed | Outcome::CommittedMarkerLost) {
                *tip = Some(update.new.as_str());
            }
        }
    }
    let divergent = history_refs
        .into_iter()
        .filter_map(|(reference, (sequence, tip))| {
            let tip = tip.expect("a retained preparation names the ref");
            let matches = match refs_now.get(reference) {
                Some(oid) => oid.to_string() == tip,
                None => tip.bytes().all(|byte| byte == b'0'),
            };
            (!matches).then_some(sequence)
        })
        .min();
    if let Some(sequence) = divergent {
        return Err(ReplayError::Diverged {
            repository,
            sequence,
        });
    }
    Ok(outcomes)
}

#[derive(Debug, Default)]
pub struct ReplaySummary {
    pub committed: usize,
    pub aborted: usize,
}

#[derive(Debug)]
pub enum ReplayError {
    Diverged { repository: Uuid, sequence: u64 },
    Journal(githearth_git::journal::JournalError),
    Storage(githearth_git::StorageError),
    Database(sqlx::Error),
    Invalid(&'static str),
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReplayError::Diverged {
                repository,
                sequence,
            } => write!(
                f,
                "repository {repository} diverged at journal sequence {sequence}; repair required"
            ),
            ReplayError::Journal(e) => write!(f, "journal error: {e}"),
            ReplayError::Storage(e) => write!(f, "storage error: {e}"),
            ReplayError::Database(e) => write!(f, "database error: {e}"),
            ReplayError::Invalid(m) => write!(f, "invalid journal record: {m}"),
        }
    }
}

impl std::error::Error for ReplayError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ReplayError::Journal(e) => Some(e),
            ReplayError::Storage(e) => Some(e),
            ReplayError::Database(e) => Some(e),
            ReplayError::Diverged { .. } | ReplayError::Invalid(_) => None,
        }
    }
}

impl From<sqlx::Error> for ReplayError {
    fn from(e: sqlx::Error) -> Self {
        ReplayError::Database(e)
    }
}

impl From<PushError> for ReplayError {
    fn from(e: PushError) -> Self {
        match e {
            PushError::Database(e) => ReplayError::Database(e),
            PushError::Invalid(m) => ReplayError::Invalid(m),
        }
    }
}

/// Replays journal records newer than the repository's high-water mark into
/// PostgreSQL, exactly per ADR 0003.  The caller must already hold the
/// per-repository lock.
pub async fn replay(
    state: &crate::AppState,
    repository: Uuid,
) -> Result<ReplaySummary, ReplayError> {
    let (summary, retargeted) = replay_metadata(state, repository).await?;
    redrive_auto_merges(state, retargeted).await;
    Ok(summary)
}

/// Use when the caller may hold the target repository lock needed to fetch
/// a fork head during auto-merge.
pub(crate) async fn replay_with_deferred_auto_merge(
    state: &crate::AppState,
    repository: Uuid,
) -> Result<ReplaySummary, ReplayError> {
    let (summary, retargeted) = replay_metadata(state, repository).await?;
    if !retargeted.is_empty() {
        let state = state.clone();
        tokio::spawn(async move { redrive_auto_merges(&state, retargeted).await });
    }
    Ok(summary)
}

async fn replay_metadata(
    state: &crate::AppState,
    repository: Uuid,
) -> Result<(ReplaySummary, Vec<Uuid>), ReplayError> {
    let mut conn = state.pool.acquire().await?;
    let applied = applied_through(&mut conn, repository).await?;
    drop(conn);

    let storage = state.storage.clone();
    let repo_path = storage.repository_path(repository);

    let (records, outcomes) = tokio::task::spawn_blocking(move || {
        let journal =
            githearth_git::journal::Journal::open(&repo_path).map_err(ReplayError::Journal)?;
        let records: Vec<Record> = journal.records_after(0).cloned().collect();
        let refs_now =
            githearth_git::layout::read_refs(&repo_path).map_err(ReplayError::Storage)?;
        let outcomes = if records
            .last()
            .is_some_and(|record| record.sequence > applied)
        {
            journal_outcomes(&journal, &records, &refs_now, repository, applied)?
        } else {
            HashMap::new()
        };
        Ok::<_, ReplayError>((records, outcomes))
    })
    .await
    .map_err(|_| ReplayError::Invalid("journal task panicked"))??;

    let mut summary = ReplaySummary::default();
    let mut retargeted = Vec::new();
    let mut i = records.partition_point(|record| record.sequence <= applied);
    if i == records.len() {
        return Ok((summary, retargeted));
    }
    let mut conn = state.pool.acquire().await?;
    while i < records.len() {
        let prepared = records[i].clone();
        if prepared.kind != Kind::Prepared {
            // A resolved marker with no preceding prepared record: skip past it.
            advance(&mut conn, repository, prepared.sequence).await?;
            i += 1;
            continue;
        }
        let (outcome, adjacent) = outcomes[&i];
        let recovered_kind = match outcome {
            Outcome::CommittedMarkerLost => Some(Kind::Committed),
            Outcome::AbortedMarkerLost => Some(Kind::Aborted),
            _ => None,
        };
        if let Some(kind) = recovered_kind {
            append_recovered_marker(
                &state.storage,
                repository,
                prepared.operation,
                prepared.sequence,
                kind,
            )
            .await?;
        }
        match outcome {
            Outcome::Committed | Outcome::CommittedMarkerLost => {
                match prepared.origin {
                    Some(Origin::Merge) => {
                        crate::merge::apply_merge_record(
                            &mut conn,
                            repository,
                            &prepared,
                            state.config.housekeeping_pin_retention_days,
                        )
                        .await?;
                    }
                    Some(Origin::Suggestion) => {
                        crate::pulls::apply_suggestion_record(&mut conn, repository, &prepared)
                            .await?;
                    }
                    None => {
                        retargeted
                            .extend(apply_committed(&mut conn, repository, &prepared).await?.1);
                    }
                }
                summary.committed += 1;
            }
            Outcome::Aborted | Outcome::AbortedMarkerLost => summary.aborted += 1,
            Outcome::Diverged => {
                tracing::error!(
                    repository_id = %repository,
                    sequence = prepared.sequence,
                    "journal replay diverged; repository needs repair"
                );
                return Err(ReplayError::Diverged {
                    repository,
                    sequence: prepared.sequence,
                });
            }
        }
        // A late marker can follow other unapplied transactions. Only an
        // adjacent marker can be advanced over along with its preparation.
        let through = adjacent.unwrap_or(i);
        advance(&mut conn, repository, records[through].sequence).await?;
        i = through + 1;
    }
    Ok((summary, retargeted))
}

async fn redrive_auto_merges(state: &crate::AppState, retargeted: Vec<Uuid>) {
    // A push that re-targeted an auto-merge (the enabler's own push) must
    // re-drive it so a now-mergeable pull request raises its intent right away
    // instead of waiting for a merge worker pass.
    for pull_request_id in retargeted {
        crate::merge_worker::recheck_pull(state, pull_request_id).await;
    }
}

async fn append_recovered_marker(
    storage: &std::sync::Arc<githearth_git::layout::Storage>,
    repository: Uuid,
    operation: Uuid,
    prepared_sequence: u64,
    kind: Kind,
) -> Result<u64, ReplayError> {
    let storage = storage.clone();
    let repo_path = storage.repository_path(repository);
    tokio::task::spawn_blocking(move || {
        let mut journal =
            githearth_git::journal::Journal::open(&repo_path).map_err(ReplayError::Journal)?;
        journal
            .append_recovered_marker(operation, kind, prepared_sequence)
            .map_err(ReplayError::Journal)
    })
    .await
    .map_err(|_| ReplayError::Invalid("journal task panicked"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn legacy_late_marker_requires_an_unambiguous_preparation() {
        use githearth_git::journal::{Journal, JournalError};

        for sibling_has_marker in [true, false] {
            let directory = tempfile::tempdir().unwrap();
            std::fs::create_dir(directory.path().join("githearth")).unwrap();
            let mut journal = Journal::open(directory.path()).unwrap();
            let operation = Uuid::new_v4();
            let other = Uuid::new_v4();
            journal
                .append_prepared(operation, None, vec![], None)
                .unwrap();
            journal
                .append_prepared(operation, None, vec![], None)
                .unwrap();
            if sibling_has_marker {
                journal.append_marker(operation, Kind::Committed).unwrap();
            }
            journal.append_prepared(other, None, vec![], None).unwrap();
            journal.append_marker(other, Kind::Committed).unwrap();
            let sequence = journal.append_marker(operation, Kind::Aborted).unwrap();
            journal.append_marker(operation, Kind::Aborted).unwrap();
            let records: Vec<_> = journal.records_after(0).cloned().collect();
            if sibling_has_marker {
                let markers = journal_markers(&records, 0, 0).unwrap();
                assert_eq!(records[markers[&0]].sequence, sequence);
                assert_eq!(markers[&1], 2);
            } else {
                let error = journal_markers(&records, 0, 0).unwrap_err();
                assert!(matches!(
                    error,
                    JournalError::InvalidMarker { sequence: rejected, .. } if rejected == sequence
                ));
                assert!(
                    error
                        .to_string()
                        .contains("ambiguous legacy outcome marker")
                );
            }
        }
    }

    #[test]
    fn push_error_display_source_and_from() {
        assert_eq!(
            PushError::Invalid("bad").to_string(),
            "invalid push record: bad"
        );
        let db = PushError::Database(sqlx::Error::RowNotFound);
        assert!(db.to_string().contains("database error"));
        assert!(db.source().is_some());
        assert!(PushError::Invalid("x").source().is_none());
        assert!(matches!(
            PushError::from(sqlx::Error::RowNotFound),
            PushError::Database(_)
        ));
    }

    #[test]
    fn cross_rotation_marker_cannot_resolve_a_preparation_with_a_legacy_outcome() {
        use githearth_git::journal::{Journal, JournalError};

        let directory = tempfile::tempdir().unwrap();
        std::fs::create_dir(directory.path().join("githearth")).unwrap();
        let mut journal = Journal::open(directory.path()).unwrap();
        let operation = Uuid::new_v4();
        let other = Uuid::new_v4();
        let prepared = journal
            .append_prepared(operation, None, vec![], None)
            .unwrap();
        journal.append_prepared(other, None, vec![], None).unwrap();
        journal.append_marker(other, Kind::Committed).unwrap();
        let legacy = journal.append_marker(operation, Kind::Aborted).unwrap();
        let forged = journal
            .append_recovered_marker(operation, Kind::Aborted, prepared)
            .unwrap();
        journal.rotate(0, legacy).unwrap();
        let records: Vec<_> = journal.records_after(0).cloned().collect();
        assert!(matches!(
            journal_outcomes(&journal, &records, &HashMap::new(), Uuid::new_v4(), 0),
            Err(ReplayError::Journal(JournalError::InvalidMarker {
                sequence,
                reason: "multiple markers name the same preparation",
            })) if sequence == forged
        ));
    }

    #[test]
    fn replay_error_display_source_and_from() {
        let id = Uuid::new_v4();
        let diverged = ReplayError::Diverged {
            repository: id,
            sequence: 7,
        };
        assert!(diverged.to_string().contains(&id.to_string()));
        assert!(diverged.source().is_none());

        let journal = ReplayError::Journal(githearth_git::journal::JournalError::Io(
            std::io::Error::other("io"),
        ));
        assert!(journal.to_string().contains("journal error"));
        assert!(journal.source().is_some());

        let storage = ReplayError::Storage(githearth_git::StorageError::Invalid("s".into()));
        assert!(storage.to_string().contains("storage error"));
        assert!(storage.source().is_some());

        let db = ReplayError::Database(sqlx::Error::RowNotFound);
        assert!(db.to_string().contains("database error"));
        assert!(db.source().is_some());

        let invalid = ReplayError::Invalid("m");
        assert!(invalid.to_string().contains("invalid journal record"));
        assert!(invalid.source().is_none());

        assert!(matches!(
            ReplayError::from(sqlx::Error::RowNotFound),
            ReplayError::Database(_)
        ));
        assert!(matches!(
            ReplayError::from(PushError::Invalid("m")),
            ReplayError::Invalid(_)
        ));
        assert!(matches!(
            ReplayError::from(PushError::Database(sqlx::Error::RowNotFound)),
            ReplayError::Database(_)
        ));
    }

    #[test]
    fn valid_oid_and_ref_name_rules() {
        assert!(valid_oid(&"a".repeat(40)));
        assert!(valid_oid(&"b".repeat(64)));
        assert!(!valid_oid("short"));
        assert!(!valid_oid(&"Z".repeat(40)));
        assert!(valid_ref_name("refs/heads/main"));
        assert!(valid_ref_name("refs/tags/v1"));
        assert!(!valid_ref_name("refs/heads/"));
        assert!(!valid_ref_name("refs/notes/x"));
        assert!(!valid_ref_name("HEAD"));
    }
}
