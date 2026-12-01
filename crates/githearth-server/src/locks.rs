//! Shared lock acquisition for transactions that span lifecycle scopes (ADR 0018).

use sqlx::PgConnection;
use uuid::Uuid;

#[derive(Clone, Copy)]
pub(crate) enum Mode {
    KeyShare,
    Share,
    Write,
}

#[derive(sqlx::FromRow)]
pub(crate) struct Organization {
    pub id: Uuid,
    pub slug: String,
    pub deleted: bool,
    pub suspended: bool,
}

pub(crate) async fn organizations(
    conn: &mut PgConnection,
    ids: &[Uuid],
    mode: Mode,
) -> sqlx::Result<Vec<Organization>> {
    let clause = match mode {
        Mode::KeyShare => "FOR KEY SHARE",
        Mode::Share => "FOR SHARE",
        Mode::Write => "FOR NO KEY UPDATE",
    };
    sqlx::query_as(&format!(
        "SELECT id, slug, deleted_at IS NOT NULL AS deleted, suspended
         FROM organizations WHERE id = ANY($1) ORDER BY id {clause}"
    ))
    .bind(ids)
    .fetch_all(conn)
    .await
}

pub(crate) async fn live_organizations(
    conn: &mut PgConnection,
    ids: &[Uuid],
    mode: Mode,
) -> sqlx::Result<bool> {
    let rows = organizations(conn, ids, mode).await?;
    Ok(ids
        .iter()
        .all(|id| rows.iter().any(|row| row.id == *id && !row.deleted)))
}

/// Match the initialization in audit_assign. Initialize and lock each chain
/// before proceeding to the next, since insertion can itself acquire a lock.
pub(crate) async fn audit_chains(
    conn: &mut PgConnection,
    ids: impl IntoIterator<Item = Uuid>,
) -> sqlx::Result<()> {
    let mut ids: Vec<_> = ids.into_iter().collect();
    ids.sort_unstable();
    ids.dedup();
    for id in ids {
        sqlx::query(
            "INSERT INTO audit_chain (chain, last_seq, last_hash)
             VALUES ($1, 0, decode(repeat('00', 32), 'hex'))
             ON CONFLICT (chain) DO NOTHING",
        )
        .bind(id)
        .execute(&mut *conn)
        .await?;
        sqlx::query("SELECT chain FROM audit_chain WHERE chain = $1 FOR UPDATE")
            .bind(id)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// Use the same chain order when taking a consumer's registration watermark.
pub(crate) async fn audit_watermarks(conn: &mut PgConnection) -> sqlx::Result<Vec<(Uuid, i64)>> {
    sqlx::query_as("SELECT chain, last_seq FROM audit_chain ORDER BY chain FOR SHARE")
        .fetch_all(conn)
        .await
}

/// Historical events may still name erased accounts. Fence the actor FK
/// before taking lower-level locks, including the audit chain.
pub(crate) async fn audit_actor(
    conn: &mut PgConnection,
    actor: crate::AuditActor,
) -> sqlx::Result<()> {
    if let Some(account) = actor.account {
        sqlx::query("SELECT id FROM accounts WHERE id = $1 FOR KEY SHARE")
            .bind(account)
            .execute(conn)
            .await?;
    }
    Ok(())
}

pub(crate) async fn pull_request_state(
    conn: &mut PgConnection,
    id: Uuid,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT state FROM pull_requests WHERE id = $1 FOR NO KEY UPDATE")
        .bind(id)
        .fetch_optional(conn)
        .await
}

/// Take the Git storage guards before opening a database transaction.
pub(crate) async fn repository_storage(
    storage: &githearth_git::layout::Storage,
    first: Uuid,
    second: Uuid,
) -> Result<Vec<githearth_git::layout::RepositoryGuard>, githearth_git::StorageError> {
    let mut ids = [first, second];
    ids.sort_unstable();
    let mut guards = vec![storage.lock_repository(ids[0]).await?];
    if ids[0] != ids[1] {
        guards.push(storage.lock_repository(ids[1]).await?);
    }
    Ok(guards)
}
