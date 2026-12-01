//! Register trusted bytes for fixtures that simulate gaps between the Git
//! hook, ref publication, and metadata replay without running a Git child.
use githearth_git::journal::Journal;
use sqlx::PgPool;
use std::path::Path;
use uuid::Uuid;

pub async fn checkpoint_fixture(pool: &PgPool, repository: Uuid, path: &Path) {
    let journal = Journal::inspect(path, false).unwrap();
    let mut tx = pool.begin().await.unwrap();
    let (sequence, digest): (i64, Vec<u8>) = sqlx::query_as(
        "SELECT sequence, digest FROM repository_journal_heads WHERE repository_id = $1 FOR UPDATE",
    )
    .bind(repository)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let archives = journal.archived_frames_from(sequence as u64 + 1).unwrap();
    let mut digest: [u8; 32] = digest.try_into().unwrap();
    let mut next = sequence + 1;
    let mut last = None;
    let mut added_bytes = 0i64;
    for frame in archives.iter().chain(journal.live_frames()) {
        let sequence = frame.record().sequence as i64;
        if sequence < next {
            continue;
        }
        assert_eq!(sequence, next);
        next += 1;
        digest = frame.chain_digest(repository, digest);
        sqlx::query(
            "INSERT INTO repository_journal_prefixes (repository_id, sequence, digest) VALUES ($1, $2, $3)",
        )
        .bind(repository)
        .bind(sequence)
        .bind(digest.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        last = Some(frame);
        added_bytes += frame.bytes().len() as i64;
    }
    if let Some(last) = last {
        sqlx::query(
            "UPDATE repository_journal_heads SET sequence = $2, digest = $3, last_frame = $4, journal_bytes = journal_bytes + $5 WHERE repository_id = $1 AND NOT legacy",
        )
        .bind(repository)
        .bind(next - 1)
        .bind(digest.as_slice())
        .bind(last.bytes())
        .bind(added_bytes)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
}
