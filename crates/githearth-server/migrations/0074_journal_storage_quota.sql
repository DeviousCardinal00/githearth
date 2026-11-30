-- Older authenticated heads are backfilled from verified storage at startup.
ALTER TABLE repository_journal_heads
    ADD COLUMN journal_bytes bigint CHECK (journal_bytes >= 0),
    ADD COLUMN reserved_bytes bigint NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
    ADD COLUMN deletion_bytes bigint NOT NULL DEFAULT 0 CHECK (deletion_bytes BETWEEN 0 AND 4194304);

UPDATE repository_journal_heads SET journal_bytes = 0 WHERE sequence = 0;
ALTER TABLE repository_journal_heads ALTER COLUMN journal_bytes SET DEFAULT 0;

CREATE INDEX repositories_organization_storage ON repositories (organization_id);

CREATE TABLE repository_quota_reservations (
    repository_id uuid PRIMARY KEY REFERENCES repository_journal_heads(repository_id) ON DELETE CASCADE,
    operation_id uuid NOT NULL,
    object_bytes bigint CHECK (object_bytes >= 0),
    journal_bytes bigint NOT NULL CHECK (journal_bytes >= 0),
    expires_at timestamptz NOT NULL
);
