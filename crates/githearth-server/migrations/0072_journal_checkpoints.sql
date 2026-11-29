CREATE TABLE repository_journal_heads (
    repository_id uuid PRIMARY KEY REFERENCES repositories(id) ON DELETE CASCADE,
    legacy boolean NOT NULL DEFAULT false,
    sequence bigint NOT NULL DEFAULT 0 CHECK (sequence >= 0),
    digest bytea NOT NULL DEFAULT decode(repeat('00', 32), 'hex')
        CHECK (octet_length(digest) = 32),
    last_frame bytea,
    CHECK ((sequence = 0) = (last_frame IS NULL)),
    CHECK (NOT legacy OR sequence = 0)
);

-- Only repositories that existed before this migration may be re-anchored.
INSERT INTO repository_journal_heads (repository_id, legacy)
    SELECT id, true FROM repositories;

CREATE FUNCTION initialize_repository_journal_head() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO repository_journal_heads (repository_id) VALUES (NEW.id);
    RETURN NEW;
END;
$$;

CREATE TRIGGER initialize_repository_journal_head
    AFTER INSERT ON repositories FOR EACH ROW EXECUTE FUNCTION initialize_repository_journal_head();

-- Prefix checkpoints let replay authenticate just the live journal and any
-- archived suffix it actually reads. Backups verify the entire chain.
CREATE TABLE repository_journal_prefixes (
    repository_id uuid NOT NULL REFERENCES repository_journal_heads(repository_id) ON DELETE CASCADE,
    sequence bigint NOT NULL CHECK (sequence > 0),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    PRIMARY KEY (repository_id, sequence)
);
