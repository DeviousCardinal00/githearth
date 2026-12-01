-- Immutable provenance across installation-mode changes. Imported Git commits
-- and replayed Scion revisions are paired within the same repository UUID.
CREATE TABLE cutover_revisions (
    repository_id uuid NOT NULL REFERENCES repositories(id),
    git_oid text NOT NULL CHECK (git_oid ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    scion_revision text NOT NULL,
    PRIMARY KEY (repository_id, git_oid),
    UNIQUE (repository_id, scion_revision),
    FOREIGN KEY (repository_id, scion_revision) REFERENCES scion_changesets
);

-- While Scion is authoritative, retain Git's original history and all native
-- Scion publications, including those in repositories deleted during rehearsal.
CREATE TABLE cutover_site (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    replay_baseline bigint NOT NULL CHECK (replay_baseline >= 0)
);

-- Publications are serialized within each repository. Record that order and
-- the old branch position (NULL for a new branch), independent of commit time.
ALTER TABLE scion_operations
    ADD COLUMN publication_sequence bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    ADD COLUMN previous_revision text,
    ADD COLUMN run_account_id uuid,
    ADD FOREIGN KEY (repository_id, previous_revision) REFERENCES scion_changesets;

-- Capture the publishing principal's Git identity at publication time.
-- scion_changesets.created_at already records the publication timestamp.
ALTER TABLE scion_changesets
    ADD COLUMN publication_name text,
    ADD COLUMN publication_email text,
    ADD CHECK ((publication_name IS NULL) = (publication_email IS NULL));
