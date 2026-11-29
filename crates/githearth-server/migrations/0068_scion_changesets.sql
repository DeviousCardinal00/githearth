CREATE TABLE scion_changesets (
    repository_id uuid NOT NULL REFERENCES repositories(id),
    revision text NOT NULL CHECK (revision ~ '^[0-9a-f]{64}$'),
    manifest bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (repository_id, revision)
);

CREATE TABLE scion_changeset_parents (
    repository_id uuid NOT NULL,
    revision text NOT NULL,
    position integer NOT NULL CHECK (position >= 0),
    parent text NOT NULL CHECK (parent <> revision),
    PRIMARY KEY (repository_id, revision, position),
    UNIQUE (repository_id, revision, parent),
    FOREIGN KEY (repository_id, revision) REFERENCES scion_changesets,
    FOREIGN KEY (repository_id, parent) REFERENCES scion_changesets
);

CREATE TABLE scion_changeset_files (
    repository_id uuid NOT NULL,
    revision text NOT NULL,
    path text NOT NULL,
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    executable boolean NOT NULL,
    PRIMARY KEY (repository_id, revision, path),
    FOREIGN KEY (repository_id, revision) REFERENCES scion_changesets
);
CREATE INDEX scion_files_by_digest ON scion_changeset_files (repository_id, digest);

CREATE TABLE scion_refs (
    repository_id uuid NOT NULL,
    name text NOT NULL,
    revision text NOT NULL,
    PRIMARY KEY (repository_id, name),
    FOREIGN KEY (repository_id, revision) REFERENCES scion_changesets
);

CREATE TABLE scion_operations (
    repository_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    actor_kind text NOT NULL,
    actor_id uuid NOT NULL,
    revision text NOT NULL,
    ref_name text,
    PRIMARY KEY (repository_id, operation_id),
    FOREIGN KEY (repository_id, revision) REFERENCES scion_changesets
);
