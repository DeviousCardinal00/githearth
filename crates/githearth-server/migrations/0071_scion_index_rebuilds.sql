-- A committed row fences publication and collection until the projection is rebuilt.
CREATE TABLE scion_index_rebuilds (
    repository_id uuid PRIMARY KEY REFERENCES repositories(id) ON DELETE CASCADE
);

CREATE TABLE scion_edit_bindings (
    actor_kind text NOT NULL,
    actor_id uuid NOT NULL,
    organization_slug text NOT NULL,
    repository_name text NOT NULL,
    operation_id uuid NOT NULL,
    repository_id uuid NOT NULL,
    PRIMARY KEY (actor_kind, actor_id, organization_slug, repository_name, operation_id),
    FOREIGN KEY (repository_id, operation_id) REFERENCES scion_operations
        DEFERRABLE INITIALLY DEFERRED
);
