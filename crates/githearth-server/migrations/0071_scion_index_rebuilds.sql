-- A committed row fences publication and collection until the projection is rebuilt.
CREATE TABLE scion_index_rebuilds (
    repository_id uuid PRIMARY KEY REFERENCES repositories(id) ON DELETE CASCADE
);
