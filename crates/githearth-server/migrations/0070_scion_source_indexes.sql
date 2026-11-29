-- Bytewise ordering permits indexed ranges for directory prefixes in any locale.
CREATE INDEX scion_files_by_path ON scion_changeset_files (repository_id, revision, path COLLATE "C");
CREATE INDEX scion_children_by_parent ON scion_changeset_parents (repository_id, parent, revision);
