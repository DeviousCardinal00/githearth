-- Resolve deleted path candidates alongside live names and transfer tombstones.
CREATE INDEX repositories_deleted_path_lookup
 ON repositories (organization_id, lower(name), deleted_at DESC NULLS LAST, id)
 WHERE status = 'deleted';
