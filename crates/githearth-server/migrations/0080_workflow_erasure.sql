-- Fence work that was still present when upgrading from workflow scheduling
-- without lifecycle cancellation.
WITH invalidated AS MATERIALIZED (
    SELECT r.id, p.status IN ('deleting', 'deleted', 'restoring')
                  OR s.status IN ('deleting', 'deleted', 'restoring') AS repository_removed
    FROM ci_runs r
    JOIN accounts a ON a.id = r.triggered_by
    JOIN organizations o ON o.id = r.organization_id
    LEFT JOIN ci_workflow_runs w ON w.run_id = r.id
    LEFT JOIN repositories p ON p.id = w.repository_id
    LEFT JOIN repositories s ON s.id = w.source_repository_id
    LEFT JOIN organizations so ON so.id = s.organization_id
    WHERE a.deleted_at IS NOT NULL OR o.deleted_at IS NOT NULL OR so.deleted_at IS NOT NULL
       OR p.status IN ('deleting', 'deleted', 'restoring')
       OR s.status IN ('deleting', 'deleted', 'restoring')
), cancel_runs AS (
    UPDATE ci_runs r SET status = 'cancelled', ended_at = COALESCE(r.ended_at, clock_timestamp())
    FROM invalidated i WHERE i.id = r.id
      AND (r.status = 'running' OR (r.status = 'failed' AND i.repository_removed))
), cancel_jobs AS (
    UPDATE jobs j SET state = 'dead', last_error = 'cancelled', lease_holder = NULL,
        lease_expires_at = NULL, updated_at = clock_timestamp()
    FROM ci_workflow_jobs w JOIN invalidated i ON i.id = w.run_id
    WHERE j.id = w.job_id AND j.state IN ('running', 'pending')
)
DELETE FROM access_tokens t USING invalidated i WHERE t.run_id = i.id;

UPDATE ci_runners r SET revoked_at = clock_timestamp()
FROM organizations o
WHERE r.organization_id = o.id AND o.deleted_at IS NOT NULL AND r.revoked_at IS NULL;
