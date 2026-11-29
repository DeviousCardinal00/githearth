-- A candidate prepared before generations were tracked must be prepared again.
ALTER TABLE pull_request_merge_candidates
  ADD COLUMN source_generation bigint,
  ADD COLUMN target_generation bigint;

CREATE INDEX ref_updates_latest_by_ref
  ON ref_updates (repository_id, ref_name, journal_sequence DESC);

CREATE VIEW pull_request_ref_generations AS
SELECT p.id AS pull_request_id,
       COALESCE((
         SELECT max(u.journal_sequence) FROM ref_updates u
         WHERE u.repository_id = p.source_repository_id
           AND u.ref_name = 'refs/heads/' || p.source_branch
       ), 0) AS source_generation,
       COALESCE((
         SELECT max(u.journal_sequence) FROM ref_updates u
         WHERE u.repository_id = p.repository_id
           AND u.ref_name = 'refs/heads/' || p.target_branch
       ), 0) AS target_generation
FROM pull_requests p;

CREATE VIEW current_pull_request_merge_candidates AS
SELECT c.*
FROM pull_request_merge_candidates c
JOIN pull_request_ref_generations g USING (pull_request_id)
WHERE c.source_generation = g.source_generation
  AND c.target_generation = g.target_generation;
