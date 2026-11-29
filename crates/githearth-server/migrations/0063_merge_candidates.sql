-- The current prepared candidate of each merge method. Replacing a candidate
-- retires its evidence without rewriting the append-only reviews and statuses.
CREATE TABLE pull_request_merge_candidates (
  id uuid NOT NULL UNIQUE,
  pull_request_id uuid NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
  method text NOT NULL CHECK (method IN ('merge', 'squash', 'rebase', 'ff_only')),
  source_oid text NOT NULL CHECK (source_oid ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  target_oid text NOT NULL CHECK (target_oid ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  candidate_oid text NOT NULL CHECK (candidate_oid ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  PRIMARY KEY (pull_request_id, method)
);

ALTER TABLE pull_request_reviews ADD COLUMN candidate_id uuid;
ALTER TABLE commit_statuses ADD COLUMN candidate_id uuid;
ALTER TABLE merge_intents ADD COLUMN candidate_id uuid;
