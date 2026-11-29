-- Coalesce pending status triggers by pull request. The version prevents a
-- worker from acknowledging a newer trigger that arrived while it was running.
CREATE TABLE auto_merge_triggers (
  pull_request_id uuid PRIMARY KEY REFERENCES pull_requests(id) ON DELETE CASCADE,
  actor_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  version uuid NOT NULL,
  run_after timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX auto_merge_triggers_due ON auto_merge_triggers (run_after, pull_request_id);
