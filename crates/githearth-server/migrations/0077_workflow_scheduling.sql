-- Extend the existing run-token subject and ADR 0006 jobs with workflow metadata.
CREATE TABLE ci_runners (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    credential_hash bytea NOT NULL UNIQUE CHECK (octet_length(credential_hash) = 32),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);

CREATE INDEX ci_fork_source ON pull_requests (source_repository_id, source_branch)
    WHERE source_repository_id <> repository_id;
CREATE TABLE ci_fork_approvals (
    pull_request_id uuid PRIMARY KEY REFERENCES pull_requests(id) ON DELETE CASCADE,
    target_repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    target_organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    generation bigint NOT NULL,
    head_oid text NOT NULL CHECK (head_oid ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    approved_by uuid NOT NULL REFERENCES accounts(id)
);
CREATE INDEX ci_fork_approvals_target ON ci_fork_approvals (target_repository_id);

CREATE TABLE ci_workflow_runs (
    run_id uuid PRIMARY KEY REFERENCES ci_runs(id) ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES repositories(id),
    source_repository_id uuid NOT NULL REFERENCES repositories(id),
    commit_oid text NOT NULL CHECK (commit_oid ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    event text NOT NULL CHECK (event IN ('push', 'pull_request', 'workflow_dispatch', 'schedule')),
    pull_request_id uuid REFERENCES pull_requests(id),
    untrusted boolean NOT NULL,
    fork_generation bigint,
    CHECK ((event = 'pull_request') = (pull_request_id IS NOT NULL)),
    CHECK (untrusted = (repository_id <> source_repository_id)),
    CHECK (untrusted = (fork_generation IS NOT NULL))
);
CREATE INDEX ci_workflow_runs_repository ON ci_workflow_runs (repository_id);
CREATE INDEX ci_workflow_runs_pull ON ci_workflow_runs (pull_request_id) WHERE untrusted;

CREATE TABLE ci_workflow_jobs (
    job_id uuid PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
    run_id uuid NOT NULL REFERENCES ci_workflow_runs(run_id) ON DELETE CASCADE,
    name text NOT NULL,
    plan jsonb NOT NULL,
    needs text[] NOT NULL,
    deadline_at timestamptz,
    UNIQUE (run_id, name)
);
CREATE INDEX ci_workflow_jobs_deadline ON ci_workflow_jobs (deadline_at) WHERE deadline_at IS NOT NULL;
CREATE INDEX ci_jobs_due ON jobs (organization_id, not_before, id)
    WHERE kind = 'ci.workflow' AND state = 'pending';
