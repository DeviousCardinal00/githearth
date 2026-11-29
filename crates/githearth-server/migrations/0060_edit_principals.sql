-- API edit claims and push receipts can identify an account, service account,
-- or run. The journal preserves the subject kind for audit replay.
ALTER TABLE operations DROP CONSTRAINT operations_actor_id_fkey;
ALTER TABLE repository_pushes DROP CONSTRAINT repository_pushes_actor_id_fkey;

ALTER TABLE push_credentials
    DROP CONSTRAINT push_credentials_credential_kind_check,
    DROP CONSTRAINT push_credentials_check,
    ADD CHECK (credential_kind IN ('password', 'session', 'token', 'ssh_key')),
    ADD CHECK ((credential_kind IN ('password', 'session')) = (credential_id IS NULL));
