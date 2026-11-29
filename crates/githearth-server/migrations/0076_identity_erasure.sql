-- Keep subject UUIDs addressable by historical audit and repository records.
ALTER TABLE accounts
    ADD COLUMN deleted_at timestamptz,
    ADD COLUMN erasure_completed_at timestamptz,
    ALTER COLUMN username DROP NOT NULL,
    ALTER COLUMN password_hash DROP NOT NULL,
    ADD CONSTRAINT account_tombstone_shape CHECK (
      (deleted_at IS NULL AND username IS NOT NULL AND password_hash IS NOT NULL
        AND erasure_completed_at IS NULL)
      OR (deleted_at IS NOT NULL AND suspended AND NOT is_admin AND NOT must_change_password
        AND username IS NULL AND password_hash IS NULL AND email IS NULL
        AND email_verified_at IS NULL)
    );

ALTER TABLE organizations
    ADD COLUMN deleted_at timestamptz,
    ADD COLUMN erasure_completed_at timestamptz,
    ADD CONSTRAINT organization_tombstone_shape CHECK (
       (deleted_at IS NULL AND erasure_completed_at IS NULL)
       OR (deleted_at IS NOT NULL AND suspended)
    );

CREATE INDEX accounts_pending_erasure ON accounts (id)
    WHERE deleted_at IS NOT NULL AND erasure_completed_at IS NULL;
CREATE INDEX organizations_pending_erasure ON organizations (id)
    WHERE deleted_at IS NOT NULL AND erasure_completed_at IS NULL;

-- Serialize credential and membership creation with an account tombstone.
CREATE FUNCTION require_live_identity_account() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.account_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM accounts WHERE id = NEW.account_id AND deleted_at IS NULL FOR SHARE
    ) THEN
        RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'account has been erased';
    END IF;
    RETURN NEW;
END
$$;

DO $$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY[
      'sessions', 'access_tokens', 'ssh_keys', 'memberships', 'password_reset_tokens',
      'email_verifications', 'email_changes', 'external_identities', 'totp_secrets',
      'webauthn_credentials', 'recovery_codes', 'notification_preferences', 'email_intents'
    ] LOOP
        EXECUTE format('CREATE TRIGGER require_live_identity_account BEFORE INSERT ON %I
                        FOR EACH ROW EXECUTE FUNCTION require_live_identity_account()', relation);
    END LOOP;
END
$$;

-- A repository can enter an organization through creation or transfer. A
-- restore can also race erasure. Each operation must observe the tombstone
-- after waiting for the organization's lifecycle lock.
CREATE FUNCTION require_live_repository_organization() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' OR NEW.organization_id <> OLD.organization_id
       OR (NEW.status = 'restoring' AND OLD.status <> 'restoring') THEN
        IF NOT EXISTS (
            SELECT 1 FROM organizations
            WHERE id = NEW.organization_id AND deleted_at IS NULL FOR SHARE
        ) THEN
            RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'organization has been erased';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER require_live_repository_organization
    BEFORE INSERT OR UPDATE OF organization_id, status ON repositories
    FOR EACH ROW EXECUTE FUNCTION require_live_repository_organization();

-- An organization tombstone supersedes the individual repository lifecycle.
CREATE OR REPLACE FUNCTION check_repository_status_transition() RETURNS trigger AS $$
BEGIN
 IF NEW.status = 'deleted' AND EXISTS (
     SELECT 1 FROM organizations WHERE id = OLD.organization_id AND deleted_at IS NOT NULL
 ) THEN
  RETURN NEW;
 END IF;
 IF OLD.status = 'creating' AND NEW.status NOT IN ('active', 'failed', 'creating') THEN
  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'creating may only transition to active, failed, or itself';
 END IF;
 IF OLD.status = 'active' AND NEW.status NOT IN ('deleting', 'active') THEN
  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'active may only transition to deleting or itself';
 END IF;
 IF OLD.status = 'deleting' AND NEW.status NOT IN ('deleted', 'deleting') THEN
  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'deleting may only transition to deleted or itself';
 END IF;
 IF OLD.status = 'failed' AND NEW.status NOT IN ('creating', 'deleting', 'failed') THEN
  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'failed may only transition to creating, deleting, or itself';
 END IF;
 IF OLD.status = 'deleted' AND NEW.status NOT IN ('deleted', 'restoring') THEN
  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'deleted may only transition to restoring or itself';
 END IF;
 IF OLD.status = 'restoring' AND NEW.status NOT IN ('deleted', 'restoring', 'active') THEN
  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'restoring may only transition to active, deleted, or itself';
 END IF;
 RETURN NEW;
END $$ LANGUAGE plpgsql;

-- An encryption operation started before erasure cannot reinstall a wrapped
-- secret after the deletion transaction removes the owner's envelopes.
CREATE FUNCTION require_live_secret_owner() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE erased boolean;
BEGIN
    IF NEW.owner_kind = 'account' THEN
        SELECT deleted_at IS NOT NULL INTO erased FROM accounts WHERE id = NEW.owner_id FOR SHARE;
    ELSIF NEW.owner_kind = 'organization' THEN
        SELECT deleted_at IS NOT NULL INTO erased FROM organizations WHERE id = NEW.owner_id FOR SHARE;
    END IF;
    IF erased THEN
        RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'secret owner has been erased';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER require_live_secret_owner
    BEFORE INSERT OR UPDATE OF owner_kind, owner_id ON secret_data_keys
    FOR EACH ROW EXECUTE FUNCTION require_live_secret_owner();
