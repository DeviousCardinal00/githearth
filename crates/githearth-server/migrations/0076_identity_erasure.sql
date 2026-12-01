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

-- Keep name reservations across erasure so name-based CODEOWNERS rules can
-- never resolve to a replacement account. The unique index serializes claims
-- even when creation races erasure of the account with that name.
CREATE TABLE username_reservation_key (secret bytea NOT NULL);
INSERT INTO username_reservation_key
VALUES (uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()));

CREATE TABLE reserved_usernames (
    fingerprint bytea PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE
);
CREATE INDEX reserved_usernames_account_id ON reserved_usernames (account_id);

-- HMAC-SHA256 using PostgreSQL's built-in SHA-256, without an extension.
CREATE FUNCTION username_fingerprint(username text) RETURNS bytea
LANGUAGE sql STABLE STRICT AS $$
    SELECT sha256(pad.outer_pad || sha256(pad.inner_pad || convert_to(username, 'UTF8')))
    FROM username_reservation_key
    CROSS JOIN LATERAL (
        SELECT decode(string_agg(lpad(to_hex(octet # 92), 2, '0'), '' ORDER BY i), 'hex') AS outer_pad,
               decode(string_agg(lpad(to_hex(octet # 54), 2, '0'), '' ORDER BY i), 'hex') AS inner_pad
        FROM generate_series(0, 63) AS idx(i)
        CROSS JOIN LATERAL (
            SELECT get_byte(secret || decode(repeat('00', 32), 'hex'), i) AS octet
        ) AS key_byte
    ) AS pad
$$;

INSERT INTO reserved_usernames
SELECT username_fingerprint(username), id FROM accounts;

CREATE FUNCTION reserve_account_username() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.username IS NULL THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.username IS NOT DISTINCT FROM OLD.username THEN
        RETURN NEW;
    END IF;
    INSERT INTO reserved_usernames VALUES (username_fingerprint(NEW.username), NEW.id);
    RETURN NEW;
END
$$;
CREATE TRIGGER reserve_account_username AFTER INSERT OR UPDATE OF username ON accounts
    FOR EACH ROW EXECUTE FUNCTION reserve_account_username();

CREATE INDEX invitations_used_by ON invitations (used_by) WHERE used_by IS NOT NULL;

-- Restore can create this gate for archives predating migration 0076.
CREATE TABLE IF NOT EXISTS restore_access_pending (pending boolean PRIMARY KEY CHECK (pending));

-- Keep verified addresses available for invitation erasure after pending
-- email-change records have been invalidated during restore.
CREATE TABLE verified_email_history (
    account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    email text NOT NULL,
    PRIMARY KEY (account_id, email)
);

INSERT INTO verified_email_history (account_id, email)
SELECT id, lower(btrim(email)) FROM accounts WHERE email_verified_at IS NOT NULL AND email IS NOT NULL
UNION
-- Requests can only be made from an already verified previous address.
SELECT account_id, lower(btrim(previous_email)) FROM email_changes;

CREATE INDEX verified_email_history_email ON verified_email_history (email);

-- Recovery retains address associations after discarding their requests.
-- These records are only used for erasure, since a request does not prove ownership.
CREATE TABLE restored_email_history (
    account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    email text NOT NULL,
    PRIMARY KEY (account_id, email)
);

ALTER TABLE invitations
    ADD COLUMN recipient_account_id uuid REFERENCES accounts(id);
CREATE INDEX invitations_recipient_account_id ON invitations (recipient_account_id)
    WHERE recipient_account_id IS NOT NULL;

-- Older invitations lack issuance-time identity. If the address has verified
-- history, an unused offer could belong to a previous holder.
UPDATE invitations i SET expires_at = statement_timestamp()
WHERE i.used_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > statement_timestamp()
  AND EXISTS (SELECT 1 FROM verified_email_history h WHERE h.email = i.email);

-- Serialize assignment, release, verification, issuance and erasure for an address.
CREATE FUNCTION lock_verified_email(address text) RETURNS void LANGUAGE sql AS $$
    SELECT pg_advisory_xact_lock(hashtextextended(address, 762658517))
$$;

CREATE FUNCTION remember_verified_email() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    previous_assigned_address text;
    assigned_address text := lower(btrim(NEW.email));
    previous_address text;
    address text;
    locked_address text;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        previous_assigned_address := lower(btrim(OLD.email));
        IF OLD.email_verified_at IS NOT NULL THEN
            previous_address := previous_assigned_address;
        END IF;
    END IF;
    IF NEW.email_verified_at IS NOT NULL THEN
        address := assigned_address;
    END IF;
    IF assigned_address IS NOT DISTINCT FROM previous_assigned_address
       AND address IS NOT DISTINCT FROM previous_address THEN
        RETURN NEW;
    END IF;

    FOR locked_address IN
        SELECT DISTINCT value FROM unnest(ARRAY[previous_assigned_address, assigned_address]) AS value
        WHERE value IS NOT NULL ORDER BY value
    LOOP
        PERFORM lock_verified_email(locked_address);
    END LOOP;

    IF address IS NOT NULL AND address IS DISTINCT FROM previous_address THEN
        IF EXISTS (
            SELECT 1 FROM verified_email_history WHERE email = address AND account_id <> NEW.id
        ) THEN
            UPDATE invitations SET expires_at = statement_timestamp()
            WHERE email = address AND used_at IS NULL AND revoked_at IS NULL
              AND expires_at > statement_timestamp()
              AND recipient_account_id IS DISTINCT FROM NEW.id;
        END IF;
        INSERT INTO verified_email_history (account_id, email)
        VALUES (NEW.id, address) ON CONFLICT DO NOTHING;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER remember_verified_email AFTER INSERT OR UPDATE OF email, email_verified_at ON accounts
    FOR EACH ROW EXECUTE FUNCTION remember_verified_email();

CREATE FUNCTION bind_invitation_recipient() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.recipient_account_id IS DISTINCT FROM OLD.recipient_account_id THEN
            RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'invitation recipient is fixed at issuance';
        END IF;
        RETURN NEW;
    END IF;
    PERFORM lock_verified_email(NEW.email);
    SELECT id INTO NEW.recipient_account_id FROM accounts
    WHERE lower(email) = NEW.email AND email_verified_at IS NOT NULL AND deleted_at IS NULL;
    RETURN NEW;
END
$$;
CREATE TRIGGER bind_invitation_recipient BEFORE INSERT OR UPDATE OF recipient_account_id ON invitations
    FOR EACH ROW EXECUTE FUNCTION bind_invitation_recipient();

CREATE INDEX pull_request_review_requests_reviewer ON pull_request_review_requests (reviewer_id);
