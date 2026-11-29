ALTER TABLE audit_events
 ADD COLUMN metadata jsonb CHECK (jsonb_typeof(metadata) = 'object');

-- Append length-prefixed metadata to the existing encoding. NULL adds no
-- bytes, preserving every existing hash. The verifier reads the same JSONB
-- text from PostgreSQL.
CREATE FUNCTION audit_metadata_bytes(metadata jsonb) RETURNS bytea
LANGUAGE sql IMMUTABLE AS $$
 SELECT COALESCE(int8send(octet_length(bytes)) || bytes, ''::bytea)
 FROM (SELECT convert_to(metadata::text, 'UTF8') AS bytes) AS encoded
$$;

CREATE OR REPLACE FUNCTION audit_assign() RETURNS trigger AS $$
DECLARE
 c uuid;
BEGIN
 -- An account actor acts as itself. Service account actors have no account;
 -- run actors carry their triggering account from the writer.
 IF NEW.actor_kind = 'account' AND NEW.actor_account_id IS NULL THEN
  NEW.actor_account_id := NEW.actor_id;
 END IF;
 -- `actor_id` has no foreign key any more (it names one of three tables), so
 -- check the referent here. The CHECK constraint below covers the shape; this
 -- covers the existence, which the dropped FK used to do for accounts.
 IF NEW.actor_kind = 'account'
    AND NOT EXISTS (SELECT 1 FROM accounts WHERE id = NEW.actor_id) THEN
  RAISE EXCEPTION USING ERRCODE = 'foreign_key_violation',
   MESSAGE = 'audit actor account does not exist';
 ELSIF NEW.actor_kind = 'service_account'
    AND NOT EXISTS (SELECT 1 FROM service_accounts WHERE id = NEW.actor_id) THEN
  RAISE EXCEPTION USING ERRCODE = 'foreign_key_violation',
   MESSAGE = 'audit actor service account does not exist';
 ELSIF NEW.actor_kind = 'run'
    AND NOT EXISTS (SELECT 1 FROM ci_runs WHERE id = NEW.actor_id) THEN
  RAISE EXCEPTION USING ERRCODE = 'foreign_key_violation',
   MESSAGE = 'audit actor run does not exist';
 END IF;
 c := COALESCE(NEW.organization_id, '00000000-0000-0000-0000-000000000000');
 INSERT INTO audit_chain (chain, last_seq, last_hash)
 VALUES (c, 0, decode(repeat('00', 32), 'hex'))
 ON CONFLICT (chain) DO NOTHING;
 SELECT last_seq + 1, last_hash INTO NEW.seq, NEW.prev_hash
   FROM audit_chain WHERE audit_chain.chain = c FOR UPDATE;
 NEW.hash := sha256(
   NEW.prev_hash || audit_canonical_v4(
     NEW.id, NEW.organization_id, NEW.actor_id, NEW.actor_kind, NEW.actor_account_id,
     NEW.kind, NEW.seq, NEW.created_at, NEW.client_ip, NEW.client_ip_key_id, NEW.client_ip_digest)
   || audit_metadata_bytes(NEW.metadata)
 );
 UPDATE audit_chain SET last_seq = NEW.seq, last_hash = NEW.hash WHERE audit_chain.chain = c;
 RETURN NEW;
END $$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION audit_allow_ip_prune() RETURNS trigger AS $$
BEGIN
    IF OLD.client_ip IS NOT NULL
       AND NEW.client_ip IS NULL
       AND OLD.client_ip_digest IS NOT NULL
       AND (OLD.id, OLD.organization_id, OLD.actor_id, OLD.actor_kind, OLD.actor_account_id,
            OLD.kind, OLD.created_at, OLD.seq, OLD.prev_hash, OLD.hash,
            OLD.client_ip_key_id, OLD.client_ip_digest, audit_metadata_bytes(OLD.metadata))
         IS NOT DISTINCT FROM
         (NEW.id, NEW.organization_id, NEW.actor_id, NEW.actor_kind, NEW.actor_account_id,
          NEW.kind, NEW.created_at, NEW.seq, NEW.prev_hash, NEW.hash,
          NEW.client_ip_key_id, NEW.client_ip_digest, audit_metadata_bytes(NEW.metadata))
    THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'audit log is append-only';
END $$ LANGUAGE plpgsql;
