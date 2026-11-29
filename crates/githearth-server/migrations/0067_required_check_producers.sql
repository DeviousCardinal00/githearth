-- Existing rules explicitly start with no producer bindings. Existing statuses
-- were produced only by accounts, as enforced by the old creator foreign key.
ALTER TABLE branch_protection_rules
  ADD COLUMN required_check_producers jsonb NOT NULL DEFAULT '{}'
  CHECK (jsonb_typeof(required_check_producers) = 'object');

ALTER TABLE commit_statuses
  DROP CONSTRAINT commit_statuses_creator_id_fkey,
  ADD COLUMN creator_kind text NOT NULL DEFAULT 'account'
  CHECK (creator_kind IN ('account', 'service_account'));

ALTER TABLE auto_merge_triggers
  DROP CONSTRAINT auto_merge_triggers_actor_id_fkey,
  ADD COLUMN actor_kind text NOT NULL DEFAULT 'account'
  CHECK (actor_kind IN ('account', 'service_account'));
