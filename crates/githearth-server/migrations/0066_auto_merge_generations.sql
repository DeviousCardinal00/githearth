-- Fence rechecks across retargeting, re-enabling, and moves back to a prior OID.
ALTER TABLE auto_merges ADD COLUMN generation uuid NOT NULL DEFAULT gen_random_uuid();
