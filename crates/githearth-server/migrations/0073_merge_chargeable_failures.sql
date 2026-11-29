-- Lease attempts fence each claim. Historical claims cannot tell us which
-- attempts failed for a chargeable reason, so start the new budget at zero.
ALTER TABLE merge_intents
    ADD COLUMN chargeable_failures integer NOT NULL DEFAULT 0 CHECK (chargeable_failures >= 0);
