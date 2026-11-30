-- The destination profile and the handoff are committed together. Clear the
-- source profile only after the destination mode marker is durable.
ALTER TABLE installation_identity
    ADD COLUMN cutover_source text CHECK (
        cutover_source IS NULL OR (
            cutover_source IN ('hybrid', 'scion_only')
            AND cutover_source <> profile
            AND pending_root IS NULL
        )
    );
