-- Legacy handoffs can have a durable source checkpoint before publishing the
-- destination report or profile. Block ordinary commands until cutover resumes.
ALTER TABLE installation_identity
    ADD COLUMN legacy_cutover_pending text CHECK (
        legacy_cutover_pending IS NULL OR (
            pending_root IS NULL AND cutover_source IS NULL
            AND ((legacy_cutover_pending = 'switch' AND profile = 'hybrid')
              OR (legacy_cutover_pending = 'reverse' AND profile = 'scion_only'))
        )
    );
