ALTER TABLE repository_journal_heads
    ADD COLUMN erased boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT erased_journal_head_shape CHECK (
        NOT erased OR (NOT legacy AND sequence = 0
            AND digest = decode(repeat('00', 32), 'hex')
            AND journal_bytes IS NOT DISTINCT FROM 0::bigint
            AND reserved_bytes = 0 AND deletion_bytes = 0)
    );

-- Revisit organizations completed before the sweep covered retained journals.
UPDATE organizations o SET erasure_completed_at = NULL
WHERE o.deleted_at IS NOT NULL AND o.erasure_completed_at IS NOT NULL
  AND EXISTS (SELECT 1 FROM repositories r WHERE r.organization_id = o.id);
