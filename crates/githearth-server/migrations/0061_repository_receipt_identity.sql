-- Keep the original repository identity even if the request path is reused.
-- A receipt can outlive the repository row.
ALTER TABLE operations ADD COLUMN receipt_repository_id uuid;
