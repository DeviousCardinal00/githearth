CREATE TABLE installation_identity (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    profile text NOT NULL CHECK (profile IN ('hybrid', 'scion_only')),
    storage_id uuid NOT NULL,
    pending_root text
);
