-- Soft-delete for secret values: deleted secrets stay recoverable for a
-- retention window (30 days) before maintenance purges them and their
-- archived versions permanently. Restoring never decrypts or discloses the
-- value, matching the guarantee of `rollback`.

ALTER TABLE secret_values
    ADD COLUMN deleted_at      TIMESTAMPTZ,
    ADD COLUMN deleted_by_kind TEXT CHECK (deleted_by_kind IN ('user', 'machine')),
    ADD COLUMN deleted_by      UUID;

CREATE INDEX secret_values_deleted_at_idx
    ON secret_values (deleted_at)
    WHERE deleted_at IS NOT NULL;
