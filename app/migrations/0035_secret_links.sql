-- Linked secrets: a key in one environment whose value lives in another
-- project of the same organization, so a credential several apps use is stored
-- and rotated once.
--
-- A link is a row here instead of a row in `secret_values` for that secret and
-- environment; the application keeps the two exclusive. Nothing is copied: the
-- value is decrypted from the source at read time, under the source project's
-- data key.
--
-- The source is a `secret_values` row, not a `secrets` row, which gives three
-- rules for free:
-- - a link always points at a real value, never at another link, so there are
--   no chains and no cycles;
-- - deleting a value that is still linked to fails (NO ACTION, so deleting a
--   whole organization, which removes both ends in one statement, still works);
-- - a link cannot dangle.
CREATE TABLE secret_links (
    secret_id             UUID        NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    environment_id        UUID        NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    source_secret_id      UUID        NOT NULL,
    source_environment_id UUID        NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- A principal, like `secret_values.updated_by`; no foreign key for the
    -- same reason.
    created_by_kind       TEXT        NOT NULL CHECK (created_by_kind IN ('user', 'machine')),
    created_by            UUID        NOT NULL,
    PRIMARY KEY (secret_id, environment_id),
    FOREIGN KEY (source_secret_id, source_environment_id)
        REFERENCES secret_values (secret_id, environment_id)
);

-- "What links to this value" is asked on every delete of a value.
CREATE INDEX secret_links_source_idx ON secret_links (source_secret_id, source_environment_id);

-- Where a value disclosed through a link came from, or which link a
-- `secret_linked` / `secret_unlinked` row concerns: an array of
-- {key, project_id, environment_id, source_key}. NULL when no link was
-- involved. The row itself stays against the environment that was read, so
-- "who has read this" finds it under both ends.
ALTER TABLE audit_events ADD COLUMN linked_from JSONB;
