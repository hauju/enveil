-- The audit trail.
--
-- Reads are recorded, not only writes. For a secret manager the read is the
-- event that matters: a write is something a person did deliberately, a read is
-- how a credential actually leaves the system. It is also the only way to
-- answer "what did that agent see" after the fact, which is the reason scoped
-- machine identities are worth issuing at all.
--
-- No secret value is ever stored here. The key name is recorded because a key
-- name is not secret and without it the trail cannot say what was touched.

CREATE TABLE audit_events (
    id             UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id         UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    -- A principal, so an agent's read is distinguishable from a read by the
    -- person who created that agent. No foreign key: the row must outlive a
    -- deleted user or a purged identity, or the trail rewrites itself.
    actor_kind     TEXT        NOT NULL CHECK (actor_kind IN ('user', 'machine')),
    actor_id       UUID        NOT NULL,
    action         TEXT        NOT NULL,
    -- SET NULL, not CASCADE: deleting a project must not erase the record of
    -- who read from it. The trail is evidence, and evidence that a delete can
    -- remove is not evidence.
    project_id     UUID        REFERENCES projects(id) ON DELETE SET NULL,
    environment_id UUID        REFERENCES environments(id) ON DELETE SET NULL,
    secret_key     TEXT,
    source_ip      INET,
    occurred_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- The trail is read newest-first within an organization.
CREATE INDEX audit_events_org_occurred_idx ON audit_events (org_id, occurred_at DESC);

-- "Who has seen this secret" is the question an incident starts with.
CREATE INDEX audit_events_secret_idx
    ON audit_events (project_id, secret_key, occurred_at DESC)
    WHERE secret_key IS NOT NULL;
