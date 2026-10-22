-- Proxy approvals: a person decides before the proxy injects a secret for an
-- agent.
--
-- Opt-in per key, like `proxy_hosts`. Only machine identities are asked: a
-- person using their own login is the one who would approve.
--
-- One row per request and decision. The grant is for one identity using one
-- secret in one environment at one host, so approving an agent's Stripe calls
-- does not also let it send the key somewhere else.

ALTER TABLE secrets ADD COLUMN proxy_approval BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE proxy_grants (
    id                UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id            UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id        UUID        NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    secret_id         UUID        NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    environment_id    UUID        NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    identity_id       UUID        NOT NULL REFERENCES machine_identities(id) ON DELETE CASCADE,
    host              TEXT        NOT NULL,
    status            TEXT        NOT NULL
        CHECK (status IN ('pending', 'approved', 'denied', 'revoked')),
    requested_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Bumped by every retry, so a stale request can be told from a live one.
    last_requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at        TIMESTAMPTZ,
    -- A user id. No foreign key, like the audit trail: removing the person
    -- must not remove the record of what they allowed.
    decided_by        UUID,
    -- NULL on an approved grant means until revoked.
    expires_at        TIMESTAMPTZ
);

-- At most one open request per grant, so an agent retrying in a loop bumps
-- one row instead of filling the page.
CREATE UNIQUE INDEX proxy_grants_one_pending ON proxy_grants
    (secret_id, environment_id, identity_id, host) WHERE status = 'pending';

CREATE INDEX proxy_grants_org_id_idx ON proxy_grants (org_id);
