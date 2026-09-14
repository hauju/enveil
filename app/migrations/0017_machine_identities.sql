-- Machine identities: credentials for agents and automation.
--
-- Deliberately not the same thing as `api_keys`. A user's API key inherits
-- everything that user can reach, which in this product is every project in the
-- organization — too much authority to hand an autonomous caller that will use
-- it unattended. A machine identity instead carries an explicit scope list, so
-- "may read staging on one project" is expressible and revocable on its own.
--
-- The token is stored as a SHA-256 lookup hash rather than Argon2, unlike
-- `api_keys`. The token is 256 bits of CSPRNG output, so there is no dictionary
-- to defend against, and the deterministic digest sits under a unique index and
-- resolves in one query. Agents authenticate on every tool call; that path
-- should not run a memory-hard KDF.

CREATE TABLE machine_identities (
    id           UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id       UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name         TEXT        NOT NULL,
    -- Non-secret leading characters (`oxm_` + 8), shown in listings so a
    -- credential found in a log or a config can be matched to its row.
    prefix       TEXT        NOT NULL,
    token_hash   TEXT        NOT NULL UNIQUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Who minted it. Provenance and self-service revocation; authority comes
    -- from the scope rows.
    created_by   UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- Agent credentials are expected to be short-lived. NULL means no expiry,
    -- which the UI should treat as the exception rather than the default.
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);

CREATE INDEX machine_identities_org_id_idx ON machine_identities (org_id);

-- One grant. Additive: an identity may act if any scope row allows it. There is
-- deliberately no deny row — a deny that an unrelated grant can shadow reads as
-- a guarantee while providing none.
CREATE TABLE machine_identity_scopes (
    identity_id    UUID NOT NULL REFERENCES machine_identities(id) ON DELETE CASCADE,
    project_id     UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    -- NULL grants every environment in the project, including ones created
    -- after the scope was issued.
    environment_id UUID REFERENCES environments(id) ON DELETE CASCADE,
    capability     TEXT NOT NULL CHECK (capability IN ('read', 'write')),
    -- NULLS NOT DISTINCT so a second project-wide grant collides with the first
    -- instead of silently duplicating it. Requires PostgreSQL 15+.
    UNIQUE NULLS NOT DISTINCT (identity_id, project_id, environment_id, capability)
);

CREATE INDEX machine_identity_scopes_identity_id_idx ON machine_identity_scopes (identity_id);
