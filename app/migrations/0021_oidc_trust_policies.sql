-- Federated trust: which CI identities may exchange an OIDC token for a
-- short-lived machine identity.
--
-- This exists to remove a recursion. An `oxm_` token stored in GitHub Actions
-- secrets is a long-lived credential living in someone else's database —
-- precisely the arrangement this product replaces. A workflow can instead
-- present the OIDC token its provider mints per run and trade it for an
-- identity that expires in minutes, so there is nothing durable to steal.
--
-- A policy is a narrow statement: tokens from *this* issuer, whose subject
-- matches *this* pattern, presented for *this* audience, may act with *these*
-- scopes for *this* long. Everything is required; there is no wildcard issuer
-- and no default audience, because a token minted for another service must
-- never be usable here.

CREATE TABLE oidc_trust_policies (
    id          UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id      UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name        TEXT        NOT NULL,
    -- Exact `iss` claim, e.g. https://token.actions.githubusercontent.com.
    issuer      TEXT        NOT NULL,
    -- Exact subject, or a prefix ending in `:*`. The application refuses an
    -- unanchored wildcard: `repo:acme/api*` would also match
    -- `repo:acme/api-staging`, a different repository with different writers.
    subject     TEXT        NOT NULL,
    -- Required `aud` claim.
    audience    TEXT        NOT NULL,
    -- Lifetime of the identity this policy mints, clamped by the application.
    ttl_seconds BIGINT      NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by  UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    last_used_at TIMESTAMPTZ,
    -- One policy per (issuer, subject) in an organization: two policies
    -- matching the same token would make which scopes it receives depend on
    -- row order.
    UNIQUE (org_id, issuer, subject)
);

-- Exchange looks a policy up by issuer before it knows the org, so this index
-- is on the issuer alone.
CREATE INDEX oidc_trust_policies_issuer_idx ON oidc_trust_policies (issuer);

-- What an exchanged identity is granted. Mirrors machine_identity_scopes: the
-- policy is a template, and every identity it mints gets a copy.
CREATE TABLE oidc_policy_scopes (
    policy_id      UUID NOT NULL REFERENCES oidc_trust_policies(id) ON DELETE CASCADE,
    project_id     UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id UUID REFERENCES environments(id) ON DELETE CASCADE,
    capability     TEXT NOT NULL CHECK (capability IN ('read', 'write')),
    UNIQUE NULLS NOT DISTINCT (policy_id, project_id, environment_id, capability)
);

CREATE INDEX oidc_policy_scopes_policy_id_idx ON oidc_policy_scopes (policy_id);

-- Identities minted by an exchange point back at the policy that authorised
-- them, so the audit trail can answer "which workflow was this" and revoking a
-- policy can sweep what it issued.
ALTER TABLE machine_identities
    ADD COLUMN oidc_policy_id UUID REFERENCES oidc_trust_policies(id) ON DELETE SET NULL;

CREATE INDEX machine_identities_oidc_policy_idx
    ON machine_identities (oidc_policy_id)
    WHERE oidc_policy_id IS NOT NULL;
