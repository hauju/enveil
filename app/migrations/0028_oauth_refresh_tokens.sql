-- Refresh tokens for OAuth clients, so a CLI login or an MCP connector renews
-- its access token without a browser.
--
-- Rotated on every use: the presented token is revoked and a new one issued in
-- the same `family_id`. Presenting a revoked token means two parties hold the
-- same chain, so the whole family is revoked (see oauth/store.rs).
--
-- Stored as a SHA-256 lookup hash, as for `machine_identities`: the token is
-- 256 bits of CSPRNG output, so there is no dictionary to defend against.
CREATE TABLE oauth_refresh_tokens (
    id         UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    token_hash TEXT        NOT NULL UNIQUE,
    family_id  UUID        NOT NULL,
    client_id  TEXT        NOT NULL,
    user_id    UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    org_id     UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    scope      TEXT        NOT NULL,
    -- The access token issued alongside. Revoking it ends the family.
    api_key_id UUID        NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX oauth_refresh_tokens_family_id_idx ON oauth_refresh_tokens (family_id);
CREATE INDEX oauth_refresh_tokens_api_key_id_idx ON oauth_refresh_tokens (api_key_id);
