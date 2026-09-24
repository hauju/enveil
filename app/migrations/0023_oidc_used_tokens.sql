-- One exchange per CI token. A workflow's OIDC token is valid for minutes;
-- without this, anyone who captured one could mint identities from it until
-- it expired. Rows are only needed until the token itself expires.
CREATE TABLE oidc_used_tokens (
    issuer     TEXT        NOT NULL,
    jti        TEXT        NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (issuer, jti)
);

CREATE INDEX oidc_used_tokens_expires_at_idx ON oidc_used_tokens (expires_at);
