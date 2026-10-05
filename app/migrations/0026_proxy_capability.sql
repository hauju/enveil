-- Proxy-only credentials can use secrets but cannot fetch their plaintext.
ALTER TABLE machine_identity_scopes DROP CONSTRAINT machine_identity_scopes_capability_check;
ALTER TABLE machine_identity_scopes ADD CHECK (capability IN ('proxy', 'read', 'write'));
ALTER TABLE oidc_policy_scopes DROP CONSTRAINT oidc_policy_scopes_capability_check;
ALTER TABLE oidc_policy_scopes ADD CHECK (capability IN ('proxy', 'read', 'write'));
