-- The token a refresh rotated this one into.
--
-- A client whose refresh response was lost (a timeout, a failed keychain
-- write) presents the rotated-away token again. Within a short grace period,
-- and only while the successor has never been used, that is answered by
-- rotating the successor instead of revoking the family (see oauth/token.rs).
-- Without the link there is no telling which successor to check.
ALTER TABLE oauth_refresh_tokens
    ADD COLUMN successor_id UUID REFERENCES oauth_refresh_tokens(id) ON DELETE SET NULL;

-- The maintenance sweep deletes expired rows, and each delete looks for rows
-- pointing at it.
CREATE INDEX oauth_refresh_tokens_successor_id_idx ON oauth_refresh_tokens (successor_id);
