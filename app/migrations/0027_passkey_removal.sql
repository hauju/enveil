-- One pending removal per browser session. The email code proves the fallback
-- sign-in method still works, including when the last passkey is removed.
CREATE TABLE passkey_removals (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_hash TEXT NOT NULL,
    passkey_id UUID NOT NULL REFERENCES user_passkeys(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '5 minutes',
    PRIMARY KEY (user_id, session_hash)
);
