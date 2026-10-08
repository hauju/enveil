-- Pending device authorizations (RFC 8628), for `enveil login --device` on a
-- machine without a browser.
--
-- The device code is the CLI's polling credential and is stored as a SHA-256
-- lookup hash, like refresh tokens. The user code is typed by a person, so it
-- is short and stored as is; it is only accepted from a signed-in, rate-limited
-- dashboard session, and only for `expires_at`.
--
-- A row is deleted when its tokens are issued, so a code works once. Expired
-- rows are swept on the next insert (see oauth/store.rs).
CREATE TABLE oauth_device_codes (
    id               UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    device_code_hash TEXT        NOT NULL UNIQUE,
    -- Normalized: upper case, no separator.
    user_code        TEXT        NOT NULL UNIQUE,
    client_id        TEXT        NOT NULL,
    scope            TEXT        NOT NULL,
    status           TEXT        NOT NULL DEFAULT 'pending'
                                 CHECK (status IN ('pending', 'approved', 'denied')),
    -- Who approved, and for which organization. Set together with `approved`.
    user_id          UUID        REFERENCES users(id) ON DELETE CASCADE,
    org_id           UUID        REFERENCES organizations(id) ON DELETE CASCADE,
    -- Minimum seconds between polls; raised by each `slow_down`.
    poll_interval    INTEGER     NOT NULL,
    last_polled_at   TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at       TIMESTAMPTZ NOT NULL
);
