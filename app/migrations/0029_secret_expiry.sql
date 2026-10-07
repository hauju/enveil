-- When a secret's credential lapses, and how far the reminders have got.
--
-- Per key, like `note` and `proxy_hosts`: an API key's lifetime belongs to the
-- credential, not to one environment's copy of it. NULL means it does not
-- expire.
--
-- The stage makes the daily sweep idempotent: 0 is nothing sent, 1 the 7-day
-- warning, 2 the expired notice. Changing `expires_at` resets it to 0, so a
-- renewed key is reminded about again.

ALTER TABLE secrets
    ADD COLUMN expires_at TIMESTAMPTZ,
    ADD COLUMN expiry_notified_stage SMALLINT NOT NULL DEFAULT 0
        CHECK (expiry_notified_stage BETWEEN 0 AND 2);

-- The sweep looks only at secrets that expire at all.
CREATE INDEX secrets_expires_at_idx ON secrets (expires_at) WHERE expires_at IS NOT NULL;
