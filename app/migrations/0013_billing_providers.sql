-- Provider event receipts commit atomically with subscription changes.
CREATE TABLE billing_webhook_events (
    provider TEXT NOT NULL CHECK (provider IN ('stripe', 'polar')),
    id TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, id)
);

-- One pending checkout per tenant. Serializing on the organization row avoids
-- double clicks (or concurrent owners) creating multiple subscriptions.
CREATE TABLE billing_checkouts (
    org_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('stripe', 'polar')),
    plan_key TEXT NOT NULL,
    request_id UUID NOT NULL,
    session_url TEXT,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '24 hours'
);
