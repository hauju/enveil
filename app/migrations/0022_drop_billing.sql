-- Billing was removed: oxconf is run as a personal, self-hosted tool, so there
-- are no plans, checkouts or seat limits to track.
ALTER TABLE organizations DROP COLUMN IF EXISTS subscription;
DROP TABLE IF EXISTS billing_checkouts;
DROP TABLE IF EXISTS billing_webhook_events;
DROP TABLE IF EXISTS polar_webhook_events;
