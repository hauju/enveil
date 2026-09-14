-- Subscriptions belong to organizations, not users.
--
-- A team buys one plan covering its members; billing each member separately is
-- not how B2B SaaS works. Since every user has a personal org, solo customers
-- are unaffected — their subscription simply lives on that org instead.

ALTER TABLE organizations ADD COLUMN subscription JSONB;

-- Carry existing subscriptions onto each user's personal org, so a deployment
-- that already sold plans under the single-tenant model does not lose them.
-- Personal orgs are matched by owner, which is exactly who was being billed.
UPDATE organizations o
SET subscription = u.subscription
FROM users u
WHERE o.personal_owner_id = u.id
  AND u.subscription IS NOT NULL;

-- Dropped rather than left in place: two columns that could disagree about
-- whether someone has paid is worse than one that might need backfilling.
-- Anything still reading it should now resolve an org first.
ALTER TABLE users DROP COLUMN subscription;
