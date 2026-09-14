-- API keys act within an organization, not merely on behalf of a user.
--
-- A key is the credential a machine presents, so it has to answer "whose data
-- may this reach?". Under the single-tenant model the owner was the answer.
-- Now that a user can belong to several organizations, a key that carried only
-- a user id would reach all of them — which is exactly the cross-tenant leak
-- multi-tenancy exists to prevent.
--
-- `user_id` is kept alongside: it records who minted the key, which matters for
-- attribution and for letting a member revoke their own. Authority comes from
-- `org_id`; `user_id` is provenance.

ALTER TABLE api_keys ADD COLUMN org_id UUID REFERENCES organizations(id) ON DELETE CASCADE;

-- Existing keys belonged to a user under the single-tenant model, which is
-- precisely their personal org.
UPDATE api_keys k
SET org_id = o.id
FROM organizations o
WHERE o.personal_owner_id = k.user_id
  AND k.org_id IS NULL;

-- Any key we could not attribute has no defensible scope, so it must not keep
-- working. This should match nothing — every user has a personal org — but
-- deleting is the safe direction if it ever does.
DELETE FROM api_keys WHERE org_id IS NULL;

ALTER TABLE api_keys ALTER COLUMN org_id SET NOT NULL;

-- Listing is per-organization.
CREATE INDEX api_keys_org_id_idx ON api_keys (org_id);

-- The OAuth authorization code carries the organization the user consented to
-- connect, so the key minted at the token endpoint lands in the right tenant.
--
-- Captured at authorize time rather than chosen at redemption: the person who
-- can pick a tenant is the one giving consent, and by the token exchange they
-- are no longer in the loop. Today it resolves to their personal org; adding a
-- picker to the consent screen is then a UI change, not a schema change.
ALTER TABLE oauth_codes ADD COLUMN org_id UUID REFERENCES organizations(id) ON DELETE CASCADE;

DELETE FROM oauth_codes WHERE org_id IS NULL;

ALTER TABLE oauth_codes ALTER COLUMN org_id SET NOT NULL;
