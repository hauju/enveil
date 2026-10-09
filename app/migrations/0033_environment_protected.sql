-- Protected environments: a Member may see keys and metadata but not read or
-- change values. Admins, Owners and machine identities are unaffected.
ALTER TABLE environments ADD COLUMN protected BOOLEAN NOT NULL DEFAULT false;

UPDATE environments SET protected = true WHERE slug = 'prod';
