-- Which version a trail entry concerns.
--
-- Until now the trail could say a secret was read but not which value was
-- returned. With history and rollback, those are different facts: after a
-- rotation, "who saw DATABASE_URL" has one answer for the credential that was
-- replaced and another for the one that replaced it, and an incident cares
-- about exactly that distinction.
--
-- Nullable because most actions have no version — creating a project, revoking
-- an identity — and because rows written before this column existed genuinely
-- do not know theirs. Backfilling a guess would put invented facts into the
-- record the product asks people to trust.

ALTER TABLE audit_events ADD COLUMN secret_version INTEGER;
