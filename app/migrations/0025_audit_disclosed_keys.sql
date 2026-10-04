-- The keys a bulk export carried. An export is one row, so without this it
-- names no key and "who has read this secret" could not find it.
-- NULL on rows written before this column existed: those exports disclosed an
-- unknown set of keys.
ALTER TABLE audit_events ADD COLUMN disclosed_keys TEXT[];
