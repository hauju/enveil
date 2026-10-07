-- When the owners were last emailed that this identity hit its read budget.
--
-- The debounce lives on the row so one conditional UPDATE decides who sends
-- the alert: concurrent refusals race on it and exactly one wins, instead of an
-- agent in a tight loop queueing an email per refused read.

ALTER TABLE machine_identities ADD COLUMN throttle_alerted_at TIMESTAMPTZ;
