-- Per-identity read budget.
--
-- Scoping answers "which secrets may this agent reach". It does not answer
-- "how many of them, how fast" — an identity scoped to one environment can
-- still read every secret in it, in a loop, in seconds. These columns bound
-- that, so a runaway agent is stopped and recorded rather than merely
-- recorded.
--
-- Be precise about what it buys: it limits repeated mass reads and slow
-- enumeration, and it makes a loop visible. It cannot prevent one authorised
-- export of what is already in scope. The two mechanisms answer different
-- questions.
--
-- NULL means "use the deployment default" (see oxconf_core::identity). Storing
-- NULL rather than copying the default in keeps a later change to the default
-- from silently skipping every identity minted before it.

ALTER TABLE machine_identities
    ADD COLUMN max_reads_per_minute INTEGER
        CHECK (max_reads_per_minute IS NULL OR max_reads_per_minute > 0),
    ADD COLUMN max_reads_per_hour INTEGER
        CHECK (max_reads_per_hour IS NULL OR max_reads_per_hour > 0);

-- The counters themselves live in `rate_limits`, the same cross-replica
-- fixed-window table the auth endpoints use: one atomic upsert per read, and
-- all replicas share one budget rather than each granting the full quota.
