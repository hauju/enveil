ALTER TABLE audit_events
    ADD COLUMN proxy_host TEXT,
    ADD COLUMN proxy_method TEXT,
    ADD COLUMN proxy_path TEXT,
    ADD COLUMN upstream_status SMALLINT;
