-- Hosts a secret may be sent to through `enveil run --proxy`.
--
-- Kept here, per secret, rather than in the repository's config: an agent that
-- can edit the project's files must not be able to add a host of its own and
-- have the proxy deliver the credential there. Empty means the secret is not
-- proxied and the child receives the real value, as before. Bare lowercase DNS
-- names, validated by the application.

ALTER TABLE secrets ADD COLUMN proxy_hosts TEXT[] NOT NULL DEFAULT '{}';
