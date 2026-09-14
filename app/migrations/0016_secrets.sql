-- Secrets, their current values, and the versions those values replaced.
--
-- `secrets` is the key; `secret_values` is the value per environment. Splitting
-- them means renaming a key or editing its note does not touch ciphertext, and
-- a key can exist before every environment has a value for it.
--
-- Writes append rather than overwrite: the superseded row is copied into
-- `secret_versions` and the version counter advances. A rotation that broke
-- production can then be read back, and the audit trail has a specific version
-- to point at rather than "the value changed at some time".

CREATE TABLE secrets (
    id         UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID        NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    -- Shell-identifier shape, enforced by the application: these land in .env
    -- files and process environments, where `=` or a newline corrupts the file.
    key        TEXT        NOT NULL,
    note       TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, key)
);

CREATE INDEX secrets_project_id_idx ON secrets (project_id);

-- The current value of one secret in one environment.
--
-- `updated_by` is a principal, not a user: an agent writing through a machine
-- identity must be distinguishable from the person who created that identity.
-- That is why there is no foreign key here — the id points into `users` or
-- `machine_identities` depending on `updated_by_kind`, and a revoked identity
-- must not take its authorship with it.
CREATE TABLE secret_values (
    secret_id       UUID        NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    environment_id  UUID        NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    -- AES-256-GCM under the project data key. Never plaintext, never indexed:
    -- an index on ciphertext leaks equality between environments.
    ciphertext      TEXT        NOT NULL,
    version         INTEGER     NOT NULL DEFAULT 1 CHECK (version > 0),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by_kind TEXT        NOT NULL CHECK (updated_by_kind IN ('user', 'machine')),
    updated_by      UUID        NOT NULL,
    PRIMARY KEY (secret_id, environment_id)
);

CREATE INDEX secret_values_environment_id_idx ON secret_values (environment_id);

-- Superseded values, kept for rollback and for answering "what did this used
-- to be" during an incident.
CREATE TABLE secret_versions (
    secret_id       UUID        NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    environment_id  UUID        NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    ciphertext      TEXT        NOT NULL,
    version         INTEGER     NOT NULL CHECK (version > 0),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by_kind TEXT        NOT NULL CHECK (created_by_kind IN ('user', 'machine')),
    created_by      UUID        NOT NULL,
    PRIMARY KEY (secret_id, environment_id, version)
);
