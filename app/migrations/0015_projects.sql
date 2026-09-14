-- Projects and environments: what secrets belong to, and how they are split.
--
-- A project sits inside exactly one organization, so every authority question
-- about a secret resolves to an org membership check that already exists.
--
-- Envelope encryption lives here. Each project carries its own data key,
-- stored only in wrapped form: AES-256-GCM over the key material under the
-- deployment's master key (ENCRYPTION_KEY). Values are then encrypted under
-- the project key, never the master key directly. Two reasons: rotating the
-- master key rewrites one short column per project instead of every secret
-- value in the database, and deleting a project's key renders its ciphertext
-- unreadable without touching the rows.

CREATE TABLE projects (
    id               UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id           UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name             TEXT        NOT NULL,
    -- Typed by people in CLI arguments and MCP tool calls, so it is unique
    -- per organization rather than globally: two tenants may both have `api`.
    slug             TEXT        NOT NULL,
    description      TEXT,
    -- The project data key, encrypted under the master key. Never the key
    -- itself, and never sent to a client.
    wrapped_data_key TEXT        NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, slug)
);

CREATE INDEX projects_org_id_idx ON projects (org_id);

-- Environments partition a project's values. A secret key exists once per
-- project and holds one value per environment, which is what makes "promote
-- staging to production" a comparison of two columns rather than a diff of two
-- unrelated secret sets.
CREATE TABLE environments (
    id         UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID        NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name       TEXT        NOT NULL,
    slug       TEXT        NOT NULL,
    -- Display order. Production last by default, so the riskiest column is not
    -- the one adjacent to the cursor.
    position   INTEGER     NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, slug)
);

CREATE INDEX environments_project_id_idx ON environments (project_id);
