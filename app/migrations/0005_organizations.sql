-- Organizations: the tenant boundary.
--
-- Every user gets a personal organization at signup, so all data is always
-- inside exactly one org and no query needs a nullable `org_id` or a
-- "belongs to a user directly" branch. That uniformity is the point: the
-- ambiguous second path is where tenant-isolation bugs hide.

CREATE TABLE organizations (
    id         UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    name       TEXT        NOT NULL,
    -- URL-facing identifier, e.g. /orgs/acme. Lowercased by the application.
    slug       TEXT        NOT NULL UNIQUE,
    -- A personal org is created automatically, cannot be left by its owner,
    -- and cannot take on additional members.
    personal   BOOLEAN     NOT NULL DEFAULT FALSE,
    -- Set only for personal orgs, and UNIQUE, so a user can hold at most one.
    -- Putting it here rather than as `users.personal_org_id` is deliberate: a
    -- unique column on `users` would only stop two users sharing one org, not
    -- one user creating a second, which is the invariant that actually matters.
    personal_owner_id UUID  UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Ties the two columns together so "personal with no owner" and "a team
    -- with a personal owner" are both unrepresentable.
    CONSTRAINT organizations_personal_has_owner
        CHECK (personal = (personal_owner_id IS NOT NULL))
);

-- Membership, and the role that governs what a member may do.
--
-- `role` is constrained here rather than only in Rust so a bad value cannot be
-- written by a migration, a fixture, or a psql session.
CREATE TABLE organization_members (
    org_id     UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id    UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       TEXT        NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, user_id)
);

-- Membership lookups run on every scoped request, keyed by user.
CREATE INDEX organization_members_user_id_idx ON organization_members (user_id);

-- An org must always have exactly one owner: without this, transferring or
-- removing an owner could strand an org that nobody can administer.
CREATE UNIQUE INDEX organization_members_single_owner_idx
    ON organization_members (org_id)
    WHERE role = 'owner';

-- Pending invitations.
--
-- The token is emailed once and never stored: only an Argon2 hash and an
-- indexed non-secret prefix, mirroring how API keys are handled, so a database
-- leak yields no usable invitations.
CREATE TABLE organization_invites (
    id           UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id       UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email        TEXT        NOT NULL,
    role         TEXT        NOT NULL CHECK (role IN ('admin', 'member')),
    prefix       TEXT        NOT NULL,
    hash         TEXT        NOT NULL,
    -- Kept for display; the inviter leaving shouldn't void the invitation.
    invited_by   UUID        REFERENCES users(id) ON DELETE SET NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    accepted_at  TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX organization_invites_org_id_idx ON organization_invites (org_id);
-- Verification looks up candidates by prefix among still-open invitations.
CREATE INDEX organization_invites_prefix_open_idx
    ON organization_invites (prefix)
    WHERE accepted_at IS NULL;

-- One open invitation per address per org, so re-inviting replaces rather than
-- accumulating duplicates. Case-insensitive: addresses differing only by case
-- are the same person.
CREATE UNIQUE INDEX organization_invites_one_open_per_email_idx
    ON organization_invites (org_id, lower(email))
    WHERE accepted_at IS NULL;
