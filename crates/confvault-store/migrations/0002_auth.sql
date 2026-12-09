-- Roles: a set of permissions, optionally limited to device groups.
-- An empty device_groups array means "all groups".
CREATE TABLE roles (
    id                 BIGSERIAL PRIMARY KEY,
    name               TEXT NOT NULL UNIQUE,
    description        TEXT NOT NULL DEFAULT '',
    permissions        TEXT[] NOT NULL DEFAULT '{}',
    device_groups      TEXT[] NOT NULL DEFAULT '{}',
    builtin            BOOLEAN NOT NULL DEFAULT false,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO roles (name, description, permissions, builtin) VALUES
  ('admin', 'Full access, including users, roles and SSO settings',
   ARRAY['devices:read','devices:write','devices:backup','configs:read','credentials:read',
         'credentials:write','drivers:read','users:manage','audit:read'], true),
  ('operator', 'Manage devices and run backups; read configs and the audit log',
   ARRAY['devices:read','devices:write','devices:backup','configs:read','credentials:read',
         'drivers:read','audit:read'], true),
  ('viewer', 'Read devices and configs',
   ARRAY['devices:read','configs:read','drivers:read'], true);

CREATE TABLE users (
    id                 BIGSERIAL PRIMARY KEY,
    username           TEXT NOT NULL UNIQUE,
    display_name       TEXT NOT NULL DEFAULT '',
    email              TEXT,
    password_hash      TEXT,                 -- argon2id; NULL for SSO-only users
    auth_source        TEXT NOT NULL DEFAULT 'local' CHECK (auth_source IN ('local', 'oidc')),
    oidc_subject       TEXT UNIQUE,
    enabled            BOOLEAN NOT NULL DEFAULT true,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at      TIMESTAMPTZ
);

-- from_sso: granted by an SSO group mapping and re-synced at each SSO login.
-- Roles granted by an admin (from_sso = false) are never touched by SSO.
CREATE TABLE user_roles (
    user_id            BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id            BIGINT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    from_sso           BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE sso_group_mappings (
    group_name         TEXT NOT NULL,
    role_id            BIGINT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (group_name, role_id)
);

-- Browser sessions. Only a SHA-256 of the cookie value is stored.
CREATE TABLE sessions (
    token_hash         BYTEA PRIMARY KEY,
    user_id            BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at         TIMESTAMPTZ NOT NULL,
    last_seen_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    ip                 TEXT,
    user_agent         TEXT
);
CREATE INDEX sessions_user_idx ON sessions (user_id);

-- API keys. Only a SHA-256 of the key is stored; `prefix` identifies it in
-- listings. permissions NULL = everything the owner can do. The effective
-- rights are always limited to the owner's current rights.
CREATE TABLE api_keys (
    id                 BIGSERIAL PRIMARY KEY,
    user_id            BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    prefix             TEXT NOT NULL,
    token_hash         BYTEA NOT NULL UNIQUE,
    permissions        TEXT[],
    expires_at         TIMESTAMPTZ,
    last_used_at       TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at         TIMESTAMPTZ
);
CREATE INDEX api_keys_user_idx ON api_keys (user_id);

-- In-flight OIDC logins (state, nonce, PKCE verifier); short-lived.
CREATE TABLE oidc_states (
    state              TEXT PRIMARY KEY,
    nonce              TEXT NOT NULL,
    pkce_verifier      TEXT NOT NULL,
    return_to          TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Append-only record of logins and changes. Actor names are copied so
-- entries stay readable after a user is deleted.
CREATE TABLE audit_log (
    id                 BIGSERIAL PRIMARY KEY,
    at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_user_id      BIGINT,
    actor              TEXT NOT NULL,
    actor_type         TEXT NOT NULL CHECK (actor_type IN ('user', 'api_key', 'system', 'anonymous')),
    action             TEXT NOT NULL,
    target             TEXT,
    success            BOOLEAN NOT NULL DEFAULT true,
    details            JSONB,
    ip                 TEXT
);
CREATE INDEX audit_log_at_idx ON audit_log (at DESC);
CREATE INDEX audit_log_login_failures_idx ON audit_log (target, at) WHERE action = 'auth.login' AND NOT success;
