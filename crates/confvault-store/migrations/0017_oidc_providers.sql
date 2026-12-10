-- Several OpenID Connect providers: a login remembers which one it started
-- with, so the shared callback verifies it against the same provider.
ALTER TABLE oidc_states ADD COLUMN provider TEXT NOT NULL DEFAULT 'default';
