-- Prometheus metrics (and the dashboard) count recent config changes.
CREATE INDEX config_versions_created_idx ON config_versions (created_at);

UPDATE roles SET permissions = permissions || ARRAY['metrics:read'] WHERE name = 'admin';
