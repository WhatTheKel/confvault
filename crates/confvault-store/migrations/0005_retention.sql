-- Small JSON settings edited through the API / GUI (e.g. the retention policy).
CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value      JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
);

-- Lets pruning find unreferenced blobs, and blob deletes check references,
-- without scanning every version.
CREATE INDEX config_versions_blob_idx ON config_versions (blob_hash);

UPDATE roles SET permissions = permissions || ARRAY['settings:write'] WHERE name = 'admin';
