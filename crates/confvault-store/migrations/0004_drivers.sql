-- Drivers created or customized through the API / GUI. A row replaces a
-- built-in or file driver with the same name; deleting it reverts to that.
CREATE TABLE drivers (
    name       TEXT PRIMARY KEY CHECK (name ~ '^[A-Za-z0-9_-]+$'),
    yaml       TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
);

UPDATE roles SET permissions = permissions || ARRAY['drivers:write'] WHERE name = 'admin';
