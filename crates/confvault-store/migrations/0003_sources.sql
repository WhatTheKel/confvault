-- External inventory sources (NetBox, LibreNMS, CSV, YAML, MySQL).
CREATE TABLE inventory_sources (
    id                 BIGSERIAL PRIMARY KEY,
    name               TEXT NOT NULL UNIQUE,
    kind               TEXT NOT NULL CHECK (kind IN ('netbox', 'librenms', 'csv', 'yaml', 'mysql')),
    -- Non-secret settings (URL, filters, field mappings), validated by the app.
    config             JSONB NOT NULL DEFAULT '{}',
    -- API token / DB URL, encrypted with the master key.
    secret_enc         BYTEA,
    -- Shared secret for signed webhooks (NetBox), encrypted.
    webhook_secret_enc BYTEA,
    enabled            BOOLEAN NOT NULL DEFAULT true,
    interval_secs      INTEGER NOT NULL DEFAULT 900 CHECK (interval_secs >= 60),
    -- Refuse a sync that would retire more than this share of the source's devices.
    max_retire_percent INTEGER NOT NULL DEFAULT 50 CHECK (max_retire_percent BETWEEN 0 AND 100),

    next_sync_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    leased_by          TEXT,
    lease_until        TIMESTAMPTZ,
    last_sync_at       TIMESTAMPTZ,
    last_status        TEXT CHECK (last_status IN ('ok', 'failed')),
    last_error         TEXT,
    last_report        JSONB,

    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE devices
    ADD COLUMN source_id  BIGINT REFERENCES inventory_sources(id) ON DELETE SET NULL,
    -- The device's id in the source (e.g. the NetBox device id).
    ADD COLUMN source_ref TEXT,
    -- Set when the device disappeared from its source; backups stop, history stays.
    ADD COLUMN retired_at TIMESTAMPTZ;

CREATE INDEX devices_source_idx ON devices (source_id);

-- New permissions on the built-in roles.
UPDATE roles SET permissions = permissions || ARRAY['sources:read', 'sources:write'] WHERE name = 'admin';
UPDATE roles SET permissions = permissions || ARRAY['sources:read'] WHERE name = 'operator';
