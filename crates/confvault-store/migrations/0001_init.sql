-- Credential sets. Secrets are encrypted by the application with the master
-- key (XChaCha20-Poly1305); the database never sees them in clear text.
CREATE TABLE credentials (
    id                     BIGSERIAL PRIMARY KEY,
    name                   TEXT NOT NULL UNIQUE,
    username               TEXT NOT NULL,
    password_enc           BYTEA NOT NULL,
    enable_password_enc    BYTEA,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE devices (
    id                     BIGSERIAL PRIMARY KEY,
    hostname               TEXT NOT NULL UNIQUE,
    host                   TEXT NOT NULL,
    port                   INTEGER CHECK (port BETWEEN 1 AND 65535),
    transport              TEXT NOT NULL DEFAULT 'ssh' CHECK (transport IN ('ssh', 'telnet')),
    driver                 TEXT NOT NULL,
    device_group           TEXT NOT NULL DEFAULT 'default',
    credential_id          BIGINT REFERENCES credentials(id) ON DELETE SET NULL,
    enabled                BOOLEAN NOT NULL DEFAULT true,
    source                 TEXT NOT NULL DEFAULT 'local',
    interval_secs          INTEGER CHECK (interval_secs > 0), -- NULL = worker default

    -- Scheduling / job queue
    next_run_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    leased_by              TEXT,
    lease_until            TIMESTAMPTZ,

    -- Last result
    last_attempt_at        TIMESTAMPTZ,
    last_success_at        TIMESTAMPTZ,
    last_status            TEXT CHECK (last_status IN ('ok', 'failed')),
    last_error             TEXT,
    last_duration_ms       INTEGER,
    consecutive_failures   INTEGER NOT NULL DEFAULT 0,

    -- SSH host key, trusted on first use (OpenSSH public key format)
    host_key               TEXT,

    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX devices_due_idx ON devices (next_run_at) WHERE enabled;

-- Snapshot contents, deduplicated by SHA-256 of the cleaned text and stored
-- zstd-compressed. Identical configs share one row.
CREATE TABLE config_blobs (
    hash                   BYTEA PRIMARY KEY,
    content                BYTEA NOT NULL,
    size                   INTEGER NOT NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per *change*; unchanged backups only update devices.last_*.
CREATE TABLE config_versions (
    id                     BIGSERIAL PRIMARY KEY,
    device_id              BIGINT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    seq                    INTEGER NOT NULL,
    blob_hash              BYTEA NOT NULL REFERENCES config_blobs(hash),
    lines_added            INTEGER NOT NULL,
    lines_removed          INTEGER NOT NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, seq)
);
