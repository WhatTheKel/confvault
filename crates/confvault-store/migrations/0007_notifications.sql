-- Notifications: where to send alerts, and the events waiting to be sent.

CREATE TABLE notification_channels (
    id                    BIGSERIAL PRIMARY KEY,
    name                  TEXT NOT NULL UNIQUE,
    kind                  TEXT NOT NULL CHECK (kind IN ('email', 'slack', 'teams', 'webhook')),
    enabled               BOOLEAN NOT NULL DEFAULT true,
    -- Non-secret settings (mail server, recipients, the URL's host).
    settings              JSONB NOT NULL DEFAULT '{}',
    -- Encrypted JSON: webhook URL, signing secret, SMTP password.
    secret                BYTEA,
    events                TEXT[] NOT NULL,
    -- Only devices in these groups; empty: all.
    groups                TEXT[] NOT NULL DEFAULT '{}',
    failures_before_alert INTEGER NOT NULL DEFAULT 1 CHECK (failures_before_alert BETWEEN 1 AND 1000),
    -- Last event this channel has dealt with.
    cursor                BIGINT NOT NULL DEFAULT 0,
    retry_at              TIMESTAMPTZ,
    attempts              INTEGER NOT NULL DEFAULT 0,
    last_success_at       TIMESTAMPTZ,
    last_error            TEXT,
    last_error_at         TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by            TEXT
);

CREATE TABLE notification_events (
    id            BIGSERIAL PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN ('config_changed', 'backup_failed', 'backup_recovered')),
    hostname      TEXT NOT NULL,
    device_group  TEXT NOT NULL,
    -- backup_failed: failures in a row so far; backup_recovered: before recovering.
    failures      INTEGER,
    error         TEXT,
    seq           INTEGER,
    lines_added   INTEGER,
    lines_removed INTEGER,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX notification_events_created_idx ON notification_events (created_at);

CREATE TABLE notification_deliveries (
    id         BIGSERIAL PRIMARY KEY,
    channel_id BIGINT NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
    at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    events     INTEGER NOT NULL,
    test       BOOLEAN NOT NULL DEFAULT false,
    error      TEXT
);
CREATE INDEX notification_deliveries_channel_idx ON notification_deliveries (channel_id, at DESC);
