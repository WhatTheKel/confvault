-- Per device-group settings. Groups themselves are just the device_group
-- text on devices; a row here only exists to hold a setting.
CREATE TABLE device_groups (
    name           TEXT PRIMARY KEY,
    -- Most devices of this group backed up at the same time, across all
    -- workers (protects slow WAN links and small TACACS/RADIUS servers).
    max_concurrent INTEGER NOT NULL CHECK (max_concurrent > 0),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by     TEXT
);

-- Due devices of one group, and devices running now, found without scans.
CREATE INDEX devices_group_due_idx ON devices (device_group, next_run_at)
    WHERE enabled AND retired_at IS NULL;
CREATE INDEX devices_leased_idx ON devices (device_group) WHERE leased_by IS NOT NULL;
