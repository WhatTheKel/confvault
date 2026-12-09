-- Lines of a device's latest backup that still look like secrets:
-- [{"line": 213, "kind": "Cisco type 7 password"}]. Never the values.
-- NULL when none were found, or when secrets are not hidden at all.
ALTER TABLE devices ADD COLUMN secret_warnings JSONB;
CREATE INDEX devices_secret_warnings_idx ON devices (id) WHERE secret_warnings IS NOT NULL;

ALTER TABLE notification_events DROP CONSTRAINT notification_events_kind_check;
ALTER TABLE notification_events ADD CONSTRAINT notification_events_kind_check
    CHECK (kind IN ('config_changed', 'backup_failed', 'backup_recovered', 'secret_unmasked'));
