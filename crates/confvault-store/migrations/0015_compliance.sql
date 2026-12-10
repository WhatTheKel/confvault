-- Compliance rules: patterns a device's newest configuration must, or must
-- not, contain.
CREATE TABLE compliance_rules (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL CHECK (kind IN ('must_contain', 'must_not_contain')),
    pattern     TEXT NOT NULL,
    -- NULL: every group.
    groups      TEXT[],
    enabled     BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by  TEXT
);

-- Bumped with every rule change, in the same transaction: devices checked
-- against an older revision are checked again.
CREATE TABLE compliance_state (
    one BOOLEAN PRIMARY KEY DEFAULT true CHECK (one),
    rev BIGINT NOT NULL DEFAULT 0
);
INSERT INTO compliance_state DEFAULT VALUES;

-- What each device was last checked as.
ALTER TABLE devices
    ADD COLUMN compliance_seq INTEGER,
    ADD COLUMN compliance_rev BIGINT,
    ADD COLUMN compliance_group TEXT;

CREATE TABLE compliance_results (
    device_id  BIGINT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    rule_id    BIGINT NOT NULL REFERENCES compliance_rules(id) ON DELETE CASCADE,
    passed     BOOLEAN NOT NULL,
    -- The version checked.
    seq        INTEGER NOT NULL,
    -- The first matching line (must_not_contain: the offending one).
    line_no    INTEGER,
    line       TEXT,
    -- When it last went from passing to failing or back.
    since      TIMESTAMPTZ NOT NULL DEFAULT now(),
    checked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, rule_id)
);
CREATE INDEX compliance_results_failing_idx ON compliance_results (rule_id) WHERE NOT passed;

ALTER TABLE notification_events DROP CONSTRAINT notification_events_kind_check;
ALTER TABLE notification_events ADD CONSTRAINT notification_events_kind_check
    CHECK (kind IN ('config_changed', 'backup_failed', 'backup_recovered', 'secret_unmasked',
                    'compliance_failed'));
