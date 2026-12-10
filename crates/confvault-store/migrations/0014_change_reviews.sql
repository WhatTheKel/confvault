-- Marking configuration changes as reviewed.
ALTER TABLE config_versions
    ADD COLUMN reviewed_at TIMESTAMPTZ,
    ADD COLUMN reviewed_by TEXT,
    ADD COLUMN review_note TEXT;

-- History from before reviews existed needs none, so an upgrade does not
-- leave thousands of changes to review.
UPDATE config_versions SET reviewed_at = now(), review_note = 'Saved before change reviews existed';

CREATE INDEX config_versions_unreviewed_idx ON config_versions (created_at DESC)
    WHERE reviewed_at IS NULL;

-- Expected changes: changes saved in a window are marked reviewed with its
-- note, and send no change notification.
CREATE TABLE change_windows (
    id           BIGSERIAL PRIMARY KEY,
    -- NULL: every group.
    groups       TEXT[],
    -- NULL: every device of those groups.
    hostnames    TEXT[],
    starts_at    TIMESTAMPTZ NOT NULL,
    ends_at      TIMESTAMPTZ NOT NULL CHECK (ends_at > starts_at),
    note         TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX change_windows_ends_idx ON change_windows (ends_at);

UPDATE roles SET permissions = permissions || ARRAY['changes:review'] WHERE name IN ('admin', 'operator');
