-- Search inside configurations: the plain text of each device's newest
-- version, with a trigram index so substring and regex searches stay fast.
-- Kept in step on every saved change; a background sync fills it for
-- existing history and follows the history clean-up (blob_hash changes).
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE config_search (
    device_id   BIGINT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    seq         INTEGER NOT NULL,
    blob_hash   BYTEA NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    content     TEXT NOT NULL
);
CREATE INDEX config_search_trgm_idx ON config_search USING gin (content gin_trgm_ops);
