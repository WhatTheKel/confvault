-- An API key can be bound to one client certificate: it is then accepted
-- only over a TLS connection that presented that certificate.
ALTER TABLE api_keys
    ADD COLUMN client_cert_sha256   TEXT CHECK (client_cert_sha256 ~ '^[0-9a-f]{64}$'),
    ADD COLUMN client_cert_subject  TEXT,
    ADD COLUMN client_cert_not_after TIMESTAMPTZ;
