-- "SSH, then Telnet": Telnet only when SSH cannot be spoken at all.
ALTER TABLE devices DROP CONSTRAINT IF EXISTS devices_transport_check;
ALTER TABLE devices ADD CONSTRAINT devices_transport_check
    CHECK (transport IN ('ssh', 'telnet', 'ssh_telnet'));

-- A credential set can name another to try when its login is refused.
ALTER TABLE credentials ADD COLUMN fallback_id BIGINT REFERENCES credentials(id) ON DELETE SET NULL;

-- What worked last time is tried first next time.
ALTER TABLE devices ADD COLUMN last_credential_id BIGINT REFERENCES credentials(id) ON DELETE SET NULL;
ALTER TABLE devices ADD COLUMN last_transport TEXT;
