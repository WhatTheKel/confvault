-- SSH private keys in credential sets (encrypted like passwords). The public
-- half is kept in clear so it can be shown and put in authorized_keys.
ALTER TABLE credentials ADD COLUMN private_key_enc BYTEA;
ALTER TABLE credentials ADD COLUMN public_key TEXT;

-- Jump hosts (SSH bastions). Devices behind one are reached through an SSH
-- tunnel (direct-tcpip) from the jump host, over SSH or Telnet.
CREATE TABLE jump_hosts (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE,
    host           TEXT NOT NULL,
    port           INTEGER CHECK (port BETWEEN 1 AND 65535),
    credential_id  BIGINT NOT NULL REFERENCES credentials(id) ON DELETE RESTRICT,
    -- Trusted on first use, like device host keys.
    host_key       TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- A device's own jump host; NULL = its group's, if any.
ALTER TABLE devices ADD COLUMN jump_host_id BIGINT REFERENCES jump_hosts(id) ON DELETE RESTRICT;
CREATE INDEX devices_jump_host_idx ON devices (jump_host_id) WHERE jump_host_id IS NOT NULL;

-- A group row now holds any of its settings: the limit becomes optional.
ALTER TABLE device_groups ALTER COLUMN max_concurrent DROP NOT NULL;
ALTER TABLE device_groups ADD COLUMN jump_host_id BIGINT REFERENCES jump_hosts(id) ON DELETE RESTRICT;
