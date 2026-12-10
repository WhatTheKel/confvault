-- Finding the device a syslog message came from.
CREATE INDEX devices_host_idx ON devices (host);

-- A change reported while the device was being backed up: run again by
-- then, instead of waiting a whole interval after that backup.
ALTER TABLE devices ADD COLUMN run_again_at TIMESTAMPTZ;
