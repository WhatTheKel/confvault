# Changelog

## 0.3.0 (2026-12-18)

### Upgrading

- The database schema is updated on start (migration 0018); no manual step.

### New

- Client certificates (mTLS): with built-in HTTPS, `CONFVAULT_TLS_CLIENT_CA`
  asks clients for a certificate signed by that CA (optional, or required
  with `CONFVAULT_TLS_CLIENT_CERT_REQUIRED`). An API key can be bound to one
  client certificate and is then accepted only together with it.
- Device lab: `examples/lab/netconf.sh` backs up a real NETCONF server in
  Docker and checks the backup; a GitHub Actions workflow runs it.
- Continuous integration: formatting, clippy, all tests against PostgreSQL
  and the GUI build run on every push and pull request.

### Testing

- NETCONF backups through a jump host are tested, sharing one bastion login
  across backups. The reference now lists every transport that works
  through a jump host (SSH, Telnet, SCP, NETCONF, HTTP(S) APIs) and the
  ports the bastion must reach.
- Database tests no longer leave their throwaway databases behind for good:
  each test run drops the ones from runs more than an hour old. Before,
  every run added about 9 MB per test to the development database.

## 0.2.0 (2026-12-11)

### Upgrading

- The database schema is updated on start (migrations 0009 to 0017); no
  manual step. Back up the database first, as with any upgrade.
- Two new permissions are granted to existing built-in roles:
  `metrics:read` (admin) and `changes:review` (admin and operator). Give
  them to your own roles if they need them.
- Configuration history stored before the upgrade is marked as reviewed,
  so the new Changes page starts empty.
- Single sign-on settings are unchanged. Providers added with the new
  `CONFVAULT_OIDC_PROVIDERS` have their groups mapped with the provider id
  in front (`entra:netops`); the first provider's groups are used as before.

### New

- **Compliance rules**: a pattern each device's configuration must, or must
  not, contain, optionally for some device groups. Results per rule and per
  device, and an alert when a device starts failing.
- **Change review and change windows**: each configuration change starts
  as to review on the new Changes page. Changes saved during a planned
  window are reviewed with its note and send no alert.
- **Backups on syslog**: workers can receive syslog and back up a device
  shortly after it reports a configuration change (patterns built in for
  Cisco, Arista, Junos and MikroTik, and editable).
- **Search inside configs**: find devices whose newest configuration
  contains some text or matches a regular expression, with matching lines
  highlighted.
- **Import history from Git**: `confvault import-git` turns a repository of
  configuration files into device history, one version per commit.
- **SCP, NETCONF and HTTP(S) API backups**, with new built-in drivers
  `pfsense`, `opnsense`, `netconf`, `arista_eos_eapi` and
  `paloalto_panos_api`.
- **18 more built-in drivers**: those above, plus Dell OS10 and OS9, Cisco
  Business switches, Ruckus ICX, Extreme EXOS and VOSS, HPE Comware / H3C,
  Check Point Gaia, VyOS and EdgeOS, Nokia SR OS (classic and MD-CLI),
  Cumulus Linux and Allied Telesis AlliedWare Plus.
- **Jump hosts and SSH keys**: named SSH jump hosts per device group or
  device, and private keys in credential sets.
- **Fallback credentials**: a credential set can name another to try when a
  device refuses the login. Transport `ssh_telnet` uses Telnet only when
  SSH cannot be reached.
- **Several single sign-on providers**, each with its own button on the
  sign-in page.
- **Prometheus metrics** from the API (fleet figures per group) and from
  each worker (backup results and durations).
- **API reference page** in the GUI, built from the OpenAPI document.
- **Redesigned sign-in page** showing how the connection is protected, with
  a warning on plain HTTP.
- `confvault drivers` and the one-off `run` mode also see drivers saved in
  the GUI when `DATABASE_URL` is set.

### Security

- PAN-OS backups stored the SNMP community string; it is now hidden. Run
  `confvault secrets scrub` to hide it in history already stored.
- Failed password logins are now limited per username and address, per
  address and per username, so guessing from one place can no longer lock
  a user out everywhere.

### Testing

- Every built-in terminal driver is tested against saved device output,
  with planted secrets that must not survive.
- A benchmark backs up 50,000 simulated SSH devices; results are in the
  reference's Performance section.
