# Confvault reference

The full guide: configuration, every command, the REST API, inventory
sources, HTTPS, Git export, notifications, Kubernetes, writing drivers and
development. For a short introduction, see the [README](../README.md).

## Contents

- [Layout](#layout)
- [Quick start (Docker Compose)](#quick-start-docker-compose)
- [Commands](#commands)
- [How it works](#how-it-works)
- [Passwords in backups](#passwords-in-backups)
- [Web GUI](#web-gui)
- [REST API](#rest-api)
- [Inventory sources](#inventory-sources)
- [Jump hosts](#jump-hosts)
- [Built-in HTTPS](#built-in-https)
- [Git export](#git-export)
- [Notifications](#notifications)
- [Reviewing changes](#reviewing-changes)
- [Compliance rules](#compliance-rules)
- [Monitoring (Prometheus)](#monitoring-prometheus)
- [Syslog triggers](#syslog-triggers)
- [Post-quantum cryptography](#post-quantum-cryptography)
- [Kubernetes (Helm)](#kubernetes-helm)
- [Upgrading](#upgrading)
- [Importing history from Git](#importing-history-from-git)
- [One-off mode in Docker (no database)](#one-off-mode-in-docker-no-database)
- [Writing a driver](#writing-a-driver)
- [Performance](#performance)
- [Device lab](#device-lab)
- [Known limitations](#known-limitations)
- [Development](#development)
- [License](#license)

## Layout

| Path | Purpose |
|---|---|
| `crates/confvault-core` | Driver model, terminal text cleanup, session engine (transport-agnostic) |
| `crates/confvault-core/drivers/` | Built-in drivers (YAML, compiled into the binary) |
| `crates/confvault-transport` | SSH (`russh`, incl. legacy algorithms, host-key pinning) and Telnet |
| `crates/confvault-store` | PostgreSQL: inventory, encrypted credentials, job queue, versions, diffs |
| `crates/confvault-store/migrations/` | Database schema (applied automatically on start; see [Upgrading](#upgrading)) |
| `crates/confvault-inventory` | Inventory sources: NetBox, LibreNMS, CSV/YAML files, MySQL |
| `crates/confvault-api` | REST API: auth (sessions, OIDC, API keys), roles, endpoints, OpenAPI |
| `deploy/helm/confvault` | Helm chart for Kubernetes |
| `web/` | Web GUI (React + TypeScript), embedded into the binary at build time |
| `crates/confvault-cli` | The `confvault` binary |

## Quick start (Docker Compose)

```sh
docker compose build
cp .env.example .env
docker run --rm confvault:latest keygen          # put the output in CONFVAULT_MASTER_KEY
$EDITOR .env                                      # also set POSTGRES_PASSWORD
# also set CONFVAULT_ADMIN_PASSWORD to create user "admin" on first start
docker compose up -d                              # add --scale worker=3 for more workers
curl -s http://127.0.0.1:8080/readyz              # API on port 8080 (127.0.0.1 by default)

# default credentials (password read from the environment, never from argv)
docker compose run --rm -T -e CONFVAULT_CRED_PASSWORD='...' -e CONFVAULT_CRED_ENABLE_PASSWORD='...' \
  worker credential set default --username backup

# devices
docker compose run --rm -T -v "$PWD/devices.csv:/data/devices.csv:ro" worker device import devices.csv
docker compose run --rm worker device list
```

For HTTPS without a reverse proxy, set `CONFVAULT_TLS_SELF_SIGNED=true` (or
your own certificate) in `.env`, then `mkdir -p data/tls && sudo chown 65532
data/tls`. The container user needs to write there. Open `https://...:8080`.

**Back up the master key.** Without it the stored credentials cannot be
decrypted; config history is unaffected.

### Portable folder

All state lives next to `docker-compose.yml`:

| Path | Contents |
|---|---|
| `.env` | Settings, database password, master key |
| `data/postgres/` | The database: devices, credentials (encrypted), config history |
| `data/drivers/` | Your own driver YAML files (loaded automatically) |
| `data/tls/` | HTTPS certificate and key, if used |
| `data/git/` | Git export repository, if used (a cache: rebuilt from the database when lost) |

To move or back up an installation: `docker compose down`, copy the whole
folder, then `docker compose up -d` on the new host. Copy only while stopped,
and keep the same PostgreSQL major version (pinned to 17 in the compose file).
For backups while running, use `docker compose exec postgres pg_dump -U confvault confvault`.

## Commands

| Command | Purpose |
|---|---|
| `serve` | Run the REST API (`--listen`, default `0.0.0.0:8080`) |
| `serve --tls-cert C --tls-key K` / `--tls-self-signed` | Serve HTTPS directly (see [Built-in HTTPS](#built-in-https)) |
| `worker` | Run forever: back up devices as they fall due (`--interval`, `--concurrency`) |
| `user create NAME --role R` / `user set-password NAME` / `user list` | Local users (password from `CONFVAULT_USER_PASSWORD` or stdin) |
| `credential set NAME --username U` / `credential list` | Credential sets; a set named `default` is used by devices without one |
| `device import FILE.csv` | Add/update devices. Columns: `hostname,host,driver` + optional `transport,port,group,credential,jump_host` |
| `device list` / `trigger` / `enable` / `disable` / `reset-hostkey` | Inventory and scheduling |
| `history HOST` / `show HOST [--version N]` / `diff HOST [--from N --to M]` | Config history |
| `import-git REPO [--branch B] [--dry-run]` | Import a Git repository of configs as device history; see [below](#importing-history-from-git) |
| `source list` / `source sync NAME [--dry-run]` | Inventory sources (created through the API) |
| `openapi` | Print the REST API's OpenAPI document |
| `worker --health-listen ADDR` | Also serve `GET /healthz` for liveness probes and `GET /metrics` for Prometheus (`CONFVAULT_HEALTH_LISTEN`) |
| `group list` / `group limit NAME N\|none` | Device groups; cap how many of a group are backed up at once |
| `prune [--dry-run]` | Apply the retention policy now (workers also do this hourly) |
| `secrets status` / `hide` / `keep` | Whether backups hide passwords and keys (see [Passwords in backups](#passwords-in-backups)) |
| `secrets scrub [--dry-run]` | Re-apply the current secret rules to all stored history |
| `git-export [--git-dir D]` | Run the Git export once now (`serve` does this every minute; `--git-dir`/`CONFVAULT_GIT_DIR`, default `data/git`) |
| `migrate`, `keygen`, `check-driver FILE` | Utilities |
| `drivers` | List drivers and where each comes from: built in, a file, or the database (when `DATABASE_URL` is set) |
| `run --inventory FILE.csv --out DIR` | One-off backup to files, no database needed; with `DATABASE_URL` set it can also use drivers saved in the GUI |

Settings come from flags or environment: `DATABASE_URL`, `CONFVAULT_MASTER_KEY`,
`CONFVAULT_INTERVAL`, `CONFVAULT_CONCURRENCY`, `CONFVAULT_DRIVERS_DIR`,
`CONFVAULT_SOURCES_DIR` (default `data/sources`), `RUST_LOG`.

## How it works

- **Versions** are stored only when the cleaned config changes (SHA-256
  compare). Contents are zstd-compressed and deduplicated across devices.
  Diffs are computed on demand.
- **Scheduling**: each worker claims due devices with
  `SELECT ... FOR UPDATE SKIP LOCKED` and a lease. Workers never back up the
  same device twice; if a worker dies, its devices are picked up when the lease
  expires. Failed devices are retried after 1, 2, 4 ... minutes, capped at the
  interval.
- **SSH host keys** (of devices and of [jump hosts](#jump-hosts)) are trusted on first use and pinned. A different key fails
  the backup until an operator runs `device reset-hostkey`.
- **Passwords in backups** are hidden by default; see [below](#passwords-in-backups).
- **Config search** (Search configs page, `GET /search`) looks in each
  device's newest version, kept as plain text under a PostgreSQL trigram index
  (the `pg_trgm` extension, created by the first start; managed databases must
  allow it). Saving a change updates it; a worker fills it for history saved
  before search existed and follows the history clean-up, every 2 minutes.
  Case is ignored and matches are within one line; plain text needs at least 3
  characters. With `regex=true` the pattern must be valid both for Rust's
  `regex` and for PostgreSQL. A search stops after 15 seconds. It returns up to
  200 devices: when more match, you get the first ones found (sorted by
  hostname) and `more: true`. Results follow the caller's `configs:read`
  groups. On 50,000 simulated devices searches took 5 to 820 ms, and about
  1.2 s for a very common term filtered to one group.
- **Credentials** are encrypted with XChaCha20-Poly1305 using the master key
  before reaching the database. A credential set can hold a password, an SSH
  private key, or both; the key is tried first. Keys must be unencrypted
  (OpenSSH or PEM format); the Credentials page shows the public half to put
  in `authorized_keys`.
- **Fallback credentials:** a credential set can name another to try when
  the device refuses its login (**If the login is refused, try** on the
  Credentials page, or `"fallback": "old-tacacs"` in
  `PUT /credentials/{name}`). This helps while passwords are being changed,
  or when a few devices still use local accounts. The chain can go on, but one backup tries at
  most 3 sets, and only after a refused login: a timeout or a changed host
  key fails at once. The set that worked is remembered per device and tried
  first next time, so a device that moved to new credentials doesn't get a
  refused login on every backup. The device page shows when it is not the
  device's own set. Deleting a set ends any chain at that point. Each
  refused login can count towards a lockout on the device or the AAA server.
- **SSH, then Telnet** (transport `ssh_telnet`): SSH first, and Telnet on
  port 23 only when SSH cannot be spoken at all, meaning the connection is refused or times out, or the
  SSH handshake fails. A refused SSH login or a changed host key never falls
  back, because Telnet would send the same password unencrypted. A port set
  on the device is the SSH port. When Telnet is used, the worker logs why
  and the device page says so.
- **Group concurrency limits** (Device groups page, `PUT /groups/{name}`):
  cap how many devices of one group are backed up at the same time, across
  all workers. For example, use it for a branch behind a slow link, or a site
  whose small TACACS+ server can't take 200 logins at once. Devices over the
  limit wait and are picked up as others finish; other groups are not held
  back. While any limit exists, claims are serialized with a short database
  lock (about 5 ms per claim with 50,000 devices and 400 limited groups).
  Driver tests from the GUI do not count towards the limit.
- **Retention** (Retention page, `PUT /settings/retention`): by default all
  history is kept. Optional limits:
  - remove versions older than N days, but keep each device's newest M;
  - keep at most N versions per device;
  - delete devices retired by an inventory source N days ago, with their history.

  The newest version of a device is never removed. About once an hour one
  worker (a database lock keeps it to one) applies the policy in batches of
  1,000 devices. It then frees stored contents no version uses any more,
  including those left by deleted devices. Version numbers are not reused,
  so pruned history leaves gaps; diffs compare with the newest older
  version still stored.

## Passwords in backups

By default every backup hides passwords, keys and SNMP communities before it
is stored (they read `<removed>`), in three layers:

1. **Driver rules:** each driver's `secrets` rules know its vendor's syntax.
2. **Safety net:** on lines the driver left alone, the value after words
   like `password`, `secret`, `passphrase`, `pre-shared-key` or `key-string`
   (also `encrypted-password`, `password=...`) is hidden, on any vendor.
3. **Warnings:** each backup is then scanned for lines that still look like a
   secret: password hashes (`$1$`, `$6$`, `$9$` ...), Cisco type 7 strings,
   private keys, FortiOS/Huawei/PAN-OS encrypted values and SNMP
   communities. Only line numbers and the kind are recorded, never the
   value. They show on the device page, the Overview and the device filter
   *Possible secrets*, and a notification channel can send them
   (*Possible unmasked secret*). A driver test shows them too.

Hiding is pattern-based: a secret in a syntax no rule knows can still get
through, which is what the warnings are for.

**Cleaning history.** When a rule improves, *Passwords in backups → Clean
history* (or `confvault secrets scrub`) rewrites every stored version with the
current rules and deletes the old copies. Version numbers and dates stay. A
Git export keeps its own history: delete `data/git/` to rebuild it clean.

**Full backups with secrets.** An organisation that wants backups it can
restore as they were can turn hiding off (*Passwords in backups*, `PUT
/settings/secrets {"mask": false}` or `confvault secrets keep`; needs
`settings:write`, recorded in the audit log). From the next backup on,
secrets are stored in clear text: everyone with `configs:read`, the database
and the Git export can read them, and stored configurations are not
encrypted at rest. Warnings and history cleaning are off while secrets are
kept. The one-off `run` mode has `--keep-secrets` for the same.

## Web GUI

`confvault serve` also serves the web GUI, at the same address as the API
(`http://localhost:8080` in Docker Compose). It is built into the binary, so
there is nothing else to deploy. It covers:

- **Overview:** backup health, the latest configuration changes, devices failing now, and health per group.
- **Devices:**
  - Search and filters, scaling to tens of thousands of devices.
  - Add, edit and CSV import, including the jump host to reach a device through.
  - Back up now, pause or resume, and forget a host key.
- **Compliance:** rules, how many devices pass and fail each, and the line that breaks a rule on each failing device.
- **Changes:** configuration changes still to review, marking them reviewed (with a note), and change windows.
- **Search configs:** find which devices contain some text, or match a regular expression, in their newest configuration, with the matching lines. Each line opens in the full configuration.
- **Device history:** every stored version, a configuration viewer with search, copy and download, and a diff between any two versions.
- **Inventory sources:**
  - Forms for NetBox, LibreNMS, CSV, YAML and MySQL.
  - Sync now, and a preview of what a sync would change.
  - The last sync report, and the webhook URL to give NetBox.
- **Credentials, users, roles** (with device-group scoping), **API keys**, **SSO group mappings**, the **audit log** and **drivers**.
- **Light and dark** themes (following the system by default), and layouts that work on a phone.

The GUI shows only what the signed-in user may do. A role limited to some
device groups sees only those devices. It uses the same API, with a session
cookie and CSRF header; every action is also available to API clients.

Security headers are sent on every response: a strict Content Security
Policy (no inline or third-party scripts), `nosniff`, `frame-ancestors 'none'`
and `Referrer-Policy: same-origin`. Fonts are bundled, so the GUI makes no
requests to other sites.

## REST API

Base path `/api/v1`; the OpenAPI 3 document is at `/api/v1/openapi.json`. The web GUI shows it as
the **API reference** page (`/api-docs`): every endpoint with its parameters, request and response
fields, the permission it needs, and a copy-as-curl button. Each endpoint's description ends with a
`Permission:` line, also in the raw document.
`/healthz` (liveness) and `/readyz` (database reachable) need no login.

| Area | Endpoints |
|---|---|
| Auth | `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/password`, `GET /auth/sso`, `GET /auth/oidc/login`, `GET /auth/oidc/login/{provider}` |
| Devices | `GET/POST /devices`, `GET/PUT/DELETE /devices/{hostname}`, `POST /devices/{hostname}/backup`, `POST /devices/{hostname}/reset-host-key`, `POST /devices/import` (CSV) |
| Configs | `GET /devices/{hostname}/versions`, `GET /devices/{hostname}/versions/{n or latest}`, `GET /devices/{hostname}/diff?from=&to=`, `GET /search?q=&regex=&group=&limit=` |
| Credentials | `GET /credentials`, `PUT/DELETE /credentials/{name}` (secrets are write-only; `private_key` adds an SSH key) |
| Jump hosts | `GET /jump-hosts`, `PUT/DELETE /jump-hosts/{name}`, `POST /jump-hosts/{name}/reset-host-key` |
| Admin | `/users`, `/roles`, `/permissions`, `/sso/group-mappings`, `/api-keys` |
| Dashboard | `GET /overview` (counts, groups, recent changes, failures; scoped to the caller's groups) |
| Sources | `GET/POST /sources`, `GET/PUT/DELETE /sources/{id}`, `POST /sources/{id}/sync`, `POST /sources/{id}/preview`, `POST /sources/{id}/webhook` |
| Drivers | `GET /drivers`, `GET/PUT/DELETE /drivers/{name}`, `POST /drivers/validate`, `POST /drivers/test` |
| Groups | `GET /groups` (device, running and waiting counts), `PUT /groups/{name}` (`max_concurrent` and `jump_host`; `null` removes one, leaving it out keeps it) |
| Settings | `GET/PUT /settings/retention`, `POST /settings/retention/preview`, `POST /settings/retention/run`, `GET/PUT /settings/secrets`, `POST /settings/secrets/scrub[?dry_run=true]` |
| Notifications | `GET/POST /notifications/channels`, `GET/PUT/DELETE /notifications/channels/{id}`, `POST /notifications/channels/{id}/test` |
| Git export | `GET/PUT /settings/git`, `POST /settings/git/ssh-key`, `DELETE /settings/git/host-key`, `POST /settings/git/run` |
| System | `GET /audit`, `GET /version` (no login needed), `GET /metrics` (outside `/api/v1`, see [Monitoring](#monitoring-prometheus)) |

**Authentication**

- Browsers: `POST /auth/login` (or SSO) sets an HttpOnly session cookie.
  State-changing requests made with the cookie must send the header
  `X-Confvault-Csrf: 1` (CSRF protection).
- Scripts: `Authorization: Bearer cvk_...` with an API key from
  `POST /api-keys`. The key is shown once, stored only as a hash, can be
  narrowed to some permissions and given an expiry, and never exceeds its
  owner's current rights.
- Failed password logins are throttled over 15 minutes: after 10 for a
  username from one address, 50 from one address for any usernames, or 100
  for a username from any addresses, further attempts are refused for the
  rest of the window. Someone guessing from elsewhere therefore cannot lock
  a user out. Behind a reverse proxy, set `CONFVAULT_TRUST_PROXY=true` so
  the client's address is used, not the proxy's.

**Roles and permissions**

Built-in roles: `admin` (everything), `operator` (devices, backups, configs,
change reviews, audit) and `viewer` (read devices and configs). Admins can create custom roles
from these permissions and optionally limit them to device groups:

| Permission | Allows | Group-limited |
|---|---|---|
| `devices:read` | List and view devices | yes |
| `devices:write` | Add, edit, import, delete devices; reset host keys | yes |
| `devices:backup` | Trigger backups | yes |
| `configs:read` | View stored configs and diffs | yes |
| `changes:review` | Mark configuration changes reviewed; plan and delete change windows | yes |
| `credentials:read` / `credentials:write` | List / manage credential sets and jump hosts | no |
| `drivers:read` | List and view drivers | no |
| `drivers:write` | Create, customize, revert and test drivers (admin role only by default) | no |
| `users:manage` | Users, roles, SSO mappings, all API keys | no |
| `settings:write` | Change the retention policy, prune now, set group concurrency limits, configure Git export, notification channels, syslog triggers and compliance rules (admin role only by default) | no |
| `audit:read` | Read the audit log | no |
| `metrics:read` | Scrape `GET /metrics` (admin role only by default) | no |

Devices in groups a user cannot read are reported as not found. The last
user able to manage users cannot be disabled, demoted or deleted.

**Single sign-on (OIDC)**

Set `CONFVAULT_PUBLIC_URL` and the `CONFVAULT_OIDC_*` variables (see
`.env.example`), and register the redirect URI
`<public URL>/api/v1/auth/oidc/callback` at the identity provider.

- **Okta**: create an OIDC Web app; issuer `https://<org>.okta.com` (or your
  authorization server); add a `groups` claim and `CONFVAULT_OIDC_SCOPES=profile email groups`.
- **Authentik**: create an OAuth2/OpenID provider and application; issuer
  `https://<authentik>/application/o/<slug>/`; groups are sent in the `groups` claim.

SSO users are created on first login. Map IdP groups to roles with
`PUT /api/v1/sso/group-mappings` (`[{"group_name": "netops", "role": "operator"}]`);
roles from mappings are re-synced at every SSO login, roles assigned by an
admin are kept. SSO accounts are never linked to existing local accounts.
A name that is already taken gets `@sso` added (`@<provider>` for the
providers below), then a number.

*Several providers.* The settings above are the first provider. Name more
in `CONFVAULT_OIDC_PROVIDERS` (comma-separated ids: lowercase letters,
digits and `-`), and give each the same settings with its id in the name,
upper-cased and with `-` as `_`:

```sh
CONFVAULT_OIDC_PROVIDERS=entra,partner-okta
CONFVAULT_OIDC_ENTRA_ISSUER=https://login.microsoftonline.com/<tenant>/v2.0
CONFVAULT_OIDC_ENTRA_CLIENT_ID=...
CONFVAULT_OIDC_ENTRA_CLIENT_SECRET=...
CONFVAULT_OIDC_ENTRA_NAME=Entra ID
CONFVAULT_OIDC_PARTNER_OKTA_ISSUER=...
```

The sign-in page shows a button for each. All use the same redirect URI.
Groups from these providers are mapped with the id in front
(`entra:netops`), so a provider cannot claim a group mapped for another;
only the first provider's groups are used as they are. Users from
different providers are always separate accounts, even with the same name
or email. With Docker Compose, add the provider's variables in a
`docker-compose.override.yml` under `services: api: environment:`; with
Helm, in `config.extraEnv` (secrets through `valueFrom.secretKeyRef`).

**Audit log**

Every login (successful or not), logout and change is recorded with actor,
target, client IP and details; read it with `GET /api/v1/audit`.

## Inventory sources

Instead of (or as well as) adding devices by hand, Confvault can keep its
inventory in step with a source of truth. Any number of sources can be
configured, including several NetBox instances. Workers sync each source on
its own schedule (`interval_secs`, default 15 minutes), sharing the work
through leases like backups.

| Kind | Reads | Secret (`secret` field, stored encrypted) |
|---|---|---|
| `netbox` | `/api/dcim/devices/` (NetBox 4.x; 3.x works), paged concurrently | API token |
| `librenms` | `/api/v0/devices` | API token |
| `csv` / `yaml` | A file in `data/sources/`, or an `https://` URL | none |
| `mysql` | Your own `SELECT` on a MySQL/MariaDB database, in a read-only transaction | Connection URL (use a read-only account) |

How a sync applies the list:

- **New** devices are added and **changed** ones updated. Devices that come back are **restored**.
- **Missing** devices are **retired**: backups stop, but their history is kept. A retired device can then be deleted by hand.
- Devices owned by a source are **read-only** in the API: change them in the source. Only `enabled` can be switched locally.
- A name already used by a local device, or by another source, is **skipped** and never taken over.
- **Safety brake:** a sync that returns no usable devices, or that would retire more than `max_retire_percent` (default 50%) of the source's devices, is refused and the source is marked failed. This usually means a broken filter.
- Each sync stores a **report**: added, updated, restored, retired, unchanged, and skipped devices with the reason for each, plus platforms that have no driver mapping. `POST /sources/{id}/preview` builds the same report without changing anything.
- Deleting a source keeps its devices as ordinary local devices.

**Driver mapping.** The platform (NetBox platform slug, LibreNMS `os`, or the
`driver`/`platform` column) is matched, ignoring case, against these in order:

1. the source's `driver_map`;
2. an existing driver name;
3. built-in aliases such as `ios`, `iosxe`, `nxos`, `junos`, `eos`, `fortios` and `fortigate`;
4. `default_driver`.

Devices that still don't match are skipped and listed under `unmapped_platforms`.

**Settings for every kind** (in `config`): `driver_map`, `default_driver`,
`default_group`, `default_credential`, `transport`, `port`. Unknown settings
are rejected, and the error lists the allowed ones.

**NetBox settings:**

| Setting | Default | Meaning |
|---|---|---|
| `url` | (required) | NetBox base URL |
| `filters` | `{"status": "active"}` | Same filters as the NetBox API: `site`, `role`, `tag`, `tenant`, `platform`, `cf_<name>`, and so on. A value can be a list. |
| `host_field` | `primary_ip` | Also `primary_ip4`, `primary_ip6`, `oob_ip`, `name` or `cf:<field>`. The `/len` mask is stripped. |
| `group_field` | `site` | Also `region`, `location`, `tenant`, `role`, `none` or `cf:<field>` |
| `driver_field` | `platform` | Or `cf:<field>` |
| `credential_field` / `port_field` | (none) | `cf:<field>` naming a credential set or port per device |
| `token_scheme` | `Token` | `Bearer` for NetBox 4.5+ v2 tokens |
| `verify_tls` | `true` | Whether to check NetBox's TLS certificate |
| `page_size` | `1000` | Devices fetched per API request |

**NetBox webhook (optional).** Set a `webhook_secret` on the source. Then, in
NetBox, add a webhook to `POST https://<confvault>/api/v1/sources/<id>/webhook`
with the same secret, and an event rule for device changes. Signed
deliveries (`X-Hook-Signature`) start a sync within 10 seconds, and bursts
are coalesced.

**LibreNMS settings:**

| Setting | Default | Meaning |
|---|---|---|
| `url` | (required) | LibreNMS base URL |
| `query_type`, `query` | (none) | Device filter, e.g. `os` + `ios` |
| `hostname_field` | `sysName` | Falls back to `hostname` |
| `host_field` | `hostname` | Or `ip` |
| `group_field` | `location` | Or `type`, `os`, `none` |
| `include_disabled`, `include_ignored` | `false` | Whether to include those devices |
| `verify_tls` | `true` | Whether to check LibreNMS's TLS certificate |

**CSV and YAML settings:** `path` (relative, inside the sources dir) or
`url`. Columns or keys: `hostname`, `host`, `driver` or `platform`, plus
optional `group`, `credential`, `port`, `transport`.

**MySQL settings:** `query`, a `SELECT` whose columns use those same
names. Write `device_group` instead of `group`, which is a reserved word in
MySQL.

Example: back up the active Cisco and Arista devices in two NetBox sites:

```bash
curl -X POST https://confvault.example.com/api/v1/sources \
  -H "Authorization: Bearer $CONFVAULT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"name": "netbox-prod", "kind": "netbox", "secret": "<netbox token>",
       "config": {"url": "https://netbox.example.com",
                  "filters": {"status": "active", "site": ["dc1", "dc2"], "platform": ["ios", "eos"]},
                  "credential_field": "cf:backup_credential"}}'
```

Permissions: `sources:read` (admin, operator) and `sources:write` (admin).

## Jump hosts

When devices can only be reached through an SSH bastion, add it as a jump
host (**Jump hosts** page, or `PUT /api/v1/jump-hosts/{name}` with
`{"host": "10.0.0.5", "port": 22, "credential": "bastion"}`). Then choose which
devices use it:

- **A whole device group:** on the **Device groups** page, or
  `PUT /api/v1/groups/{group}` with `{"jump_host": "bastion"}`. This also covers
  devices from inventory sources: put them in a group and set the group's jump
  host.
- **One device:** in the device form, the `jump_host` field of the API, or a
  `jump_host` column in a CSV import. A device's own jump host overrides its
  group's. On devices from inventory sources it can be set through the API.

How it works:

- The jump host logs in with its own credential set, separate from the
  devices'. Most bastions want an SSH key: add a credential set with a private
  key, copy its public key from the Credentials page into `authorized_keys` on
  the bastion, and the bastion must allow TCP forwarding (OpenSSH:
  `AllowTcpForwarding yes`, the default).
- Each worker keeps one SSH connection per jump host and opens a tunnel on it
  for every device, so the bastion sees one login per worker, not one per
  device. Every way of reaching a device works through it: SSH, Telnet, SCP,
  NETCONF and HTTP(S) APIs. The bastion must be able to reach each device on
  the port it is backed up on: 22, 23, 830 for NETCONF, 443 or 80 for APIs,
  or the device's own port. Group concurrency limits still apply.
- The jump host's SSH key is trusted on first use and pinned, like a device's.
  If it changes, backups through it fail until you press **Reset key** on the
  Jump hosts page (`POST /api/v1/jump-hosts/{name}/reset-host-key`). Changing a
  jump host's address or port forgets the pinned key.
- *Test against a device* on the Drivers page goes through the device's jump
  host from the API server, which must then be able to reach the bastion too.
- A jump host or credential set that is in use cannot be deleted. Changes are
  in the audit log.

## Built-in HTTPS

`confvault serve` can terminate TLS itself, so traffic is encrypted all the
way to Confvault without a reverse proxy:

| Option (environment) | Meaning |
|---|---|
| `--tls-cert`, `--tls-key` (`CONFVAULT_TLS_CERT`, `CONFVAULT_TLS_KEY`) | PEM certificate chain and private key. Checked every 30 s and reloaded when they change, so renewals (cert-manager, ACME clients) need no restart. A broken renewal keeps the old certificate and logs a warning |
| `--tls-self-signed` (`CONFVAULT_TLS_SELF_SIGNED`) | Create a certificate once in `--tls-dir` (default `data/tls`, so it moves with the folder). It is valid 825 days, the most Apple devices accept, and is replaced at startup a month before it expires. It covers the `CONFVAULT_PUBLIC_URL` host, `localhost` and `127.0.0.1` |
| `--tls-pq prefer\|require` (`CONFVAULT_TLS_PQ`) | `prefer` (default): `X25519MLKEM768` first, then X25519 and NIST curves; TLS 1.3 and 1.2. `require`: TLS 1.3 with `X25519MLKEM768` only. Clients without it are refused |

With TLS on, responses carry `Strict-Transport-Security` and session cookies
are `Secure`. HTTP/2 is supported. The sign-in page and the Account page show
how the browser's own connection is protected. Opened over plain HTTP from
another machine, the sign-in page warns that the password would travel
unencrypted. `GET /api/v1/connection` returns the same details:
protocol, key exchange and whether it is post-quantum. Current Chrome, Edge
and Firefox negotiate `X25519MLKEM768`; Chromium 148 did so in testing.

**Client certificates (mTLS)**

| Option (environment) | Meaning |
|---|---|
| `--tls-client-ca FILE` (`CONFVAULT_TLS_CLIENT_CA`) | Ask clients for a certificate signed by these CA certificates (PEM). Clients without one still connect and sign in as usual; a certificate from another CA, or an expired one, is refused during the handshake |
| `--tls-client-cert-required` (`CONFVAULT_TLS_CLIENT_CERT_REQUIRED`) | Refuse every connection without a valid client certificate, browsers included |

An API key can then be bound to a client certificate: tick *Only with a
client certificate* when creating it under **API keys** and paste the
certificate (PEM, not the private key), or send `client_certificate` to
`POST /api/v1/api-keys`. Confvault checks that the certificate would be
accepted, and from then on the key works only over a connection that
presents that exact certificate; a copied key alone is refused with 401.
The key list shows the certificate's subject, fingerprint and expiry.
`GET /api/v1/connection` shows the SHA-256 fingerprint of the certificate
your connection presented.

```sh
curl --cert client.pem --key client.key -H "Authorization: Bearer $KEY" \
  https://confvault.example.com/api/v1/devices
```

A certificate on its own never signs anyone in: browsers send client
certificates automatically, so they would let other websites act as the
key's owner. Behind a reverse proxy that terminates TLS, Confvault does
not see client certificates.

## Git export

PostgreSQL stays the store of record. Git export adds a copy of the history
in a Git repository, for browsing with Git tools, `git blame`, pull-request
reviews, or CI checks on configs. Turn it on in **Settings > Git export**.

- **Layout:** one file per device, in a folder per group:
  `<group>/<hostname>`. Characters other than letters, digits and `._-@+=,`
  become `_`.
- **Commits:** one per config version, dated when the backup was taken,
  e.g. `core-sw1: +3 -1 lines`, with `Confvault-Device`, `Confvault-Seq` and
  `Confvault-Version` trailers. When a device leaves the inventory or
  changes group, an `Inventory:` commit removes or moves its file.
- **Schedule:** `confvault serve` checks every minute, or at once with
  **Export now**. Only one process exports at a time (a database lock), so
  any number of API replicas is fine. Versions are exported 30 seconds after
  they are saved, so none is skipped while a save is still committing.
- **Remote** (optional): `ssh://…`, `user@host:path` or `https://…`; other
  transports (`file://`, `ext::`) are refused.
  - **SSH:** Confvault creates an Ed25519 deploy key. Add its public key to
    the repository with write access. The private key is encrypted with the
    master key in the database. The server's host key is trusted on first
    connection and refused if it later changes; **Trust new host key**
    resets it.
  - **HTTPS:** a token (and user name), stored encrypted. It goes to Git
    in the environment, scoped to the remote's host, never on a command line.
    For a private CA, set `GIT_SSL_CAINFO` (e.g. `/data/tls/git-ca.pem`).
  - Push to an empty repository or a new branch. A remote with only
    commits Confvault can build on (such as an initial README) works too.
    Confvault never force-pushes: if the branch has diverged, the export
    stops with an error until it is fixed.
- **Rebuildable:** what has been exported is read from the commits
  themselves, not the database. A lost `data/git/` is rebuilt, from the
  remote if there is one (nothing is exported twice), otherwise from the
  history the database still holds.
- **Retention:** pruning does not rewrite Git history. Versions exported
  before they were pruned stay in Git, so Git can keep longer history than
  the database.
- **Secrets:** Git and SSH run with a clean environment, so the database
  URL and master key never reach them. Exported configs contain whatever the
  driver stored. Drivers strip secrets they know about, but treat the
  repository as sensitive.
- **Speed** (50,000 devices in 25 groups, 9 KB configs): the first export
  of 100,000 versions took 161 s and made a 114 MB repository; a run with
  nothing new takes 0.3 s; 500 changes (1% of devices) take 1.1 s. Groups of
  many thousand devices make commits slower (about 220 per second with
  5,000 in one folder).

Needs the `git` program and an SSH client. The container image has both;
for a host install, install `git` and `openssh-client`. In Docker Compose, create
`data/git` writable by the container: `mkdir -p data/git && sudo chown 65532 data/git`.

## Notifications

Add channels under **Settings > Notifications**. Each channel chooses:

- **Events:**
  - **Backup failing:** once per outage, when a device has failed N times in
    a row (N per channel, default 3). It does not repeat on every retry.
  - **Backup recovered:** when a device that was alerted on backs up again.
  - **Configuration changed:** each new version, with a link to its diff.
    A device's first backup is not a change, and changes in a
    [change window](#reviewing-changes) send nothing.
  - **Compliance rule broken:** when a device that passed a
    [compliance rule](#compliance-rules) starts failing it, with the rule
    and the line.
- **Device groups:** all, or a list (for example a channel per region).
- **Destination:**

| Kind | Settings | Sends |
|---|---|---|
| Email | Mail server, STARTTLS / TLS / none, optional login, From, up to 50 recipients | Plain-text mail |
| Slack | Incoming-webhook URL | `mrkdwn` text with links |
| Teams | URL of a Teams *Workflows* "Post to a channel when a webhook request is received" flow | An Adaptive Card |
| Webhook | Any `http(s)` URL, optional signing secret | JSON: `{source, test, summary, events: [{id, kind, hostname, group, failures, error, version, lines_added, lines_removed, at, url}]}` |

How delivery works:

- **Digests.** `confvault serve` collects events for 15 seconds and sends
  one message per channel. A burst of 500 changes is one message. It lists
  the first 25 events, failures first, and counts the rest. Webhooks get
  every event.
- **Nothing lost.** An event is written in the same database transaction
  as the backup result it describes, and only while some enabled channel
  would send it. Each channel keeps its own position, so one broken channel
  does not hold back others. Only one API replica delivers at a time.
- **Retries.** A failed delivery is retried after 30 s, 1, 2, 4… up to 30
  minutes. Saving the channel retries at once. Events still undelivered
  after a day are dropped, with the error recorded. The last 30 days of
  deliveries are shown per channel; **Send test** checks a channel.
- **New and re-enabled channels** start from now, not with a backlog.
- **Links** go to the GUI when `CONFVAULT_PUBLIC_URL` is set.
- **Secrets.** Webhook URLs (Slack's and Teams' are credentials), signing
  secrets and SMTP passwords are encrypted with the master key, never
  returned by the API, and kept out of error messages and the audit log.
- **Signatures** (webhooks with a signing secret): headers
  `X-Confvault-Timestamp: <unix time>` and
  `X-Confvault-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<body>">`.
  Check the timestamp is recent to stop replays.
- **Redirects are not followed**, so a webhook cannot be bounced to
  another host with its payload.
- Outbound HTTPS and SMTP over TLS use the same rustls/aws-lc-rs stack as
  the rest of Confvault, offering `X25519MLKEM768`.

Email was tested against a local SMTP server, and webhooks against a local
receiver. The Slack and Teams formats follow their documented webhook
payloads but have not been tested against the real services.

## Reviewing changes

Every configuration change (a version after a device's first) starts as
**to review**. Someone with `changes:review` marks it reviewed once they
know who made it and why, optionally with a note such as a ticket number.
The **Changes** page lists what is still to review, and the overview shows
how many. Each review is recorded in the audit log.

- `GET /changes?reviewed=false` lists changes (`configs:read`, only the
  caller's groups) with the number still to review.
- `POST /changes/review` takes exactly one of `{"changes": [{"hostname",
  "seq"}]}`, `{"hostname"}`, `{"group"}` or `{"all": true}`, and an
  optional `note`. Only changes in groups where the caller has
  `changes:review` are marked.

**Change windows** are for planned work. Plan one before maintenance (start,
end, a note, and optionally the groups and devices it covers; at most 31
days). A change saved while it is open is marked reviewed with the note
"Change window: ..." and sends no change notification. Windows are under
`GET`/`POST /change-windows` and `DELETE /change-windows/{id}`; a window
for every group needs `changes:review` in every group.

On upgrade, all history already stored is marked reviewed, so nothing old
is left to review. History imported from Git is marked reviewed too.

## Compliance rules

A rule is a regular expression that each device's newest configuration
must contain (`must_contain`), or must not contain (`must_not_contain`),
for example "must not contain `^ip http server`" or "must contain
`^aaa new-model$`" for the `core` group. Patterns are checked line by line:
`^` and `$` are the start and end of a line, and `(?i)` at the start
ignores case.

- Add rules on the **Compliance** page or with `POST /compliance/rules`
  (`settings:write`; at most 500). A rule can apply to some device groups
  only, and can be switched off.
- Workers check a device after each new version, after a rule changes and
  after the device moves to another group, within about a minute. One
  worker at a time does it. Retired devices are not checked.
- Results keep the first matching line and its number, so a failing device
  shows the line to fix. Editing a rule starts its results over.
- `GET /compliance/rules` gives each rule's passing and failing counts;
  `GET /compliance/rules/{id}/results?failing=true` and
  `GET /devices/{hostname}/compliance` give the results (`configs:read`,
  only the caller's groups). The overview shows how many devices fail a
  rule.
- The **Compliance rule broken** notification is sent when a device that
  passed a rule starts failing it. A new or edited rule does not alert on
  devices that already fail it: they are listed on the Compliance page.

The stored configuration is checked, so passwords hidden in backups cannot
be matched.

## Monitoring (Prometheus)

Confvault serves metrics in the Prometheus text format in two places.

**Fleet: `GET /metrics` on the API.** These figures come from the database, so
every API replica returns the same numbers: scrape just one. The endpoint needs
an API key with `metrics:read`. Create one under **API keys** with only that
permission, then:

```yaml
scrape_configs:
  - job_name: confvault
    scheme: https            # or http
    authorization:
      credentials_file: /etc/prometheus/confvault.key   # the cvk_... key
    static_configs:
      - targets: ["confvault.example.com"]
```

| Metric | Labels | Meaning |
|---|---|---|
| `confvault_devices` | `group`, `status` | Active devices by last result: `ok`, `failed`, `never` (not backed up yet), `disabled` |
| `confvault_backups_running` | `group` | Devices being backed up now |
| `confvault_backups_due` | `group` | Backups that are due and not yet picked up. If this keeps growing, the workers can't keep up: add workers or raise `CONFVAULT_CONCURRENCY` |
| `confvault_oldest_backup_age_seconds` | `group` | Time since the oldest last good backup of an enabled device in the group |
| `confvault_secret_warnings` | `group` | Devices whose newest backup has lines that look like a secret |
| `confvault_config_changes_last_hour` | `group` | Configuration changes stored in the last hour |

Labels are device groups only, never device names, so the number of series
stays small with any number of devices.

**Each worker: `GET /metrics` on its health port** (`CONFVAULT_HEALTH_LISTEN`,
port 8081 in the Helm chart). These are counters for that one process and need
no login, so keep the port on an internal network. In Docker Compose the port is
off by default.

| Metric | Meaning |
|---|---|
| `confvault_worker_backups_total{result}` | Backups finished: `changed`, `unchanged`, `failed`, `lease_lost` (took longer than the lease; result discarded) |
| `confvault_worker_backup_duration_seconds` | Histogram of the time to back up one device |
| `confvault_worker_slots`, `confvault_worker_slots_busy` | Devices this worker may back up at once, and how many it is backing up now |

Example alerts:

```yaml
- alert: ConfvaultBackupsFailing
  expr: sum by (group) (confvault_devices{status="failed"}) > 0
  for: 2h
- alert: ConfvaultBackupStale        # no good backup for 2 days
  expr: confvault_oldest_backup_age_seconds > 172800
- alert: ConfvaultWorkersBehind
  expr: sum(confvault_backups_due) > 100
  for: 30m
```

## Syslog triggers

Scheduled backups can miss a change for up to an interval. When devices send
syslog, a worker can back up a device soon after it reports a configuration
change:

1. Start a worker with `CONFVAULT_SYSLOG_LISTEN=0.0.0.0:5514` (UDP). In
   Docker Compose, uncomment the lines in the worker service, which map
   the usual port 514 to it.
2. Send the devices' syslog there, or have your syslog server forward a
   copy. One listening worker is enough.
3. Check or change which messages count on the **Syslog triggers** page
   (`GET`/`PUT /settings/syslog`, `settings:write`).

How it works:

- A message matching any pattern triggers a backup. Built in: Cisco IOS and
  IOS XE, and Arista EOS (`%SYS-5-CONFIG_I`), Cisco NX-OS
  (`VSHD_SYSLOG_CONFIG_I`), Cisco IOS XR (`%MGBL-CONFIG-6-DB_COMMIT`), Junos
  (`UI_COMMIT_COMPLETED`) and MikroTik ("changed by admin"). Add a pattern
  for other platforms; workers pick up changes within a minute.
- The device is the one whose address (`host`) the message came from. Only
  when no device has that address, the hostname in the message is used:
  the full name, or the first part of a device's full name. If a NAT or a
  forwarding syslog server changes the sender's address, make the devices
  put their hostname in messages (Cisco: `logging origin-id hostname`).
- The backup runs `delay_secs` (30) after the message, so a burst of changes
  gives one backup, and never sooner than `min_gap_secs` (300) after the
  device's last backup attempt. Syslog over UDP is easy to fake: the gap
  stops fake messages from causing more than one login per device per gap.
  A backup already due sooner is not moved. A change reported while the
  device is being backed up makes it run again once the gap has passed,
  since that backup may have read the configuration before the change.
- Disabled and retired devices are ignored. A worker's `/metrics` counts the
  messages received (`confvault_worker_syslog_messages_total`) and those
  reporting a change (`confvault_worker_syslog_changes_total`); each
  triggered backup is logged.

## Post-quantum cryptography

- **SSH key exchange** prefers the hybrid post-quantum algorithms
  `mlkem768x25519-sha256` (OpenSSH 10 default) and `sntrup761x25519-sha512`
  (OpenSSH 9.0+), which protect recorded sessions against future quantum
  decryption ("harvest now, decrypt later"). They are used automatically when
  a device supports them; otherwise Confvault falls back to curve25519, NIST
  ECDH and DH groups, then legacy algorithms for old gear.
- **Inbound HTTPS** (built-in TLS, above) offers hybrid `X25519MLKEM768`
  first and can require it.
- **Git export over SSH** uses the container image's OpenSSH 10, which
  negotiates `mlkem768x25519-sha256` with servers that support it (OpenSSH
  9.9 or later). Over HTTPS, Debian's Git uses GnuTLS,
  which does not offer ML-KEM yet.
- **Outbound HTTPS** (OIDC discovery and token calls, notifications, and
  SMTP over TLS) uses the same
  aws-lc-rs provider, offering `X25519MLKEM768` to servers that support it.
- **Database TLS** (when `DATABASE_URL` uses `sslmode=require`) uses rustls
  with aws-lc-rs, which offers hybrid `X25519MLKEM768`. It is only negotiated
  if the PostgreSQL server's OpenSSL supports it (OpenSSL 3.5+).
- **Credentials at rest** use a 256-bit symmetric key, which keeps a 128-bit
  security margin against known quantum attacks.
- **Not post-quantum yet:** SSH host-key and user authentication signatures
  (Ed25519/RSA/ECDSA), as in OpenSSH itself. PQ signatures are not yet
  standardised for SSH.

## Kubernetes (Helm)

The chart in `deploy/helm/confvault` runs:
- **API + GUI** as a Deployment, 2 replicas by default.
- **Backup workers** as a separate Deployment.
- **Optionally a single-instance PostgreSQL.**

```sh
docker build -t registry.example.com/confvault:0.2.0 . && docker push registry.example.com/confvault:0.2.0
helm install confvault deploy/helm/confvault -n confvault --create-namespace \
  --set image.repository=registry.example.com/confvault \
  --set masterKey="$(docker run --rm registry.example.com/confvault:0.2.0 keygen)" \
  --set postgresql.password='choose-one' \
  --set admin.password='choose-another' \
  --set ingress.enabled=true --set ingress.host=confvault.example.com \
  --set config.publicUrl=https://confvault.example.com
```

Keep the master key somewhere outside the cluster. For production, put the
secrets in your own Secret (`existingSecret`, keys named below) rather than in
`--set`, and use a managed PostgreSQL or an operator with backups
(`postgresql.enabled=false`, `database.url=...`).

| Setting | Default | Notes |
|---|---|---|
| `existingSecret` | | Keys: `CONFVAULT_MASTER_KEY`, `DATABASE_URL`, optional `CONFVAULT_ADMIN_PASSWORD`, `CONFVAULT_OIDC_CLIENT_SECRET`, and `POSTGRES_PASSWORD` with the bundled database |
| `api.replicas` | 2 | Stateless; sessions live in PostgreSQL. A PodDisruptionBudget keeps one up |
| `worker.replicas` × `worker.concurrency` | 1 × 200 | Devices backed up at the same time. Add replicas to scale out |
| `worker.deviceTimeout` | 300 | The pod's termination grace period is this + 30 s, so in-flight backups finish on rollout |
| `config.oidc.*` | | Single sign-on; needs `config.publicUrl` |
| `drivers` | `{}` | File name → YAML, mounted as the drivers directory. Drivers made in the GUI need nothing here |
| `sources.files` / `sources.existingClaim` | | Files for CSV/YAML inventory sources |
| `tls.enabled`, `tls.secretName`, `tls.pq` | false | HTTPS on the API pods themselves. `secretName`: a `kubernetes.io/tls` Secret (e.g. from cert-manager; renewals are picked up live). Empty: each pod makes a self-signed certificate. Probes switch to HTTPS. Point the ingress at the pods over HTTPS (ingress-nginx: `nginx.ingress.kubernetes.io/backend-protocol: HTTPS`) |
| `gitExport.sizeLimit`, `gitExport.caConfigMap` | 5Gi, "" | Each API pod's Git export repository (an emptyDir: with more than one replica, set a remote so pods continue each other's work). `caConfigMap`: a ConfigMap with `ca.crt` for an HTTPS remote signed by a private CA |
| `networkPolicy.enabled` | false | API reachable only from the ingress controller and the namespace; workers accept no connections; database only from Confvault |

How the pieces behave in a cluster:

- **Hardened pods.** Containers run as non-root with a read-only root
  filesystem, no capabilities and the default seccomp profile, and no service
  account token.
- **Rolling restarts.** Pods restart automatically when their Secret or files
  change.
- **Probes:**
  - API: liveness on `/healthz`, readiness on `/readyz` (database reachable).
  - Workers serve `/healthz` on port 8081 (`CONFVAULT_HEALTH_LISTEN`). It
    fails only if the backup loop stalls, so a database outage does not
    restart workers; they keep retrying.
- **Tested on** a kind cluster (Kubernetes 1.37) with network policies on:
  install and upgrade, a real backup from inside the cluster, the network
  rules, worker rollout, and recovery after the database pod restarts. Not
  yet tested on a managed cloud cluster or with an ingress controller.
  The `tls.*` settings were checked with `helm lint` and rendering only;
  built-in HTTPS itself was tested outside Kubernetes.
- **Start order doesn't matter.** Processes wait up to `CONFVAULT_DB_WAIT`
  seconds (default 60) for PostgreSQL, and any number of replicas can start
  together: database migrations take a lock.

## Upgrading

Pull or build the new image and restart: `docker compose build && docker compose up -d`.
Database changes are applied automatically when Confvault starts, and only
those not applied yet. Every API server and worker checks; a database lock
makes sure only one applies them, while the others wait. The log says what
changed, for example
`database schema updated (2 migration(s)): 0009 metrics, 0010 jump hosts`.
To apply them on their own first, run `confvault migrate`
(`docker compose run --rm worker migrate`).

Back up the database before upgrading (see [Portable folder](#portable-folder)):
changes are not undone when you go back to an older version.

## Importing history from Git

When you move from another backup tool that kept configurations in a Git
repository, you can keep their history:

1. Add the devices first (CSV import, inventory source or GUI), with the
   hostnames the repository's files are named after.
2. Before their first backup, import the repository:

   ```sh
   confvault import-git /path/to/repo --dry-run   # what would be imported
   confvault import-git /path/to/repo             # or --branch NAME
   # Docker Compose: put the repository in data/, then
   docker compose exec api confvault import-git /data/old-configs
   ```

How it works:

- Each file named after a device's hostname, with or without its last
  extension (`core1.example.net`, `r1.cfg`) and in any folder, becomes
  that device's history. Other files are listed and skipped.
- One version per commit that changed the file, on the branch's
  first-parent history, with the commit's date. A deleted file ends its
  history until it is added again. Changes that only differ in trailing
  spaces count as no change.
- The device driver's secret rules and the usual cleanup are applied, as
  for a backup (unless backups keep secrets), because old repositories often
  hold passwords. The original repository is not changed.
- Only devices with no stored versions are imported: imported history must
  come before Confvault's own. A device already backed up is skipped and
  listed. Each device is imported in one transaction, safe while workers
  run. Running the import again changes nothing.
- No notifications are sent. Retention rules apply to imported versions
  like any others, and Git export exports them.
- The first backup after the import usually shows a large change, because
  the other tool laid out its files differently (headers, command order).

## One-off mode in Docker (no database)

```sh
docker build -t confvault .
docker run --rm \
  -e CONFVAULT_USERNAME=backup -e CONFVAULT_PASSWORD='...' \
  -v "$PWD/devices.csv:/data/devices.csv:ro" \
  -v "$PWD/backups:/data/backups" \
  confvault run --inventory devices.csv --out backups
```

The image is Debian 13 slim with the binary, plus `git` and an SSH client
for Git export. It runs as a non-root user (UID 65532): the mounted `backups` directory must be writable by it
(`chown 65532 backups`).

## Writing a driver

A driver can come from three places. Later ones replace earlier ones with the
same `name`:

1. **Built-in:** compiled into the binary.
2. **File:** YAML files in `--drivers-dir` / `CONFVAULT_DRIVERS_DIR` (`data/drivers/` in Docker Compose).
3. **Saved in the GUI or API:** stored in PostgreSQL.

**In the GUI** (Drivers page, needs `drivers:write`):
- Open a driver to edit it. Saving a built-in or file driver creates a customized copy, and *Revert* goes back to the original.
- *New driver* starts from a template.
- The editor checks the YAML as you type.
- *Test against a device* runs the draft once with that device's credentials and shows the exact snapshot it would store, after cleanup and secret rules. Nothing is saved, and the test needs `devices:backup` on the device's group.
- Every API server and worker picks up a saved driver within 10 seconds, with no restart.
- Saves, reverts and tests are written to the audit log.

A driver decides which commands are sent to every device that uses it, with
privileged credentials, so treat `drivers:write` like administrator access.

The same works over the API: `PUT /drivers/{name}` with `{"yaml": "..."}`.

```yaml
name: my_vendor               # [A-Za-z0-9_-]
description: My Vendor OS
prompt: '^[\w.-]+[#>]\s?$'    # regex for the prompt line
comment: '! '                 # prefix for section headers in the snapshot
pager:                        # optional: answer "--More--" prompts
  pattern: '^\s*--More--\s*$'
  send: ' '
enable:                       # optional: privilege escalation
  when: '>\s?$'               # prompt meaning "not privileged yet"
  command: enable
  password_prompt: '^[Pp]assword:\s?$'
login_answers:                # optional: questions before the first prompt
  - pattern: '(?i)press any key to continue'
    send: ''                  # a line to send; empty = just Enter
pre_commands: [terminal length 0]      # output discarded
commands:
  - show version
  - cmd: config global                 # a mode switch:
    changes_prompt: true               #   wait for any prompt, use it from now on
    save: false                        #   and keep its output out of the snapshot
  - cmd: show running-config
    cleanup:                           # rules for this command's output only
      - pattern: '^! Last configuration change'   # no replace = drop the line
cleanup: []                            # rules for the whole snapshot
secrets:                               # applied last
  - pattern: '^(snmp-server community) \S+'
    replace: '$1 <removed>'
exit: exit
```

Patterns use Rust `regex` syntax in multi-line mode (`^`/`$` match per line).
It runs in linear time, so a bad pattern cannot hang a backup; lookaround and
backreferences are not supported.

### Files over SCP

Some devices keep their whole configuration in one file. `files` copies files
over the same SSH login with SCP (the device's `scp -f`), after any
`commands` (`prompt` is then needed only with commands):

```yaml
name: pfsense
files: [/cf/conf/config.xml]
secrets:
  - pattern: '<(password|bcrypt-hash|prv)>[^<]+</(password|bcrypt-hash|prv)>'
    replace: '<$1>&lt;removed&gt;</$2>'
```

A driver with a single file and no commands stores the file exactly as it is,
with no section header, so an XML file stays valid XML. Otherwise each part
gets a header: `==== file /path ====`. Files must be text, at most 64 MiB.
This needs the SSH transport, and works through jump hosts. Devices that
offer only SFTP are not supported yet.

### HTTP(S) APIs

`http` backs up through the device's API instead of its CLI. The device's
transport setting is then ignored, and its port is 443 (80 with `tls: false`)
unless set:

```yaml
name: arista_eos_eapi
http:
  tls: true          # default
  auth: basic        # basic: username and password
                     # bearer: "Authorization: Bearer <password>"
                     # header: the password in the header named below
  # header: X-PAN-KEY
  requests:
    - method: POST                # GET (default) or POST
      path: /command-api          # path and query
      body:                       # optional, sent as JSON
        jsonrpc: '2.0'
        method: runCmds
        params: {version: 1, cmds: [enable, show running-config], format: text}
        id: confvault
      extract: /result/1/output   # optional JSON pointer into the reply
```

- **Certificates:** devices nearly always use self-signed certificates, so
  Confvault does not check them against a CA. Instead, like an SSH host key,
  the certificate's SHA-256 fingerprint is trusted on first use and pinned.
  A different certificate fails the backup until you choose **Forget host
  key** on the device page (`POST /devices/{hostname}/reset-host-key`), for
  example after the certificate was renewed. Key exchange prefers the
  post-quantum hybrid X25519MLKEM768 when the device supports it.
- **Replies:** HTTP 401 and 403 count as a refused login, so
  [fallback credentials](#how-it-works) are tried. Other errors fail with the
  status and the start of the reply. Redirects are not followed. Without
  `extract` the reply is stored as it is; with it, a string is stored as
  text and anything else as indented JSON. Replies must be text, at most
  64 MiB.
- With several requests, each gets a section header (`==== GET /path ====`).
- `tls: false` sends the credentials unencrypted: use it only on a
  management network you trust, as with Telnet.
- Jump hosts work: each request goes through a tunnel.

### NETCONF

`netconf` backs up with NETCONF (RFC 6241) over SSH: the `netconf` SSH
subsystem, on port 830 unless the device sets another. The device's transport
setting is then ignored. Logins, SSH keys, host key pinning, fallback
credentials and jump hosts work as for SSH.

```yaml
name: junos_netconf
netconf:
  rpcs:              # each the content of one <rpc>; this is the default
    - <get-config><source><running/></source></get-config>
    # A subtree filter keeps part of the configuration:
    # - <get-config><source><running/></source><filter type="subtree"><configuration><system/></configuration></filter></get-config>
```

- Both framings are supported: the end-of-message marker (base:1.0) and
  chunked framing (base:1.1), chosen from the device's hello.
- The content of each reply's `<data>` is stored, indented two spaces per
  level so that a configuration sent on one line still diffs line by line.
  Text values are kept exactly; whitespace between elements is not.
- An `<rpc-error>` fails the backup with the device's error message.
- The built-in `netconf` driver fetches the running configuration of any
  NETCONF device and hides values of elements such as `password`, `secret`
  and `encrypted-password`. Check its output against your platform's YANG
  models: secrets stored under other names need a rule.

Built-in drivers using these: `pfsense` and `opnsense` (SCP), `netconf`, `arista_eos_eapi`
and `paloalto_panos_api` (HTTPS; for PAN-OS the credential set's password
holds an API key).

## Performance

`examples/benchmark.sh` backs up simulated devices with one worker and
reports the time taken. The simulator
(`crates/confvault-transport/examples/ssh_sim.rs`) is an SSH server that
answers as a Cisco IOS switch with a 9 KB configuration on every 127.x.y.z
address, so each device is a separate SSH connection, login and session.
It can add a delay before each answer, like a slow device, and change a
share of configurations between passes.

```sh
cargo build --release -p confvault-cli
cargo build --release -p confvault-transport --example ssh_sim
DATABASE_URL=postgres://user:pass@host/empty_db examples/benchmark.sh
```

Results from December 2026, one worker with `--concurrency 500`, on a
virtual machine with 8 cores and 23 GB of memory that also ran the
simulator and PostgreSQL 17:

| Devices | Delay per command | First backup of all | Second pass (5% changed) | Worker CPU | Worker peak memory | Database |
|---|---|---|---|---|---|---|
| 50,000 | none | 86 s (50,000 ok) | 69 s | 259 s | 262 MB | 264 MB |
| 10,000 | 200 ms | 36 s (10,000 ok) | 30 s | 59 s | 270 MB | 67 MB |

Unchanged configurations are compared and not stored again: the second
50,000 pass saved only the 2,510 that changed. Real devices are slower to
log in to and answer than the simulator, so expect a pass to be bound by
device response times: roughly devices × seconds per device ÷ concurrency.
Raise `--concurrency`, or run more workers, to shorten it.

## Device lab

`examples/lab/` backs up real device software running in containers and
checks the result. `examples/lab/netconf.sh` starts netopeer2, a NETCONF
server, in Docker, adds a user with a password, and backs it up with the
`netconf` driver. It then checks that the running configuration is in the
backup, that the password is hidden, and that a second backup with nothing
changed reports no change.

```sh
cargo build --release -p confvault-cli
examples/lab/netconf.sh
```

The `lab` GitHub Actions workflow runs it weekly, when the NETCONF driver
or the transports change, and on demand. Vendor operating systems are not
in the lab yet: most are licensed or run only as virtual machines.

## Known limitations

- The one-off `run` mode (no database) does not pin SSH host keys and cannot use jump hosts or SSH keys.
- Jump hosts: one hop only (no chain of bastions); SSH private keys must be unencrypted. Inventory sources cannot name a jump host per device: set it on the device group, or on the device itself.
- Built-in HTTPS has no separate HTTP-to-HTTPS redirect port (plain HTTP on the HTTPS port is redirected). Client certificates work only when Confvault terminates TLS itself, not behind a reverse proxy, and revocation lists are not checked: to stop a certificate, revoke the API keys bound to it.
- Config search covers each device's newest version only, not older history, and not retired devices.
- The NetBox and LibreNMS sources were tested against mock servers built from their documented API formats, not against live instances. The MySQL and CSV/YAML sources were tested end to end.
- Built-in drivers are written from vendor documentation and tested against saved device output and simulated devices; only `netconf` also runs against real device software (see [Device lab](#device-lab)). Validate against real hardware before relying on them.
- `fortinet_fortios` is for FortiGates without VDOMs; use `fortinet_fortios_vdom` for multi-VDOM ones. The Junos driver assumes a CLI (not root shell) login. On a multi-context ASA the ASA driver backs up only the context it logs in to.
- MikroTik: put `+ct` after the username in the credential set (e.g. `backup+ct`) to turn off colours and terminal detection.
- Aruba AOS-S: the backup account should log in as manager; an enable step that asks for a username is not supported.
- F5 BIG-IP: the driver sets the backup user's tmsh preference `pager disabled display-threshold 0`. `show running-config` covers the partition the user starts in.
- Cisco AireOS: some controllers ask for the username again after SSH login; the driver answers that from the credential set.
- RUGGEDCOM ROS: SSH opens the menu; the driver presses Ctrl-S for the shell and reads `config.csv`, so the account needs admin access. In sections with a password, key or community column, all value rows are hidden, including RADIUS/TACACS+ server addresses there.
- Opengear: one driver for Opengear OS (`ogcli export`) and the older CM7100/ACM/IM range (`config -g config`); use an account with shell access that can run them (root or an admin-group user).

## Development

```sh
docker run -d --name confvault-dev-pg -e POSTGRES_USER=confvault -e POSTGRES_PASSWORD=devpass \
  -e POSTGRES_DB=confvault -p 127.0.0.1:55432:5432 postgres:17-alpine
DATABASE_URL=postgres://confvault:devpass@127.0.0.1:55432/confvault cargo test
cargo clippy --all-targets
```

Database tests create a throwaway database each (`confvault_test_*`) and are
skipped when `DATABASE_URL` is unset. Each test run first drops the ones
left by runs more than an hour old, so they do not pile up; only the latest
run's databases stay, for looking into a failure.

The `ci` GitHub Actions workflow runs formatting, clippy (warnings are
errors) and all tests against PostgreSQL on every push to `main` and every
pull request. It also checks that `web/openapi.json` and the GUI's API types
match the code, and builds the GUI.

Every built-in terminal driver is tested against saved device output in
`crates/confvault-core/tests/fixtures/`: `<driver>.txt` holds the prompt
and the output of each command, and `<driver>.snapshot` the exact snapshot
the driver must produce. Every secret planted in the output contains
`S3CR3T`, and the test fails if one survives, if a line still looks like a
secret, or if the snapshot differs. After changing a driver on purpose,
rewrite the snapshots and read the difference before committing:

```sh
UPDATE_FIXTURES=1 cargo test -p confvault-core --test driver_fixtures
git diff crates/confvault-core/tests/fixtures
```

A new built-in driver needs a fixture too: the test fails without one.

Web GUI (Node 22):

```sh
cd web
npm install
npm run dev        # Vite on :5173, proxying /api to a `confvault serve` on :8080
npm run build      # writes web/dist, which the next cargo build embeds
```

After changing the API, regenerate the TypeScript types from the OpenAPI
document so the GUI cannot drift from the server:

```sh
cargo run -q -- openapi > web/openapi.json && (cd web && npm run gen:api)
```

Without `web/dist` the binary still builds; `/` then explains how to build
the GUI. The Docker image always builds it.

## License

Apache License 2.0. See [LICENSE](../LICENSE).
