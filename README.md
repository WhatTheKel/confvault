# Confvault

[![ci](https://github.com/WhatTheKel/confvault/actions/workflows/ci.yml/badge.svg)](https://github.com/WhatTheKel/confvault/actions/workflows/ci.yml)

**Automatic configuration backups for your network devices.**

Website: <https://whatthekel.github.io/confvault/>

Confvault logs in to your routers, switches, firewalls and console servers on
a schedule, saves their configuration, and shows you exactly what changed and
when. Passwords are hidden before anything is stored.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.png">
  <img alt="Confvault overview: backup health, recent configuration changes and failing devices" src="docs/screenshots/overview.png">
</picture>

## Features

- **Scheduled backups** over SSH, Telnet, SCP, NETCONF or HTTPS APIs, with 36 built-in drivers, directly or through SSH jump hosts.
- **Fallback logins:** try another credential set when a login is refused, and Telnet when a device has no SSH. What worked is remembered per device.
- **Full history with diffs.** Every change is kept, and you can compare any two versions.
- **Backups on change:** devices that report a configuration change in syslog are backed up soon after, instead of at their next scheduled time.
- **Keep your old history:** import an existing Git repository of configs as each device's history.
- **Compliance rules:** patterns each configuration must or must not contain, per device group, with the offending line and alerts when a device starts failing.
- **Change review:** mark changes reviewed with a note, and plan change windows so expected changes need no review and send no alert.
- **Search across all configs:** find every device that contains some text or matches a regular expression.
- **Passwords hidden by default,** with warnings when something looks like it slipped through.
- **Alerts** for failed backups and config changes, by email, Slack, Teams or webhook.
- **Git export:** every change can also be pushed as a commit to a Git repository.
- **Imports devices** from NetBox, LibreNMS, CSV, YAML or MySQL.
- **Users and roles,** with single sign-on through one or more OIDC providers (Okta, Entra ID, Authentik, Keycloak...), login throttling and an audit log.
- **Prometheus metrics** for backup health, failures and worker load.
- **Light and dark theme,** a REST API, and a Helm chart for Kubernetes.
- **One small Rust binary** plus PostgreSQL. Run it with Docker Compose.
- **Built for large networks:** one worker backed up 50,000 simulated devices in 86 seconds ([Performance](docs/reference.md#performance)).

## Screenshots

| | |
|---|---|
| ![Device list with status filters](docs/screenshots/devices.png) | ![Changes between two versions of a configuration](docs/screenshots/diff.png) |
| **Devices:** every device, its driver and backup status at a glance. | **Changes:** see exactly which lines changed between versions. |
| ![Passwords in backups settings](docs/screenshots/passwords.png) | ![Warning about a possible unmasked secret](docs/screenshots/device-warning.png) |
| **Passwords in backups:** hidden by default, and you choose. | **Warnings:** lines that still look like a secret are flagged. |
| ![Configuration changes waiting for review](docs/screenshots/changes.png) | ![Compliance rules with failing and passing devices](docs/screenshots/compliance.png) |
| **Change review:** new changes wait until someone marks them reviewed. | **Compliance:** rules every configuration must follow, and who breaks them. |

## Supported devices

| Vendor | Devices | Driver |
|---|---|---|
| Cisco | IOS and IOS XE | `cisco_ios` |
| Cisco | NX-OS | `cisco_nxos` |
| Cisco | IOS XR | `cisco_iosxr` |
| Cisco | ASA firewalls | `cisco_asa` |
| Cisco | Wireless LAN controllers (AireOS) | `cisco_aireos` |
| Cisco | Business and Small Business switches (CBS, SG300/350/550) | `cisco_sb` |
| Juniper | Junos | `juniper_junos` |
| Arista | EOS | `arista_eos` |
| Arista | EOS over eAPI (HTTPS) | `arista_eos_eapi` |
| Fortinet | FortiGate (FortiOS) | `fortinet_fortios` |
| Fortinet | FortiGate with VDOMs | `fortinet_fortios_vdom` |
| Palo Alto | PAN-OS | `paloalto_panos` |
| Palo Alto | PAN-OS over the XML API (HTTPS) | `paloalto_panos_api` |
| Check Point | Gaia (clish) | `checkpoint_gaia` |
| HPE Aruba | AOS-CX | `aruba_aoscx` |
| HPE Aruba | AOS-S / ProCurve | `aruba_aoss` |
| HPE / H3C | Comware 5 and 7 (FlexNetwork) | `hpe_comware` |
| Dell | SmartFabric OS10 | `dell_os10` |
| Dell | Networking OS9 (FTOS) | `dell_os9` |
| Extreme | ExtremeXOS (Switch Engine) | `extreme_exos` |
| Extreme | VOSS (VSP, Fabric Engine) | `extreme_voss` |
| Ruckus / Brocade | ICX (FastIron) | `ruckus_icx` |
| Nokia | SR OS, classic CLI | `nokia_sros` |
| Nokia | SR OS, MD-CLI | `nokia_sros_md` |
| NVIDIA | Cumulus Linux 5 (NVUE) | `cumulus_linux` |
| Allied Telesis | AlliedWare Plus | `alliedtelesis_awplus` |
| VyOS / Ubiquiti | VyOS and EdgeOS (EdgeRouter) | `vyos` |
| MikroTik | RouterOS | `mikrotik_routeros` |
| Huawei | VRP | `huawei_vrp` |
| F5 | BIG-IP (TMOS) | `f5_tmos` |
| Netgate / Deciso | pfSense and OPNsense (config.xml over SCP) | `pfsense`, `opnsense` |
| Any | NETCONF over SSH (running configuration) | `netconf` |
| Siemens | RUGGEDCOM ROS | `siemens_ruggedcom_ros` |
| Siemens | RUGGEDCOM ROX II | `siemens_ruggedcom_rox` |
| Opengear | Console servers and Smart OOB | `opengear` |

All of these are built in. Many were written from vendor documentation and
not yet tried on every model: before relying on one, open it under
**Drivers**, run **Test against a device**, and adjust it if needed.

Missing one? Drivers are short YAML files. You can write or adjust them in the
web GUI and test them against a real device before saving. See
[Writing a driver](docs/reference.md#writing-a-driver).

## Quick start

You need Docker with the Compose plugin.

**1. Get the code and build the image**

```sh
git clone https://github.com/WhatTheKel/confvault.git
cd confvault
docker compose build
```

**2. Create your settings file**

```sh
cp .env.example .env
docker run --rm confvault:latest keygen
```

Open `.env` and set:

| Setting | What to put |
|---|---|
| `CONFVAULT_MASTER_KEY` | The key printed by `keygen`. It encrypts device passwords: **keep a copy somewhere safe.** |
| `POSTGRES_PASSWORD` | Any long random password for the database. |
| `CONFVAULT_ADMIN_PASSWORD` | The password for the first login, user `admin`. |
| `CONFVAULT_BIND` | `0.0.0.0` to open the web GUI from other machines. The default only allows this machine. |

**3. Start it**

```sh
docker compose up -d
```

**4. Log in**

Open `http://<server>:8080` and sign in as `admin`. Over plain HTTP from another machine, the sign-in page warns that passwords travel unencrypted: turn on [HTTPS](docs/reference.md#built-in-https) before real use.

**5. Add your devices**

1. **Credentials:** add the username and password Confvault uses to log in to your devices.
2. **Devices:** add devices one by one, or use **Import CSV** (see [examples/devices.csv](examples/devices.csv)).
3. Press **Back up now** on a device, or wait for the schedule (hourly by default).

For HTTPS, more workers, Kubernetes and all other options, see the
[reference](docs/reference.md).

What changed in each release, and what to check when upgrading, is in the
[changelog](CHANGELOG.md).

## Passwords in backups

Out of the box, Confvault replaces passwords, keys and SNMP communities with
`<removed>` before a configuration is stored. That way backups can be shared
and compared without exposing credentials.

If your organisation needs full backups that can be restored exactly,
an administrator can switch this off under **Passwords in backups**. The
change is recorded in the audit log. Details:
[Passwords in backups](docs/reference.md#passwords-in-backups).

## Documentation

Everything else is in the [reference](docs/reference.md):

- [Commands](docs/reference.md#commands) and the [REST API](docs/reference.md#rest-api). The web GUI also has an **API reference** page listing every endpoint, with the permission it needs and a copy-as-curl button.
- [Inventory sources](docs/reference.md#inventory-sources): NetBox, LibreNMS, CSV, YAML, MySQL
- [HTTPS](docs/reference.md#built-in-https), [Git export](docs/reference.md#git-export), [notifications](docs/reference.md#notifications) and [Prometheus metrics](docs/reference.md#monitoring-prometheus)
- [Reviewing changes](docs/reference.md#reviewing-changes), [compliance rules](docs/reference.md#compliance-rules) and [syslog triggers](docs/reference.md#syslog-triggers)
- [Jump hosts](docs/reference.md#jump-hosts) and [importing history from Git](docs/reference.md#importing-history-from-git)
- [Moving or backing up an installation](docs/reference.md#portable-folder)
- [Kubernetes (Helm)](docs/reference.md#kubernetes-helm) and [upgrading](docs/reference.md#upgrading)
- [Performance](docs/reference.md#performance): the 50,000-device benchmark and how to run it
- [Known limitations](docs/reference.md#known-limitations)
- [Development](docs/reference.md#development): building from source and running the tests

## License

Apache License 2.0. See [LICENSE](LICENSE).
