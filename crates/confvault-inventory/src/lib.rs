//! Inventory sources: fetch device lists from NetBox, LibreNMS, CSV/YAML
//! files or MySQL, and map them to Confvault devices.
//!
//! Every kind shares these optional settings (in the source's `config`):
//!
//! | Key | Meaning |
//! |---|---|
//! | `driver_map` | `{ "platform-or-os": "driver" }`, checked before the built-in mapping |
//! | `default_driver` | Driver for devices whose platform is not mapped (otherwise skipped) |
//! | `default_group` | Group when the source has none (default `default`) |
//! | `default_credential` | Credential set when the source names none (default: the `default` set) |
//! | `transport` | `ssh` (default) or `telnet` |
//! | `port` | Port to connect to (default per transport) |

mod file;
mod librenms;
mod mysql;
mod netbox;

use confvault_core::Drivers;
use confvault_store::{Source, SourceDevice, SyncReport};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum InventoryError {
    #[error("invalid {kind} config: {msg}")]
    Config { kind: String, msg: String },
    #[error("{0}")]
    Fetch(String),
}

pub type Result<T> = std::result::Result<T, InventoryError>;

fn fetch_err(e: impl std::fmt::Display) -> InventoryError {
    InventoryError::Fetch(e.to_string())
}

pub const KINDS: &[&str] = &["netbox", "librenms", "csv", "yaml", "mysql"];

/// Shared resources for fetching.
pub struct Context {
    /// The live driver set; each sync maps platforms with a fresh snapshot.
    pub drivers: std::sync::Arc<confvault_core::LiveDrivers>,
    /// Directory that `path` settings of file sources are relative to.
    pub sources_dir: PathBuf,
}

/// Settings common to every kind.
#[derive(Debug, Clone, Default, Deserialize)]
struct Common {
    #[serde(default)]
    driver_map: BTreeMap<String, String>,
    default_driver: Option<String>,
    default_group: Option<String>,
    default_credential: Option<String>,
    transport: Option<String>,
    port: Option<i32>,
}

const COMMON_KEYS: &[&str] = &[
    "driver_map",
    "default_driver",
    "default_group",
    "default_credential",
    "transport",
    "port",
];

/// Built-in platform / OS names (NetBox platform slugs, LibreNMS OS names)
/// for the shipped drivers.
const BUILTIN_MAP: &[(&str, &str)] = &[
    ("ios", "cisco_ios"),
    ("iosxe", "cisco_ios"),
    ("ios-xe", "cisco_ios"),
    ("cisco-ios", "cisco_ios"),
    ("cisco-ios-xe", "cisco_ios"),
    ("cisco-iosxe", "cisco_ios"),
    ("nxos", "cisco_nxos"),
    ("nx-os", "cisco_nxos"),
    ("cisco-nxos", "cisco_nxos"),
    ("cisco-nx-os", "cisco_nxos"),
    ("junos", "juniper_junos"),
    ("juniper-junos", "juniper_junos"),
    ("eos", "arista_eos"),
    ("arista-eos", "arista_eos"),
    ("fortios", "fortinet_fortios"),
    ("fortigate", "fortinet_fortios"),
    ("fortinet-fortios", "fortinet_fortios"),
    ("asa", "cisco_asa"),
    ("cisco-asa", "cisco_asa"),
    ("iosxr", "cisco_iosxr"),
    ("ios-xr", "cisco_iosxr"),
    ("cisco-iosxr", "cisco_iosxr"),
    ("cisco-ios-xr", "cisco_iosxr"),
    ("panos", "paloalto_panos"),
    ("pan-os", "paloalto_panos"),
    ("paloalto-panos", "paloalto_panos"),
    ("palo-alto-panos", "paloalto_panos"),
    ("aoscx", "aruba_aoscx"),
    ("aos-cx", "aruba_aoscx"),
    ("arubaos-cx", "aruba_aoscx"),
    ("aruba-aoscx", "aruba_aoscx"),
    ("procurve", "aruba_aoss"),
    ("aos-s", "aruba_aoss"),
    ("arubaos-switch", "aruba_aoss"),
    ("aruba-aoss", "aruba_aoss"),
    ("hp-procurve", "aruba_aoss"),
    ("routeros", "mikrotik_routeros"),
    ("mikrotik", "mikrotik_routeros"),
    ("mikrotik-routeros", "mikrotik_routeros"),
    ("vrp", "huawei_vrp"),
    ("huawei-vrp", "huawei_vrp"),
    ("f5", "f5_tmos"),
    ("tmos", "f5_tmos"),
    ("bigip", "f5_tmos"),
    ("f5-tmos", "f5_tmos"),
    ("f5-bigip", "f5_tmos"),
    ("aireos", "cisco_aireos"),
    ("ciscowlc", "cisco_aireos"),
    ("cisco-aireos", "cisco_aireos"),
    ("cisco-wlc", "cisco_aireos"),
    ("ruggedcom", "siemens_ruggedcom_ros"),
    ("ruggedcom-ros", "siemens_ruggedcom_ros"),
    ("siemens-ros", "siemens_ruggedcom_ros"),
    ("rox", "siemens_ruggedcom_rox"),
    ("ruggedcom-rox", "siemens_ruggedcom_rox"),
    ("siemens-rox", "siemens_ruggedcom_rox"),
    ("opengear", "opengear"),
    ("opengear-os", "opengear"),
];

/// A device as read from a source, before mapping.
#[derive(Debug, Default)]
struct Raw {
    hostname: Option<String>,
    host: Option<String>,
    /// Driver name or platform/OS to map.
    platform: Option<String>,
    group: Option<String>,
    credential: Option<String>,
    port: Option<i32>,
    transport: Option<String>,
    source_ref: String,
}

impl Common {
    fn from_config(kind: &str, config: &serde_json::Value, own_keys: &[&str]) -> Result<Common> {
        let obj = config
            .as_object()
            .ok_or_else(|| cfg_err(kind, "config must be a JSON object"))?;
        if let Some(k) = obj
            .keys()
            .find(|k| !COMMON_KEYS.contains(&k.as_str()) && !own_keys.contains(&k.as_str()))
        {
            let mut allowed: Vec<&str> = COMMON_KEYS.iter().chain(own_keys).copied().collect();
            allowed.sort();
            return Err(cfg_err(
                kind,
                &format!("unknown setting {k:?} (allowed: {})", allowed.join(", ")),
            ));
        }
        let common: Common =
            serde_json::from_value(config.clone()).map_err(|e| cfg_err(kind, &e.to_string()))?;
        if let Some(t) = &common.transport
            && !confvault_core::TRANSPORTS.contains(&t.as_str())
        {
            return Err(cfg_err(kind, "transport must be ssh, telnet or ssh_telnet"));
        }
        Ok(common)
    }

    fn driver_for(
        &self,
        drivers: &Drivers,
        platform: Option<&str>,
    ) -> std::result::Result<String, Option<String>> {
        if let Some(p) = platform.map(str::trim).filter(|p| !p.is_empty()) {
            let lower = p.to_ascii_lowercase();
            if let Some((_, d)) = self
                .driver_map
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(p))
            {
                return Ok(d.clone());
            }
            if drivers.get(p).is_some() {
                return Ok(p.to_string());
            }
            if let Some((_, d)) = BUILTIN_MAP.iter().find(|(k, _)| *k == lower) {
                return Ok(d.to_string());
            }
            return self
                .default_driver
                .clone()
                .ok_or_else(|| Some(p.to_string()));
        }
        self.default_driver.clone().ok_or(None)
    }

    /// Map raw devices, recording skipped ones and unmapped platforms.
    fn map(&self, drivers: &Drivers, raws: Vec<Raw>, report: &mut SyncReport) -> Vec<SourceDevice> {
        let mut out = Vec::with_capacity(raws.len());
        for r in raws {
            let Some(hostname) = r
                .hostname
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty())
            else {
                report.skip(format!("#{}", r.source_ref), "no name");
                continue;
            };
            if hostname.len() > 255 || hostname.chars().any(|c| c.is_whitespace() || c == '/') {
                report.skip(&hostname, "name contains spaces or '/'");
                continue;
            }
            let Some(host) = r
                .host
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty())
            else {
                report.skip(&hostname, "no address to connect to");
                continue;
            };
            let driver = match self.driver_for(drivers, r.platform.as_deref()) {
                Ok(d) if drivers.get(&d).is_some() => d,
                Ok(d) => {
                    report.skip(&hostname, format!("driver {d:?} does not exist"));
                    continue;
                }
                Err(Some(platform)) => {
                    *report
                        .unmapped_platforms
                        .entry(platform.clone())
                        .or_default() += 1;
                    report.skip(
                        &hostname,
                        format!("platform {platform:?} has no driver mapping"),
                    );
                    continue;
                }
                Err(None) => {
                    *report
                        .unmapped_platforms
                        .entry("(none)".into())
                        .or_default() += 1;
                    report.skip(&hostname, "no platform set and no default_driver");
                    continue;
                }
            };
            let transport = r
                .transport
                .or_else(|| self.transport.clone())
                .unwrap_or_else(|| "ssh".into());
            if !confvault_core::TRANSPORTS.contains(&transport.as_str()) {
                report.skip(
                    &hostname,
                    format!("transport {transport:?} is not ssh, telnet or ssh_telnet"),
                );
                continue;
            }
            let port = r.port.or(self.port);
            if port.is_some_and(|p| !(1..=65535).contains(&p)) {
                report.skip(&hostname, "port out of range");
                continue;
            }
            out.push(SourceDevice {
                hostname,
                host,
                port,
                transport,
                driver,
                device_group: r
                    .group
                    .filter(|g| !g.is_empty())
                    .or_else(|| self.default_group.clone())
                    .unwrap_or_else(|| "default".into()),
                credential: r
                    .credential
                    .filter(|c| !c.is_empty())
                    .or_else(|| self.default_credential.clone()),
                source_ref: r.source_ref,
            });
        }
        out
    }
}

fn cfg_err(kind: &str, msg: &str) -> InventoryError {
    InventoryError::Config {
        kind: kind.into(),
        msg: msg.into(),
    }
}

/// Check a source's config without contacting it.
pub fn validate(kind: &str, config: &serde_json::Value) -> Result<()> {
    match kind {
        "netbox" => netbox::Config::parse(config).map(|_| ()),
        "librenms" => librenms::Config::parse(config).map(|_| ()),
        "csv" | "yaml" => file::Config::parse(kind, config).map(|_| ()),
        "mysql" => mysql::Config::parse(config).map(|_| ()),
        other => Err(cfg_err(
            other,
            &format!("unknown kind (use one of {})", KINDS.join(", ")),
        )),
    }
}

/// An HTTP client for talking to sources. Redirects are not followed and
/// TLS uses the process-wide (post-quantum capable) provider.
pub(crate) fn http_client(verify_tls: bool) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .danger_accept_invalid_certs(!verify_tls)
        .build()
        .map_err(fetch_err)
}

/// Fetch and map a source's devices. `secret` is the decrypted token / URL.
pub async fn fetch(
    ctx: &Context,
    source: &Source,
    secret: Option<&str>,
) -> Result<(Vec<SourceDevice>, SyncReport)> {
    let started = std::time::Instant::now();
    let mut report = SyncReport::default();
    let config = &source.config;
    let (common, raws) = match source.kind.as_str() {
        "netbox" => {
            let c = netbox::Config::parse(config)?;
            let raws = netbox::fetch(
                &c,
                secret.ok_or_else(|| fetch_err("NetBox API token is not set"))?,
            )
            .await?;
            (c.common, raws)
        }
        "librenms" => {
            let c = librenms::Config::parse(config)?;
            let raws = librenms::fetch(
                &c,
                secret.ok_or_else(|| fetch_err("LibreNMS API token is not set"))?,
            )
            .await?;
            (c.common, raws)
        }
        kind @ ("csv" | "yaml") => {
            let c = file::Config::parse(kind, config)?;
            let raws = file::fetch(kind, &c, &ctx.sources_dir).await?;
            (c.common, raws)
        }
        "mysql" => {
            let c = mysql::Config::parse(config)?;
            let raws = mysql::fetch(
                &c,
                secret.ok_or_else(|| fetch_err("MySQL connection URL is not set"))?,
            )
            .await?;
            (c.common, raws)
        }
        other => return Err(cfg_err(other, "unknown kind")),
    };
    let devices = common.map(&ctx.drivers.current(), raws, &mut report);
    report.duration_ms = started.elapsed().as_millis() as u64;
    Ok((devices, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_mapping_order_and_skips() {
        let drivers = Drivers::builtin().unwrap();
        let common = Common {
            driver_map: BTreeMap::from([("cisco-catalyst".into(), "cisco_ios".into())]),
            ..Default::default()
        };
        assert_eq!(
            common.driver_for(&drivers, Some("cisco-catalyst")),
            Ok("cisco_ios".into())
        );
        assert_eq!(
            common.driver_for(&drivers, Some("NXOS")),
            Ok("cisco_nxos".into())
        );
        assert_eq!(
            common.driver_for(&drivers, Some("arista_eos")),
            Ok("arista_eos".into())
        );
        assert_eq!(
            common.driver_for(&drivers, Some("acme_os")),
            Err(Some("acme_os".into()))
        );
        assert_eq!(common.driver_for(&drivers, None), Err(None));

        let mut report = SyncReport::default();
        let raw = |n: Option<&str>, h: Option<&str>, p: Option<&str>| Raw {
            hostname: n.map(Into::into),
            host: h.map(Into::into),
            platform: p.map(Into::into),
            source_ref: "1".into(),
            ..Default::default()
        };
        let out = common.map(
            &drivers,
            vec![
                raw(Some("ok"), Some("10.0.0.1"), Some("ios")),
                raw(None, Some("10.0.0.2"), Some("ios")),
                raw(Some("noip"), None, Some("ios")),
                raw(Some("pa"), Some("10.0.0.3"), Some("acme_os")),
                raw(Some("pa2"), Some("10.0.0.4"), Some("acme_os")),
            ],
            &mut report,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].device_group, "default");
        assert_eq!(report.skipped, 4);
        assert_eq!(report.unmapped_platforms.get("acme_os"), Some(&2));
    }

    #[test]
    fn unknown_settings_are_rejected_with_the_allowed_list() {
        let err = validate(
            "netbox",
            &serde_json::json!({"url": "https://nb", "hots_field": "x"}),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("unknown setting \"hots_field\""),
            "{err}"
        );
        assert!(err.to_string().contains("host_field"), "{err}");
        assert!(validate("netbox", &serde_json::json!({"url": "https://nb"})).is_ok());
        assert!(validate("nope", &serde_json::json!({})).is_err());
    }
}
