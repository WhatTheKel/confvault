//! LibreNMS (`/api/v0/devices`).
//!
//! | Key | Default | Meaning |
//! |---|---|---|
//! | `url` | required | LibreNMS base URL |
//! | `query_type` / `query` | all devices | Passed to the API's `type` / `query` filter (e.g. `os` + `ios`, `location` + `DC1`) |
//! | `hostname_field` | `sysName` | `sysName`, `hostname` or `display` (falls back to `hostname`) |
//! | `host_field` | `hostname` | `hostname` (the polled address) or `ip` |
//! | `group_field` | `location` | `location`, `type`, `os` or `none` |
//! | `include_disabled` / `include_ignored` | `false` | Also back up devices disabled / ignored in LibreNMS |
//! | `verify_tls` | `true` | Verify LibreNMS's certificate |

use crate::{Common, Raw, Result, cfg_err, fetch_err, http_client};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
struct Own {
    url: String,
    query_type: Option<String>,
    query: Option<String>,
    #[serde(default = "sysname")]
    hostname_field: String,
    #[serde(default = "hostname")]
    host_field: String,
    #[serde(default = "location")]
    group_field: String,
    #[serde(default)]
    include_disabled: bool,
    #[serde(default)]
    include_ignored: bool,
    #[serde(default = "yes")]
    verify_tls: bool,
}

fn sysname() -> String {
    "sysName".into()
}
fn hostname() -> String {
    "hostname".into()
}
fn location() -> String {
    "location".into()
}
fn yes() -> bool {
    true
}

const KEYS: &[&str] = &[
    "url",
    "query_type",
    "query",
    "hostname_field",
    "host_field",
    "group_field",
    "include_disabled",
    "include_ignored",
    "verify_tls",
];

pub struct Config {
    pub common: Common,
    own: Own,
}

impl Config {
    pub fn parse(config: &Value) -> Result<Config> {
        let common = Common::from_config("librenms", config, KEYS)?;
        let mut own: Own = serde_json::from_value(config.clone())
            .map_err(|e| cfg_err("librenms", &e.to_string()))?;
        if !(own.url.starts_with("https://") || own.url.starts_with("http://")) {
            return Err(cfg_err(
                "librenms",
                "url must start with https:// or http://",
            ));
        }
        own.url = own.url.trim_end_matches('/').to_string();
        let one_of = |name: &str, v: &str, allowed: &[&str]| {
            if allowed.contains(&v) {
                Ok(())
            } else {
                Err(cfg_err(
                    "librenms",
                    &format!("{name} must be one of {}", allowed.join(", ")),
                ))
            }
        };
        one_of(
            "hostname_field",
            &own.hostname_field,
            &["sysName", "hostname", "display"],
        )?;
        one_of("host_field", &own.host_field, &["hostname", "ip"])?;
        one_of(
            "group_field",
            &own.group_field,
            &["location", "type", "os", "none"],
        )?;
        Ok(Config { common, own })
    }
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn flag(v: &Value) -> bool {
    matches!(v, Value::Bool(true)) || v.as_i64() == Some(1) || v.as_str() == Some("1")
}

pub async fn fetch(c: &Config, token: &str) -> Result<Vec<Raw>> {
    let o = &c.own;
    let http = http_client(o.verify_tls)?;
    let mut q = Vec::new();
    if let Some(t) = &o.query_type {
        q.push(("type", t.as_str()));
    }
    if let Some(v) = &o.query {
        q.push(("query", v.as_str()));
    }
    let res = http
        .get(format!("{}/api/v0/devices", o.url))
        .header("X-Auth-Token", token)
        .query(&q)
        .send()
        .await
        .map_err(|e| fetch_err(format!("LibreNMS request failed: {e}")))?;
    let status = res.status();
    if !status.is_success() {
        let body: String = res
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect();
        return Err(fetch_err(format!("LibreNMS returned {status}: {body}")));
    }
    let body: Value = res
        .json()
        .await
        .map_err(|e| fetch_err(format!("LibreNMS sent invalid JSON: {e}")))?;
    let devices = body["devices"]
        .as_array()
        .ok_or_else(|| fetch_err("LibreNMS response has no devices list"))?;
    Ok(devices
        .iter()
        .filter(|d| {
            (o.include_disabled || !flag(&d["disabled"]))
                && (o.include_ignored || !flag(&d["ignore"]))
        })
        .map(|d| Raw {
            hostname: text(&d[o.hostname_field.as_str()]).or_else(|| text(&d["hostname"])),
            host: text(&d[o.host_field.as_str()]),
            platform: text(&d["os"]),
            group: match o.group_field.as_str() {
                "none" => None,
                f => text(&d[f]),
            },
            source_ref: text(&d["device_id"]).unwrap_or_default(),
            ..Default::default()
        })
        .collect())
}
