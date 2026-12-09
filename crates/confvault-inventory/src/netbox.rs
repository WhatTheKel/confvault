//! NetBox (`/api/dcim/devices/`).
//!
//! | Key | Default | Meaning |
//! |---|---|---|
//! | `url` | required | NetBox base URL, e.g. `https://netbox.example.com` |
//! | `token_scheme` | `Token` | `Token` (classic keys) or `Bearer` |
//! | `filters` | `{"status": "active"}` | Device list filters, as in the NetBox UI/API (`site`, `role`, `tag`, `tenant`, `platform`, `cf_<name>` ...). Values may be lists. |
//! | `host_field` | `primary_ip` | `primary_ip`, `primary_ip4`, `primary_ip6`, `oob_ip`, `name`, or `cf:<custom field>` |
//! | `group_field` | `site` | `site`, `region`, `location`, `tenant`, `role`, `none`, or `cf:<custom field>` |
//! | `driver_field` | `platform` | `platform` (slug) or `cf:<custom field>` |
//! | `credential_field` | none | `cf:<custom field>` naming a credential set |
//! | `port_field` | none | `cf:<custom field>` with the port |
//! | `verify_tls` | `true` | Verify NetBox's certificate |
//! | `page_size` | `1000` | Devices per API request |

use crate::{Common, Raw, Result, cfg_err, fetch_err, http_client};
use futures::{StreamExt, TryStreamExt};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct Own {
    url: String,
    #[serde(default = "token")]
    token_scheme: String,
    filters: Option<BTreeMap<String, OneOrMany>>,
    #[serde(default = "primary_ip")]
    host_field: String,
    #[serde(default = "site")]
    group_field: String,
    #[serde(default = "platform")]
    driver_field: String,
    credential_field: Option<String>,
    port_field: Option<String>,
    #[serde(default = "yes")]
    verify_tls: bool,
    #[serde(default = "page")]
    page_size: usize,
}

fn token() -> String {
    "Token".into()
}
fn primary_ip() -> String {
    "primary_ip".into()
}
fn site() -> String {
    "site".into()
}
fn platform() -> String {
    "platform".into()
}
fn yes() -> bool {
    true
}
fn page() -> usize {
    1000
}

const KEYS: &[&str] = &[
    "url",
    "token_scheme",
    "filters",
    "host_field",
    "group_field",
    "driver_field",
    "credential_field",
    "port_field",
    "verify_tls",
    "page_size",
];

pub struct Config {
    pub common: Common,
    url: String,
    token_scheme: String,
    filters: Vec<(String, String)>,
    host_field: String,
    group_field: String,
    driver_field: String,
    credential_field: Option<String>,
    port_field: Option<String>,
    verify_tls: bool,
    page_size: usize,
}

fn check_field(name: &str, value: &str, allowed: &[&str]) -> Result<()> {
    if allowed.contains(&value) || value.strip_prefix("cf:").is_some_and(|c| !c.is_empty()) {
        Ok(())
    } else {
        Err(cfg_err(
            "netbox",
            &format!(
                "{name} must be one of {} or cf:<custom field>",
                allowed.join(", ")
            ),
        ))
    }
}

impl Config {
    pub fn parse(config: &Value) -> Result<Config> {
        let common = Common::from_config("netbox", config, KEYS)?;
        let o: Own = serde_json::from_value(config.clone())
            .map_err(|e| cfg_err("netbox", &e.to_string()))?;
        if !(o.url.starts_with("https://") || o.url.starts_with("http://")) {
            return Err(cfg_err("netbox", "url must start with https:// or http://"));
        }
        if o.token_scheme != "Token" && o.token_scheme != "Bearer" {
            return Err(cfg_err("netbox", "token_scheme must be Token or Bearer"));
        }
        check_field(
            "host_field",
            &o.host_field,
            &["primary_ip", "primary_ip4", "primary_ip6", "oob_ip", "name"],
        )?;
        check_field(
            "group_field",
            &o.group_field,
            &["site", "region", "location", "tenant", "role", "none"],
        )?;
        check_field("driver_field", &o.driver_field, &["platform"])?;
        for (n, f) in [
            ("credential_field", &o.credential_field),
            ("port_field", &o.port_field),
        ] {
            if let Some(f) = f {
                check_field(n, f, &[])?;
            }
        }
        if !(1..=1000).contains(&o.page_size) {
            return Err(cfg_err("netbox", "page_size must be 1-1000"));
        }
        let filters = o
            .filters
            .unwrap_or_else(|| BTreeMap::from([("status".into(), OneOrMany::One("active".into()))]))
            .into_iter()
            .flat_map(|(k, v)| match v {
                OneOrMany::One(s) => vec![(k, s)],
                OneOrMany::Many(l) => l.into_iter().map(|s| (k.clone(), s)).collect(),
            })
            .collect();
        Ok(Config {
            common,
            url: o.url.trim_end_matches('/').to_string(),
            token_scheme: o.token_scheme,
            filters,
            host_field: o.host_field,
            group_field: o.group_field,
            driver_field: o.driver_field,
            credential_field: o.credential_field,
            port_field: o.port_field,
            verify_tls: o.verify_tls,
            page_size: o.page_size,
        })
    }
}

/// Fetch every object of a NetBox list endpoint, several pages at a time.
async fn get_all(
    c: &Config,
    http: &reqwest::Client,
    token: &str,
    path: &str,
    params: &[(String, String)],
) -> Result<Vec<Value>> {
    let page = |offset: usize| {
        let mut q: Vec<(String, String)> = params.to_vec();
        q.push(("ordering".into(), "id".into()));
        q.push(("limit".into(), c.page_size.to_string()));
        q.push(("offset".into(), offset.to_string()));
        let req = http
            .get(format!("{}{path}", c.url))
            .header("Authorization", format!("{} {token}", c.token_scheme))
            .header("Accept", "application/json")
            .query(&q);
        async move {
            let res = req
                .send()
                .await
                .map_err(|e| fetch_err(format!("NetBox request failed: {e}")))?;
            let status = res.status();
            if !status.is_success() {
                let body: String = res
                    .text()
                    .await
                    .unwrap_or_default()
                    .chars()
                    .take(300)
                    .collect();
                return Err(fetch_err(format!(
                    "NetBox returned {status} for {path}: {body}"
                )));
            }
            res.json::<Value>()
                .await
                .map_err(|e| fetch_err(format!("NetBox sent invalid JSON: {e}")))
        }
    };
    // Offset paging is only consistent if nothing changes meanwhile: check
    // that every page saw the same total and the ids add up, else retry.
    for attempt in 1..=3 {
        let first = page(0).await?;
        let count = first["count"]
            .as_u64()
            .ok_or_else(|| fetch_err("NetBox response has no count (is the URL right?)"))?
            as usize;
        let offsets: Vec<usize> = (c.page_size..count).step_by(c.page_size).collect();
        let pages: Vec<Value> = futures::stream::iter(offsets)
            .map(page)
            .buffered(4)
            .try_collect()
            .await?;
        let mut seen = std::collections::HashSet::new();
        let mut items = Vec::with_capacity(count);
        let mut consistent = true;
        for p in std::iter::once(first).chain(pages) {
            consistent &= p["count"].as_u64() == Some(count as u64);
            for item in p["results"].as_array().cloned().unwrap_or_default() {
                consistent &= seen.insert(item["id"].as_i64());
                items.push(item);
            }
        }
        if consistent && items.len() == count {
            return Ok(items);
        }
        tracing::info!(
            path,
            attempt,
            "NetBox data changed while paging; fetching again"
        );
    }
    Err(fetch_err(format!(
        "{path} kept changing while being read; try again later"
    )))
}

fn custom_field(d: &Value, field: &str) -> Option<String> {
    let name = field.strip_prefix("cf:")?;
    match &d["custom_fields"][name] {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        // Object-type custom fields: use slug, then name.
        Value::Object(o) => o
            .get("slug")
            .or_else(|| o.get("name"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        _ => None,
    }
}

fn slug(v: &Value) -> Option<String> {
    v["slug"].as_str().map(str::to_string)
}

fn address(v: &Value) -> Option<String> {
    v["address"]
        .as_str()
        .map(|a| a.split('/').next().unwrap_or(a).to_string())
}

pub async fn fetch(c: &Config, token: &str) -> Result<Vec<Raw>> {
    let http = http_client(c.verify_tls)?;
    let mut params = c.filters.clone();
    params.push(("exclude".into(), "config_context".into()));
    let devices = get_all(c, &http, token, "/api/dcim/devices/", &params).await?;

    // Regions hang off sites, so they need the site list.
    let site_region: HashMap<i64, String> = if c.group_field == "region" {
        get_all(c, &http, token, "/api/dcim/sites/", &[])
            .await?
            .iter()
            .filter_map(|s| Some((s["id"].as_i64()?, slug(&s["region"])?)))
            .collect()
    } else {
        HashMap::new()
    };

    Ok(devices
        .iter()
        .map(|d| Raw {
            hostname: d["name"].as_str().map(str::to_string),
            host: match c.host_field.as_str() {
                "name" => d["name"].as_str().map(str::to_string),
                f if f.starts_with("cf:") => custom_field(d, f),
                f => address(&d[f]),
            },
            platform: match c.driver_field.as_str() {
                "platform" => slug(&d["platform"]),
                f => custom_field(d, f),
            },
            group: match c.group_field.as_str() {
                "none" => None,
                "region" => d["site"]["id"]
                    .as_i64()
                    .and_then(|id| site_region.get(&id).cloned()),
                // NetBox < 3.6 calls it device_role.
                "role" => slug(&d["role"]).or_else(|| slug(&d["device_role"])),
                f if f.starts_with("cf:") => custom_field(d, f),
                f => slug(&d[f]),
            },
            credential: c
                .credential_field
                .as_deref()
                .and_then(|f| custom_field(d, f)),
            port: c
                .port_field
                .as_deref()
                .and_then(|f| custom_field(d, f))
                .and_then(|p| p.parse().ok()),
            transport: None,
            source_ref: d["id"].as_i64().map(|i| i.to_string()).unwrap_or_default(),
        })
        .collect())
}
