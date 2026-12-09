//! CSV and YAML files, read from the sources directory or a URL.
//!
//! | Key | Meaning |
//! |---|---|
//! | `path` | File inside the sources directory (`data/sources/` in Docker Compose) |
//! | `url` | Or an `https://` / `http://` URL to download it from |
//! | `verify_tls` | Verify the server's certificate (default `true`) |
//!
//! Columns (CSV) or keys (YAML list of devices): `hostname`, `host`,
//! `driver` or `platform`, and optional `group`, `credential`, `port`,
//! `transport`. A YAML file may also be `{devices: [...]}`.

use crate::{Common, Raw, Result, cfg_err, fetch_err, http_client};
use serde::Deserialize;
use serde_json::Value;
use std::path::{Component, Path};

#[derive(Debug, Deserialize)]
struct Own {
    path: Option<String>,
    url: Option<String>,
    #[serde(default = "yes")]
    verify_tls: bool,
}

fn yes() -> bool {
    true
}

const KEYS: &[&str] = &["path", "url", "verify_tls"];

pub struct Config {
    pub common: Common,
    own: Own,
}

impl Config {
    pub fn parse(kind: &str, config: &Value) -> Result<Config> {
        let common = Common::from_config(kind, config, KEYS)?;
        let own: Own =
            serde_json::from_value(config.clone()).map_err(|e| cfg_err(kind, &e.to_string()))?;
        match (&own.path, &own.url) {
            (Some(p), None) => {
                // Only plain relative paths: never escape the sources directory.
                let ok = !p.is_empty()
                    && Path::new(p)
                        .components()
                        .all(|c| matches!(c, Component::Normal(_)));
                if !ok {
                    return Err(cfg_err(
                        kind,
                        "path must be a relative path inside the sources directory, without '..'",
                    ));
                }
            }
            (None, Some(u)) if u.starts_with("https://") || u.starts_with("http://") => {}
            (None, Some(_)) => {
                return Err(cfg_err(kind, "url must start with https:// or http://"));
            }
            _ => return Err(cfg_err(kind, "set exactly one of path or url")),
        }
        Ok(Config { common, own })
    }
}

#[derive(Debug, Deserialize)]
struct Row {
    hostname: Option<String>,
    host: Option<String>,
    driver: Option<String>,
    platform: Option<String>,
    group: Option<String>,
    credential: Option<String>,
    #[serde(default, deserialize_with = "port")]
    port: Option<i32>,
    transport: Option<String>,
}

/// Accept the port as a number or a (possibly empty) string.
fn port<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<i32>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum P {
        N(i32),
        S(String),
    }
    match Option::<P>::deserialize(d)? {
        None => Ok(None),
        Some(P::N(n)) => Ok(Some(n)),
        Some(P::S(s)) if s.trim().is_empty() => Ok(None),
        Some(P::S(s)) => s.trim().parse().map(Some).map_err(serde::de::Error::custom),
    }
}

fn empty_none(s: Option<String>) -> Option<String> {
    s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum YamlDoc {
    List(Vec<Row>),
    Wrapped { devices: Vec<Row> },
}

pub async fn fetch(kind: &str, c: &Config, dir: &Path) -> Result<Vec<Raw>> {
    let text = match (&c.own.path, &c.own.url) {
        (Some(p), _) => {
            let full = dir.join(p);
            tokio::fs::read_to_string(&full)
                .await
                .map_err(|e| fetch_err(format!("cannot read {}: {e}", full.display())))?
        }
        (_, Some(u)) => {
            let res = http_client(c.own.verify_tls)?
                .get(u)
                .send()
                .await
                .map_err(|e| fetch_err(format!("download failed: {e}")))?;
            if !res.status().is_success() {
                return Err(fetch_err(format!("download returned {}", res.status())));
            }
            res.text().await.map_err(fetch_err)?
        }
        _ => unreachable!("validated"),
    };
    let rows: Vec<Row> = if kind == "csv" {
        let mut rdr = csv::ReaderBuilder::new()
            .trim(csv::Trim::All)
            .from_reader(text.as_bytes());
        let headers = rdr.headers().map_err(|e| fetch_err(format!("CSV: {e}")))?;
        if headers.iter().any(|h| h.contains("password")) {
            return Err(fetch_err(
                "password columns are not accepted; use credential sets",
            ));
        }
        rdr.deserialize()
            .enumerate()
            .map(|(i, r)| r.map_err(|e| fetch_err(format!("CSV line {}: {e}", i + 2))))
            .collect::<Result<_>>()?
    } else {
        match serde_yaml::from_str::<YamlDoc>(&text).map_err(|e| fetch_err(format!("YAML: {e}")))? {
            YamlDoc::List(l) | YamlDoc::Wrapped { devices: l } => l,
        }
    };
    Ok(rows
        .into_iter()
        .enumerate()
        .map(|(i, r)| Raw {
            source_ref: r
                .hostname
                .clone()
                .unwrap_or_else(|| format!("row {}", i + 1)),
            hostname: empty_none(r.hostname),
            host: empty_none(r.host),
            platform: empty_none(r.driver).or(empty_none(r.platform)),
            group: empty_none(r.group),
            credential: empty_none(r.credential),
            port: r.port,
            transport: empty_none(r.transport),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_cannot_escape_the_sources_dir() {
        for bad in ["../etc/passwd", "/etc/passwd", "a/../../b", ""] {
            assert!(
                Config::parse("csv", &serde_json::json!({"path": bad})).is_err(),
                "{bad}"
            );
        }
        assert!(Config::parse("csv", &serde_json::json!({"path": "site-a/devices.csv"})).is_ok());
        assert!(
            Config::parse(
                "csv",
                &serde_json::json!({"path": "a.csv", "url": "https://x"})
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn reads_csv_and_yaml() {
        let dir = std::env::temp_dir().join(format!("cv-inv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("d.csv"),
            "hostname,host,platform,group,port\nsw1,10.0.0.1,ios,lab,\nsw2,10.0.0.2,junos,,2222\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("d.yaml"),
            "devices:\n  - {hostname: fw1, host: 10.0.1.1, driver: fortinet_fortios, port: 22}\n",
        )
        .unwrap();

        let c = Config::parse("csv", &serde_json::json!({"path": "d.csv"})).unwrap();
        let rows = fetch("csv", &c, &dir).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            (rows[0].platform.as_deref(), rows[0].port, rows[1].port),
            (Some("ios"), None, Some(2222))
        );
        assert_eq!(rows[1].group, None);

        let c = Config::parse("yaml", &serde_json::json!({"path": "d.yaml"})).unwrap();
        let rows = fetch("yaml", &c, &dir).await.unwrap();
        assert_eq!(
            (rows[0].hostname.as_deref(), rows[0].port),
            (Some("fw1"), Some(22))
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
