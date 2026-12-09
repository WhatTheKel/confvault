//! An external MySQL/MariaDB database, read with your own SELECT query.
//!
//! The source secret is the connection URL
//! (`mysql://user:password@host:3306/db`). Use a read-only database account.
//!
//! | Key | Meaning |
//! |---|---|
//! | `query` | A SELECT returning columns `hostname`, `host`, `driver` or `platform`, and optional `group` (or `device_group`, as `group` is reserved in MySQL), `credential`, `port`, `transport` (use `AS` to rename) |
//!
//! The query runs inside a read-only transaction with a 60 s timeout.

use crate::{Common, Raw, Result, cfg_err, fetch_err};
use serde::Deserialize;
use serde_json::Value;
use sqlx::mysql::{MySqlConnectOptions, MySqlRow};
use sqlx::{ConnectOptions, Connection, Row};
use std::str::FromStr;
use std::time::Duration;

#[derive(Debug, Deserialize)]
struct Own {
    query: String,
}

const KEYS: &[&str] = &["query"];

pub struct Config {
    pub common: Common,
    query: String,
}

impl Config {
    pub fn parse(config: &Value) -> Result<Config> {
        let common = Common::from_config("mysql", config, KEYS)?;
        let own: Own =
            serde_json::from_value(config.clone()).map_err(|e| cfg_err("mysql", &e.to_string()))?;
        let q = own.query.trim().trim_end_matches(';').to_string();
        if !q.to_ascii_lowercase().starts_with("select")
            && !q.to_ascii_lowercase().starts_with("with")
        {
            return Err(cfg_err("mysql", "query must be a SELECT"));
        }
        Ok(Config { common, query: q })
    }
}

/// Read a column as text whatever its SQL type; missing columns are None.
fn col(row: &MySqlRow, name: &str) -> Option<String> {
    if row.try_column(name).is_err() {
        return None;
    }
    if let Ok(v) = row.try_get::<Option<String>, _>(name) {
        return v;
    }
    if let Ok(v) = row.try_get::<Option<i64>, _>(name) {
        return v.map(|n| n.to_string());
    }
    if let Ok(v) = row.try_get::<Option<u64>, _>(name) {
        return v.map(|n| n.to_string());
    }
    row.try_get::<Option<Vec<u8>>, _>(name)
        .ok()
        .flatten()
        .and_then(|b| String::from_utf8(b).ok())
}

pub async fn fetch(c: &Config, url: &str) -> Result<Vec<Raw>> {
    let opts = MySqlConnectOptions::from_str(url)
        .map_err(|e| fetch_err(format!("invalid MySQL URL: {e}")))?;
    let work = async {
        let mut conn = opts
            .connect()
            .await
            .map_err(|e| fetch_err(format!("MySQL connection failed: {e}")))?;
        sqlx::query("START TRANSACTION READ ONLY")
            .execute(&mut conn)
            .await
            .map_err(fetch_err)?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(c.query.clone()))
            .fetch_all(&mut conn)
            .await
            .map_err(|e| fetch_err(format!("MySQL query failed: {e}")))?;
        let _ = sqlx::query("ROLLBACK").execute(&mut conn).await;
        let _ = conn.close().await;
        Ok::<_, crate::InventoryError>(rows)
    };
    let rows = tokio::time::timeout(Duration::from_secs(60), work)
        .await
        .map_err(|_| fetch_err("MySQL query timed out"))??;
    Ok(rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let hostname = col(r, "hostname");
            Raw {
                source_ref: hostname.clone().unwrap_or_else(|| format!("row {}", i + 1)),
                hostname,
                host: col(r, "host"),
                platform: col(r, "driver").or_else(|| col(r, "platform")),
                group: col(r, "group").or_else(|| col(r, "device_group")),
                credential: col(r, "credential"),
                port: col(r, "port").and_then(|p| p.parse().ok()),
                transport: col(r, "transport"),
            }
        })
        .collect())
}
