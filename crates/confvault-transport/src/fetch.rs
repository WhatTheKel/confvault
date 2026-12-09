//! Fetch one device's snapshot over SSH or Telnet.

use crate::{ssh, telnet};
use anyhow::{Result, bail};
use confvault_core::{Credentials, Driver, SessionOptions, backup};
use std::time::Duration;

pub struct Target<'a> {
    pub host: &'a str,
    pub port: Option<u16>,
    pub transport: &'a str,
    /// Previously trusted SSH host key; `None` trusts whatever is presented.
    pub trusted_host_key: Option<&'a str>,
}

pub struct Fetched {
    pub snapshot: String,
    /// The SSH host key seen (None for Telnet).
    pub host_key: Option<String>,
}

/// Log in, run the driver and return the snapshot. `mask_secrets` hides
/// passwords and keys (off only when full backups were chosen).
pub async fn fetch(
    t: &Target<'_>,
    driver: &Driver,
    creds: &Credentials,
    io_timeout: Duration,
    mask_secrets: bool,
) -> Result<Fetched> {
    let opts = SessionOptions {
        read_timeout: io_timeout,
        inband_login: true,
        mask_secrets,
    };
    match t.transport {
        "ssh" => {
            let mut conn = ssh::connect(
                t.host,
                t.port.unwrap_or(22),
                &creds.username,
                &creds.password,
                t.trusted_host_key,
                io_timeout,
            )
            .await?;
            let host_key = Some(conn.host_key.clone());
            let res = backup(&mut conn, driver, creds, &opts).await;
            conn.close().await;
            Ok(Fetched {
                snapshot: res?,
                host_key,
            })
        }
        "telnet" => {
            let mut conn = telnet::connect(t.host, t.port.unwrap_or(23), io_timeout).await?;
            Ok(Fetched {
                snapshot: backup(&mut conn, driver, creds, &opts).await?,
                host_key: None,
            })
        }
        other => bail!("unknown transport {other:?} (use ssh or telnet)"),
    }
}
