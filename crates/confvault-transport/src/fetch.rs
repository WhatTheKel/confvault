//! Fetch one device's snapshot over SSH or Telnet.

use crate::jump::{JumpHost, JumpPool};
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
    /// SSH private key to log in with (tried before the password).
    pub private_key: Option<&'a str>,
    /// Reach the device through this jump host.
    pub via: Option<(&'a JumpPool, &'a JumpHost)>,
}

impl Target<'_> {
    pub fn port(&self) -> u16 {
        self.port
            .unwrap_or(if self.transport == "telnet" { 23 } else { 22 })
    }
}

pub struct Fetched {
    pub snapshot: String,
    /// The SSH host key seen (None for Telnet).
    pub host_key: Option<String>,
    /// The jump host's key, when one was used.
    pub jump_host_key: Option<String>,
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
    if t.transport != "ssh" && t.transport != "telnet" {
        bail!("unknown transport {:?} (use ssh or telnet)", t.transport);
    }
    let (tunnel, jump_host_key) = match t.via {
        Some((pool, jump)) => {
            let o = pool.open(jump, t.host, t.port(), io_timeout).await?;
            (Some(o.tunnel), Some(o.jump_host_key))
        }
        None => (None, None),
    };
    if t.transport == "telnet" {
        let mut conn = match tunnel {
            Some(s) => telnet::over(Box::new(s)),
            None => telnet::connect(t.host, t.port(), io_timeout).await?,
        };
        return Ok(Fetched {
            snapshot: backup(&mut conn, driver, creds, &opts).await?,
            host_key: None,
            jump_host_key,
        });
    }
    let login = ssh::Login {
        username: &creds.username,
        password: &creds.password,
        private_key: t.private_key,
    };
    let mut conn = ssh::connect(
        t.host,
        t.port(),
        tunnel,
        &login,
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
        jump_host_key,
    })
}
