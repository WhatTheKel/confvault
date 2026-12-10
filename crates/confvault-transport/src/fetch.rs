//! Fetch one device's snapshot over SSH or Telnet.

use crate::TransportError;
use crate::jump::{JumpHost, JumpPool};
use crate::{ssh, telnet};
use anyhow::{Result, bail};
use confvault_core::{Credentials, Driver, SessionError, SessionOptions, backup};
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
    /// `ssh` or `telnet`: what was used in the end.
    pub transport: &'static str,
    /// Why SSH was given up for Telnet (`ssh_telnet` only).
    pub ssh_error: Option<String>,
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
    if !confvault_core::TRANSPORTS.contains(&t.transport) {
        bail!(
            "unknown transport {:?} (use {})",
            t.transport,
            confvault_core::TRANSPORTS.join(", ")
        );
    }
    if t.transport == "telnet" {
        return telnet_fetch(t, t.port(), driver, creds, &opts).await;
    }
    match ssh_fetch(t, driver, creds, &opts).await {
        // "SSH, then Telnet": only when SSH could not be spoken at all.
        // A refused login or a changed host key is never a reason to fall
        // back to a protocol that sends the password in clear text.
        Err(SshFailure::NoSsh(e)) if t.transport == "ssh_telnet" => {
            let mut f = telnet_fetch(t, 23, driver, creds, &opts)
                .await
                .map_err(|te| te.context(format!("SSH failed ({e}), then Telnet")))?;
            f.ssh_error = Some(e.to_string());
            Ok(f)
        }
        Err(SshFailure::NoSsh(e) | SshFailure::Other(e)) => Err(e),
        Ok(f) => Ok(f),
    }
}

enum SshFailure {
    /// SSH could not be spoken: connection refused or timed out, or the
    /// handshake failed.
    NoSsh(anyhow::Error),
    Other(anyhow::Error),
}

/// Open the connection to the device's `port`, through the jump host when
/// there is one.
async fn tunnel(
    t: &Target<'_>,
    port: u16,
    io_timeout: Duration,
) -> Result<(Option<ssh::Tunnel>, Option<String>)> {
    Ok(match t.via {
        Some((pool, jump)) => {
            let o = pool.open(jump, t.host, port, io_timeout).await?;
            (Some(o.tunnel), Some(o.jump_host_key))
        }
        None => (None, None),
    })
}

async fn telnet_fetch(
    t: &Target<'_>,
    port: u16,
    driver: &Driver,
    creds: &Credentials,
    opts: &SessionOptions,
) -> Result<Fetched> {
    let (tunnel, jump_host_key) = tunnel(t, port, opts.read_timeout).await?;
    let mut conn = match tunnel {
        Some(s) => telnet::over(Box::new(s)),
        None => telnet::connect(t.host, port, opts.read_timeout).await?,
    };
    Ok(Fetched {
        snapshot: backup(&mut conn, driver, creds, opts).await?,
        host_key: None,
        jump_host_key,
        transport: "telnet",
        ssh_error: None,
    })
}

async fn ssh_fetch(
    t: &Target<'_>,
    driver: &Driver,
    creds: &Credentials,
    opts: &SessionOptions,
) -> Result<Fetched, SshFailure> {
    let port = t.port.unwrap_or(22);
    // A jump host that fails is not the device's SSH failing; a jump host
    // that cannot reach the SSH port is.
    let (tunnel, jump_host_key) = tunnel(t, port, opts.read_timeout).await.map_err(|e| {
        match e.downcast_ref::<TransportError>() {
            Some(TransportError::JumpTarget(_)) => SshFailure::NoSsh(e),
            _ => SshFailure::Other(e),
        }
    })?;
    let login = ssh::Login {
        username: &creds.username,
        password: &creds.password,
        private_key: t.private_key,
    };
    let mut conn = ssh::connect(
        t.host,
        port,
        tunnel,
        &login,
        t.trusted_host_key,
        opts.read_timeout,
    )
    .await
    .map_err(|e| match e {
        TransportError::ConnectTimeout | TransportError::Io(_) | TransportError::Ssh(_) => {
            SshFailure::NoSsh(e.into())
        }
        e => SshFailure::Other(e.into()),
    })?;
    let host_key = Some(conn.host_key.clone());
    let res = backup(&mut conn, driver, creds, opts).await;
    conn.close().await;
    Ok(Fetched {
        snapshot: res.map_err(|e| SshFailure::Other(e.into()))?,
        host_key,
        jump_host_key,
        transport: "ssh",
        ssh_error: None,
    })
}

/// The login was refused (wrong credentials), as opposed to a device that
/// could not be reached or did not behave: worth trying another credential set.
pub fn is_auth_failure(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        matches!(
            c.downcast_ref::<TransportError>(),
            Some(TransportError::AuthRejected(_))
        ) || matches!(
            c.downcast_ref::<SessionError>(),
            Some(SessionError::Auth(_))
        )
    })
}
