//! Fetch one device's snapshot over SSH, Telnet or HTTP(S).

use crate::TransportError;
use crate::jump::{JumpHost, JumpPool};
use crate::{ssh, telnet};
use anyhow::{Result, bail};
use confvault_core::{
    Credentials, Driver, Part, SessionError, SessionOptions, assemble, backup, run_commands,
};
use std::time::Duration;

pub struct Target<'a> {
    pub host: &'a str,
    pub port: Option<u16>,
    pub transport: &'a str,
    /// Previously trusted SSH host key or TLS certificate fingerprint;
    /// `None` trusts whatever is presented.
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
    /// The SSH host key or TLS certificate fingerprint seen (None for
    /// Telnet and plain HTTP).
    pub host_key: Option<String>,
    /// The jump host's key, when one was used.
    pub jump_host_key: Option<String>,
    /// `ssh`, `telnet`, `http`, `https` or `netconf`: what was used in the end.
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
    if let Some(nc) = &driver.netconf {
        let (parts, host_key, jump_host_key) =
            crate::netconf::fetch(t, nc, creds, io_timeout).await?;
        return Ok(Fetched {
            snapshot: assemble(driver, &parts, mask_secrets),
            host_key,
            jump_host_key,
            transport: "netconf",
            ssh_error: None,
        });
    }
    if let Some(http) = &driver.http {
        let (parts, cert, jump_host_key) = crate::http::fetch(t, http, creds, io_timeout).await?;
        return Ok(Fetched {
            snapshot: assemble(driver, &parts, mask_secrets),
            host_key: cert,
            jump_host_key,
            transport: if http.tls { "https" } else { "http" },
            ssh_error: None,
        });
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
    if !driver.files.is_empty() {
        bail!("driver {:?} copies files, which needs SSH", driver.name);
    }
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
    let client = ssh::connect(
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
    let host_key = Some(client.host_key.clone());
    let res = ssh_parts(&client, driver, creds, opts).await;
    client.close().await;
    Ok(Fetched {
        snapshot: res.map_err(SshFailure::Other)?,
        host_key,
        jump_host_key,
        transport: "ssh",
        ssh_error: None,
    })
}

/// Largest file copied.
const MAX_FILE: u64 = 64 << 20;

/// The driver's files, then its commands (a device may close the whole
/// connection when the shell exits), stored commands first.
async fn ssh_parts(
    client: &ssh::SshClient,
    driver: &Driver,
    creds: &Credentials,
    opts: &SessionOptions,
) -> Result<String> {
    let mut files = Vec::new();
    for path in &driver.files {
        let data = tokio::time::timeout(
            opts.read_timeout.max(Duration::from_secs(60)),
            client.download(path, MAX_FILE),
        )
        .await
        .map_err(|_| anyhow::anyhow!("{path}: copy timed out"))??;
        let text =
            String::from_utf8(data).map_err(|_| anyhow::anyhow!("{path}: not a text file"))?;
        files.push(Part {
            title: format!("file {path}"),
            text,
        });
    }
    let mut parts = Vec::new();
    if !driver.commands.is_empty() {
        let mut shell = client.shell().await?;
        let res = run_commands(&mut shell, driver, creds, opts).await;
        shell.close().await;
        parts = res?;
    }
    parts.extend(files);
    Ok(assemble(driver, &parts, opts.mask_secrets))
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
