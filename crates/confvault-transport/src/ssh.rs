//! SSH shell sessions via `russh` (pure Rust, async).

use crate::TransportError;
use confvault_core::Conn;
use russh::client::{self, Handle, KeyboardInteractiveAuthResponse, Msg};
use russh::keys::{PublicKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, Disconnect, Preferred, cipher, kex, mac};
use std::borrow::Cow;
use std::io;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::time::timeout;

/// Records the server's host key and, when one is already trusted for this
/// device, refuses any other.
struct Client {
    expected: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(cert) => {
                PublicKey::new(cert.public_key().clone(), "")
            }
        };
        let Ok(text) = key.to_openssh() else {
            return Ok(false);
        };
        let ok = self
            .expected
            .as_ref()
            .is_none_or(|e| e.trim() == text.trim());
        *self.seen.lock().unwrap() = Some(text);
        Ok(ok)
    }
}

/// Algorithm preference, best first:
/// 1. Post-quantum hybrid key exchange (russh defaults):
///    `mlkem768x25519-sha256` (OpenSSH 10 default) and
///    `sntrup761x25519-sha512` (OpenSSH 9.0-9.9 default). Used automatically
///    whenever the device supports them.
/// 2. Classical modern algorithms (curve25519, NIST ECDH, strong DH groups).
/// 3. Legacy algorithms still found on older network gear.
static CONFIG: LazyLock<Arc<client::Config>> = LazyLock::new(|| {
    let d = Preferred::DEFAULT;
    let kex: Vec<_> = d
        .kex
        .iter()
        .copied()
        .chain([
            kex::ECDH_SHA2_NISTP256,
            kex::ECDH_SHA2_NISTP384,
            kex::ECDH_SHA2_NISTP521,
            kex::DH_G14_SHA1,
            kex::DH_GEX_SHA1,
            kex::DH_G1_SHA1,
        ])
        .collect();
    let cipher: Vec<_> = d
        .cipher
        .iter()
        .copied()
        .chain([cipher::AES_128_CBC, cipher::AES_256_CBC])
        .collect();
    let mac: Vec<_> = d.mac.iter().copied().chain([mac::HMAC_SHA1]).collect();
    Arc::new(client::Config {
        preferred: Preferred {
            kex: Cow::Owned(kex),
            cipher: Cow::Owned(cipher),
            mac: Cow::Owned(mac),
            ..d
        },
        inactivity_timeout: Some(Duration::from_secs(300)),
        ..Default::default()
    })
});

pub struct SshConn {
    handle: Handle<Client>,
    channel: Channel<Msg>,
    /// The server's host key in OpenSSH format, to be trusted on first use.
    pub host_key: String,
}

/// Connect, authenticate with a password (falling back to
/// keyboard-interactive) and open an interactive shell with a PTY.
///
/// `trusted_host_key` is the key recorded on a previous connection (OpenSSH
/// format); a different key fails with [`TransportError::HostKeyChanged`].
pub async fn connect(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    trusted_host_key: Option<&str>,
    connect_timeout: Duration,
) -> Result<SshConn, TransportError> {
    let seen = Arc::new(Mutex::new(None));
    let client = Client {
        expected: trusted_host_key.map(Into::into),
        seen: seen.clone(),
    };
    let res = timeout(
        connect_timeout,
        client::connect(CONFIG.clone(), (host, port), client),
    )
    .await
    .map_err(|_| TransportError::ConnectTimeout)?;
    let seen = seen.lock().unwrap().take();
    let (mut handle, host_key) = match (res, trusted_host_key, seen) {
        // check_server_key always runs before a connection succeeds.
        (Ok(h), _, seen) => (h, seen.unwrap_or_default()),
        (Err(_), Some(expected), Some(got)) if expected.trim() != got.trim() => {
            return Err(TransportError::HostKeyChanged {
                expected: expected.into(),
                got,
            });
        }
        (Err(e), _, _) => return Err(e.into()),
    };

    let mut ok = handle
        .authenticate_password(username, password)
        .await?
        .success();
    if !ok {
        let mut resp = handle
            .authenticate_keyboard_interactive_start(username, None)
            .await?;
        for _ in 0..3 {
            match resp {
                KeyboardInteractiveAuthResponse::Success => {
                    ok = true;
                    break;
                }
                KeyboardInteractiveAuthResponse::Failure { .. } => break,
                KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                    let answers = prompts.iter().map(|_| password.to_string()).collect();
                    resp = handle
                        .authenticate_keyboard_interactive_respond(answers)
                        .await?;
                }
            }
        }
    }
    if !ok {
        return Err(TransportError::AuthRejected(username.into()));
    }

    let channel = handle.channel_open_session().await?;
    channel
        .request_pty(false, "vt100", 511, 24, 0, 0, &[])
        .await?;
    channel.request_shell(false).await?;
    Ok(SshConn {
        handle,
        channel,
        host_key,
    })
}

impl SshConn {
    pub async fn close(self) {
        let _ = self.channel.close().await;
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
    }
}

impl Conn for SshConn {
    async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            match self.channel.wait().await {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    return Ok(Some(data.to_vec()));
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => return Ok(None),
                Some(_) => continue,
            }
        }
    }

    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.channel.data(data).await.map_err(io::Error::other)
    }
}

/// A new Ed25519 key pair in OpenSSH format: `(private, public)`, for use
/// as a deploy key.
pub fn generate_ed25519(comment: &str) -> anyhow::Result<(String, String)> {
    use russh::keys::ssh_key::{LineEnding, private::Ed25519Keypair};
    let seed: [u8; 32] = rand::random();
    let mut key = russh::keys::PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    key.set_comment(comment);
    let private = key.to_openssh(LineEnding::LF)?.to_string();
    let public = key.public_key().to_openssh()?;
    Ok((private, public))
}

#[cfg(test)]
mod keygen_tests {
    #[test]
    fn generates_distinct_openssh_keys() {
        let (a, pa) = super::generate_ed25519("confvault").unwrap();
        let (b, _) = super::generate_ed25519("confvault").unwrap();
        assert!(a.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(pa.starts_with("ssh-ed25519 ") && pa.ends_with(" confvault"));
        assert_ne!(a, b);
    }
}
