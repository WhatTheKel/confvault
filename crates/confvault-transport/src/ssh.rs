//! SSH shell sessions via `russh` (pure Rust, async).

use crate::TransportError;
use confvault_core::Conn;
use russh::client::{self, Handle, KeyboardInteractiveAuthResponse, Msg};
use russh::keys::{PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, Disconnect, Preferred, cipher, kex, mac};
use std::borrow::Cow;
use std::io;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::time::timeout;

/// Records the server's host key and, when one is already trusted for this
/// device, refuses any other.
pub(crate) struct Client {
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

/// A logged-in SSH connection: open a shell on it, or copy files.
pub struct SshClient {
    handle: Handle<Client>,
    /// The server's host key in OpenSSH format, to be trusted on first use.
    pub host_key: String,
}

/// An interactive shell on an [`SshClient`].
pub struct SshConn {
    channel: Channel<Msg>,
}

/// How to log in over SSH.
pub struct Login<'a> {
    pub username: &'a str,
    pub password: &'a str,
    /// An unencrypted private key (OpenSSH or PEM); tried before the password.
    pub private_key: Option<&'a str>,
}

/// A byte stream an SSH session can run over: a TCP connection, or a
/// channel tunnelled through a jump host.
pub type Tunnel = russh::ChannelStream<Msg>;

/// Connect and authenticate (private key, then password, then
/// keyboard-interactive).
///
/// `via` runs the session over a tunnel instead of a new TCP connection.
/// `trusted_host_key` is the key recorded on a previous connection (OpenSSH
/// format); a different key fails with [`TransportError::HostKeyChanged`].
pub async fn connect(
    host: &str,
    port: u16,
    via: Option<Tunnel>,
    login: &Login<'_>,
    trusted_host_key: Option<&str>,
    connect_timeout: Duration,
) -> Result<SshClient, TransportError> {
    let (handle, host_key) =
        session(host, port, via, login, trusted_host_key, connect_timeout).await?;
    Ok(SshClient { handle, host_key })
}

/// An authenticated SSH session and the host key it presented.
pub(crate) async fn session(
    host: &str,
    port: u16,
    via: Option<Tunnel>,
    login: &Login<'_>,
    trusted_host_key: Option<&str>,
    connect_timeout: Duration,
) -> Result<(Handle<Client>, String), TransportError> {
    let seen = Arc::new(Mutex::new(None));
    let client = Client {
        expected: trusted_host_key.map(Into::into),
        seen: seen.clone(),
    };
    let res = timeout(connect_timeout, async {
        match via {
            Some(stream) => client::connect_stream(CONFIG.clone(), stream, client).await,
            None => client::connect(CONFIG.clone(), (host, port), client).await,
        }
    })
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
    if timeout(connect_timeout, authenticate(&mut handle, login))
        .await
        .map_err(|_| TransportError::ConnectTimeout)??
    {
        Ok((handle, host_key))
    } else {
        Err(TransportError::AuthRejected(login.username.into()))
    }
}

async fn authenticate(
    handle: &mut Handle<Client>,
    login: &Login<'_>,
) -> Result<bool, TransportError> {
    let Login {
        username,
        password,
        private_key,
    } = *login;
    if let Some(pem) = private_key {
        let key = Arc::new(parse_private_key(pem)?);
        // RSA keys sign with the best hash the server accepts.
        let hash = match key.algorithm() {
            russh::keys::Algorithm::Rsa { .. } => handle.best_supported_rsa_hash().await?.flatten(),
            _ => None,
        };
        let res = handle
            .authenticate_publickey(username, PrivateKeyWithHashAlg::new(key, hash))
            .await?;
        if res.success() {
            return Ok(true);
        }
        if password.is_empty() {
            return Ok(false);
        }
    }
    if handle
        .authenticate_password(username, password)
        .await?
        .success()
    {
        return Ok(true);
    }
    let mut resp = handle
        .authenticate_keyboard_interactive_start(username, None)
        .await?;
    for _ in 0..3 {
        match resp {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => break,
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers = prompts.iter().map(|_| password.to_string()).collect();
                resp = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await?;
            }
        }
    }
    Ok(false)
}

/// Parse an unencrypted private key (OpenSSH, PKCS#8 or PKCS#1 PEM).
pub fn parse_private_key(pem: &str) -> Result<russh::keys::PrivateKey, TransportError> {
    russh::keys::decode_secret_key(pem.trim(), None).map_err(|e| {
        TransportError::Key(format!(
            "cannot read the private key ({e}); it must be unencrypted, in OpenSSH or PEM format"
        ))
    })
}

/// The public half of a private key, in OpenSSH `authorized_keys` format.
pub fn public_key_of(pem: &str) -> Result<String, TransportError> {
    parse_private_key(pem)?
        .public_key()
        .to_openssh()
        .map_err(|e| TransportError::Key(e.to_string()))
}

impl SshClient {
    /// Open an interactive shell with a PTY.
    pub async fn shell(&self) -> Result<SshConn, TransportError> {
        let channel = self.handle.channel_open_session().await?;
        channel
            .request_pty(false, "vt100", 511, 24, 0, 0, &[])
            .await?;
        channel.request_shell(false).await?;
        Ok(SshConn { channel })
    }

    /// Start an SSH subsystem (e.g. `netconf`) and return its byte stream.
    pub async fn subsystem(&self, name: &str) -> Result<Tunnel, TransportError> {
        let mut channel = self.handle.channel_open_session().await?;
        channel.request_subsystem(true, name).await?;
        accepted(&mut channel, &format!("the {name} subsystem")).await?;
        Ok(channel.into_stream())
    }

    /// Copy one file from the device with SCP (the device's `scp -f`), at
    /// most `max` bytes.
    pub async fn download(&self, path: &str, max: u64) -> Result<Vec<u8>, TransportError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let err = |m: String| TransportError::File(format!("{path}: {m}"));
        let mut channel = self.handle.channel_open_session().await?;
        // Paths with quotes or line breaks are refused when drivers load.
        channel.exec(true, format!("scp -f '{path}'")).await?;
        accepted(&mut channel, "SCP")
            .await
            .map_err(|e| err(e.to_string()))?;
        let mut s = channel.into_stream();
        s.write_all(&[0]).await?;
        let header = loop {
            let line = read_line(&mut s).await?;
            match line.first() {
                // Times (`T...`), only sent with -p; acknowledge and go on.
                Some(b'T') => s.write_all(&[0]).await?,
                Some(b'C') => break line,
                Some(1 | 2) => return Err(err(String::from_utf8_lossy(&line[1..]).trim().into())),
                Some(b'D') => return Err(err("is a directory".into())),
                None => {
                    return Err(err(
                        "the device sent nothing: is SCP enabled, and is the path right?".into(),
                    ));
                }
                Some(_) => {
                    return Err(err(format!(
                        "unexpected SCP reply {:?}",
                        String::from_utf8_lossy(&line)
                            .chars()
                            .take(80)
                            .collect::<String>()
                    )));
                }
            }
        };
        // C<mode> <size> <name>
        let header = String::from_utf8_lossy(&header[1..]).into_owned();
        let size: u64 = header
            .split(' ')
            .nth(1)
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| err(format!("bad SCP header {header:?}")))?;
        if size > max {
            return Err(err(format!("{size} bytes, more than the {max} allowed")));
        }
        s.write_all(&[0]).await?;
        let mut data = vec![0; size as usize];
        s.read_exact(&mut data).await?;
        let mut status = [0u8; 1];
        s.read_exact(&mut status).await?;
        if status[0] != 0 {
            return Err(err(String::from_utf8_lossy(&read_line(&mut s).await?)
                .trim()
                .into()));
        }
        let _ = s.write_all(&[0]).await;
        let _ = s.shutdown().await;
        Ok(data)
    }

    pub async fn close(self) {
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
    }
}

/// Wait for the answer to a request sent with `want_reply`.
async fn accepted(channel: &mut Channel<Msg>, what: &str) -> Result<(), TransportError> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::Failure) => {
                return Err(TransportError::File(format!(
                    "the device refused {what}: is it enabled?"
                )));
            }
            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                return Err(TransportError::File(format!(
                    "the device closed the channel for {what}"
                )));
            }
            Some(_) => continue,
        }
    }
}

/// One `\n`-terminated line (without it), empty at end of stream; at most
/// 4 KiB.
async fn read_line(s: &mut Tunnel) -> Result<Vec<u8>, TransportError> {
    use tokio::io::AsyncReadExt;
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while line.len() < 4096 {
        if s.read(&mut b).await? == 0 || b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
    }
    Ok(line)
}

impl SshConn {
    pub async fn close(self) {
        let _ = self.channel.close().await;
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
