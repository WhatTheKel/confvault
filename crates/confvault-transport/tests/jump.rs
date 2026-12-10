//! Backups through a jump host, against in-process SSH and Telnet servers.

use confvault_core::{Credentials, Driver};
use confvault_transport::fetch::{Target, fetch, is_auth_failure};
use confvault_transport::jump::{JumpHost, JumpPool};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const DRIVER: &str = r#"
name: fake
prompt: '^dev#\s?$'
comment: '! '
commands: [show running-config]
exit: exit
"#;
const CONFIG: &str = "hostname dev\r\ninterface ge-0/0/0\r\n";
const T: Duration = Duration::from_secs(10);

/// What the fake CLI answers to one line of input.
fn answer(line: &str) -> Option<String> {
    match line.trim() {
        "exit" => None,
        "show running-config" => Some(format!("{CONFIG}dev# ")),
        "" => Some("dev# ".into()),
        other => Some(format!("% unknown command {other}\r\ndev# ")),
    }
}

fn config() -> Arc<server::Config> {
    Arc::new(server::Config {
        keys: vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    })
}

/// An SSH server that is both a jump host (forwards direct-tcpip) and a
/// device (a shell running the fake CLI).
#[derive(Clone)]
struct Fake {
    password: &'static str,
    /// Public key accepted besides the password.
    key: Option<russh::keys::PublicKey>,
    logins: Arc<AtomicUsize>,
    /// Password attempts, right or wrong.
    attempts: Arc<AtomicUsize>,
    /// Where a forward to port 23 goes (the Telnet fake).
    port_23: Option<u16>,
    line: String,
    /// Channels running the fake CLI (tunnels carry other data).
    shells: Vec<ChannelId>,
}

impl server::Server for Fake {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

impl server::Handler for Fake {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, Self::Error> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if password == self.password {
            self.logins.fetch_add(1, Ordering::SeqCst);
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        _: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if self
            .key
            .as_ref()
            .is_some_and(|k| k.key_data() == key.public_key.key_data())
        {
            self.logins.fetch_add(1, Ordering::SeqCst);
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        let port = match (port, self.port_23) {
            (23, Some(p)) => p,
            _ => port as u16,
        };
        let Ok(mut tcp) = TcpStream::connect((host, port)).await else {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut ch = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut ch, &mut tcp).await;
        });
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shells.push(channel);
        session.channel_success(channel)?;
        session.data(channel, "dev# ")
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.shells.contains(&channel) {
            return Ok(());
        }
        for &b in data {
            if b != b'\r' && b != b'\n' {
                self.line.push(b as char);
                continue;
            }
            let line = std::mem::take(&mut self.line);
            session.data(channel, format!("{line}\r\n"))?;
            match answer(&line) {
                Some(a) => session.data(channel, a)?,
                None => {
                    session.close(channel)?;
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

async fn ssh_server(fake: Fake) -> u16 {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut fake = fake;
        let _ = fake.run_on_socket(config(), &socket).await;
    });
    port
}

/// A Telnet device: no negotiation, just the fake CLI over TCP.
async fn telnet_server() -> u16 {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = socket.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"dev# ").await;
                let mut line = String::new();
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    for &b in &buf[..n] {
                        if b == b'\n' {
                            let l = std::mem::take(&mut line);
                            let _ = s.write_all(format!("{}\r\n", l.trim()).as_bytes()).await;
                            match answer(&l) {
                                Some(a) => {
                                    let _ = s.write_all(a.as_bytes()).await;
                                }
                                None => return,
                            }
                        } else if b != b'\r' {
                            line.push(b as char);
                        }
                    }
                }
            });
        }
    });
    port
}

fn fake(password: &'static str, key: Option<russh::keys::PublicKey>) -> Fake {
    Fake {
        password,
        key,
        logins: Arc::new(AtomicUsize::new(0)),
        attempts: Arc::new(AtomicUsize::new(0)),
        port_23: None,
        line: String::new(),
        shells: vec![],
    }
}

fn creds(password: &str) -> Credentials {
    Credentials {
        username: "backup".into(),
        password: password.into(),
        enable_password: None,
    }
}

#[tokio::test]
async fn backs_up_through_a_jump_host_with_one_login() {
    let driver = Driver::from_yaml(DRIVER, "test").unwrap();
    let jump_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let jump_srv = fake("not-used", Some(jump_key.public_key().clone()));
    let jump_logins = jump_srv.logins.clone();
    let jump_port = ssh_server(jump_srv).await;
    let dev_srv = fake("devpw", None);
    let dev_logins = dev_srv.logins.clone();
    let ssh_dev = ssh_server(dev_srv).await;
    let telnet_dev = telnet_server().await;

    let pool = JumpPool::new();
    let mut jump = JumpHost {
        id: 1,
        name: "bastion".into(),
        host: "127.0.0.1".into(),
        port: jump_port,
        username: "jump".into(),
        password: String::new(),
        private_key: Some(
            jump_key
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap()
                .to_string(),
        ),
        trusted_host_key: None,
    };

    let mut jump_host_key = None;
    for round in 0..3 {
        for (transport, port) in [("ssh", ssh_dev), ("telnet", telnet_dev)] {
            let target = Target {
                host: "127.0.0.1",
                port: Some(port),
                transport,
                trusted_host_key: None,
                private_key: None,
                via: Some((&pool, &jump)),
            };
            let f = fetch(&target, &driver, &creds("devpw"), T, true)
                .await
                .unwrap_or_else(|e| panic!("{transport} round {round}: {e:#}"));
            assert!(f.snapshot.contains("interface ge-0/0/0"), "{}", f.snapshot);
            assert_eq!(f.host_key.is_some(), transport == "ssh");
            jump_host_key = f.jump_host_key;
        }
        // Pinning the key, as the worker does, keeps the same connection.
        jump.trusted_host_key = jump_host_key.clone();
    }
    assert_eq!(jump_logins.load(Ordering::SeqCst), 1, "one login, shared");
    assert_eq!(
        dev_logins.load(Ordering::SeqCst),
        3,
        "the device itself: every time"
    );

    // A different pinned key for the jump host is refused.
    let wrong = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let wrong_jump = JumpHost {
        id: 2,
        trusted_host_key: Some(wrong.public_key().to_openssh().unwrap()),
        ..jump.clone()
    };
    let target = Target {
        host: "127.0.0.1",
        port: Some(ssh_dev),
        transport: "ssh",
        trusted_host_key: None,
        private_key: None,
        via: Some((&pool, &wrong_jump)),
    };
    let err = fetch(&target, &driver, &creds("devpw"), T, true)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("bastion") && err.contains("host key changed"),
        "{err}"
    );

    // A destination the jump host cannot reach is reported as such.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let target = Target {
        port: Some(closed_port),
        via: Some((&pool, &jump)),
        ..target
    };
    let err = fetch(&target, &driver, &creds("devpw"), T, true)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("could not connect to 127.0.0.1"), "{err}");
}

#[tokio::test]
async fn device_login_with_a_private_key() {
    let driver = Driver::from_yaml(DRIVER, "test").unwrap();
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let pem = key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .unwrap()
        .to_string();
    let port = ssh_server(fake("devpw", Some(key.public_key().clone()))).await;
    let target = Target {
        host: "127.0.0.1",
        port: Some(port),
        transport: "ssh",
        trusted_host_key: None,
        private_key: Some(&pem),
        via: None,
    };
    // Key only: the password is wrong and never needed.
    let f = fetch(&target, &driver, &creds(""), T, true).await.unwrap();
    assert!(f.snapshot.contains("hostname dev"));
    assert_eq!(
        confvault_transport::ssh::public_key_of(&pem).unwrap(),
        key.public_key().to_openssh().unwrap()
    );
    assert!(confvault_transport::ssh::public_key_of("nonsense").is_err());
}

fn password_jump(id: i64, port: u16, password: &str) -> JumpHost {
    JumpHost {
        id,
        name: "bastion".into(),
        host: "127.0.0.1".into(),
        port,
        username: "jump".into(),
        password: password.into(),
        private_key: None,
        trusted_host_key: None,
    }
}

#[tokio::test]
async fn reset_key_opens_a_new_connection() {
    let srv = fake("jpw", None);
    let logins = srv.logins.clone();
    let jump_port = ssh_server(srv).await;
    let dev = telnet_server().await;
    let pool = JumpPool::new();
    let mut jump = password_jump(1, jump_port, "jpw");

    let key = pool
        .open(&jump, "127.0.0.1", dev, T)
        .await
        .unwrap()
        .jump_host_key;
    jump.trusted_host_key = Some(key); // pinned after the first backup
    pool.open(&jump, "127.0.0.1", dev, T).await.unwrap();
    assert_eq!(
        logins.load(Ordering::SeqCst),
        1,
        "pinning keeps the connection"
    );

    jump.trusted_host_key = None; // Reset key
    pool.open(&jump, "127.0.0.1", dev, T).await.unwrap();
    assert_eq!(
        logins.load(Ordering::SeqCst),
        2,
        "a reset must show the current key again"
    );
}

#[tokio::test]
async fn a_failed_login_fails_fast_until_settings_change() {
    let srv = fake("jpw", None);
    let logins = srv.logins.clone();
    let attempts = srv.attempts.clone();
    let jump_port = ssh_server(srv).await;
    let dev = telnet_server().await;
    let pool = JumpPool::new();

    let wrong = password_jump(1, jump_port, "wrong");
    let first = pool
        .open(&wrong, "127.0.0.1", dev, T)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        first.contains("bastion") && first.contains("rejected"),
        "{first}"
    );
    // The bastion refusing its own login is not the device refusing: no
    // other device credential set is tried.
    let e = anyhow::Error::from(pool.open(&wrong, "127.0.0.1", dev, T).await.err().unwrap());
    assert!(!is_auth_failure(&e), "{e:#}");
    let tried = attempts.load(Ordering::SeqCst);
    let again = pool
        .open(&wrong, "127.0.0.1", dev, T)
        .await
        .err()
        .unwrap()
        .to_string();
    assert_eq!(again, first);
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        tried,
        "no second login attempt"
    );

    // Fixed settings are tried at once.
    pool.open(&password_jump(1, jump_port, "jpw"), "127.0.0.1", dev, T)
        .await
        .unwrap();
    assert_eq!(logins.load(Ordering::SeqCst), 1);
}

/// "SSH, then Telnet" uses Telnet when SSH cannot be reached, never when
/// the SSH login is refused (that would send the password in clear text).
#[tokio::test]
async fn ssh_then_telnet_only_when_ssh_is_unreachable() {
    let driver = Driver::from_yaml(DRIVER, "test").unwrap();
    let telnet = telnet_server().await;
    let mut jump_srv = fake("jpw", None);
    jump_srv.port_23 = Some(telnet);
    let jump = password_jump(1, ssh_server(jump_srv).await, "jpw");
    let ssh_dev = ssh_server(fake("devpw", None)).await;
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let pool = JumpPool::new();
    let target = |port, transport| Target {
        host: "127.0.0.1",
        port: Some(port),
        transport,
        trusted_host_key: None,
        private_key: None,
        via: Some((&pool, &jump)),
    };

    // Nothing listens on the SSH port: Telnet on 23.
    let f = fetch(
        &target(closed, "ssh_telnet"),
        &driver,
        &creds("devpw"),
        T,
        true,
    )
    .await
    .unwrap();
    assert!(f.snapshot.contains("hostname dev"));
    assert_eq!(f.transport, "telnet");
    assert!(f.ssh_error.unwrap().contains("could not connect"));

    // SSH answers: SSH it is.
    let f = fetch(
        &target(ssh_dev, "ssh_telnet"),
        &driver,
        &creds("devpw"),
        T,
        true,
    )
    .await
    .unwrap();
    assert_eq!((f.transport, f.ssh_error), ("ssh", None));

    // SSH refuses the login: no Telnet, though Telnet would have worked.
    let e = fetch(
        &target(ssh_dev, "ssh_telnet"),
        &driver,
        &creds("wrong"),
        T,
        true,
    )
    .await
    .err()
    .unwrap();
    assert!(is_auth_failure(&e), "{e:#}");

    // Plain SSH never tries Telnet.
    let e = fetch(&target(closed, "ssh"), &driver, &creds("devpw"), T, true)
        .await
        .err()
        .unwrap();
    assert!(
        !is_auth_failure(&e) && format!("{e:#}").contains("could not connect"),
        "{e:#}"
    );
}
