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

/// The next whole NETCONF message from a session's buffer.
fn netconf_take(t: &mut (ChannelId, bool, Vec<u8>)) -> Option<String> {
    let buf = &mut t.2;
    if !t.1 {
        let i = buf.windows(6).position(|w| w == b"]]>]]>")?;
        let msg = String::from_utf8_lossy(&buf[..i]).into_owned();
        buf.drain(..i + 6);
        return Some(msg);
    }
    let text = String::from_utf8_lossy(buf).into_owned();
    let end = text.find("\n##\n")?;
    let mut msg = String::new();
    let mut rest = &text[..end];
    while let Some(r) = rest.strip_prefix("\n#") {
        let nl = r.find('\n')?;
        let n: usize = r[..nl].parse().ok()?;
        msg.push_str(&r[nl + 1..nl + 1 + n]);
        rest = &r[nl + 1 + n..];
    }
    buf.drain(..end + 4);
    Some(msg)
}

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
    /// Files served by `scp -f`.
    files: Vec<(&'static str, &'static str)>,
    /// SCP transfers: channel, step, the file (`None`: missing).
    scp: Vec<(ChannelId, u8, Option<&'static str>)>,
    /// Offer NETCONF base:1.1 (chunked framing).
    netconf_1_1: bool,
    /// Refuse the NETCONF subsystem.
    no_netconf: bool,
    /// NETCONF sessions: channel, chunked yet, bytes received.
    netconf: Vec<(ChannelId, bool, Vec<u8>)>,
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

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "netconf" || self.no_netconf {
            return session.channel_failure(channel);
        }
        session.channel_success(channel)?;
        let caps = if self.netconf_1_1 {
            "<capability>urn:ietf:params:netconf:base:1.1</capability>"
        } else {
            ""
        };
        self.netconf.push((channel, false, Vec::new()));
        session.data(
            channel,
            format!(
                "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability>{caps}</capabilities><session-id>4</session-id></hello>]]>]]>"
            ),
        )
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data);
        let Some(path) = cmd
            .strip_prefix("scp -f '")
            .and_then(|p| p.strip_suffix('\''))
        else {
            return session.channel_failure(channel);
        };
        let file = self.files.iter().find(|f| f.0 == path).map(|f| f.1);
        self.scp.push((channel, 0, file));
        session.channel_success(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(i) = self.netconf.iter().position(|t| t.0 == channel) {
            self.netconf[i].2.extend_from_slice(data);
            while let Some(msg) = netconf_take(&mut self.netconf[i]) {
                let chunked = self.netconf[i].1;
                let reply = if msg.contains("<hello") {
                    self.netconf[i].1 = self.netconf_1_1 && msg.contains("base:1.1");
                    continue;
                } else if msg.contains("<get-config>") {
                    r#"<rpc-reply message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><data><configuration><system><host-name>r1</host-name><root-authentication><encrypted-password>$6$x</encrypted-password></root-authentication></system></configuration></data></rpc-reply>"#
                } else if msg.contains("<close-session/>") {
                    "<rpc-reply><ok/></rpc-reply>"
                } else {
                    "<rpc-reply><rpc-error><error-tag>operation-not-supported</error-tag><error-message>unknown operation</error-message></rpc-error></rpc-reply>"
                };
                if chunked {
                    // In two chunks, to exercise reassembly.
                    let (a, b) = reply.split_at(reply.len() / 2);
                    session.data(
                        channel,
                        format!("\n#{}\n{a}\n#{}\n{b}\n##\n", a.len(), b.len()),
                    )?;
                } else {
                    session.data(channel, format!("{reply}]]>]]>"))?;
                }
            }
            return Ok(());
        }
        // The SCP source side: each 0 byte from the client is the go-ahead
        // for the next step.
        if let Some(t) = self.scp.iter_mut().find(|t| t.0 == channel) {
            for _ in data.iter().filter(|&&b| b == 0) {
                match (t.1, t.2) {
                    (0, Some(f)) => session.data(channel, format!("C0644 {} f\n", f.len()))?,
                    (0, None) => {
                        session.data(channel, "\x01scp: no such file or directory\n")?;
                        session.close(channel)?;
                    }
                    (1, Some(f)) => session.data(channel, format!("{f}\0"))?,
                    _ => {
                        session.eof(channel)?;
                        session.close(channel)?;
                    }
                }
                t.1 += 1;
            }
            return Ok(());
        }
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
        files: vec![],
        scp: vec![],
        netconf_1_1: false,
        no_netconf: false,
        netconf: vec![],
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

#[tokio::test]
async fn copies_files_over_scp() {
    let mut srv = fake("devpw", None);
    srv.files = vec![
        (
            "/cf/conf/config.xml",
            "<pfsense>\n\t<password>s3cret</password>\n</pfsense>\n",
        ),
        ("/etc/motd", "hello\n"),
    ];
    srv.no_netconf = true;
    let port = ssh_server(srv).await;
    let target = Target {
        host: "127.0.0.1",
        port: Some(port),
        transport: "ssh",
        trusted_host_key: None,
        private_key: None,
        via: None,
    };

    // A single file is stored as it is, secrets hidden.
    let d = Driver::from_yaml(
        "name: x\nfiles: [/cf/conf/config.xml]\nsecrets:\n  - pattern: '<password>[^<]+</password>'\n    replace: '<password>&lt;removed&gt;</password>'\n",
        "t",
    )
    .unwrap();
    let f = fetch(&target, &d, &creds("devpw"), T, true).await.unwrap();
    assert_eq!(
        f.snapshot,
        "<pfsense>\n\t<password>&lt;removed&gt;</password>\n</pfsense>\n"
    );
    assert!(f.host_key.is_some());

    // Commands and files on one connection: commands first, with headers.
    let d = Driver::from_yaml(&format!("{DRIVER}files: [/etc/motd]\n"), "t").unwrap();
    let f = fetch(&target, &d, &creds("devpw"), T, true).await.unwrap();
    let cmd = f.snapshot.find("! ==== show running-config ====").unwrap();
    let file = f
        .snapshot
        .find("! ==== file /etc/motd ====\nhello")
        .unwrap();
    assert!(cmd < file, "{}", f.snapshot);

    // A device without NETCONF says no at once.
    let nc = Driver::from_yaml("name: x\nnetconf: {}\n", "t").unwrap();
    let started = std::time::Instant::now();
    let e = fetch(&target, &nc, &creds("devpw"), T, true)
        .await
        .err()
        .unwrap();
    assert_eq!(
        format!("{e:#}"),
        "NETCONF: the device refused the netconf subsystem: is it enabled?"
    );
    assert!(started.elapsed() < Duration::from_secs(2));

    let d = Driver::from_yaml("name: x\nfiles: [/nope]\n", "t").unwrap();
    let e = fetch(&target, &d, &creds("devpw"), T, true)
        .await
        .err()
        .unwrap();
    assert!(
        format!("{e:#}").contains("/nope: scp: no such file"),
        "{e:#}"
    );

    // Telnet cannot copy files.
    let telnet = Target {
        port: Some(telnet_server().await),
        transport: "telnet",
        ..target
    };
    let d = Driver::from_yaml("name: x\nfiles: [/etc/motd]\n", "t").unwrap();
    let e = fetch(&telnet, &d, &creds("devpw"), T, true)
        .await
        .err()
        .unwrap();
    assert!(format!("{e:#}").contains("needs SSH"), "{e:#}");
}

#[tokio::test]
async fn http_api_through_a_jump_host() {
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = api.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = api.accept().await {
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nhostname api\n")
                .await;
        }
    });
    let jump = password_jump(1, ssh_server(fake("jpw", None)).await, "jpw");
    let pool = JumpPool::new();
    let d = Driver::from_yaml(
        "name: api\nhttp:\n  tls: false\n  auth: bearer\n  requests: [{path: /cfg}]\n",
        "t",
    )
    .unwrap();
    let target = Target {
        host: "127.0.0.1",
        port: Some(api_port),
        transport: "ssh",
        trusted_host_key: None,
        private_key: None,
        via: Some((&pool, &jump)),
    };
    let f = fetch(&target, &d, &creds("token"), T, true).await.unwrap();
    assert_eq!(f.snapshot, "hostname api\n");
    assert!(f.jump_host_key.is_some());
}

#[tokio::test]
async fn netconf_get_config_in_both_framings() {
    let d = Driver::from_yaml(
        "name: nc\nnetconf: {}\nsecrets:\n  - pattern: '<encrypted-password>[^<]+</encrypted-password>'\n    replace: '<encrypted-password>&lt;removed&gt;</encrypted-password>'\n",
        "t",
    )
    .unwrap();
    let want = "<configuration>\n  <system>\n    <host-name>r1</host-name>\n    <root-authentication>\n      <encrypted-password>&lt;removed&gt;</encrypted-password>\n    </root-authentication>\n  </system>\n</configuration>\n";
    for chunked in [false, true] {
        let mut srv = fake("devpw", None);
        srv.netconf_1_1 = chunked;
        let target = Target {
            host: "127.0.0.1",
            port: Some(ssh_server(srv).await),
            transport: "telnet", // ignored: NETCONF is always SSH
            trusted_host_key: None,
            private_key: None,
            via: None,
        };
        let f = fetch(&target, &d, &creds("devpw"), T, true).await.unwrap();
        assert_eq!(f.snapshot, want, "chunked: {chunked}");
        assert_eq!(f.transport, "netconf");
        assert!(f.host_key.unwrap().starts_with("ssh-ed25519 "));

        let e = fetch(&target, &d, &creds("wrong"), T, true)
            .await
            .err()
            .unwrap();
        assert!(is_auth_failure(&e), "{e:#}");
    }

    let bad = Driver::from_yaml("name: nc\nnetconf:\n  rpcs: ['<get-schema/>']\n", "t").unwrap();
    let target = Target {
        host: "127.0.0.1",
        port: Some(ssh_server(fake("devpw", None)).await),
        transport: "ssh",
        trusted_host_key: None,
        private_key: None,
        via: None,
    };
    let e = fetch(&target, &bad, &creds("devpw"), T, true)
        .await
        .err()
        .unwrap();
    assert_eq!(format!("{e:#}"), "NETCONF: unknown operation");
}

#[tokio::test]
async fn netconf_through_a_jump_host() {
    let d = Driver::from_yaml("name: nc\nnetconf: {}\n", "t").unwrap();
    let jump_srv = fake("jpw", None);
    let jump_logins = jump_srv.logins.clone();
    let jump = password_jump(1, ssh_server(jump_srv).await, "jpw");
    let mut dev = fake("devpw", None);
    dev.netconf_1_1 = true;
    let dev_logins = dev.logins.clone();
    let pool = JumpPool::new();
    let target = Target {
        host: "127.0.0.1",
        port: Some(ssh_server(dev).await),
        transport: "ssh",
        trusted_host_key: None,
        private_key: None,
        via: Some((&pool, &jump)),
    };
    for _ in 0..2 {
        let f = fetch(&target, &d, &creds("devpw"), T, true).await.unwrap();
        assert!(
            f.snapshot.contains("<host-name>r1</host-name>"),
            "{}",
            f.snapshot
        );
        assert_eq!(f.transport, "netconf");
        assert!(f.host_key.unwrap().starts_with("ssh-ed25519 "));
        assert!(f.jump_host_key.unwrap().starts_with("ssh-ed25519 "));
    }
    assert_eq!(
        jump_logins.load(Ordering::SeqCst),
        1,
        "one jump login, shared"
    );
    assert_eq!(dev_logins.load(Ordering::SeqCst), 2);

    // A wrong device password is the device's failure, not the jump host's.
    let e = fetch(&target, &d, &creds("wrong"), T, true)
        .await
        .err()
        .unwrap();
    assert!(is_auth_failure(&e), "{e:#}");
}
