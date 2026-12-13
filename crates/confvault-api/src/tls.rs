//! Built-in HTTPS with hybrid post-quantum key exchange.
//!
//! The certificate and key are PEM files, re-read when they change on disk
//! (cert-manager or ACME renewals need no restart). `X25519MLKEM768` is
//! offered first; in `require` mode it is the only key exchange accepted.
//!
//! With a client CA, clients are asked for a certificate signed by it
//! (required on every connection, or optional). The certificate a
//! connection presented is passed to handlers as part of [`TlsInfo`]; API
//! keys bound to a certificate are accepted only together with it.

use axum::Router;
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderValue, header};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use rustls::crypto::aws_lc_rs::{self as provider, kx_group};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig, version};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};
use tower::ServiceExt;

/// Whether clients must use a post-quantum key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqMode {
    /// Offer hybrid ML-KEM first; accept classical X25519 / ECDHE too.
    Prefer,
    /// Accept only hybrid ML-KEM (TLS 1.3). Clients without it cannot connect.
    Require,
}

impl std::str::FromStr for PqMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "prefer" => Ok(PqMode::Prefer),
            "require" => Ok(PqMode::Require),
            _ => Err(format!("expected `prefer` or `require`, not {s:?}")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub pq: PqMode,
    /// Checks client certificates (see [`client_verifier`]); `None`: none
    /// are asked for.
    pub client_verifier: Option<Arc<dyn ClientCertVerifier>>,
}

/// How a request's connection is protected (a request extension).
#[derive(Debug, Clone)]
pub struct TlsInfo {
    /// e.g. `TLSv1_3`.
    pub version: String,
    /// e.g. `X25519MLKEM768`.
    pub key_exchange: String,
    pub post_quantum: bool,
    /// SHA-256 of the client certificate the connection presented
    /// (lowercase hex), already verified against the client CA.
    pub client_cert_sha256: Option<String>,
}

/// SHA-256 of a DER certificate, as lowercase hex.
pub fn cert_sha256(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A verifier for client certificates signed by the CA certificates in the
/// PEM file `ca`. With `required`, every connection must present one;
/// otherwise clients may connect without (and sign in as usual).
pub fn client_verifier(ca: &Path, required: bool) -> anyhow::Result<Arc<dyn ClientCertVerifier>> {
    use anyhow::Context;
    let mut roots = RootCertStore::empty();
    for c in
        CertificateDer::pem_file_iter(ca).with_context(|| format!("reading {}", ca.display()))?
    {
        let c = c.with_context(|| format!("parsing {}", ca.display()))?;
        roots
            .add(c)
            .with_context(|| format!("{}: not a usable CA certificate", ca.display()))?;
    }
    anyhow::ensure!(
        !roots.is_empty(),
        "{} contains no certificate",
        ca.display()
    );
    let mut b = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(provider::default_provider()),
    );
    if !required {
        b = b.allow_unauthenticated();
    }
    Ok(b.build()?)
}

/// A client certificate (PEM, leaf first, then any intermediates) to bind an
/// API key to: checked against `verifier` so it can actually be used.
pub fn client_cert_binding(
    pem: &str,
    verifier: &dyn ClientCertVerifier,
) -> Result<confvault_store::ClientCertBinding, String> {
    let chain = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("not a PEM certificate: {e}"))?;
    let (leaf, intermediates) = chain
        .split_first()
        .ok_or("no certificate found (expected -----BEGIN CERTIFICATE-----)")?;
    verifier
        .verify_client_cert(leaf, intermediates, UnixTime::now())
        .map_err(|e| format!("this certificate would not be accepted: {e}"))?;
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf)
        .map_err(|e| format!("cannot read the certificate: {e}"))?;
    Ok(confvault_store::ClientCertBinding {
        sha256: cert_sha256(leaf),
        subject: parsed.subject().to_string(),
        not_after: chrono::DateTime::from_timestamp(parsed.validity().not_after.timestamp(), 0),
    })
}

/// Serves the certificate currently on disk.
#[derive(Debug)]
struct Resolver {
    current: RwLock<Arc<CertifiedKey>>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().unwrap().clone())
    }
}

fn load(cert: &Path, key: &Path) -> anyhow::Result<CertifiedKey> {
    use anyhow::Context;
    let chain = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing {}", cert.display()))?;
    anyhow::ensure!(
        !chain.is_empty(),
        "{} contains no certificate",
        cert.display()
    );
    let key = PrivateKeyDer::from_pem_file(key)
        .with_context(|| format!("reading the private key in {}", key.display()))?;
    let signing = provider::default_provider()
        .key_provider
        .load_private_key(key)
        .context("unsupported private key")?;
    let ck = CertifiedKey::new(chain, signing);
    ck.keys_match()
        .context("the private key does not belong to the certificate")?;
    Ok(ck)
}

fn mtimes(cfg: &TlsConfig) -> Option<(SystemTime, SystemTime)> {
    let m = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    Some((m(&cfg.cert)?, m(&cfg.key)?))
}

/// The rustls server configuration, plus a task that reloads the
/// certificate when its files change.
pub fn server_config(cfg: &TlsConfig) -> anyhow::Result<Arc<ServerConfig>> {
    let resolver = Arc::new(Resolver {
        current: RwLock::new(Arc::new(load(&cfg.cert, &cfg.key)?)),
    });
    let mut provider = provider::default_provider();
    provider.kx_groups = match cfg.pq {
        PqMode::Prefer => vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        PqMode::Require => vec![kx_group::X25519MLKEM768],
    };
    let versions: &[&rustls::SupportedProtocolVersion] = match cfg.pq {
        PqMode::Prefer => &[&version::TLS13, &version::TLS12],
        PqMode::Require => &[&version::TLS13],
    };
    let builder =
        ServerConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(versions)?;
    let builder = match &cfg.client_verifier {
        Some(v) => builder.with_client_cert_verifier(v.clone()),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(resolver.clone());
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let watch = cfg.clone();
    tokio::spawn(async move {
        let mut seen = mtimes(&watch);
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let now = mtimes(&watch);
            if now.is_none() || now == seen {
                continue;
            }
            // Wait a moment in case the files are still being written.
            tokio::time::sleep(Duration::from_secs(2)).await;
            match load(&watch.cert, &watch.key) {
                Ok(ck) => {
                    *resolver.current.write().unwrap() = Arc::new(ck);
                    seen = mtimes(&watch);
                    tracing::info!(cert = %watch.cert.display(), "reloaded the TLS certificate");
                }
                // Keep serving the old one; retry on the next change
                // (not every 30 s, which would only repeat the warning).
                Err(e) => {
                    seen = now;
                    tracing::warn!("keeping the current TLS certificate: {e:#}");
                }
            }
        }
    });
    Ok(Arc::new(config))
}

/// Days a generated certificate is valid: the most Apple platforms accept.
const SELF_SIGNED_DAYS: i64 = 825;

/// Host names for a self-signed certificate: the host of `public_url`, then
/// `localhost` and `127.0.0.1`.
pub fn self_signed_names(public_url: Option<&str>) -> Vec<String> {
    let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    let host = public_url
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| {
            u.host().map(|h| match h {
                // Certificates hold IPv6 addresses without brackets.
                url::Host::Ipv6(a) => a.to_string(),
                h => h.to_string(),
            })
        });
    if let Some(h) = host.filter(|h| !names.contains(h)) {
        names.insert(0, h);
    }
    names
}

/// Create a self-signed certificate in `dir` unless a recent one for the
/// same `names` is already there (it is replaced a month before it expires,
/// or when the names change). Returns the certificate and key paths.
pub fn ensure_self_signed(dir: &Path, names: Vec<String>) -> anyhow::Result<(PathBuf, PathBuf)> {
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    let names_file = dir.join("names.txt");
    let wanted = names.join("\n");
    let age = std::fs::metadata(&cert)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok());
    let fresh =
        age.is_some_and(|a| a < Duration::from_secs((SELF_SIGNED_DAYS - 30) as u64 * 86_400));
    let same_names = std::fs::read_to_string(&names_file).is_ok_and(|n| n.trim() == wanted);
    if fresh && key.exists() && same_names {
        return Ok((cert, key));
    }
    use anyhow::Context;
    std::fs::create_dir_all(dir)
        .and_then(|_| write_private(&dir.join(".write-test"), b""))
        .and_then(|_| std::fs::remove_file(dir.join(".write-test")))
        .with_context(|| {
            format!(
                "cannot write the self-signed certificate to {} (in the container image, make the folder writable by uid 65532)",
                dir.display()
            )
        })?;
    let mut params = rcgen::CertificateParams::new(names.clone())?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Confvault (self-signed)");
    let ymd = |d: chrono::DateTime<chrono::Utc>| {
        use chrono::Datelike;
        rcgen::date_time_ymd(d.year(), d.month() as u8, d.day() as u8)
    };
    let now = chrono::Utc::now();
    params.not_before = ymd(now - chrono::Duration::days(1));
    params.not_after = ymd(now + chrono::Duration::days(SELF_SIGNED_DAYS - 1));
    let signing_key = rcgen::KeyPair::generate()?;
    let generated = params.self_signed(&signing_key)?;
    write_private(&key, signing_key.serialize_pem().as_bytes())?;
    std::fs::write(&cert, generated.pem())?;
    std::fs::write(&names_file, &wanted)?;
    tracing::warn!(
        dir = %dir.display(),
        ?names,
        "created a self-signed TLS certificate; browsers will warn until you install a trusted one"
    );
    Ok((cert, key))
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)?.write_all(data)
}

/// Serve `app` over HTTPS until `shutdown`, then let open requests finish
/// (for up to 30 seconds).
pub async fn serve(
    app: Router,
    listener: tokio::net::TcpListener,
    config: Arc<ServerConfig>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let graceful = GracefulShutdown::new();
    let builder = auto::Builder::new(TokioExecutor::new());
    // Tells handshakes still in progress to give up at shutdown.
    let (stopping_tx, stopping) = tokio::sync::watch::channel(false);
    tokio::pin!(shutdown);
    loop {
        let (tcp, addr) = tokio::select! {
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let _ = tcp.set_nodelay(true);
        let (acceptor, app, builder) = (acceptor.clone(), app.clone(), builder.clone());
        let watcher = graceful.watcher();
        let mut stopping = stopping.clone();
        tokio::spawn(async move {
            // Every TLS connection starts with a handshake record (0x16).
            // Anything else is a browser speaking plain HTTP: redirect it.
            let mut first = [0u8; 1];
            match tokio::time::timeout(Duration::from_secs(10), tcp.peek(&mut first)).await {
                Ok(Ok(1)) if first[0] != 0x16 => return redirect_to_https(tcp).await,
                Ok(Ok(1)) => {}
                _ => return,
            }
            let handshake = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp));
            let tls = tokio::select! {
                r = handshake => match r {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::debug!(%addr, "TLS handshake failed: {e}");
                        return;
                    }
                    Err(_) => return,
                },
                _ = stopping.wait_for(|s| *s) => return,
            };
            let conn = tls.get_ref().1;
            let key_exchange = conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()))
                .unwrap_or_default();
            let info = TlsInfo {
                version: conn
                    .protocol_version()
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_default(),
                post_quantum: key_exchange.contains("MLKEM"),
                key_exchange,
                client_cert_sha256: conn
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|c| cert_sha256(c)),
            };
            let svc = app
                .map_request(move |mut req: Request<Incoming>| {
                    req.extensions_mut().insert(ConnectInfo(addr));
                    req.extensions_mut().insert(info.clone());
                    req
                })
                .map_response(|mut res: axum::response::Response| {
                    res.headers_mut().insert(
                        header::STRICT_TRANSPORT_SECURITY,
                        HeaderValue::from_static("max-age=31536000"),
                    );
                    res
                });
            let conn = builder
                .serve_connection_with_upgrades(TokioIo::new(tls), TowerToHyperService::new(svc));
            if let Err(e) = watcher.watch(conn.into_owned()).await {
                tracing::debug!(%addr, "connection ended: {e}");
            }
        });
    }
    drop(listener);
    let _ = stopping_tx.send(true);
    if tokio::time::timeout(Duration::from_secs(30), graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("closing connections that were still open after 30 s");
    }
    Ok(())
}

/// Answer a plain-HTTP request on the HTTPS port with a redirect to the same
/// host and path over `https://`.
async fn redirect_to_https(mut tcp: tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = Vec::with_capacity(1024);
    let read_head = async {
        let mut chunk = [0u8; 1024];
        while buf.len() < 8192 && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match tcp.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    };
    if tokio::time::timeout(Duration::from_secs(5), read_head)
        .await
        .is_err()
    {
        return;
    }
    let res = match https_location(&String::from_utf8_lossy(&buf)) {
        Some(loc) => format!(
            "HTTP/1.1 301 Moved Permanently\r\nlocation: {loc}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        ),
        None => "HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain\r\ncontent-length: 25\r\nconnection: close\r\n\r\nThis server needs HTTPS.\n".into(),
    };
    let _ = tcp.write_all(res.as_bytes()).await;
    let _ = tcp.shutdown().await;
}

/// `https://{Host}{path}` from a request head, if both look sane.
fn https_location(head: &str) -> Option<String> {
    let mut lines = head.split("\r\n");
    let path = lines.next()?.split(' ').nth(1)?;
    let host = lines
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        })?
        .1
        .trim();
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b));
    let path_ok = path.starts_with('/')
        && !path.starts_with("//")
        && path.bytes().all(|b| b.is_ascii_graphic());
    host_ok.then(|| format!("https://{host}{}", if path_ok { path } else { "/" }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_redirect_target() {
        let req = |line: &str, host: &str| format!("{line}\r\nHost: {host}\r\n\r\n");
        assert_eq!(
            https_location(&req("GET /devices?q=a HTTP/1.1", "10.1.2.3:8081")).as_deref(),
            Some("https://10.1.2.3:8081/devices?q=a")
        );
        // Odd paths fall back to the root; a bad or missing Host gives up.
        assert_eq!(
            https_location(&req("GET //evil.example HTTP/1.1", "cv")).as_deref(),
            Some("https://cv/")
        );
        assert_eq!(https_location(&req("GET / HTTP/1.1", "a b")), None);
        assert_eq!(https_location("GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn names_from_public_url() {
        assert_eq!(self_signed_names(None), ["localhost", "127.0.0.1"]);
        assert_eq!(
            self_signed_names(Some("https://cv.example.com:8443/x")),
            ["cv.example.com", "localhost", "127.0.0.1"]
        );
        assert_eq!(
            self_signed_names(Some("https://[2001:db8::1]:8443")),
            ["2001:db8::1", "localhost", "127.0.0.1"]
        );
        assert_eq!(
            self_signed_names(Some("https://localhost")),
            ["localhost", "127.0.0.1"]
        );
    }

    #[test]
    fn self_signed_is_replaced_when_names_change() {
        let dir = std::env::temp_dir().join(format!("cv-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = |n: &[&str]| {
            let (c, _) =
                ensure_self_signed(&dir, n.iter().map(|s| s.to_string()).collect()).unwrap();
            std::fs::read(c).unwrap()
        };
        let first = a(&["a.example", "localhost"]);
        assert_eq!(first, a(&["a.example", "localhost"]), "kept when unchanged");
        assert_ne!(
            first,
            a(&["b.example", "localhost"]),
            "replaced for a new host"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
