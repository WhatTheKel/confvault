//! Built-in HTTPS: post-quantum key exchange in `prefer` and `require` mode.

use axum::{Extension, Router, routing::get};
use confvault_api::tls::{self, PqMode, TlsConfig, TlsInfo};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn start(
    pq: PqMode,
) -> (
    std::net::SocketAddr,
    CertificateDer<'static>,
    tokio::sync::oneshot::Sender<()>,
) {
    let dir = std::env::temp_dir().join(format!("confvault-tls-{}-{pq:?}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (cert, key) = tls::ensure_self_signed(&dir, vec!["localhost".into()]).unwrap();
    let config = tls::server_config(&TlsConfig {
        cert: cert.clone(),
        key,
        pq,
        client_verifier: None,
    })
    .unwrap();
    let app = Router::new().route(
        "/",
        get(|Extension(t): Extension<TlsInfo>| async move {
            format!("{} {}", t.key_exchange, t.post_quantum)
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(tls::serve(app, listener, config, async move {
        let _ = stopped.await;
    }));
    (addr, CertificateDer::from_pem_file(cert).unwrap(), stop)
}

/// GET / with a client offering only `groups`; the body, or None if the
/// handshake was refused.
async fn get_with(
    addr: std::net::SocketAddr,
    ca: &CertificateDer<'static>,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> Option<String> {
    let mut provider = default_provider();
    provider.kx_groups = groups;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .ok()?;
    s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.ok()?;
    assert!(
        out.to_ascii_lowercase()
            .contains("strict-transport-security: max-age="),
        "{out}"
    );
    Some(out.rsplit("\r\n\r\n").next().unwrap().to_string())
}

#[tokio::test]
async fn prefer_mode_negotiates_ml_kem_and_still_serves_classical_clients() {
    let (addr, ca, _stop) = start(PqMode::Prefer).await;
    let pq = get_with(addr, &ca, vec![kx_group::X25519MLKEM768, kx_group::X25519]).await;
    assert_eq!(pq.as_deref(), Some("X25519MLKEM768 true"));
    let classical = get_with(addr, &ca, vec![kx_group::X25519]).await;
    assert_eq!(classical.as_deref(), Some("X25519 false"));
}

#[tokio::test]
async fn require_mode_refuses_classical_clients() {
    let (addr, ca, stop) = start(PqMode::Require).await;
    let pq = get_with(addr, &ca, vec![kx_group::X25519MLKEM768]).await;
    assert_eq!(pq.as_deref(), Some("X25519MLKEM768 true"));
    assert_eq!(
        get_with(addr, &ca, vec![kx_group::X25519, kx_group::SECP256R1]).await,
        None
    );
    // Shutdown stops accepting connections.
    stop.send(()).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(tokio::net::TcpStream::connect(addr).await.is_err());
}
