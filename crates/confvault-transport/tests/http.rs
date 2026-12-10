//! Backups through an HTTP(S) API, against an in-process server.

use confvault_core::{Credentials, Driver};
use confvault_transport::TransportError;
use confvault_transport::fetch::{Target, fetch, is_auth_failure};
use confvault_transport::http::fingerprint;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const T: Duration = Duration::from_secs(10);

/// Requests seen: request line and headers.
type Seen = Arc<Mutex<Vec<String>>>;

/// A server answering `reply(request)` with (status, body); TLS when
/// `tls`. Returns its port, the certificate (DER) and what it saw.
async fn server(tls: bool, reply: fn(&str) -> (u16, String)) -> (u16, Vec<u8>, Seen) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["device".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let der = cert.der().to_vec();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let seen = Seen::default();
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = socket.accept().await {
            let (acceptor, log) = (acceptor.clone(), log.clone());
            tokio::spawn(async move {
                if tls {
                    if let Ok(s) = acceptor.accept(s).await {
                        serve(s, reply, log).await;
                    }
                } else {
                    serve(s, reply, log).await;
                }
            });
        }
    });
    (port, der, seen)
}

async fn serve<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    mut s: S,
    reply: fn(&str) -> (u16, String),
    log: Seen,
) {
    let mut req = Vec::new();
    let mut buf = [0u8; 4096];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    }
    let head = String::from_utf8_lossy(&req).into_owned();
    log.lock().unwrap().push(head.clone());
    let (status, body) = reply(&head);
    let _ = s
        .write_all(
            format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await;
    let _ = s.shutdown().await;
}

fn creds(password: &str) -> Credentials {
    Credentials {
        username: "backup".into(),
        password: password.into(),
        enable_password: None,
    }
}

fn target(port: u16, trusted: Option<&str>) -> Target<'_> {
    Target {
        host: "127.0.0.1",
        port: Some(port),
        transport: "ssh",
        trusted_host_key: trusted,
        private_key: None,
        via: None,
    }
}

const EAPI: &str = r#"
name: eapi
comment: '! '
http:
  auth: basic
  requests:
    - method: POST
      path: /command-api
      body: {cmds: [enable, show running-config]}
      extract: /result/1/output
secrets:
  - pattern: '^(snmp-server community) \S+'
    replace: '$1 <removed>'
"#;

fn eapi(head: &str) -> (u16, String) {
    // "backup:pw" in Basic auth.
    if !head.contains("authorization: Basic YmFja3VwOnB3\r\n") {
        return (401, "no".into());
    }
    (
        200,
        r#"{"result": [{}, {"output": "hostname sw1\nsnmp-server community public ro\n"}]}"#.into(),
    )
}

#[tokio::test]
async fn https_api_with_a_pinned_certificate() {
    let d = Driver::from_yaml(EAPI, "t").unwrap();
    let (port, der, seen) = server(true, eapi).await;

    // First use: any certificate, which is returned to be pinned.
    let f = fetch(&target(port, None), &d, &creds("pw"), T, true)
        .await
        .unwrap();
    assert_eq!(
        f.snapshot,
        "hostname sw1\nsnmp-server community <removed> ro\n"
    );
    assert_eq!(f.host_key.as_deref(), Some(fingerprint(&der).as_str()));
    assert_eq!(f.transport, "https");
    let head = seen.lock().unwrap()[0].clone();
    assert!(head.starts_with("POST /command-api HTTP/1.1\r\n"), "{head}");
    assert!(
        head.contains("content-type: application/json\r\n"),
        "{head}"
    );

    // Pinned: the same certificate passes, another one is refused.
    let pin = fingerprint(&der);
    fetch(&target(port, Some(&pin)), &d, &creds("pw"), T, true)
        .await
        .unwrap();
    let e = fetch(
        &target(port, Some("tls-sha256:00")),
        &d,
        &creds("pw"),
        T,
        true,
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(
            e.downcast_ref::<TransportError>(),
            Some(TransportError::TlsCertChanged { .. })
        ),
        "{e:#}"
    );
    // An SSH host key pinned before the driver changed is not a match either.
    assert!(
        fetch(
            &target(port, Some("ssh-ed25519 AAAA")),
            &d,
            &creds("pw"),
            T,
            true
        )
        .await
        .is_err()
    );

    // 401: a refused login, so the next credential set is tried.
    let e = fetch(&target(port, None), &d, &creds("wrong"), T, true)
        .await
        .err()
        .unwrap();
    assert!(is_auth_failure(&e), "{e:#}");
}

#[tokio::test]
async fn plain_http_with_an_api_key_header() {
    let d = Driver::from_yaml(
        "name: pan\nhttp:\n  tls: false\n  auth: header\n  header: X-API-Key\n  requests:\n    - path: /api/?type=export\n",
        "t",
    )
    .unwrap();
    let (port, _, seen) = server(false, |head| {
        if head.contains("x-api-key: k3y\r\n") {
            (200, "<config/>\n".into())
        } else {
            (500, "internal error".into())
        }
    })
    .await;
    let f = fetch(&target(port, None), &d, &creds("k3y"), T, true)
        .await
        .unwrap();
    assert_eq!(
        (f.snapshot.as_str(), f.host_key, f.transport),
        ("<config/>\n", None, "http")
    );
    assert!(seen.lock().unwrap()[0].starts_with("GET /api/?type=export HTTP/1.1\r\n"));

    let e = fetch(&target(port, None), &d, &creds("other"), T, true)
        .await
        .err()
        .unwrap();
    assert_eq!(
        format!("{e:#}"),
        "GET /api/?type=export: HTTP 500 Internal Server Error: internal error"
    );
}
