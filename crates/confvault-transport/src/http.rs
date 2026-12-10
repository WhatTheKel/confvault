//! Backups through a device's HTTP(S) API.
//!
//! Devices nearly always present self-signed certificates, so the
//! certificate is not checked against a CA: like an SSH host key, its
//! SHA-256 fingerprint is trusted on first use and pinned.

use crate::TransportError;
use crate::fetch::Target;
use crate::telnet::Stream;
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use bytes::Bytes;
use confvault_core::driver::{Http, HttpAuth, HttpRequest};
use confvault_core::{Credentials, Part};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::timeout;

/// Largest reply kept.
const MAX_BODY: usize = 64 << 20;

/// The pinned form of a certificate.
pub fn fingerprint(cert: &[u8]) -> String {
    let hex: String = Sha256::digest(cert)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("tls-sha256:{hex}")
}

/// Run the driver's requests; the replies, and the certificate seen.
pub async fn fetch(
    t: &Target<'_>,
    http: &Http,
    creds: &Credentials,
    io_timeout: Duration,
) -> Result<(Vec<Part>, Option<String>, Option<String>)> {
    let port = t.port.unwrap_or(if http.tls { 443 } else { 80 });
    let mut parts = Vec::new();
    let (mut cert, mut jump_host_key) = (None, None);
    for r in &http.requests {
        let stream: Box<dyn Stream> = match t.via {
            Some((pool, jump)) => {
                let o = pool.open(jump, t.host, port, io_timeout).await?;
                jump_host_key = Some(o.jump_host_key);
                Box::new(o.tunnel)
            }
            None => Box::new(
                timeout(io_timeout, tokio::net::TcpStream::connect((t.host, port)))
                    .await
                    .map_err(|_| TransportError::ConnectTimeout)??,
            ),
        };
        let stream: Box<dyn Stream> = if http.tls {
            let (s, seen) = tls(stream, t.host, t.trusted_host_key, io_timeout).await?;
            cert = Some(seen);
            Box::new(s)
        } else {
            stream
        };
        let text = timeout(io_timeout, request(stream, t.host, port, http, r, creds))
            .await
            .map_err(|_| anyhow!("{} {}: no reply within {io_timeout:?}", r.method, r.path))??;
        parts.push(Part {
            title: format!("{} {}", r.method, r.path),
            text,
        });
    }
    Ok((parts, cert, jump_host_key))
}

async fn tls(
    stream: Box<dyn Stream>,
    host: &str,
    trusted: Option<&str>,
    io_timeout: Duration,
) -> Result<(tokio_rustls::client::TlsStream<Box<dyn Stream>>, String)> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let pin = Arc::new(Pin {
        trusted: trusted.map(str::to_string),
        seen: Mutex::new(None),
        provider: provider.clone(),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(pin.clone())
        .with_no_client_auth();
    // The name only goes into SNI: the certificate is checked by its pin.
    let name = ServerName::try_from(host.to_string())
        .unwrap_or_else(|_| ServerName::try_from("device").expect("valid name"));
    let res = timeout(
        io_timeout,
        tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, stream),
    )
    .await
    .map_err(|_| anyhow!("TLS handshake timed out"))?;
    let seen = pin.seen.lock().unwrap().clone();
    match (res, seen, trusted) {
        (Ok(s), Some(seen), _) => Ok((s, seen)),
        (Err(_), Some(got), Some(expected)) if got != expected => {
            Err(TransportError::TlsCertChanged {
                expected: expected.into(),
                got,
            }
            .into())
        }
        (Err(e), _, _) => Err(anyhow!("TLS handshake failed: {e}")),
        (Ok(_), None, _) => bail!("TLS handshake without a certificate"),
    }
}

/// Accepts exactly the pinned certificate, or any on first use; the
/// handshake signatures are still verified.
#[derive(Debug)]
struct Pin {
    trusted: Option<String>,
    seen: Mutex<Option<String>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = fingerprint(end_entity);
        *self.seen.lock().unwrap() = Some(fp.clone());
        match &self.trusted {
            Some(t) if *t != fp => Err(rustls::Error::General("certificate changed".into())),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn request(
    stream: Box<dyn Stream>,
    host: &str,
    port: u16,
    http: &Http,
    r: &HttpRequest,
    creds: &Credentials,
) -> Result<String> {
    let what = format!("{} {}", r.method, r.path);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .with_context(|| what.clone())?;
    tokio::spawn(conn);
    let default_port = if http.tls { 443 } else { 80 };
    let authority = match (host.contains(':'), port == default_port) {
        (true, true) => format!("[{host}]"),
        (true, false) => format!("[{host}]:{port}"),
        (false, true) => host.to_string(),
        (false, false) => format!("{host}:{port}"),
    };
    let mut req = hyper::Request::builder()
        .method(r.method.as_str())
        .uri(r.path.as_str())
        .header(hyper::header::HOST, authority)
        .header(hyper::header::USER_AGENT, "confvault")
        .header(hyper::header::ACCEPT, "*/*");
    req = match &http.auth {
        HttpAuth::Basic => {
            let b = base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", creds.username, creds.password));
            req.header(hyper::header::AUTHORIZATION, format!("Basic {b}"))
        }
        HttpAuth::Bearer => req.header(
            hyper::header::AUTHORIZATION,
            format!("Bearer {}", creds.password),
        ),
        HttpAuth::Header(name) => req.header(name.as_str(), creds.password.as_str()),
    };
    if r.body.is_some() {
        req = req.header(hyper::header::CONTENT_TYPE, "application/json");
    }
    let body = Full::new(Bytes::from(r.body.clone().unwrap_or_default()));
    let res = sender
        .send_request(req.body(body)?)
        .await
        .with_context(|| what.clone())?;
    let status = res.status();
    let location = res
        .headers()
        .get(hyper::header::LOCATION)
        .and_then(|l| l.to_str().ok())
        .map(str::to_string);
    let bytes = Limited::new(res.into_body(), MAX_BODY)
        .collect()
        .await
        .map_err(|e| anyhow!("{what}: reading the reply: {e}"))?
        .to_bytes();
    if status == hyper::StatusCode::UNAUTHORIZED || status == hyper::StatusCode::FORBIDDEN {
        return Err(TransportError::AuthRejected(creds.username.clone()).into());
    }
    if !status.is_success() {
        let mut msg = format!("{what}: HTTP {status}");
        if let Some(l) = location {
            msg.push_str(&format!(", redirected to {l}"));
        }
        let snippet: String = String::from_utf8_lossy(&bytes).chars().take(200).collect();
        if !snippet.trim().is_empty() {
            msg.push_str(&format!(": {}", snippet.trim()));
        }
        bail!(msg);
    }
    let text =
        String::from_utf8(bytes.to_vec()).map_err(|_| anyhow!("{what}: the reply is not text"))?;
    match r.extract.as_deref().filter(|p| !p.is_empty()) {
        None => Ok(text),
        Some(pointer) => {
            let v: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| anyhow!("{what}: the reply is not JSON ({e})"))?;
            match v.pointer(pointer) {
                Some(serde_json::Value::String(s)) => Ok(s.clone()),
                Some(v) => Ok(serde_json::to_string_pretty(v)?),
                None => bail!("{what}: the reply has nothing at {pointer}"),
            }
        }
    }
}
