//! Client certificates over built-in HTTPS: API keys bound to a certificate,
//! optional and required modes (skipped without DATABASE_URL).

use confvault_api::tls::{self, PqMode, TlsConfig};
use confvault_api::{ApiConfig, AppState, bootstrap_admin, router};
use confvault_core::{Drivers, LiveDrivers};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair,
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const ADMIN_PW: &str = "admin-password-123";

fn ca(name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.distinguished_name.push(DnType::CommonName, name);
    CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap()
}

/// A client certificate signed by `ca`: (certificate PEM, cert + key PEM).
fn client(ca: &CertifiedIssuer<'static, KeyPair>, name: &str) -> (String, String) {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, name);
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let key = KeyPair::generate().unwrap();
    let cert = p.signed_by(&key, ca).unwrap().pem();
    let identity = format!("{cert}{}", key.serialize_pem());
    (cert, identity)
}

struct Server {
    addr: SocketAddr,
    server_cert: String,
    _stop: tokio::sync::oneshot::Sender<()>,
}

async fn start(store: &confvault_store::Store, ca_file: &Path, required: bool) -> Server {
    let dir =
        std::env::temp_dir().join(format!("confvault-mtls-{}-{required}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (cert, key) = tls::ensure_self_signed(&dir, vec!["localhost".into()]).unwrap();
    let verifier = tls::client_verifier(ca_file, required).unwrap();
    let config = tls::server_config(&TlsConfig {
        cert: cert.clone(),
        key,
        pq: PqMode::Prefer,
        client_verifier: Some(verifier.clone()),
    })
    .unwrap();
    let state = AppState::new(
        store.clone(),
        Arc::new(LiveDrivers::new(Drivers::builtin().unwrap())),
        ApiConfig {
            public_url: None,
            session_ttl: Duration::from_secs(3600),
            trust_proxy: false,
            oidc: vec![],
            sources_dir: std::env::temp_dir(),
            tls: true,
            client_cert_verifier: Some(verifier),
            git_dir: None,
        },
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(tls::serve(router(state), listener, config, async move {
        let _ = stopped.await;
    }));
    Server {
        addr,
        server_cert: std::fs::read_to_string(cert).unwrap(),
        _stop: stop,
    }
}

impl Server {
    fn client(&self, identity: Option<&str>) -> reqwest::Client {
        let mut b = reqwest::Client::builder()
            .use_rustls_tls()
            .add_root_certificate(
                reqwest::Certificate::from_pem(self.server_cert.as_bytes()).unwrap(),
            )
            .resolve("localhost", self.addr);
        if let Some(id) = identity {
            b = b.identity(reqwest::Identity::from_pem(id.as_bytes()).unwrap());
        }
        b.build().unwrap()
    }

    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}/api/v1{path}", self.addr.port())
    }

    /// `(status, body)`, or `None` when the connection was refused.
    async fn get(
        &self,
        identity: Option<&str>,
        path: &str,
        key: Option<&str>,
    ) -> Option<(StatusCode, Value)> {
        let mut req = self.client(identity).get(self.url(path));
        if let Some(k) = key {
            req = req.bearer_auth(k);
        }
        let res = req.send().await.ok()?;
        let status = res.status();
        Some((status, res.json().await.unwrap_or(Value::Null)))
    }
}

#[tokio::test]
async fn api_keys_bound_to_client_certificates() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let Some(store) = confvault_store::testing::store().await else {
        return;
    };
    bootstrap_admin(&store, "admin", ADMIN_PW).await.unwrap();

    let ours = ca("Confvault clients");
    let stranger = ca("Somebody else");
    let ca_file =
        std::env::temp_dir().join(format!("confvault-mtls-ca-{}.pem", std::process::id()));
    std::fs::write(&ca_file, ours.pem()).unwrap();
    let (cert_a, id_a) = client(&ours, "netbox-sync");
    let (_, id_b) = client(&ours, "other-script");
    let (cert_x, id_x) = client(&stranger, "intruder");

    let srv = start(&store, &ca_file, false).await;

    // Optional mode: browsers and scripts without a certificate still work.
    let (st, conn) = srv.get(None, "/connection", None).await.unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(conn["client_certificates"], true);
    assert_eq!(conn["client_cert_sha256"], Value::Null);
    let (_, conn) = srv.get(Some(&id_a), "/connection", None).await.unwrap();
    let fp_a = conn["client_cert_sha256"].as_str().unwrap().to_string();
    assert_eq!(fp_a.len(), 64);

    // A certificate from another CA is refused during the handshake.
    assert!(srv.get(Some(&id_x), "/connection", None).await.is_none());

    // Sign in (no certificate) and create keys.
    let http = srv.client(None);
    let res = http
        .post(srv.url("/auth/login"))
        .json(&json!({"username": "admin", "password": ADMIN_PW}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let cookie = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .find_map(|v| {
            v.to_str()
                .ok()?
                .strip_prefix("confvault_session=")
                .map(|r| r.split(';').next().unwrap().to_string())
        })
        .unwrap();
    let create = |body: Value| {
        http.post(srv.url("/api-keys"))
            .header("cookie", format!("confvault_session={cookie}"))
            .header("x-confvault-csrf", "1")
            .json(&body)
            .send()
    };
    let res = create(json!({"name": "intruder", "client_certificate": cert_x}))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let msg = res.json::<Value>().await.unwrap()["error"].to_string();
    assert!(msg.contains("would not be accepted"), "{msg}");
    let res = create(json!({"name": "garbage", "client_certificate": "hello"}))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = create(json!({"name": "netbox-sync", "client_certificate": cert_a}))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let bound = res.json::<Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let res = create(json!({"name": "plain"})).await.unwrap();
    let plain = res.json::<Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    // The bound key: only with its own certificate.
    let (st, body) = srv.get(None, "/auth/me", Some(&bound)).await.unwrap();
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(
        body["error"].to_string().contains("client certificate"),
        "{body}"
    );
    let (st, _) = srv
        .get(Some(&id_b), "/auth/me", Some(&bound))
        .await
        .unwrap();
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, me) = srv
        .get(Some(&id_a), "/auth/me", Some(&bound))
        .await
        .unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["user"]["username"], "admin");
    // A certificate alone is not a login.
    let (st, _) = srv.get(Some(&id_a), "/auth/me", None).await.unwrap();
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // An unbound key works with or without a certificate.
    for id in [None, Some(id_a.as_str())] {
        let (st, _) = srv.get(id, "/auth/me", Some(&plain)).await.unwrap();
        assert_eq!(st, StatusCode::OK);
    }

    // The key list shows what a key is bound to.
    let keys: Value = http
        .get(srv.url("/api-keys"))
        .header("cookie", format!("confvault_session={cookie}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let k = keys
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["name"] == "netbox-sync")
        .unwrap();
    assert_eq!(k["client_cert_sha256"], fp_a.as_str());
    assert_eq!(k["client_cert_subject"], "CN=netbox-sync");
    assert!(k["client_cert_not_after"].is_string());

    // Required mode: no certificate, no connection.
    let strict = start(&store, &ca_file, true).await;
    assert!(strict.get(None, "/connection", None).await.is_none());
    let (st, _) = strict
        .get(Some(&id_a), "/auth/me", Some(&bound))
        .await
        .unwrap();
    assert_eq!(st, StatusCode::OK);
    let _ = std::fs::remove_file(ca_file);
}
