//! Single sign-on against two fake OpenID Connect providers, each with its own
//! signing key (skipped without DATABASE_URL).

use axum::body::Body;
use axum::extract::{Form, State};
use axum::http::{Request, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use confvault_api::{ApiConfig, AppState, OidcConfig, bootstrap_admin, router};
use confvault_core::{Drivers, LiveDrivers};
use http_body_util::BodyExt;
use openidconnect::core::{CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey};
use openidconnect::{JsonWebKeyId, PrivateSigningKey};
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

/// A fake identity provider. `/token` answers a code with the ID token the
/// test queued for it, signed with this provider's key (or `signer`'s).
#[derive(Clone)]
struct Idp {
    issuer: String,
    key: Arc<CoreRsaPrivateSigningKey>,
    /// code -> ID token claims (the nonce is filled in from the login).
    codes: Arc<Mutex<HashMap<String, Value>>>,
}

fn rsa_key(kid: &str) -> CoreRsaPrivateSigningKey {
    let pair = rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
        .unwrap();
    let pem = rsa::RsaPrivateKey::from_pkcs8_der(&pair.serialize_der())
        .unwrap()
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .unwrap();
    CoreRsaPrivateSigningKey::from_pem(&pem, Some(JsonWebKeyId::new(kid.into()))).unwrap()
}

fn sign(key: &CoreRsaPrivateSigningKey, kid: &str, claims: &Value) -> String {
    let header = json!({"alg": "RS256", "typ": "JWT", "kid": kid});
    let msg = format!(
        "{}.{}",
        B64URL.encode(header.to_string()),
        B64URL.encode(claims.to_string())
    );
    let sig = key
        .sign(
            &CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            msg.as_bytes(),
        )
        .unwrap();
    format!("{msg}.{}", B64URL.encode(sig))
}

async fn start_idp() -> Idp {
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", socket.local_addr().unwrap());
    let idp = Idp {
        issuer: issuer.clone(),
        key: Arc::new(rsa_key("k1")),
        codes: Arc::default(),
    };
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(i): State<Idp>| async move {
                Json(json!({
                    "issuer": i.issuer,
                    "authorization_endpoint": format!("{}/authorize", i.issuer),
                    "token_endpoint": format!("{}/token", i.issuer),
                    "jwks_uri": format!("{}/jwks", i.issuer),
                    "response_types_supported": ["code"],
                    "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["RS256"],
                }))
            }),
        )
        .route(
            "/jwks",
            get(|State(i): State<Idp>| async move {
                Json(json!({"keys": [i.key.as_verification_key()]}))
            }),
        )
        .route(
            "/token",
            post(
                |State(i): State<Idp>, Form(f): Form<HashMap<String, String>>| async move {
                    let claims = i.codes.lock().unwrap().remove(&f["code"]);
                    match claims {
                        Some(c) => {
                            let signer = c["_signer"].as_str().map(|_| rsa_key("k1"));
                            let token = sign(signer.as_ref().unwrap_or(&i.key), "k1", &c);
                            Json(json!({
                                "access_token": "at",
                                "token_type": "Bearer",
                                "expires_in": 300,
                                "id_token": token,
                            }))
                            .into_response()
                        }
                        None => (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": "invalid_grant"})),
                        )
                            .into_response(),
                    }
                },
            ),
        )
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    idp
}

fn provider(id: &str, idp: &Idp, name: &str) -> OidcConfig {
    OidcConfig {
        id: id.into(),
        issuer: idp.issuer.clone(),
        client_id: format!("confvault-{id}"),
        client_secret: "client-secret".into(),
        scopes: vec!["profile".into()],
        groups_claim: "groups".into(),
        username_claim: "preferred_username".into(),
        display_name: name.into(),
    }
}

struct T {
    app: Router,
}

impl T {
    /// `(status, Location, session cookie, JSON body)`
    async fn get(
        &self,
        uri: &str,
        cookie: Option<&str>,
    ) -> (StatusCode, String, Option<String>, Value) {
        self.send("GET", uri, cookie, None).await
    }

    async fn send(
        &self,
        method: &str,
        uri: &str,
        cookie: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, String, Option<String>, Value) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            req = req
                .header(header::COOKIE, format!("confvault_session={c}"))
                .header("x-confvault-csrf", "1");
        }
        let req = match body {
            Some(b) => req
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        }
        .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let location = res
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        let cookie = res
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|v| {
                v.strip_prefix("confvault_session=")
                    .map(|r| r.split(';').next().unwrap().to_string())
            })
            .filter(|v| !v.is_empty());
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            location,
            cookie,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Sign in through `login_path` as the user `claims` describe. Returns
    /// where the browser lands and the session cookie.
    async fn sso(
        &self,
        idp: &Idp,
        login_path: &str,
        mut claims: Value,
    ) -> (String, Option<String>) {
        let (st, to_idp, _, _) = self.get(login_path, None).await;
        assert_eq!(st, StatusCode::SEE_OTHER, "{login_path}");
        assert!(
            to_idp.starts_with(&idp.issuer),
            "{to_idp} is not at {}",
            idp.issuer
        );
        let url = url::Url::parse(&to_idp).unwrap();
        let q: HashMap<_, _> = url.query_pairs().into_owned().collect();
        let now = chrono::Utc::now().timestamp();
        let c = claims.as_object_mut().unwrap();
        c.insert("iss".into(), json!(idp.issuer));
        c.insert("aud".into(), json!(q["client_id"]));
        c.insert("iat".into(), json!(now));
        c.entry("exp").or_insert(json!(now + 300));
        c.entry("nonce").or_insert(json!(q["nonce"]));
        let code = format!("code-{}", q["state"]);
        idp.codes.lock().unwrap().insert(code.clone(), claims);
        let (st, landed, cookie, _) = self
            .get(
                &format!(
                    "/api/v1/auth/oidc/callback?code={code}&state={}",
                    q["state"]
                ),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        (landed, cookie)
    }

    async fn me(&self, cookie: &str) -> Value {
        let (st, _, _, me) = self.get("/api/v1/auth/me", Some(cookie)).await;
        assert_eq!(st, StatusCode::OK);
        me["user"].clone()
    }
}

#[tokio::test]
async fn sign_in_with_several_providers() {
    // As in main: one TLS crypto provider for the process.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let Some(store) = confvault_store::testing::store().await else {
        return;
    };
    bootstrap_admin(&store, "admin", "admin-password-123")
        .await
        .unwrap();
    let (a, b) = (start_idp().await, start_idp().await);
    let cfg = ApiConfig {
        public_url: Some("https://confvault.test".into()),
        session_ttl: Duration::from_secs(3600),
        trust_proxy: false,
        oidc: vec![
            provider("default", &a, "Corp SSO"),
            provider("okta", &b, "Okta"),
        ],
        sources_dir: std::env::temp_dir(),
        tls: false,
        client_cert_verifier: None,
        git_dir: None,
    };
    let state = AppState::new(
        store.clone(),
        Arc::new(LiveDrivers::new(Drivers::builtin().unwrap())),
        cfg.clone(),
    )
    .unwrap();
    let t = T { app: router(state) };

    // The login page learns about both, first one first.
    let (_, _, _, info) = t.get("/api/v1/auth/sso", None).await;
    assert_eq!(info["enabled"], true);
    assert_eq!(info["login_url"], "/api/v1/auth/oidc/login");
    let ids: Vec<_> = info["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["id"].as_str().unwrap(), p["login_url"].as_str().unwrap()))
        .collect();
    assert_eq!(
        ids,
        [
            ("default", "/api/v1/auth/oidc/login/default"),
            ("okta", "/api/v1/auth/oidc/login/okta")
        ]
    );
    let (st, ..) = t.get("/api/v1/auth/oidc/login/nope", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // "netops" from the default provider means admin; Okta's groups only
    // count with its prefix.
    let (st, _, admin, _) = t
        .send(
            "POST",
            "/api/v1/auth/login",
            None,
            Some(json!({"username": "admin", "password": "admin-password-123"})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, ..) = t
        .send(
            "PUT",
            "/api/v1/sso/group-mappings",
            admin.as_deref(),
            Some(json!([
                {"group_name": "netops", "role": "admin"},
                {"group_name": "okta:netops", "role": "viewer"},
            ])),
        )
        .await;
    assert!(st.is_success(), "{st}");

    // Okta, with a group of the same name: viewer, not admin.
    let (landed, cookie) = t
        .sso(
            &b,
            "/api/v1/auth/oidc/login/okta?return_to=/devices",
            json!({"sub": "o-1", "preferred_username": "alice", "groups": ["netops"]}),
        )
        .await;
    assert_eq!(landed, "/devices");
    let alice = t.me(&cookie.unwrap()).await;
    assert_eq!(alice["username"], "alice");
    assert_eq!(alice["sso_roles"], json!(["viewer"]));

    // The default provider, the same name: a separate account with the
    // default provider's mapping. Plain /login uses the first provider.
    let (_, cookie) = t
        .sso(
            &a,
            "/api/v1/auth/oidc/login",
            json!({"sub": "a-1", "preferred_username": "alice", "groups": ["netops"]}),
        )
        .await;
    let other = t.me(&cookie.unwrap()).await;
    assert_eq!(other["username"], "alice@sso");
    assert_eq!(other["sso_roles"], json!(["admin"]));

    // A second Okta "alice" gets the provider's name, then a number.
    for expect in ["alice@okta", "alice@okta-2"] {
        let sub = format!("o-{expect}");
        let (_, cookie) = t
            .sso(
                &b,
                "/api/v1/auth/oidc/login/okta",
                json!({"sub": sub, "preferred_username": "alice"}),
            )
            .await;
        assert_eq!(t.me(&cookie.unwrap()).await["username"], expect);
    }

    // The same Okta user again: the same account.
    let (_, cookie) = t
        .sso(
            &b,
            "/api/v1/auth/oidc/login/okta",
            json!({"sub": "o-1", "preferred_username": "alice", "groups": []}),
        )
        .await;
    let again = t.me(&cookie.unwrap()).await;
    assert_eq!(again["id"], alice["id"]);
    assert_eq!(again["sso_roles"], json!([]));

    // A token signed with a key the provider never published is refused.
    let (landed, cookie) = t
        .sso(
            &b,
            "/api/v1/auth/oidc/login/okta",
            json!({"sub": "o-9", "preferred_username": "mallory", "_signer": "other"}),
        )
        .await;
    assert!(landed.starts_with("/login?sso_error="), "{landed}");
    assert!(cookie.is_none());

    // A wrong nonce is refused.
    let (landed, cookie) = t
        .sso(
            &b,
            "/api/v1/auth/oidc/login/okta",
            json!({"sub": "o-9", "preferred_username": "mallory", "nonce": "replayed"}),
        )
        .await;
    assert!(landed.starts_with("/login?sso_error="), "{landed}");
    assert!(cookie.is_none());

    // A login started with one provider cannot be finished with a token
    // from another: the code is exchanged at the provider it started with.
    let (_, to_idp, _, _) = t.get("/api/v1/auth/oidc/login/okta", None).await;
    let q: HashMap<_, _> = url::Url::parse(&to_idp)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    let now = chrono::Utc::now().timestamp();
    a.codes.lock().unwrap().insert(
        "swapped".into(),
        json!({"iss": a.issuer, "aud": "confvault-default", "sub": "a-9", "iat": now,
               "exp": now + 300, "nonce": q["nonce"], "preferred_username": "mallory"}),
    );
    let (st, landed, cookie, _) = t
        .get(
            &format!(
                "/api/v1/auth/oidc/callback?code=swapped&state={}",
                q["state"]
            ),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(landed.starts_with("/login?sso_error="), "{landed}");
    assert!(cookie.is_none());

    // A provider removed while a login was under way.
    let (_, to_idp, _, _) = t.get("/api/v1/auth/oidc/login/okta", None).await;
    let state_param = url::Url::parse(&to_idp)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let mut fewer = cfg;
    fewer.oidc.truncate(1);
    let t2 = T {
        app: router(
            AppState::new(
                store.clone(),
                Arc::new(LiveDrivers::new(Drivers::builtin().unwrap())),
                fewer,
            )
            .unwrap(),
        ),
    };
    let (_, landed, _, _) = t2
        .get(
            &format!("/api/v1/auth/oidc/callback?code=x&state={state_param}"),
            None,
        )
        .await;
    assert!(landed.contains("no%20longer%20configured"), "{landed}");
}

#[tokio::test]
async fn provider_ids_are_checked() {
    {
        let Some(store) = confvault_store::testing::store().await else {
            return;
        };
        let idp = Idp {
            issuer: "https://idp.example".into(),
            key: Arc::new(rsa_key("k1")),
            codes: Arc::default(),
        };
        let cfg = |oidc: Vec<OidcConfig>| ApiConfig {
            public_url: Some("https://confvault.test".into()),
            session_ttl: Duration::from_secs(3600),
            trust_proxy: false,
            oidc,
            sources_dir: std::env::temp_dir(),
            tls: false,
            client_cert_verifier: None,
            git_dir: None,
        };
        let drivers = || Arc::new(LiveDrivers::new(Drivers::builtin().unwrap()));
        let err = |oidc| {
            AppState::new(store.clone(), drivers(), cfg(oidc))
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default()
        };
        assert!(err(vec![provider("Okta", &idp, "x")]).contains("invalid"));
        assert!(
            err(vec![
                provider("okta", &idp, "x"),
                provider("okta", &idp, "y")
            ])
            .contains("configured twice")
        );
    }
}
