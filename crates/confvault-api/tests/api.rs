//! End-to-end API tests against a real PostgreSQL (skipped without DATABASE_URL).

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use confvault_api::{ApiConfig, AppState, bootstrap_admin, router};
use confvault_core::{Drivers, LiveDrivers};
use confvault_store::{NewDevice, Store};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

const ADMIN_PW: &str = "admin-password-123";

struct T {
    app: Router,
    store: Store,
}

#[derive(Clone, Copy)]
enum Auth<'a> {
    None,
    Cookie(&'a str),
    /// Cookie without the CSRF header.
    CookieNoCsrf(&'a str),
    Key(&'a str),
}

impl T {
    async fn new() -> Option<T> {
        let store = confvault_store::testing::store().await?;
        bootstrap_admin(&store, "admin", ADMIN_PW).await.unwrap();
        let cfg = ApiConfig {
            public_url: None,
            session_ttl: Duration::from_secs(3600),
            trust_proxy: false,
            oidc: vec![],
            sources_dir: std::env::temp_dir(),
            tls: false,
            client_cert_verifier: None,
            git_dir: None,
        };
        let state = AppState::new(
            store.clone(),
            Arc::new(LiveDrivers::new(Drivers::builtin().unwrap())),
            cfg,
        )
        .unwrap();
        Some(T {
            app: router(state),
            store,
        })
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        auth: Auth<'_>,
        body: Option<Value>,
    ) -> (StatusCode, Value, Option<String>) {
        let mut req = Request::builder()
            .method(method)
            .uri(format!("/api/v1{uri}"));
        match auth {
            Auth::None => {}
            Auth::Cookie(c) => {
                req = req
                    .header(header::COOKIE, format!("confvault_session={c}"))
                    .header("x-confvault-csrf", "1")
            }
            Auth::CookieNoCsrf(c) => {
                req = req.header(header::COOKIE, format!("confvault_session={c}"))
            }
            Auth::Key(k) => req = req.header(header::AUTHORIZATION, format!("Bearer {k}")),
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
        let json = serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into()));
        (status, json, cookie)
    }

    async fn login(&self, user: &str, pw: &str) -> String {
        let (st, body, cookie) = self
            .call(
                "POST",
                "/auth/login",
                Auth::None,
                Some(json!({"username": user, "password": pw})),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        cookie.expect("session cookie")
    }

    async fn device(&self, hostname: &str, group: &str) {
        self.store
            .upsert_device(&NewDevice {
                hostname: hostname.into(),
                host: "192.0.2.1".into(),
                port: None,
                transport: "ssh".into(),
                driver: "cisco_ios".into(),
                device_group: group.into(),
                credential: None,
                source: "local".into(),
            })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn login_session_csrf_and_me() {
    let Some(t) = T::new().await else { return };
    let (st, _, _) = t.call("GET", "/devices", Auth::None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, _) = t
        .call(
            "POST",
            "/auth/login",
            Auth::None,
            Some(json!({"username": "admin", "password": "nope"})),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = t
        .call(
            "POST",
            "/auth/login",
            Auth::None,
            Some(json!({"username": "ghost", "password": "nope"})),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "unknown users look the same as bad passwords"
    );

    let c = t.login("admin", ADMIN_PW).await;
    let (st, me, _) = t.call("GET", "/auth/me", Auth::Cookie(&c), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["user"]["username"], "admin");
    assert!(
        me["rights"]["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("users:manage"))
    );
    assert_eq!(
        me["rights"]["groups"]["devices:read"],
        Value::Null,
        "admin: all groups"
    );

    // State-changing request with a cookie but no CSRF header is refused.
    let (st, _, _) = t
        .call(
            "POST",
            "/roles",
            Auth::CookieNoCsrf(&c),
            Some(json!({"name": "x", "permissions": []})),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = t.call("POST", "/auth/logout", Auth::Cookie(&c), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = t.call("GET", "/auth/me", Auth::Cookie(&c), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "session ended");

    let (_, audit, _) = t
        .call(
            "GET",
            "/audit?action=auth.login",
            Auth::Cookie(&t.login("admin", ADMIN_PW).await),
            None,
        )
        .await;
    let entries = audit.as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e["success"] == false && e["target"] == "ghost")
    );
    assert!(
        entries
            .iter()
            .any(|e| e["success"] == true && e["target"] == "admin")
    );
}

#[tokio::test]
async fn custom_role_limited_to_a_device_group() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    t.device("core-1", "core").await;
    t.device("br-1", "branch").await;
    t.device("br-2", "branch").await;

    let (st, role, _) = t
        .call("POST", "/roles", Auth::Cookie(&admin), Some(json!({
            "name": "branch-ops", "description": "Branch operators",
            "permissions": ["devices:read", "devices:backup", "configs:read"], "device_groups": ["branch"]})))
        .await;
    assert_eq!(st, StatusCode::CREATED, "{role}");
    let (st, _, _) = t
        .call(
            "POST",
            "/roles",
            Auth::Cookie(&admin),
            Some(json!({"name": "bad", "permissions": ["root"]})),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, u, _) = t
        .call(
            "POST",
            "/users",
            Auth::Cookie(&admin),
            Some(
                json!({"username": "bob", "password": "bob-password-123", "roles": ["branch-ops"]}),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{u}");

    let bob = t.login("bob", "bob-password-123").await;
    let (_, page, _) = t.call("GET", "/devices", Auth::Cookie(&bob), None).await;
    assert_eq!(page["total"], 2, "bob sees only branch devices: {page}");
    let (st, _, _) = t
        .call("GET", "/devices/core-1", Auth::Cookie(&bob), None)
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "other groups are invisible");
    let (st, _, _) = t
        .call("POST", "/devices/br-1/backup", Auth::Cookie(&bob), None)
        .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let (st, _, _) = t
        .call("POST", "/devices/core-1/backup", Auth::Cookie(&bob), None)
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = t
        .call("DELETE", "/devices/br-1", Auth::Cookie(&bob), None)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "no devices:write");
    let (st, _, _) = t.call("GET", "/users", Auth::Cookie(&bob), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Built-in roles are read-only.
    let (_, roles, _) = t.call("GET", "/roles", Auth::Cookie(&admin), None).await;
    let admin_role = roles
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "admin")
        .unwrap()["id"]
        .clone();
    let (st, _, _) = t
        .call(
            "PUT",
            &format!("/roles/{admin_role}"),
            Auth::Cookie(&admin),
            Some(json!({"name": "admin", "permissions": []})),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
}

#[tokio::test]
async fn api_keys_are_narrowed_shown_once_and_revocable() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    t.device("sw1", "default").await;

    let (st, key, _) = t
        .call(
            "POST",
            "/api-keys",
            Auth::Cookie(&admin),
            Some(json!({"name": "ci", "permissions": ["devices:read"], "expires_in_days": 30})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{key}");
    let token = key["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("cvk_"));

    let (st, page, _) = t.call("GET", "/devices", Auth::Key(&token), None).await;
    assert_eq!((st, page["total"].clone()), (StatusCode::OK, json!(1)));
    let (st, _, _) = t
        .call("POST", "/devices/sw1/backup", Auth::Key(&token), None)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "key lacks devices:backup");
    let (st, _, _) = t
        .call("POST", "/devices/sw1/backup", Auth::Key(&token), None)
        .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "no CSRF needed for keys, still forbidden"
    );
    let (st, _, _) = t
        .call(
            "POST",
            "/api-keys",
            Auth::Key(&token),
            Some(json!({"name": "x"})),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "keys cannot mint keys");

    let (_, keys, _) = t.call("GET", "/api-keys", Auth::Cookie(&admin), None).await;
    let listed = &keys.as_array().unwrap()[0];
    assert!(listed.get("token").is_none(), "token never listed");
    assert!(token.starts_with(listed["prefix"].as_str().unwrap()));

    let (st, _, _) = t
        .call(
            "DELETE",
            &format!("/api-keys/{}", key["id"]),
            Auth::Cookie(&admin),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = t.call("GET", "/devices", Auth::Key(&token), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "revoked");

    // A user without a permission cannot put it in a key.
    t.call(
        "POST",
        "/users",
        Auth::Cookie(&admin),
        Some(json!({"username": "v", "password": "viewer-password-1", "roles": ["viewer"]})),
    )
    .await;
    let v = t.login("v", "viewer-password-1").await;
    let (st, _, _) = t
        .call(
            "POST",
            "/api-keys",
            Auth::Cookie(&v),
            Some(json!({"name": "x", "permissions": ["users:manage"]})),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn last_admin_is_protected_and_disabling_ends_sessions() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    let admin_id = t.store.user_id_by_name("admin").await.unwrap();
    let (st, _, _) = t
        .call(
            "PATCH",
            &format!("/users/{admin_id}"),
            Auth::Cookie(&admin),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _, _) = t
        .call(
            "PATCH",
            &format!("/users/{admin_id}"),
            Auth::Cookie(&admin),
            Some(json!({"roles": ["viewer"]})),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    let (_, u, _) = t
        .call(
            "POST",
            "/users",
            Auth::Cookie(&admin),
            Some(json!({"username": "ops", "password": "ops-password-123", "roles": ["operator"]})),
        )
        .await;
    let ops = t.login("ops", "ops-password-123").await;
    let (st, _, _) = t
        .call(
            "PATCH",
            &format!("/users/{}", u["id"]),
            Auth::Cookie(&admin),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = t.call("GET", "/auth/me", Auth::Cookie(&ops), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "disabled user is signed out");
    let (st, _, _) = t
        .call(
            "POST",
            "/auth/login",
            Auth::None,
            Some(json!({"username": "ops", "password": "ops-password-123"})),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn custom_admin_role_cannot_lock_everyone_out() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    let (_, role, _) = t
        .call(
            "POST",
            "/roles",
            Auth::Cookie(&admin),
            Some(json!({"name": "superops", "permissions": ["users:manage", "devices:read"]})),
        )
        .await;
    let (_, u, _) = t
        .call(
            "POST",
            "/users",
            Auth::Cookie(&admin),
            Some(
                json!({"username": "carol", "password": "carol-password-1", "roles": ["superops"]}),
            ),
        )
        .await;
    // Remove the built-in admin's rights: carol (custom role) is now the only admin.
    let carol = t.login("carol", "carol-password-1").await;
    let admin_id = t.store.user_id_by_name("admin").await.unwrap();
    let (st, _, _) = t
        .call(
            "PATCH",
            &format!("/users/{admin_id}"),
            Auth::Cookie(&carol),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = t
        .call(
            "DELETE",
            &format!("/roles/{}", role["id"]),
            Auth::Cookie(&carol),
            None,
        )
        .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "deleting the last admin role is refused"
    );
    let (st, _, _) = t
        .call(
            "PUT",
            &format!("/roles/{}", role["id"]),
            Auth::Cookie(&carol),
            Some(json!({"name": "superops", "permissions": ["devices:read"]})),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "dropping users:manage from it is refused"
    );
    let _ = u;
}

#[tokio::test]
async fn login_is_throttled_after_repeated_failures() {
    let Some(t) = T::new().await else { return };
    let login = |ip: &'static str, user: &'static str, pw: &'static str| {
        let app = t.app.clone();
        async move {
            let addr: std::net::SocketAddr = format!("{ip}:40000").parse().unwrap();
            let req = Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .extension(axum::extract::ConnectInfo(addr))
                .body(Body::from(
                    json!({"username": user, "password": pw}).to_string(),
                ))
                .unwrap();
            app.oneshot(req).await.unwrap().status()
        }
    };
    for _ in 0..10 {
        assert_eq!(
            login("192.0.2.1", "admin", "wrong").await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        login("192.0.2.1", "admin", ADMIN_PW).await,
        StatusCode::TOO_MANY_REQUESTS,
        "even the right password waits out the lockout"
    );
    // Someone guessing from elsewhere does not lock the user out.
    assert_eq!(login("192.0.2.2", "admin", ADMIN_PW).await, StatusCode::OK);

    // Failures recorded directly: many names from one address...
    let fail = |user: String, ip: &'static str| {
        let store = t.store.clone();
        async move {
            store
                .audit(&confvault_store::AuditEntry {
                    actor: user.clone(),
                    actor_type: "anonymous",
                    action: "auth.login".into(),
                    target: Some(user),
                    success: false,
                    ip: Some(ip.into()),
                    ..Default::default()
                })
                .await
                .unwrap();
        }
    };
    for n in 0..50 {
        fail(format!("user{n}"), "192.0.2.3").await;
    }
    assert_eq!(
        login("192.0.2.3", "admin", ADMIN_PW).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(login("192.0.2.4", "admin", ADMIN_PW).await, StatusCode::OK);
    // ...and one name from many addresses.
    const IPS: [&str; 10] = [
        "198.51.100.1",
        "198.51.100.2",
        "198.51.100.3",
        "198.51.100.4",
        "198.51.100.5",
        "198.51.100.6",
        "198.51.100.7",
        "198.51.100.8",
        "198.51.100.9",
        "198.51.100.10",
    ];
    for ip in IPS {
        for _ in 0..9 {
            fail("admin".into(), ip).await;
        }
    }
    assert_eq!(
        login("192.0.2.5", "admin", ADMIN_PW).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn devices_crud_import_versions_and_diff() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    let (st, d, _) = t
        .call("POST", "/devices", Auth::Cookie(&admin), Some(json!({"hostname": "sw1", "host": "10.0.0.1", "driver": "cisco_ios", "group": "lab"})))
        .await;
    assert_eq!(st, StatusCode::CREATED, "{d}");
    let (st, _, _) = t
        .call(
            "POST",
            "/devices",
            Auth::Cookie(&admin),
            Some(json!({"hostname": "sw1", "host": "x", "driver": "cisco_ios"})),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _, _) = t
        .call(
            "POST",
            "/devices",
            Auth::Cookie(&admin),
            Some(json!({"hostname": "sw2", "host": "x", "driver": "nope"})),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let csv =
        "hostname,host,driver,group\nr1,10.0.1.1,juniper_junos,core\nr2,10.0.1.2,arista_eos,core\n";
    let req = Request::post("/api/v1/devices/import")
        .header(header::COOKIE, format!("confvault_session={admin}"))
        .header("x-confvault-csrf", "1")
        .header(header::CONTENT_TYPE, "text/csv")
        .body(Body::from(csv))
        .unwrap();
    let res = t.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, page, _) = t
        .call("GET", "/devices?group=core", Auth::Cookie(&admin), None)
        .await;
    assert_eq!(page["total"], 2);

    // Two backups recorded by a worker, then read back through the API.
    t.store
        .upsert_credential("default", "u", "p", None)
        .await
        .ok();
    let job = t
        .store
        .claim_due("w", 10, Duration::from_secs(60))
        .await
        .unwrap()
        .into_iter()
        .find(|j| j.device.hostname == "sw1")
        .unwrap();
    let now = chrono::Utc::now();
    t.store
        .finish_success(
            job.device.id,
            "w",
            "hostname sw1\nvlan 10\n",
            None,
            Duration::ZERO,
            now,
            None,
        )
        .await
        .unwrap();
    t.store.trigger("sw1").await.unwrap();
    let job = t
        .store
        .claim_due("w", 10, Duration::from_secs(60))
        .await
        .unwrap()
        .into_iter()
        .find(|j| j.device.hostname == "sw1")
        .unwrap();
    t.store
        .finish_success(
            job.device.id,
            "w",
            "hostname sw1\nvlan 20\n",
            None,
            Duration::ZERO,
            now,
            None,
        )
        .await
        .unwrap();

    let (_, versions, _) = t
        .call("GET", "/devices/sw1/versions", Auth::Cookie(&admin), None)
        .await;
    assert_eq!(versions.as_array().unwrap().len(), 2);
    let (_, latest, _) = t
        .call(
            "GET",
            "/devices/sw1/versions/latest",
            Auth::Cookie(&admin),
            None,
        )
        .await;
    assert_eq!(latest["content"], "hostname sw1\nvlan 20\n");
    let (_, diff, _) = t
        .call("GET", "/devices/sw1/diff", Auth::Cookie(&admin), None)
        .await;
    assert!(
        diff["unified"]
            .as_str()
            .unwrap()
            .contains("-vlan 10\n+vlan 20\n"),
        "{diff}"
    );

    let (st, _, _) = t
        .call("DELETE", "/devices/sw1", Auth::Cookie(&admin), None)
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, audit, _) = t
        .call("GET", "/audit?action=device.", Auth::Cookie(&admin), None)
        .await;
    let actions: Vec<_> = audit
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(actions, ["device.delete", "device.import", "device.create"]);
}

#[tokio::test]
async fn openapi_document_lists_endpoints() {
    let Some(t) = T::new().await else { return };
    let (st, doc, _) = t.call("GET", "/openapi.json", Auth::None, None).await;
    assert_eq!(st, StatusCode::OK);
    let paths = doc["paths"].as_object().unwrap();
    for p in [
        "/auth/login",
        "/devices",
        "/devices/{hostname}/diff",
        "/roles",
        "/api-keys",
        "/audit",
        "/sso/group-mappings",
    ] {
        assert!(paths.contains_key(p), "missing {p}");
    }
    assert!(doc["components"]["securitySchemes"]["api_key"].is_object());
}

#[tokio::test]
async fn inventory_source_lifecycle() {
    use hmac::{Hmac, KeyInit, Mac};
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    let file = format!("cv-api-src-{}.csv", std::process::id());
    let path = std::env::temp_dir().join(&file);
    std::fs::write(&path, "hostname,host,platform,group\nnb-sw1,10.0.0.1,ios,dc1\nnb-sw2,10.0.0.2,junos,dc1\nnb-fw1,10.0.0.3,acme_os,dc1\n").unwrap();

    // Validation: unknown setting, path escape.
    let (st, body, _) = t
        .call(
            "POST",
            "/sources",
            Auth::Cookie(&admin),
            Some(json!({"name": "s1", "kind": "csv", "config": {"path": "../x"}})),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    let (st, src, _) = t
        .call(
            "POST",
            "/sources",
            Auth::Cookie(&admin),
            Some(json!({
                "name": "s1", "kind": "csv", "config": {"path": file}, "webhook_secret": "hook-key"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{src}");
    assert_eq!(
        (
            src["has_webhook_secret"].as_bool(),
            src.get("webhook_secret")
        ),
        (Some(true), None)
    );
    let id = src["id"].as_i64().unwrap();

    // Preview: nothing written.
    let (st, rep, _) = t
        .call(
            "POST",
            &format!("/sources/{id}/preview"),
            Auth::Cookie(&admin),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{rep}");
    assert_eq!(
        (
            rep["added"].as_u64(),
            rep["skipped"].as_u64(),
            rep["dry_run"].as_bool()
        ),
        (Some(2), Some(1), Some(true))
    );
    assert!(t.store.device("nb-sw1").await.is_err());

    // A real sync (what the worker does), then the devices are read-only.
    let source = t.store.source(id).await.unwrap();
    let ctx = confvault_inventory::Context {
        drivers: Arc::new(LiveDrivers::new(Drivers::builtin().unwrap())),
        sources_dir: std::env::temp_dir(),
    };
    let (devs, rep) = confvault_inventory::fetch(&ctx, &source, None)
        .await
        .unwrap();
    t.store
        .apply_source_devices(&source, &devs, false, rep)
        .await
        .unwrap();
    let (st, d, _) = t
        .call("GET", "/devices/nb-sw1", Auth::Cookie(&admin), None)
        .await;
    assert_eq!((st, d["source"].as_str()), (StatusCode::OK, Some("csv:s1")));
    let (st, _, _) = t
        .call(
            "PUT",
            "/devices/nb-sw1",
            Auth::Cookie(&admin),
            Some(json!({"host": "10.9.9.9", "driver": "cisco_ios", "group": "dc1"})),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "synced fields are read-only");
    let (st, d, _) = t
        .call("PUT", "/devices/nb-sw1", Auth::Cookie(&admin), Some(json!({"host": "10.0.0.1", "driver": "cisco_ios", "group": "dc1", "enabled": false})))
        .await;
    assert_eq!(
        (st, d["enabled"].as_bool()),
        (StatusCode::OK, Some(false)),
        "{d}"
    );
    let (st, _, _) = t
        .call("DELETE", "/devices/nb-sw1", Auth::Cookie(&admin), None)
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _, _) = t
        .call(
            "POST",
            "/devices",
            Auth::Cookie(&admin),
            Some(json!({"hostname": "nb-sw2", "host": "1.1.1.1", "driver": "cisco_ios"})),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "create cannot take over a synced name"
    );

    // Webhook: bad signature rejected, good one schedules a sync.
    let hook = |sig: String| {
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/sources/{id}/webhook"))
            .header("x-hook-signature", sig)
            .body(Body::from(r#"{"event":"updated"}"#))
            .unwrap();
        t.app.clone().oneshot(req)
    };
    assert_eq!(
        hook("00".repeat(64)).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let mut mac = Hmac::<sha2::Sha512>::new_from_slice(b"hook-key").unwrap();
    mac.update(br#"{"event":"updated"}"#);
    let sig: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    sqlx::query("UPDATE inventory_sources SET next_sync_at = now() + interval '1 hour'")
        .execute(t.store.pool())
        .await
        .unwrap();
    assert_eq!(hook(sig).await.unwrap().status(), StatusCode::ACCEPTED);
    let next = t.store.source(id).await.unwrap().next_sync_at;
    assert!(
        next < chrono::Utc::now() + chrono::Duration::seconds(15),
        "webhook pulled the sync forward"
    );

    // Viewers can't see sources; deleting keeps the devices as local ones.
    let (_, _, _) = t
        .call(
            "POST",
            "/users",
            Auth::Cookie(&admin),
            Some(json!({"username": "vic", "password": "viewer-password-1", "roles": ["viewer"]})),
        )
        .await;
    let vic = t.login("vic", "viewer-password-1").await;
    assert_eq!(
        t.call("GET", "/sources", Auth::Cookie(&vic), None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        t.call(
            "DELETE",
            &format!("/sources/{id}"),
            Auth::Cookie(&admin),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (st, _, _) = t
        .call("DELETE", "/devices/nb-sw1", Auth::Cookie(&admin), None)
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "now a local device");
    std::fs::remove_file(path).ok();
}

#[tokio::test]
async fn drivers_customize_revert_create_and_test() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    let a = Auth::Cookie(&admin);

    let (st, list, _) = t.call("GET", "/drivers", a, None).await;
    assert_eq!(st, StatusCode::OK);
    let ios = list
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "cisco_ios")
        .unwrap();
    assert_eq!(
        (ios["origin"].as_str(), ios["overrides"].as_str()),
        (Some("builtin"), None)
    );
    let (_, orig, _) = t.call("GET", "/drivers/cisco_ios", a, None).await;
    let orig_yaml = orig["yaml"].as_str().unwrap().to_string();
    assert!(orig_yaml.contains("name: cisco_ios"));

    // Validation is reported, not saved.
    let (st, v, _) = t
        .call(
            "POST",
            "/drivers/validate",
            a,
            Some(json!({"yaml": "name: x\nprompt: '('\ncommands: [a]"})),
        )
        .await;
    assert_eq!(
        (st, v["ok"].as_bool()),
        (StatusCode::OK, Some(false)),
        "{v}"
    );
    assert!(v["error"].as_str().unwrap().contains("prompt"), "{v}");

    // Name in YAML must match the path.
    let (st, _, _) = t
        .call("PUT", "/drivers/other", a, Some(json!({"yaml": orig_yaml})))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Customize a built-in, then revert it.
    let custom = orig_yaml.replace("show running-config", "show startup-config");
    let (st, d, _) = t
        .call(
            "PUT",
            "/drivers/cisco_ios",
            a,
            Some(json!({"yaml": custom})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{d}");
    assert_eq!(
        (d["origin"].as_str(), d["overrides"].as_str()),
        (Some("database"), Some("builtin"))
    );
    assert_eq!(d["original_yaml"].as_str(), Some(orig_yaml.as_str()));
    assert_eq!(d["updated_by"].as_str(), Some("admin"));
    let (st, _, _) = t.call("DELETE", "/drivers/cisco_ios", a, None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, d, _) = t.call("GET", "/drivers/cisco_ios", a, None).await;
    assert_eq!(d["origin"].as_str(), Some("builtin"));
    // Built-ins themselves cannot be deleted.
    let (st, _, _) = t.call("DELETE", "/drivers/cisco_ios", a, None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // A new driver can be used by devices, and is then protected from deletion.
    let new = "name: acme_os\nprompt: '^\\S+[>#]\\s*$'\ncommands: [show config]\n";
    let (st, d, _) = t
        .call("PUT", "/drivers/acme_os", a, Some(json!({"yaml": new})))
        .await;
    assert_eq!(st, StatusCode::OK, "{d}");
    let (st, dev, _) = t
        .call(
            "POST",
            "/devices",
            a,
            Some(json!({"hostname": "acme1", "host": "127.0.0.1", "port": 1, "transport": "telnet", "driver": "acme_os"})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{dev}");
    let (st, body, _) = t.call("DELETE", "/drivers/acme_os", a, None).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");

    // Testing needs credentials, then reports the connection failure.
    let (st, body, _) = t
        .call(
            "POST",
            "/drivers/test",
            a,
            Some(json!({"yaml": new, "hostname": "acme1"})),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    t.store
        .upsert_credential("default", "u", "p", None)
        .await
        .unwrap();
    let (st, r, _) = t
        .call(
            "POST",
            "/drivers/test",
            a,
            Some(json!({"yaml": new, "hostname": "acme1"})),
        )
        .await;
    assert_eq!(
        (st, r["ok"].as_bool()),
        (StatusCode::OK, Some(false)),
        "{r}"
    );
    assert!(r["error"].as_str().unwrap().contains("refused"), "{r}");

    // Operators may read drivers but not change them.
    let (st, _, _) = t
        .call(
            "POST",
            "/users",
            a,
            Some(json!({"username": "op", "password": "operator-pw-123", "roles": ["operator"]})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let op = t.login("op", "operator-pw-123").await;
    let (st, _, _) = t
        .call("GET", "/drivers/acme_os", Auth::Cookie(&op), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = t
        .call(
            "PUT",
            "/drivers/acme_os",
            Auth::Cookie(&op),
            Some(json!({"yaml": new})),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (_, audit, _) = t.call("GET", "/audit?action=driver.save", a, None).await;
    assert_eq!(audit.as_array().map(|e| e.len()), Some(2), "{audit}");
}

#[tokio::test]
async fn retention_policy_preview_run_and_diff_gaps() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    let a = Auth::Cookie(&admin);

    // Three versions of one device, then retention keeps only the newest
    // two; diffs then compare with the oldest version that is left.
    t.store
        .upsert_credential("default", "admin", "pw", None)
        .await
        .unwrap();
    t.device("r1", "default").await;
    for text in ["a\n", "a\nb\n", "a\nb\nc\n"] {
        let job = t
            .store
            .claim_due("w", 1, std::time::Duration::from_secs(60))
            .await
            .unwrap()
            .pop()
            .unwrap();
        t.store
            .finish_success(
                job.device.id,
                "w",
                text,
                None,
                std::time::Duration::ZERO,
                chrono::Utc::now() - chrono::Duration::seconds(1),
                None,
            )
            .await
            .unwrap();
    }

    let (st, r, _) = t.call("GET", "/settings/retention", a, None).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["policy"]["max_versions"], Value::Null);
    assert_eq!(r["last_run"], Value::Null);

    let (st, _, _) = t
        .call(
            "PUT",
            "/settings/retention",
            a,
            Some(json!({"max_versions": 0})),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = t
        .call("PUT", "/settings/retention", a, Some(json!({"keep": 1})))
        .await;
    assert!(st.is_client_error(), "unknown fields are refused");

    let policy = json!({"max_versions": 2});
    let (st, p, _) = t
        .call(
            "POST",
            "/settings/retention/preview",
            a,
            Some(policy.clone()),
        )
        .await;
    assert_eq!(
        (st, p["versions"].as_i64()),
        (StatusCode::OK, Some(1)),
        "{p}"
    );
    let (st, r, _) = t.call("PUT", "/settings/retention", a, Some(policy)).await;
    assert_eq!(
        (st, r["policy"]["max_versions"].as_i64()),
        (StatusCode::OK, Some(2))
    );

    // Viewers may read the policy but not change it or prune.
    let (st, _, _) = t
        .call(
            "POST",
            "/users",
            a,
            Some(json!({"username": "rv", "password": "viewer-password-1", "roles": ["viewer"]})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let v = t.login("rv", "viewer-password-1").await;
    let (st, _, _) = t
        .call("GET", "/settings/retention", Auth::Cookie(&v), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = t
        .call("POST", "/settings/retention/run", Auth::Cookie(&v), None)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, run, _) = t.call("POST", "/settings/retention/run", a, None).await;
    assert_eq!(st, StatusCode::OK, "{run}");
    assert_eq!(
        (run["versions"].as_i64(), run["blobs"].as_i64()),
        (Some(1), Some(1))
    );
    let (_, r, _) = t.call("GET", "/settings/retention", a, None).await;
    assert_eq!(r["last_run"]["versions"].as_i64(), Some(1));

    let (st, d, _) = t.call("GET", "/devices/r1/diff", a, None).await;
    assert_eq!(st, StatusCode::OK, "{d}");
    assert_eq!((d["from"].as_i64(), d["to"].as_i64()), (Some(2), Some(3)));
    let (st, _, _) = t.call("GET", "/devices/r1/diff?to=2", a, None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "version 1 is gone");

    let (_, log, _) = t.call("GET", "/audit", a, None).await;
    let actions: Vec<&str> = log
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    assert!(
        actions.contains(&"settings.retention") && actions.contains(&"settings.prune"),
        "{actions:?}"
    );
}

#[tokio::test]
async fn group_concurrency_limits() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    let a = Auth::Cookie(&admin);
    t.device("g1", "branch").await;
    t.device("g2", "branch").await;
    t.device("c1", "core").await;

    let (st, _, _) = t
        .call(
            "PUT",
            "/groups/branch",
            a,
            Some(json!({"max_concurrent": 0})),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, g, _) = t
        .call(
            "PUT",
            "/groups/branch",
            a,
            Some(json!({"max_concurrent": 1})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{g}");
    assert_eq!(
        (g["devices"].as_i64(), g["max_concurrent"].as_i64()),
        (Some(2), Some(1))
    );
    // A limit can be set before the group has devices.
    let (st, g, _) = t
        .call(
            "PUT",
            "/groups/new-site",
            a,
            Some(json!({"max_concurrent": 5})),
        )
        .await;
    assert_eq!((st, g["devices"].as_i64()), (StatusCode::OK, Some(0)));

    let (_, list, _) = t.call("GET", "/groups", a, None).await;
    let names: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|g| g["name"].as_str())
        .collect();
    assert_eq!(names, ["branch", "core", "new-site"]);

    // Viewers see groups but cannot change limits.
    let (st, _, _) = t
        .call(
            "POST",
            "/users",
            a,
            Some(json!({"username": "gv", "password": "viewer-password-1", "roles": ["viewer"]})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let v = t.login("gv", "viewer-password-1").await;
    let (st, _, _) = t.call("GET", "/groups", Auth::Cookie(&v), None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = t
        .call(
            "PUT",
            "/groups/core",
            Auth::Cookie(&v),
            Some(json!({"max_concurrent": 1})),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, g, _) = t
        .call(
            "PUT",
            "/groups/new-site",
            a,
            Some(json!({"max_concurrent": null})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(g["max_concurrent"], Value::Null);
    let (_, list, _) = t.call("GET", "/groups", a, None).await;
    assert_eq!(
        list.as_array().unwrap().len(),
        2,
        "an unused group without a limit disappears"
    );

    let (_, log, _) = t.call("GET", "/audit", a, None).await;
    assert!(
        log.as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "group.limit")
    );
}

#[tokio::test]
async fn secrets_setting_warnings_and_history_clean_up() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    let a = Auth::Cookie(&admin);
    t.store
        .upsert_credential("default", "admin", "pw", None)
        .await
        .unwrap();
    t.device("r1", "default").await;
    // A version saved before the rules hid this password, with a warning.
    let job = t
        .store
        .claim_due("w", 1, std::time::Duration::from_secs(60))
        .await
        .unwrap()
        .pop()
        .unwrap();
    let warn = [confvault_store::SecretWarning {
        line: 2,
        kind: "Cisco type 7 password".into(),
    }];
    t.store
        .finish_success(
            job.device.id,
            "w",
            "hostname r1\nip ftp password 7 0822455D0A16\n",
            None,
            std::time::Duration::ZERO,
            chrono::Utc::now() + chrono::Duration::hours(1),
            Some(&warn),
        )
        .await
        .unwrap();

    let (st, r, _) = t.call("GET", "/settings/secrets", a, None).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["policy"]["mask"], true, "hidden by default");
    assert_eq!(r["devices_with_warnings"], 1);
    let (_, d, _) = t.call("GET", "/devices/r1", a, None).await;
    assert_eq!(d["secret_warnings"][0]["line"], 2, "{d}");
    let (_, page, _) = t.call("GET", "/devices?status=secrets", a, None).await;
    assert_eq!(page["total"], 1, "{page}");

    // Dry run counts, a real run rewrites the stored text.
    let (st, r, _) = t
        .call("POST", "/settings/secrets/scrub?dry_run=true", a, None)
        .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["versions_changed"], 1, "{r}");
    let (st, _, _) = t.call("POST", "/settings/secrets/scrub", a, None).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let mut done = Value::Null;
    // Up to 30 s: other tests running at the same time slow it down.
    for _ in 0..300 {
        let (_, r, _) = t.call("GET", "/settings/secrets", a, None).await;
        if r["last_scrub"]["running"] == false {
            done = r["last_scrub"].clone();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(done["versions_changed"], 1, "{done}");
    let (_, v, _) = t.call("GET", "/devices/r1/versions/1", a, None).await;
    let text = v.to_string();
    assert!(text.contains("ip ftp password 7 <removed>"), "{text}");
    assert!(!text.contains("0822455D0A16"), "{text}");

    // Turning hiding off needs settings:write, is audited, clears warnings
    // and refuses a clean-up.
    let (st, _, _) = t
        .call("PUT", "/settings/secrets", a, Some(json!({"mask": false})))
        .await;
    assert_eq!(st, StatusCode::OK);
    let (_, r, _) = t.call("GET", "/settings/secrets", a, None).await;
    assert_eq!(
        (
            r["policy"]["mask"].clone(),
            r["devices_with_warnings"].clone()
        ),
        (json!(false), json!(0))
    );
    let (st, _, _) = t.call("POST", "/settings/secrets/scrub", a, None).await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (_, log, _) = t
        .call("GET", "/audit?action=settings.secrets", a, None)
        .await;
    assert!(log.to_string().contains("settings.secrets"), "{log}");

    t.call(
        "POST",
        "/users",
        a,
        Some(json!({"username": "olly", "password": "olly-password-123", "roles": ["operator"]})),
    )
    .await;
    let olly = t.login("olly", "olly-password-123").await;
    let (st, _, _) = t
        .call(
            "PUT",
            "/settings/secrets",
            Auth::Cookie(&olly),
            Some(json!({"mask": true})),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn prometheus_metrics() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    t.device("sw1", "default").await;
    t.device("sw2", "default").await;
    t.device("fw1", "dc \"east\"").await;

    let scrape = |auth: Option<String>| {
        let app = t.app.clone();
        async move {
            let mut req = Request::builder().uri("/metrics");
            if let Some(k) = auth {
                req = req.header(header::AUTHORIZATION, format!("Bearer {k}"));
            }
            let res = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
            let st = res.status();
            let ctype = res
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_string());
            let body = res.into_body().collect().await.unwrap().to_bytes();
            (st, ctype, String::from_utf8(body.to_vec()).unwrap())
        }
    };
    let key = |perms: Value| {
        let (t, admin) = (&t, admin.clone());
        async move {
            let (st, k, _) = t
                .call(
                    "POST",
                    "/api-keys",
                    Auth::Cookie(&admin),
                    Some(json!({"name": "prom", "permissions": perms})),
                )
                .await;
            assert_eq!(st, StatusCode::CREATED, "{k}");
            k["token"].as_str().unwrap().to_string()
        }
    };

    assert_eq!(scrape(None).await.0, StatusCode::UNAUTHORIZED);
    let reader = key(json!(["devices:read"])).await;
    assert_eq!(scrape(Some(reader)).await.0, StatusCode::FORBIDDEN);

    let (st, ctype, body) = scrape(Some(key(json!(["metrics:read"])).await)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(ctype.unwrap().starts_with("text/plain; version=0.0.4"));
    for line in [
        "# TYPE confvault_devices gauge",
        r#"confvault_devices{group="default",status="never"} 2"#,
        r#"confvault_devices{group="default",status="ok"} 0"#,
        r#"confvault_devices{group="dc \"east\"",status="never"} 1"#,
        r#"confvault_backups_due{group="default"} 2"#,
        r#"confvault_backups_running{group="default"} 0"#,
        r#"confvault_config_changes_last_hour{group="default"} 0"#,
    ] {
        assert!(
            body.lines().any(|l| l == line),
            "missing {line:?} in\n{body}"
        );
    }
    assert!(body.contains(r#"confvault_oldest_backup_age_seconds{group="default"} "#));
    assert!(!body.contains("sw1"), "no per-device labels");
}

#[tokio::test]
async fn jump_hosts_keys_and_claims() {
    let Some(t) = T::new().await else { return };
    let c = t.login("admin", ADMIN_PW).await;
    let call = |m: &'static str, u: String, b: Option<Value>| {
        let (t, c) = (&t, c.clone());
        async move {
            let (st, v, _) = t.call(m, &u, Auth::Cookie(&c), b).await;
            (st, v)
        }
    };

    // A credential set with only a key: the public half is shown.
    let key = confvault_transport::ssh::generate_ed25519("cv").unwrap();
    let (st, v) = call(
        "PUT",
        "/credentials/jumpkey".into(),
        Some(json!({"username": "jump", "private_key": key.0})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{v}");
    let (_, list) = call("GET", "/credentials".into(), None).await;
    let set = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "jumpkey")
        .unwrap();
    assert_eq!(set["public_key"], json!(key.1));
    let (st, _) = call(
        "PUT",
        "/credentials/bad".into(),
        Some(json!({"username": "x", "private_key": "not a key"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(
        "PUT",
        "/credentials/nothing".into(),
        Some(json!({"username": "x"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "a password or key is required");
    t.store
        .upsert_credential("default", "dev", "devpw", None)
        .await
        .unwrap();

    // Jump hosts.
    let (st, _) = call(
        "PUT",
        "/jump-hosts/bastion".into(),
        Some(json!({"host": "10.0.0.1", "credential": "missing"})),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, j) = call(
        "PUT",
        "/jump-hosts/bastion".into(),
        Some(json!({"host": "10.0.0.1", "port": 2222, "credential": "jumpkey"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{j}");
    assert_eq!(
        (j["port"].clone(), j["host_key"].clone()),
        (json!(2222), Value::Null)
    );
    call(
        "PUT",
        "/jump-hosts/site-b".into(),
        Some(json!({"host": "10.0.0.2", "credential": "jumpkey"})),
    )
    .await;

    // Group default, device override, CSV.
    t.device("r1", "branch").await;
    t.device("r2", "branch").await;
    t.device("r3", "core").await;
    let (st, g) = call(
        "PUT",
        "/groups/branch".into(),
        Some(json!({"jump_host": "bastion"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{g}");
    assert_eq!(
        (g["jump_host"].clone(), g["max_concurrent"].clone()),
        (json!("bastion"), Value::Null)
    );
    let (_, g) = call(
        "PUT",
        "/groups/branch".into(),
        Some(json!({"max_concurrent": 5})),
    )
    .await;
    assert_eq!(
        (g["jump_host"].clone(), g["max_concurrent"].clone()),
        (json!("bastion"), json!(5)),
        "fields left out are kept"
    );
    let (st, d) = call(
        "PUT",
        "/devices/r2".into(),
        Some(json!({"host": "192.0.2.1", "driver": "cisco_ios", "group": "branch", "jump_host": "site-b"})),
    )
    .await;
    assert_eq!(
        (st, d["jump_host"].clone()),
        (StatusCode::OK, json!("site-b"))
    );
    let (st, _) = call(
        "PUT",
        "/devices/r3".into(),
        Some(json!({"host": "192.0.2.1", "driver": "cisco_ios", "group": "core", "jump_host": "nope"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let import = |csv: &'static str| {
        let (app, c) = (t.app.clone(), c.clone());
        async move {
            let req = Request::post("/api/v1/devices/import")
                .header(header::COOKIE, format!("confvault_session={c}"))
                .header("x-confvault-csrf", "1")
                .header(header::CONTENT_TYPE, "text/csv")
                .body(Body::from(csv))
                .unwrap();
            app.oneshot(req).await.unwrap().status()
        }
    };
    assert_eq!(
        import("hostname,host,driver,group,jump_host\nr4,10.0.1.4,cisco_ios,core,ghost\n").await,
        StatusCode::BAD_REQUEST
    );
    assert!(t.store.device("r4").await.is_err(), "nothing saved");
    assert_eq!(
        import("hostname,host,driver,group,jump_host\nr4,10.0.1.4,cisco_ios,core,site-b\n").await,
        StatusCode::OK
    );
    assert_eq!(
        t.store.device("r4").await.unwrap().jump_host.as_deref(),
        Some("site-b")
    );

    // Claims carry the effective jump host and its decrypted login.
    let jobs = t
        .store
        .claim_due("w", 10, Duration::from_secs(60))
        .await
        .unwrap();
    let jump_of = |h: &str| {
        jobs.iter()
            .find(|j| j.device.hostname == h)
            .unwrap()
            .jump
            .as_ref()
            .map(|j| {
                (
                    j.name.clone(),
                    j.username.clone(),
                    j.private_key.is_some(),
                    j.port,
                )
            })
    };
    assert_eq!(
        jump_of("r1"),
        Some(("bastion".into(), "jump".into(), true, Some(2222))),
        "the group's"
    );
    assert_eq!(
        jump_of("r2"),
        Some(("site-b".into(), "jump".into(), true, None)),
        "its own"
    );
    assert_eq!(jump_of("r3"), None);
    assert_eq!(
        jump_of("r4"),
        Some(("site-b".into(), "jump".into(), true, None)),
        "from CSV"
    );
    assert_eq!(
        jobs.iter()
            .find(|j| j.device.hostname == "r1")
            .unwrap()
            .logins[0]
            .password,
        "devpw"
    );

    // Pinning, and forgetting the key when the address changes.
    let id = jobs
        .iter()
        .find(|j| j.device.hostname == "r1")
        .unwrap()
        .jump
        .as_ref()
        .unwrap()
        .id;
    t.store
        .pin_jump_host_key(id, "ssh-ed25519 AAAA first")
        .await
        .unwrap();
    t.store
        .pin_jump_host_key(id, "ssh-ed25519 AAAA second")
        .await
        .unwrap();
    let (_, list) = call("GET", "/jump-hosts".into(), None).await;
    let b = &list.as_array().unwrap()[0];
    assert_eq!(
        b["host_key"], "ssh-ed25519 AAAA first",
        "first key stays pinned"
    );
    assert_eq!(
        (b["devices"].clone(), b["groups"].clone()),
        (json!(0), json!(["branch"]))
    );
    call(
        "PUT",
        "/jump-hosts/bastion".into(),
        Some(json!({"host": "10.0.0.1", "port": 2222, "credential": "jumpkey"})),
    )
    .await;
    assert_eq!(
        t.store
            .jump_host("bastion")
            .await
            .unwrap()
            .host_key
            .as_deref(),
        Some("ssh-ed25519 AAAA first")
    );
    call(
        "PUT",
        "/jump-hosts/bastion".into(),
        Some(json!({"host": "10.0.0.9", "port": 2222, "credential": "jumpkey"})),
    )
    .await;
    assert_eq!(
        t.store.jump_host("bastion").await.unwrap().host_key,
        None,
        "new address"
    );

    // In use: neither the jump host nor its credential set can go.
    let (st, v) = call("DELETE", "/jump-hosts/bastion".into(), None).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    let (st, _) = call("DELETE", "/credentials/jumpkey".into(), None).await;
    assert_eq!(st, StatusCode::CONFLICT);
    // Clearing the group's jump host and limit removes the group row.
    call(
        "PUT",
        "/groups/branch".into(),
        Some(json!({"jump_host": null, "max_concurrent": null})),
    )
    .await;
    let (_, g) = call("GET", "/groups".into(), None).await;
    let branch = g
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "branch")
        .unwrap();
    assert_eq!(
        (branch["jump_host"].clone(), branch["updated_at"].clone()),
        (Value::Null, Value::Null)
    );
    let (st, _) = call("DELETE", "/jump-hosts/bastion".into(), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, audit) = call("GET", "/audit?action=jump_host.delete".into(), None).await;
    assert_eq!(audit.as_array().unwrap().len(), 1, "{audit}");
}

#[tokio::test]
async fn search_inside_configs() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    t.store
        .upsert_credential("default", "u", "p", None)
        .await
        .unwrap();
    let save = |host: &'static str, text: &'static str| {
        let store = t.store.clone();
        async move {
            store.trigger(host).await.unwrap();
            let job = store
                .claim_due("w", 10, Duration::from_secs(60))
                .await
                .unwrap()
                .into_iter()
                .find(|j| j.device.hostname == host)
                .unwrap();
            store
                .finish_success(
                    job.device.id,
                    "w",
                    text,
                    None,
                    Duration::ZERO,
                    chrono::Utc::now() + chrono::Duration::hours(1),
                    None,
                )
                .await
                .unwrap();
        }
    };
    t.device("br-1", "branch").await;
    save(
        "br-1",
        "hostname br-1\nntp server 10.1.1.1\ninterface Vlan100\n",
    )
    .await;
    t.device("br-2", "branch").await;
    save(
        "br-2",
        "hostname br-2\nNTP SERVER 10.1.1.1 prefer\nbanner \0weird\n",
    )
    .await;
    t.device("core-1", "core").await;
    save(
        "core-1",
        "hostname core-1\nntp server 10.9.9.9\ninterface Vlan200\n",
    )
    .await;

    let search = |who: String, q: &str| {
        let t = &t;
        let uri = format!("/search?{q}");
        async move {
            let (st, v, _) = t.call("GET", &uri, Auth::Cookie(&who), None).await;
            (st, v)
        }
    };
    let hosts = |v: &Value| -> Vec<String> {
        v["devices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["hostname"].as_str().unwrap().to_string())
            .collect()
    };

    let (st, v) = search(admin.clone(), "q=ntp%20server%2010.1.1.1").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(hosts(&v), ["br-1", "br-2"], "case ignored, by hostname");
    let line = &v["devices"][1]["lines"][0];
    assert_eq!(line["line"], 2);
    assert_eq!(
        line["segments"],
        json!([{"text": "NTP SERVER 10.1.1.1", "hit": true}, {"text": " prefer", "hit": false}])
    );
    assert_eq!(v["more"], false);

    let (_, v) = search(admin.clone(), r"q=%5Einterface%20vlan%5Cd%2B&regex=true").await;
    assert_eq!(hosts(&v), ["br-1", "core-1"], "^ anchors to each line");
    let (st, v) = search(
        admin.clone(),
        r"q=(%3Fi)%5Einterface%20vlan%5Cd%2B&regex=true",
    )
    .await;
    assert_eq!(
        (st, hosts(&v)),
        (StatusCode::OK, vec!["br-1".to_string(), "core-1".into()]),
        "a leading (?i) is fine"
    );
    let (_, v) = search(admin.clone(), "q=weird").await;
    assert_eq!(
        hosts(&v),
        ["br-2"],
        "NUL bytes do not break saving or search"
    );
    let (_, v) = search(admin.clone(), "q=hostname&limit=2").await;
    assert_eq!((hosts(&v).len(), v["more"].clone()), (2, json!(true)));
    let (_, v) = search(admin.clone(), "q=hostname&group=core").await;
    assert_eq!(hosts(&v), ["core-1"]);
    let (_, v) = search(admin.clone(), "q=50%25_x").await;
    assert_eq!(hosts(&v).len(), 0, "LIKE wildcards are literal");

    for bad in [
        "q=nt",
        "q=(unclosed&regex=true",
        "q=(%3FP%3Cname%3Entp)&regex=true",
    ] {
        let (st, v) = search(admin.clone(), bad).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }

    // Group-limited role: only its groups are searched.
    let (st, _, _) = t
        .call("POST", "/roles", Auth::Cookie(&admin), Some(json!({
            "name": "branch-cfg", "permissions": ["devices:read", "configs:read"], "device_groups": ["branch"]})))
        .await;
    assert_eq!(st, StatusCode::CREATED);
    t.call(
        "POST",
        "/users",
        Auth::Cookie(&admin),
        Some(json!({"username": "eve", "password": "eve-password-123", "roles": ["branch-cfg"]})),
    )
    .await;
    let eve = t.login("eve", "eve-password-123").await;
    let (_, v) = search(eve.clone(), "q=ntp%20server").await;
    assert_eq!(hosts(&v), ["br-1", "br-2"]);
    let (_, v) = search(eve, "q=hostname&group=core").await;
    assert_eq!(hosts(&v).len(), 0);

    // A new version replaces the searched text.
    save("core-1", "hostname core-1\nntp server 10.1.1.1\n").await;
    let (_, v) = search(admin.clone(), "q=10.9.9.9").await;
    assert_eq!(hosts(&v).len(), 0);
    let (_, v) = search(admin.clone(), "q=ntp%20server%2010.1.1.1").await;
    assert_eq!(hosts(&v), ["br-1", "br-2", "core-1"]);
    assert_eq!(v["devices"][2]["seq"], 2);

    // History from before search existed is filled in by the sync.
    sqlx::query("DELETE FROM config_search")
        .execute(t.store.pool())
        .await
        .unwrap();
    assert_eq!(hosts(&search(admin.clone(), "q=hostname").await.1).len(), 0);
    assert_eq!(t.store.sync_search_all().await.unwrap(), Some(3));
    assert_eq!(
        t.store.sync_search_all().await.unwrap(),
        Some(0),
        "nothing left to do"
    );
    let (_, v) = search(admin.clone(), "q=ntp%20server%2010.1.1.1").await;
    assert_eq!(hosts(&v), ["br-1", "br-2", "core-1"]);

    // The history clean-up removes a secret from search at once, not at
    // the next background sync.
    save(
        "br-1",
        "hostname br-1\nsnmp-server community S3cretCommunity RO\n",
    )
    .await;
    assert_eq!(
        hosts(&search(admin.clone(), "q=S3cretCommunity").await.1),
        ["br-1"]
    );
    let report = t
        .store
        .scrub_history(false, &|_, text| {
            text.replace("S3cretCommunity", "<removed>")
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.versions_changed, 1);
    assert_eq!(
        hosts(&search(admin.clone(), "q=S3cretCommunity").await.1).len(),
        0
    );
    assert_eq!(
        hosts(&search(admin.clone(), "q=community%20%3Cremoved%3E").await.1),
        ["br-1"]
    );
}

#[tokio::test]
async fn credential_fallbacks() {
    let Some(t) = T::new().await else { return };
    let c = t.login("admin", ADMIN_PW).await;
    let call = |m: &'static str, u: &str, b: Option<Value>| {
        let (t, c, u) = (&t, c.clone(), u.to_string());
        async move {
            let (st, v, _) = t.call(m, &u, Auth::Cookie(&c), b).await;
            (st, v)
        }
    };
    let set = |name: &'static str, fallback: Option<&'static str>| {
        call(
            "PUT",
            Box::leak(format!("/credentials/{name}").into_boxed_str()),
            Some(json!({"username": format!("u-{name}"), "password": "pw", "fallback": fallback})),
        )
    };
    for n in ["d", "c", "b", "a"] {
        assert_eq!(set(n, None).await.0, StatusCode::NO_CONTENT);
    }
    assert_eq!(set("a", Some("b")).await.0, StatusCode::NO_CONTENT);
    assert_eq!(set("b", Some("c")).await.0, StatusCode::NO_CONTENT);
    assert_eq!(set("c", Some("d")).await.0, StatusCode::NO_CONTENT);

    // Loops, itself and unknown sets are refused, and change nothing.
    let (st, v) = call(
        "PUT",
        "/credentials/d",
        Some(json!({"username": "changed", "password": "pw", "fallback": "a"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("leads back"), "{v}");
    assert_eq!(set("a", Some("a")).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(set("a", Some("zzz")).await.0, StatusCode::BAD_REQUEST);
    let (_, list) = call("GET", "/credentials", None).await;
    let get = |n: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == n)
            .unwrap()
            .clone()
    };
    assert_eq!(
        (get("d")["username"].clone(), get("d")["fallback"].clone()),
        (json!("u-d"), Value::Null)
    );
    assert_eq!(get("a")["fallback"], json!("b"));

    // a -> b -> c, capped at 3 sets per backup.
    t.store
        .upsert_device(&NewDevice {
            hostname: "r1".into(),
            host: "192.0.2.1".into(),
            port: None,
            transport: "ssh_telnet".into(),
            driver: "cisco_ios".into(),
            device_group: "default".into(),
            credential: Some("a".into()),
            source: "local".into(),
        })
        .await
        .unwrap();
    let names = |j: &confvault_store::Job| {
        j.logins
            .iter()
            .map(|l| l.credential.clone())
            .collect::<Vec<_>>()
    };
    let jobs = t
        .store
        .claim_due("w", 10, Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(names(&jobs[0]), ["a", "b", "c"]);
    assert_eq!(jobs[0].logins[1].username, "u-b");

    // What worked last time goes first, the rest keep their order.
    let c_id = jobs[0].logins[2].credential_id;
    t.store
        .record_device_login(jobs[0].device.id, c_id, "telnet")
        .await
        .unwrap();
    let job = t.store.device_with_credentials("r1").await.unwrap();
    assert_eq!(names(&job), ["c", "a", "b"]);
    let (_, d) = call("GET", "/devices/r1", None).await;
    assert_eq!(
        (d["last_credential"].clone(), d["last_transport"].clone()),
        (json!("c"), json!("telnet"))
    );

    // Deleting a set cuts the chain there.
    assert_eq!(
        call("DELETE", "/credentials/b", None).await.0,
        StatusCode::NO_CONTENT
    );
    let job = t.store.device_with_credentials("r1").await.unwrap();
    assert_eq!(names(&job), ["a"]);
}

#[tokio::test]
async fn import_history_from_git() {
    let Some(t) = T::new().await else { return };
    let repo = std::env::temp_dir().join(format!("cv-import-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&repo);
    std::fs::create_dir_all(repo.join("branch")).unwrap();
    let git = |args: &[&str], date: &str| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.net",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_AUTHOR_DATE", date)
            .env("GIT_COMMITTER_DATE", date)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let write = |p: &str, text: &str| std::fs::write(repo.join(p), text).unwrap();
    git(&["init", "-q", "-b", "main"], "2020-01-01T00:00:00Z");
    write(
        "branch/r1",
        "hostname r1\nsnmp-server community S3cretComm RO\n",
    );
    write("core1.example.net", "hostname core1\n");
    write("unknown-sw", "x\n");
    write(".gitignore", "*.tmp\n");
    git(&["add", "-A"], "2020-01-01T00:00:00Z");
    git(&["commit", "-qm", "one"], "2020-01-01T00:00:00Z");
    write(
        "branch/r1",
        "hostname r1\nsnmp-server community S3cretComm RO\nntp server 10.0.0.1\n",
    );
    write("r3.cfg", "hostname r3\n");
    git(&["add", "-A"], "2020-02-01T00:00:00Z");
    git(&["commit", "-qm", "two"], "2020-02-01T00:00:00Z");
    // Only trailing spaces: the same once cleaned up.
    write(
        "branch/r1",
        "hostname r1   \nsnmp-server community S3cretComm RO\nntp server 10.0.0.1\n",
    );
    std::fs::remove_file(repo.join("core1.example.net")).unwrap();
    git(&["add", "-A"], "2020-03-01T00:00:00Z");
    git(&["commit", "-qm", "three"], "2020-03-01T00:00:00Z");

    t.store
        .upsert_credential("default", "u", "p", None)
        .await
        .unwrap();
    for h in ["r1", "core1.example.net", "r3"] {
        t.device(h, "default").await;
    }
    // r3 was already backed up: it keeps its own history.
    t.store.trigger("r3").await.unwrap();
    let job = t
        .store
        .claim_due("w", 10, Duration::from_secs(60))
        .await
        .unwrap();
    for j in &job {
        if j.device.hostname == "r3" {
            t.store
                .finish_success(
                    j.device.id,
                    "w",
                    "hostname r3 now\n",
                    None,
                    Duration::ZERO,
                    chrono::Utc::now(),
                    None,
                )
                .await
                .unwrap();
        } else {
            t.store
                .finish_failure(j.device.id, "w", "x", Duration::ZERO, chrono::Utc::now())
                .await
                .unwrap();
        }
    }

    assert_eq!(
        t.store.versions("r3").await.unwrap().len(),
        1,
        "claimed: {:?}",
        job.iter()
            .map(|j| j.device.hostname.clone())
            .collect::<Vec<_>>()
    );
    let drivers = Drivers::builtin().unwrap();
    let dry = confvault_api::import_git::import(&t.store, &drivers, &repo, None, true)
        .await
        .unwrap();
    assert_eq!(dry.commits, 3);
    assert!(
        t.store.versions("r1").await.unwrap().is_empty(),
        "a dry run stores nothing"
    );

    // An export run in progress: the import waits for it.
    let lock = t.store.try_lock_git_export().await.unwrap().unwrap();
    let (store, dir) = (t.store.clone(), repo.clone());
    let running = tokio::spawn(async move {
        let drivers = Drivers::builtin().unwrap();
        confvault_api::import_git::import(&store, &drivers, &dir, Some("main"), false).await
    });
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        t.store.versions("r1").await.unwrap().is_empty(),
        "waits for the export"
    );
    drop(lock);
    let r = running.await.unwrap().unwrap();
    assert_eq!(
        r.imported.into_iter().collect::<Vec<_>>(),
        [("core1.example.net".to_string(), 1), ("r1".to_string(), 2)]
    );
    assert_eq!(r.has_history, ["r3"]);
    assert_eq!(
        (r.unmatched, r.unmatched_count),
        (vec!["unknown-sw".to_string()], 1)
    );

    let v = t.store.versions("r1").await.unwrap();
    assert_eq!(
        v.iter()
            .map(|v| (
                v.seq,
                v.created_at.to_rfc3339(),
                v.lines_added,
                v.lines_removed
            ))
            .collect::<Vec<_>>(),
        [
            (2, "2020-02-01T00:00:00+00:00".to_string(), 1, 0),
            (1, "2020-01-01T00:00:00+00:00".to_string(), 2, 0),
        ]
    );
    let (_, text) = t.store.version_content("r1", Some(1)).await.unwrap();
    assert!(!text.contains("S3cretComm"), "secrets are hidden: {text}");
    assert_eq!(t.store.versions("r3").await.unwrap().len(), 1);

    // Search has the newest imported version; a later backup continues.
    let page = t
        .store
        .search_configs(&confvault_store::SearchQuery {
            text: "ntp server 10.0.0.1".into(),
            regex: false,
            allowed_groups: None,
            group: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert_eq!(
        page.devices
            .iter()
            .map(|h| h.hostname.as_str())
            .collect::<Vec<_>>(),
        ["r1"]
    );
    t.store.trigger("r1").await.unwrap();
    let jobs = t
        .store
        .claim_due("w", 10, Duration::from_secs(60))
        .await
        .unwrap();
    let j = jobs.iter().find(|j| j.device.hostname == "r1").unwrap();
    t.store
        .finish_success(
            j.device.id,
            "w",
            "hostname r1\n",
            None,
            Duration::ZERO,
            chrono::Utc::now(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(t.store.versions("r1").await.unwrap()[0].seq, 3);

    // Running it again changes nothing.
    let again = confvault_api::import_git::import(&t.store, &drivers, &repo, None, false)
        .await
        .unwrap();
    assert!(again.imported.is_empty() && again.has_history.len() == 3);
    let _ = std::fs::remove_dir_all(&repo);
}

#[tokio::test]
async fn syslog_triggers_backups() {
    let Some(t) = T::new().await else { return };
    let c = t.login("admin", ADMIN_PW).await;
    let (st, v, _) = t
        .call("GET", "/settings/syslog", Auth::Cookie(&c), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["delay_secs"], 30);
    let (st, _, _) = t
        .call(
            "PUT",
            "/settings/syslog",
            Auth::Cookie(&c),
            Some(json!({"patterns": ["("]})),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, v, _) = t
        .call(
            "PUT",
            "/settings/syslog",
            Auth::Cookie(&c),
            Some(json!({"patterns": ["CHANGED"], "delay_secs": 10, "min_gap_secs": 600})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let triggers = t.store.syslog_triggers().await.unwrap();
    assert_eq!(triggers.patterns, ["CHANGED"]);

    t.store
        .upsert_credential("default", "u", "p", None)
        .await
        .unwrap();
    for (h, addr) in [
        ("r1", "192.0.2.1"),
        ("r2.example.net", "r2.example.net"),
        ("r3", "192.0.2.3"),
    ] {
        t.store
            .upsert_device(&NewDevice {
                hostname: h.into(),
                host: addr.into(),
                port: None,
                transport: "ssh".into(),
                driver: "cisco_ios".into(),
                device_group: "default".into(),
                credential: None,
                source: "local".into(),
            })
            .await
            .unwrap();
    }
    // Not due for an hour.
    for j in t
        .store
        .claim_due("w", 10, Duration::from_secs(60))
        .await
        .unwrap()
    {
        t.store
            .finish_failure(
                j.device.id,
                "w",
                "x",
                Duration::ZERO,
                chrono::Utc::now() + chrono::Duration::hours(1),
            )
            .await
            .unwrap();
    }
    t.store.set_enabled("r3", false).await.unwrap();
    let next = |h: &'static str| {
        let store = t.store.clone();
        async move { (store.device(h).await.unwrap().next_run_at - chrono::Utc::now()).num_seconds() }
    };

    // The address decides, even if the message names another device.
    let hit = t
        .store
        .trigger_from_syslog("192.0.2.1", Some("r2"), &triggers)
        .await
        .unwrap();
    assert_eq!(hit, ["r1"]);
    // Just attempted: not before the gap ends (600 s), not the 10 s delay.
    assert!(
        (590..=600).contains(&next("r1").await),
        "{}",
        next("r1").await
    );
    assert!(next("r2.example.net").await > 3000);

    // An unknown address: the hostname, full or short.
    assert_eq!(
        t.store
            .trigger_from_syslog("198.51.100.9", Some("R2"), &triggers)
            .await
            .unwrap(),
        ["r2.example.net"]
    );
    assert_eq!(
        t.store
            .trigger_from_syslog("198.51.100.9", Some("r2.example.net"), &triggers)
            .await
            .unwrap(),
        ["r2.example.net"]
    );
    assert!(
        t.store
            .trigger_from_syslog("198.51.100.9", None, &triggers)
            .await
            .unwrap()
            .is_empty()
    );
    // Disabled devices are left alone.
    assert!(
        t.store
            .trigger_from_syslog("192.0.2.3", None, &triggers)
            .await
            .unwrap()
            .is_empty()
    );

    // Never later than already planned.
    t.store.trigger("r1").await.unwrap();
    t.store
        .trigger_from_syslog("192.0.2.1", None, &triggers)
        .await
        .unwrap();
    assert!(next("r1").await <= 1);

    // A change reported while r1 is being backed up outlives that backup:
    // it runs again after the gap, not a whole interval later.
    let job = t
        .store
        .claim_due("w", 10, Duration::from_secs(60))
        .await
        .unwrap();
    let r1 = job.iter().find(|j| j.device.hostname == "r1").unwrap();
    t.store
        .trigger_from_syslog("192.0.2.1", None, &triggers)
        .await
        .unwrap();
    t.store
        .finish_success(
            r1.device.id,
            "w",
            "hostname r1\n",
            None,
            Duration::ZERO,
            chrono::Utc::now() + chrono::Duration::hours(1),
            None,
        )
        .await
        .unwrap();
    assert!(
        (590..=600).contains(&next("r1").await),
        "{}",
        next("r1").await
    );
    // Used once: the next backup goes back to the interval.
    t.store.trigger("r1").await.unwrap();
    let job = t
        .store
        .claim_due("w", 10, Duration::from_secs(60))
        .await
        .unwrap();
    let r1 = job.iter().find(|j| j.device.hostname == "r1").unwrap();
    t.store
        .finish_failure(
            r1.device.id,
            "w",
            "x",
            Duration::ZERO,
            chrono::Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .unwrap();
    assert!(next("r1").await > 3000);
}

#[tokio::test]
async fn reviewing_changes() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    t.store
        .upsert_credential("default", "u", "p", None)
        .await
        .unwrap();
    for (h, g) in [("c1", "core"), ("b1", "branch"), ("b2", "branch")] {
        t.store
            .upsert_device(&NewDevice {
                hostname: h.into(),
                host: h.into(),
                port: None,
                transport: "ssh".into(),
                driver: "cisco_ios".into(),
                device_group: g.into(),
                credential: None,
                source: "local".into(),
            })
            .await
            .unwrap();
    }
    // Not due until a test saves them.
    for j in t
        .store
        .claim_due("w", 10, Duration::from_secs(60))
        .await
        .unwrap()
    {
        t.store
            .finish_failure(
                j.device.id,
                "w",
                "x",
                Duration::ZERO,
                chrono::Utc::now() + chrono::Duration::hours(1),
            )
            .await
            .unwrap();
    }
    let save = |host: &'static str, text: String| {
        let store = t.store.clone();
        async move {
            store.trigger(host).await.unwrap();
            let job = store
                .claim_due("w", 10, Duration::from_secs(60))
                .await
                .unwrap()
                .into_iter()
                .find(|j| j.device.hostname == host)
                .unwrap();
            store
                .finish_success(
                    job.device.id,
                    "w",
                    &text,
                    None,
                    Duration::ZERO,
                    chrono::Utc::now() + chrono::Duration::hours(1),
                    None,
                )
                .await
                .unwrap();
        }
    };
    let get = |q: &'static str, c: String| {
        let t = &t;
        async move {
            t.call("GET", &format!("/changes{q}"), Auth::Cookie(&c), None)
                .await
                .1
        }
    };
    // First backups are not changes.
    for h in ["c1", "b1", "b2"] {
        save(h, format!("hostname {h}\n")).await;
    }
    let v = get("", admin.clone()).await;
    assert_eq!(v["changes"].as_array().unwrap().len(), 0, "{v}");
    assert_eq!(v["unreviewed"], 0);
    save("c1", "hostname c1\nntp server 1\n".into()).await;
    save("b1", "hostname b1\nntp server 1\n".into()).await;
    let v = get("?reviewed=false", admin.clone()).await;
    assert_eq!(v["unreviewed"], 2);
    let hosts: Vec<_> = v["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["hostname"].as_str().unwrap())
        .collect();
    assert_eq!(hosts, ["b1", "c1"]);
    let v = get("?reviewed=true", admin.clone()).await;
    assert_eq!(v["changes"].as_array().unwrap().len(), 0);
    let (_, o, _) = t.call("GET", "/overview", Auth::Cookie(&admin), None).await;
    assert_eq!(o["unreviewed_changes"], 2);
    assert_eq!(o["recent_changes"][0]["reviewed"], false);

    // Exactly one selector.
    for body in [json!({}), json!({"hostname": "c1", "all": true})] {
        let (st, _, _) = t
            .call("POST", "/changes/review", Auth::Cookie(&admin), Some(body))
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
    let (st, v, _) = t
        .call(
            "POST",
            "/changes/review",
            Auth::Cookie(&admin),
            Some(json!({"changes": [{"hostname": "c1", "seq": 2}], "note": "CHG-1"})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["reviewed"], 1);
    let (_, v, _) = t
        .call("GET", "/devices/c1/versions", Auth::Cookie(&admin), None)
        .await;
    assert_eq!(v[0]["reviewed_by"], "admin");
    assert_eq!(v[0]["review_note"], "CHG-1");
    // Reviewing again changes nothing.
    let (_, v, _) = t
        .call(
            "POST",
            "/changes/review",
            Auth::Cookie(&admin),
            Some(json!({"hostname": "c1"})),
        )
        .await;
    assert_eq!(v["reviewed"], 0);

    // A reviewer limited to the branch group.
    let (st, _, _) = t
        .call("POST", "/roles", Auth::Cookie(&admin), Some(json!({
            "name": "branch-review", "permissions": ["devices:read", "configs:read", "changes:review"], "device_groups": ["branch"]})))
        .await;
    assert_eq!(st, StatusCode::CREATED);
    t.call("POST", "/users", Auth::Cookie(&admin),
        Some(json!({"username": "rita", "password": "rita-password-123", "roles": ["branch-review"]})))
        .await;
    let rita = t.login("rita", "rita-password-123").await;
    save("c1", "hostname c1\nntp server 2\n".into()).await;
    let v = get("", rita.clone()).await;
    assert_eq!(v["unreviewed"], 1, "{v}");
    assert!(
        v["changes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["device_group"] == "branch")
    );
    // "all" stays inside her groups.
    let (_, v, _) = t
        .call(
            "POST",
            "/changes/review",
            Auth::Cookie(&rita),
            Some(json!({"all": true})),
        )
        .await;
    assert_eq!(v["reviewed"], 1);
    let v = get("", admin.clone()).await;
    assert_eq!(v["unreviewed"], 1);
    assert_eq!(v["changes"][0]["hostname"], "c1");
    // Windows only in her groups.
    let now = chrono::Utc::now();
    let window = |groups: serde_json::Value| {
        json!({"groups": groups, "starts_at": now - chrono::Duration::minutes(1),
               "ends_at": now + chrono::Duration::hours(1), "note": "CHG-2 NTP rollout"})
    };
    for groups in [json!(null), json!(["core"])] {
        let (st, _, _) = t
            .call(
                "POST",
                "/change-windows",
                Auth::Cookie(&rita),
                Some(window(groups)),
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    let (st, w, _) = t
        .call(
            "POST",
            "/change-windows",
            Auth::Cookie(&rita),
            Some(window(json!(["branch"]))),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{w}");
    let (st, _, _) = t
        .call(
            "POST",
            "/change-windows",
            Auth::Cookie(&admin),
            Some(
                json!({"starts_at": now, "ends_at": now - chrono::Duration::hours(1), "note": "x"}),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // In the window: reviewed with its note, no change notification.
    let events = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM notification_events WHERE kind = 'config_changed'",
        )
        .fetch_one(t.store.pool())
        .await
        .unwrap()
    };
    // A channel listening for changes, so they are recorded.
    sqlx::query("INSERT INTO notification_channels (name, kind, events) VALUES ('t', 'webhook', '{config_changed}')")
        .execute(t.store.pool())
        .await
        .unwrap();
    let before = events().await;
    save("b2", "hostname b2\nntp server 2\n".into()).await;
    assert_eq!(events().await, before);
    let (_, v, _) = t
        .call("GET", "/devices/b2/versions", Auth::Cookie(&admin), None)
        .await;
    assert_eq!(v[0]["review_note"], "Change window: CHG-2 NTP rollout");
    assert_eq!(v[0]["reviewed_by"], "rita");
    // Outside it (another group): still to review, and notified.
    save("c1", "hostname c1\nntp server 3\n".into()).await;
    assert_eq!(events().await, before + 1);
    let v = get("?reviewed=false", admin.clone()).await;
    assert_eq!(v["unreviewed"], 2);

    let id = w["id"].as_i64().unwrap();
    let (st, _, _) = t
        .call(
            "DELETE",
            &format!("/change-windows/{id}"),
            Auth::Cookie(&rita),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, v, _) = t
        .call("GET", "/change-windows", Auth::Cookie(&admin), None)
        .await;
    assert_eq!(v.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn compliance_rules_and_results() {
    let Some(t) = T::new().await else { return };
    let admin = t.login("admin", ADMIN_PW).await;
    t.store
        .upsert_credential("default", "u", "p", None)
        .await
        .unwrap();
    let device = |h: &'static str, g: &'static str| NewDevice {
        hostname: h.into(),
        host: h.into(),
        port: None,
        transport: "ssh".into(),
        driver: "cisco_ios".into(),
        device_group: g.into(),
        credential: None,
        source: "local".into(),
    };
    for (h, g) in [("c1", "core"), ("b1", "branch")] {
        t.store.upsert_device(&device(h, g)).await.unwrap();
    }
    for j in t
        .store
        .claim_due("w", 10, Duration::from_secs(60))
        .await
        .unwrap()
    {
        t.store
            .finish_failure(
                j.device.id,
                "w",
                "x",
                Duration::ZERO,
                chrono::Utc::now() + chrono::Duration::hours(1),
            )
            .await
            .unwrap();
    }
    let save = |host: &'static str, text: &'static str| {
        let store = t.store.clone();
        async move {
            store.trigger(host).await.unwrap();
            let job = store
                .claim_due("w", 10, Duration::from_secs(60))
                .await
                .unwrap()
                .into_iter()
                .find(|j| j.device.hostname == host)
                .unwrap();
            store
                .finish_success(
                    job.device.id,
                    "w",
                    text,
                    None,
                    Duration::ZERO,
                    chrono::Utc::now() + chrono::Duration::hours(1),
                    None,
                )
                .await
                .unwrap();
        }
    };
    save("c1", "hostname c1\nip http server\n").await;
    save("b1", "hostname b1\naaa new-model\n").await;

    let rule = |name: &str, kind: &str, pattern: &str, groups: serde_json::Value| json!({"name": name, "kind": kind, "pattern": pattern, "groups": groups});
    let (st, http, _) = t
        .call(
            "POST",
            "/compliance/rules",
            Auth::Cookie(&admin),
            Some(rule(
                "No HTTP server",
                "must_not_contain",
                "^ip http server",
                json!(null),
            )),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{http}");
    let (st, aaa, _) = t
        .call(
            "POST",
            "/compliance/rules",
            Auth::Cookie(&admin),
            Some(rule(
                "AAA",
                "must_contain",
                "^aaa new-model$",
                json!(["core"]),
            )),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    for (body, want) in [
        (
            rule("Bad", "must_contain", "(", json!(null)),
            StatusCode::BAD_REQUEST,
        ),
        (
            rule("AAA", "must_contain", "x", json!(null)),
            StatusCode::CONFLICT,
        ),
    ] {
        let (st, v, _) = t
            .call(
                "POST",
                "/compliance/rules",
                Auth::Cookie(&admin),
                Some(body),
            )
            .await;
        assert_eq!(st, want, "{v}");
    }
    let (st, _, _) = t
        .call(
            "PUT",
            "/compliance/rules/999999",
            Auth::Cookie(&admin),
            Some(rule("Nope", "must_contain", "x", json!(null))),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    assert_eq!(t.store.sync_compliance().await.unwrap(), 2);
    // Nothing changed: nothing to check.
    assert_eq!(t.store.sync_compliance().await.unwrap(), 0);
    let (_, v, _) = t
        .call("GET", "/compliance/rules", Auth::Cookie(&admin), None)
        .await;
    assert_eq!(v["noncompliant_devices"], 1);
    let counts: Vec<_> = v["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["name"].as_str().unwrap().to_string(),
                r["failing"].as_i64().unwrap(),
                r["passing"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        counts,
        [("AAA".into(), 1, 0), ("No HTTP server".into(), 1, 1)]
    );
    let (_, v, _) = t
        .call("GET", "/devices/c1/compliance", Auth::Cookie(&admin), None)
        .await;
    assert_eq!(v.as_array().unwrap().len(), 2);
    assert!(v.as_array().unwrap().iter().all(|r| r["passed"] == false));
    let http_id = http["id"].as_i64().unwrap();
    let (_, v, _) = t
        .call(
            "GET",
            &format!("/compliance/rules/{http_id}/results?failing=true"),
            Auth::Cookie(&admin),
            None,
        )
        .await;
    assert_eq!(v[0]["hostname"], "c1");
    assert_eq!(v[0]["line"], "ip http server");
    assert_eq!(v[0]["line_no"], 2);
    let (_, o, _) = t.call("GET", "/overview", Auth::Cookie(&admin), None).await;
    assert_eq!(o["noncompliant_devices"], 1);

    // Alerts only when a passing device starts failing.
    sqlx::query("INSERT INTO notification_channels (name, kind, events) VALUES ('t', 'webhook', '{compliance_failed}')")
        .execute(t.store.pool())
        .await
        .unwrap();
    let events = || async {
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT hostname, error FROM notification_events WHERE kind = 'compliance_failed' ORDER BY id")
            .fetch_all(t.store.pool())
            .await
            .unwrap()
    };
    save("b1", "hostname b1\naaa new-model\nip http server\n").await;
    save("c1", "hostname c1\nip http server\nip http secure-server\n").await;
    assert_eq!(t.store.sync_compliance().await.unwrap(), 2);
    assert_eq!(
        events().await,
        [("b1".into(), Some("No HTTP server: ip http server".into()))]
    );

    // Moving b1 to core brings the AAA rule; it passes.
    t.store.upsert_device(&device("b1", "core")).await.unwrap();
    assert_eq!(t.store.sync_compliance().await.unwrap(), 1);
    let (_, v, _) = t
        .call("GET", "/devices/b1/compliance", Auth::Cookie(&admin), None)
        .await;
    let r: Vec<_> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["rule_name"].as_str().unwrap(),
                r["passed"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(r, [("No HTTP server", false), ("AAA", true)]);

    // Editing starts over; disabling removes the results.
    let aaa_id = aaa["id"].as_i64().unwrap();
    let (st, _, _) = t
        .call("PUT", &format!("/compliance/rules/{aaa_id}"), Auth::Cookie(&admin),
            Some(json!({"name": "AAA", "kind": "must_contain", "pattern": "^aaa new-model$", "groups": ["core"], "enabled": false})))
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(t.store.sync_compliance().await.unwrap(), 2);
    let (_, v, _) = t
        .call("GET", "/devices/b1/compliance", Auth::Cookie(&admin), None)
        .await;
    assert_eq!(v.as_array().unwrap().len(), 1);

    // Only admins change rules; group-limited readers see their groups.
    let (st, _, _) = t
        .call("POST", "/roles", Auth::Cookie(&admin), Some(json!({
            "name": "branch-read", "permissions": ["devices:read", "configs:read"], "device_groups": ["branch"]})))
        .await;
    assert_eq!(st, StatusCode::CREATED);
    t.call(
        "POST",
        "/users",
        Auth::Cookie(&admin),
        Some(json!({"username": "bob", "password": "bob-password-123", "roles": ["branch-read"]})),
    )
    .await;
    let bob = t.login("bob", "bob-password-123").await;
    let (st, _, _) = t
        .call(
            "POST",
            "/compliance/rules",
            Auth::Cookie(&bob),
            Some(rule("X", "must_contain", "x", json!(null))),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (_, v, _) = t
        .call("GET", "/compliance/rules", Auth::Cookie(&bob), None)
        .await;
    assert_eq!(v["noncompliant_devices"], 0);
    let (st, _, _) = t
        .call("GET", "/devices/c1/compliance", Auth::Cookie(&bob), None)
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _, _) = t
        .call(
            "DELETE",
            &format!("/compliance/rules/{http_id}"),
            Auth::Cookie(&admin),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, o, _) = t.call("GET", "/overview", Auth::Cookie(&admin), None).await;
    assert_eq!(o["noncompliant_devices"], 0);
}
