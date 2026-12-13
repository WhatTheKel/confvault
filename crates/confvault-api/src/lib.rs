//! Confvault REST API (`confvault serve`).
//!
//! All endpoints live under `/api/v1`. Browsers authenticate with a session
//! cookie (password or OIDC login); scripts use `Authorization: Bearer cvk_...`
//! API keys. The OpenAPI document is served at `/api/v1/openapi.json`.

pub mod auth;
pub mod error;
pub mod gitexport;
pub mod import_git;
pub mod metrics;
pub mod notify;
mod oidc;
mod routes_admin;
mod routes_auth;
mod routes_changes;
mod routes_compliance;
mod routes_devices;
mod routes_drivers;
mod routes_git;
mod routes_groups;
mod routes_jump;
mod routes_notify;
mod routes_search;
pub mod routes_secrets;
pub mod routes_settings;
mod routes_sources;
pub mod tls;
mod web;

pub use auth::password;
pub use oidc::{DEFAULT_PROVIDER, OidcConfig, valid_provider_id};
pub use routes_jump::jump_spec;

/// For `Option<Option<T>>` fields: a field that is present (even `null`)
/// becomes `Some`, so leaving it out (`None`) can mean "unchanged".
fn present<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    serde::Deserialize::deserialize(d).map(Some)
}

use axum::Router;
use axum::extract::DefaultBodyLimit;
use confvault_core::LiveDrivers;
use confvault_store::Store;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};
use utoipa_axum::router::OpenApiRouter;

#[derive(Debug, Clone)]
pub struct ApiConfig {
    /// External base URL, e.g. `https://confvault.example.com`. Required
    /// for SSO; an `https` URL also marks cookies `Secure`.
    pub public_url: Option<String>,
    pub session_ttl: Duration,
    /// Trust `X-Forwarded-For` (only behind a reverse proxy you control).
    pub trust_proxy: bool,
    /// Single sign-on providers, in login-page order.
    pub oidc: Vec<OidcConfig>,
    /// Directory that file inventory sources (CSV/YAML `path`) are read from.
    pub sources_dir: std::path::PathBuf,
    /// Serving HTTPS directly (also marks cookies `Secure`).
    pub tls: bool,
    /// Checks client certificates when built-in HTTPS asks for them; API
    /// keys can be bound to a certificate only then.
    pub client_cert_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    /// Where this server keeps the Git export repository. `None`: this
    /// process does not export.
    pub git_dir: Option<std::path::PathBuf>,
}

impl ApiConfig {
    fn secure_cookies(&self) -> bool {
        self.tls
            || self
                .public_url
                .as_deref()
                .is_some_and(|u| u.starts_with("https://"))
    }
}

pub struct Inner {
    pub store: Store,
    pub drivers: Arc<LiveDrivers>,
    pub cfg: ApiConfig,
    oidc: Vec<oidc::Oidc>,
    /// The Git exporter (not started: call `spawn` on it).
    pub git: Option<Arc<gitexport::GitExporter>>,
    /// Sends notifications (not started: call `spawn` on it).
    pub notifier: Arc<notify::Notifier>,
}

/// Shared state; cheap to clone.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    pub fn new(
        store: Store,
        drivers: Arc<LiveDrivers>,
        cfg: ApiConfig,
    ) -> anyhow::Result<AppState> {
        let mut oidc = Vec::new();
        for o in &cfg.oidc {
            anyhow::ensure!(
                valid_provider_id(&o.id),
                "invalid single sign-on provider id {:?}: use lowercase letters, digits and -",
                o.id
            );
            anyhow::ensure!(
                cfg.oidc.iter().filter(|x| x.id == o.id).count() == 1,
                "single sign-on provider {:?} is configured twice",
                o.id
            );
            oidc.push(oidc::Oidc::new(o.clone(), cfg.public_url.as_deref())?);
        }
        let git = cfg
            .git_dir
            .clone()
            .map(|d| gitexport::GitExporter::new(store.clone(), d));
        let notifier = notify::Notifier::new(store.clone(), cfg.public_url.clone());
        Ok(AppState(Arc::new(Inner {
            notifier,
            store,
            drivers,
            cfg,
            oidc,
            git,
        })))
    }
}

#[derive(OpenApi)]
#[openapi(
    info(title = "Confvault API", description = "Network device configuration backup"),
    modifiers(&Security),
    tags(
        (name = "auth", description = "Login, sessions and the current user"),
        (name = "devices", description = "Inventory and backups"),
        (name = "configs", description = "Stored configuration versions and diffs"),
        (name = "credentials", description = "Device credential sets"),
        (name = "sources", description = "Inventory sources (NetBox, LibreNMS, CSV, YAML, MySQL)"),
        (name = "admin", description = "Users, roles, SSO mappings and API keys"),
        (name = "drivers", description = "Device drivers: built-in, from files, or saved here"),
        (name = "settings", description = "Retention, Git export, passwords in backups and device group limits"),
        (name = "notifications", description = "Alerts by email, Slack, Teams or webhook"),
        (name = "compliance", description = "Rules a configuration must or must not match, and results"),
        (name = "system", description = "Health and audit log"),
    )
)]
struct ApiDoc;

struct Security;

impl Modify for Security {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let c = openapi.components.get_or_insert_with(Default::default);
        c.add_security_scheme(
            "api_key",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("cvk_...")
                    .build(),
            ),
        );
        c.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(auth::SESSION_COOKIE))),
        );
        openapi.security = Some(vec![
            utoipa::openapi::security::SecurityRequirement::new("api_key", Vec::<String>::new()),
            utoipa::openapi::security::SecurityRequirement::new("session", Vec::<String>::new()),
        ]);
    }
}

/// The full application router.
fn api_parts() -> (Router<AppState>, utoipa::openapi::OpenApi) {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .merge(routes_auth::router())
        .merge(routes_devices::router())
        .merge(routes_admin::router())
        .merge(routes_sources::router())
        .merge(routes_drivers::router())
        .merge(routes_settings::router())
        .merge(routes_changes::router())
        .merge(routes_compliance::router())
        .merge(routes_secrets::router())
        .merge(routes_git::router())
        .merge(routes_notify::router())
        .merge(routes_groups::router())
        .merge(routes_jump::router())
        .merge(routes_search::router())
        .split_for_parts()
}

/// The OpenAPI document, as pretty JSON.
pub fn openapi_json() -> String {
    api_parts().1.to_pretty_json().expect("serialize OpenAPI")
}

/// The full application router.
pub fn router(state: AppState) -> Router {
    let (api, openapi) = api_parts();
    let openapi_json = openapi.to_json().expect("serialize OpenAPI");
    let header = |name: &'static str, value: &'static str| {
        tower_http::set_header::SetResponseHeaderLayer::if_not_present(
            axum::http::HeaderName::from_static(name),
            axum::http::HeaderValue::from_static(value),
        )
    };

    Router::new()
        .nest(
            "/api/v1",
            api.route(
                "/openapi.json",
                axum::routing::get(move || async move {
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        openapi_json,
                    )
                }),
            ),
        )
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        .route("/readyz", axum::routing::get(routes_admin::ready))
        .route("/metrics", axum::routing::get(metrics::handler))
        .fallback(web::serve)
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(header("content-security-policy", web::CSP))
        .layer(header("x-content-type-options", "nosniff"))
        .layer(header("referrer-policy", "same-origin"))
        .layer(header("x-frame-options", "DENY"))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
}

/// Create the first administrator if there are no users yet.
pub async fn bootstrap_admin(store: &Store, username: &str, pw: &str) -> anyhow::Result<bool> {
    if store.count_users().await? > 0 {
        return Ok(false);
    }
    password::check_policy(pw).map_err(anyhow::Error::msg)?;
    let hash = tokio::task::spawn_blocking({
        let pw = pw.to_string();
        move || password::hash(&pw)
    })
    .await?;
    let id = match store
        .create_user(username, "Administrator", None, Some(&hash))
        .await
    {
        Ok(id) => id,
        // Another API replica created it at the same moment.
        Err(confvault_store::StoreError::Conflict(_)) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let admin = store.role_ids_by_name(&["admin".to_string()]).await?;
    store.set_user_roles(id, &admin).await?;
    store
        .audit(&confvault_store::AuditEntry {
            actor: "system".into(),
            actor_type: "system",
            action: "user.create".into(),
            target: Some(username.into()),
            success: true,
            details: Some(serde_json::json!({"bootstrap": true, "roles": ["admin"]})),
            ..Default::default()
        })
        .await?;
    Ok(true)
}

pub async fn serve(
    state: AppState,
    listen: SocketAddr,
    tls: Option<Arc<rustls::ServerConfig>>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    if let Some(tls) = tls {
        tracing::info!(%listen, "API listening (HTTPS)");
        return tls::serve(app, listener, tls, shutdown).await;
    }
    tracing::info!(%listen, "API listening (HTTP)");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}

/// Load the drivers saved through the API into `live`. Stored drivers that
/// no longer compile are logged and skipped, never fatal.
pub async fn refresh_drivers(store: &Store, live: &LiveDrivers) -> confvault_store::Result<()> {
    let stored = store
        .list_stored_drivers()
        .await?
        .into_iter()
        .map(|d| (d.name, d.yaml))
        .collect();
    for e in live.apply_stored(stored) {
        tracing::warn!("skipping stored driver: {e}");
    }
    Ok(())
}

/// Keep `live` in step with drivers edited by any API replica.
pub fn spawn_driver_refresh(store: Store, live: Arc<LiveDrivers>, every: std::time::Duration) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(every).await;
            if let Err(e) = refresh_drivers(&store, &live).await {
                tracing::warn!("reloading drivers failed: {e}");
            }
        }
    });
}
