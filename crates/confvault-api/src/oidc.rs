//! OpenID Connect single sign-on (Okta, Authentik, Keycloak, Entra ID, ...).
//!
//! Authorization-code flow with PKCE and nonce. The ID token is verified
//! against the provider's published keys; groups are read from a
//! configurable claim and mapped to roles via SSO group mappings.
//!
//! Several providers can be configured. All share one callback URL; a login
//! remembers which provider it started with.

use crate::AppState;
use crate::error::ApiError;
use crate::routes_auth::{ClientInfo, start_session};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::CookieJar;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use confvault_store::AuditEntry;
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
};
use serde::Deserialize;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use utoipa::IntoParams;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

/// The id of the provider set with the unprefixed `CONFVAULT_OIDC_*`
/// variables. Its groups are used as they are.
pub const DEFAULT_PROVIDER: &str = "default";

#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// Short name in URLs and settings, e.g. `okta`; [`DEFAULT_PROVIDER`]
    /// for the unprefixed settings.
    pub id: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Extra scopes besides `openid` (e.g. `profile email groups`).
    pub scopes: Vec<String>,
    /// ID-token claim holding the user's groups.
    pub groups_claim: String,
    /// ID-token claim used as the username (falls back to email, then sub).
    pub username_claim: String,
    /// Label for the login button.
    pub display_name: String,
}

impl OidcConfig {
    /// How this provider's groups appear in group mappings. Providers other
    /// than the default one get their id as a prefix (`okta:netops`), so
    /// one provider cannot claim a group meant for another.
    pub fn mapped_group(&self, group: &str) -> String {
        if self.id == DEFAULT_PROVIDER {
            group.to_string()
        } else {
            format!("{}:{group}", self.id)
        }
    }

    /// Added to a username that is already taken.
    fn name_suffix(&self) -> &str {
        if self.id == DEFAULT_PROVIDER {
            "sso"
        } else {
            &self.id
        }
    }
}

/// A valid provider id: lowercase letters, digits and `-`.
pub fn valid_provider_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub struct Oidc {
    pub(crate) cfg: OidcConfig,
    redirect: RedirectUrl,
    http: reqwest::Client,
    /// Discovery document and signing keys, refreshed hourly so key
    /// rotation at the IdP is picked up.
    metadata: RwLock<Option<(CoreProviderMetadata, Instant)>>,
}

const METADATA_TTL: Duration = Duration::from_secs(3600);

impl Oidc {
    pub fn new(cfg: OidcConfig, public_url: Option<&str>) -> anyhow::Result<Oidc> {
        let base = public_url
            .ok_or_else(|| anyhow::anyhow!("CONFVAULT_PUBLIC_URL is required for SSO"))?;
        let redirect = RedirectUrl::new(format!(
            "{}/api/v1/auth/oidc/callback",
            base.trim_end_matches('/')
        ))?;
        IssuerUrl::new(cfg.issuer.clone())?;
        // No redirects: following them would let a hostile issuer bounce
        // requests to internal addresses.
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Oidc {
            cfg,
            redirect,
            http,
            metadata: RwLock::new(None),
        })
    }

    async fn metadata(&self, force_refresh: bool) -> Result<CoreProviderMetadata, String> {
        if !force_refresh
            && let Some((md, at)) = self.metadata.read().await.as_ref()
            && at.elapsed() < METADATA_TTL
        {
            return Ok(md.clone());
        }
        let issuer = IssuerUrl::new(self.cfg.issuer.clone()).map_err(|e| e.to_string())?;
        let md = CoreProviderMetadata::discover_async(issuer, &self.http)
            .await
            .map_err(|e| format!("OIDC discovery failed: {e}"))?;
        *self.metadata.write().await = Some((md.clone(), Instant::now()));
        Ok(md)
    }
}

macro_rules! client {
    ($oidc:expr, $md:expr) => {
        CoreClient::from_provider_metadata(
            $md,
            ClientId::new($oidc.cfg.client_id.clone()),
            Some(ClientSecret::new($oidc.cfg.client_secret.clone())),
        )
        .set_redirect_uri($oidc.redirect.clone())
    };
}

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(oidc_login))
        .routes(routes!(oidc_login_with))
        .routes(routes!(oidc_callback))
}

#[derive(Deserialize, IntoParams)]
struct LoginParams {
    /// Path to return to after login (must start with `/`).
    return_to: Option<String>,
}

/// Only same-site paths, to prevent open redirects.
fn safe_return_to(r: Option<&str>) -> Option<String> {
    r.filter(|r| r.starts_with('/') && !r.starts_with("//") && !r.contains('\\'))
        .map(str::to_string)
}

fn login_error(msg: &str) -> Response {
    let q: String = url_escape(msg);
    Redirect::to(&format!("/login?sso_error={q}")).into_response()
}

fn url_escape(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Start SSO with the first provider: redirects the browser to it.
///
/// Permission: none (public).
#[utoipa::path(get, path = "/auth/oidc/login", tag = "auth", security(()), params(LoginParams),
    responses((status = 303, description = "Redirect to the identity provider"), (status = 404, description = "SSO not configured")))]
async fn oidc_login(State(s): State<AppState>, Query(q): Query<LoginParams>) -> Response {
    match s.oidc.first() {
        Some(oidc) => start_login(&s, oidc, q).await,
        None => ApiError::not_found("SSO is not configured").into_response(),
    }
}

/// Start SSO with the provider named (see `GET /auth/sso`): redirects the
/// browser to it.
///
/// Permission: none (public).
#[utoipa::path(get, path = "/auth/oidc/login/{provider}", tag = "auth", security(()),
    params(("provider" = String, Path, description = "Provider id"), LoginParams),
    responses((status = 303, description = "Redirect to the identity provider"), (status = 404, description = "No such provider")))]
async fn oidc_login_with(
    State(s): State<AppState>,
    Path(provider): Path<String>,
    Query(q): Query<LoginParams>,
) -> Response {
    match s.oidc.iter().find(|o| o.cfg.id == provider) {
        Some(oidc) => start_login(&s, oidc, q).await,
        None => ApiError::not_found("no such single sign-on provider").into_response(),
    }
}

async fn start_login(s: &AppState, oidc: &Oidc, q: LoginParams) -> Response {
    let md = match oidc.metadata(false).await {
        Ok(md) => md,
        Err(e) => {
            tracing::error!("{e}");
            return login_error("identity provider unreachable");
        }
    };
    let client = client!(oidc, md);
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let mut req = client.authorize_url(
        CoreAuthenticationFlow::AuthorizationCode,
        CsrfToken::new_random,
        Nonce::new_random,
    );
    for scope in &oidc.cfg.scopes {
        req = req.add_scope(Scope::new(scope.clone()));
    }
    let (url, state, nonce) = req.set_pkce_challenge(challenge).url();
    let return_to = safe_return_to(q.return_to.as_deref());
    if let Err(e) = s
        .store
        .save_oidc_state(
            state.secret(),
            nonce.secret(),
            verifier.secret(),
            return_to.as_deref(),
            &oidc.cfg.id,
        )
        .await
    {
        return ApiError::from(e).into_response();
    }
    Redirect::to(url.as_str()).into_response()
}

#[derive(Deserialize, IntoParams)]
struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// SSO callback from the identity provider; starts a session.
///
/// Permission: none (public).
#[utoipa::path(get, path = "/auth/oidc/callback", tag = "auth", security(()), params(CallbackParams),
    responses((status = 303, description = "Signed in; redirect into the app")))]
async fn oidc_callback(
    State(s): State<AppState>,
    client_info: ClientInfo,
    jar: CookieJar,
    Query(q): Query<CallbackParams>,
) -> Response {
    if s.oidc.is_empty() {
        return ApiError::not_found("SSO is not configured").into_response();
    }
    match callback(&s, &client_info, jar, q).await {
        Ok(r) => r,
        Err(msg) => {
            tracing::warn!("SSO login failed: {msg}");
            let _ = s
                .store
                .audit(&AuditEntry {
                    actor: "unknown".into(),
                    actor_type: "anonymous",
                    action: "auth.login".into(),
                    success: false,
                    details: Some(serde_json::json!({"method": "oidc", "reason": msg})),
                    ip: client_info.ip.clone(),
                    ..Default::default()
                })
                .await;
            login_error(&msg)
        }
    }
}

async fn callback(
    s: &AppState,
    client_info: &ClientInfo,
    jar: CookieJar,
    q: CallbackParams,
) -> Result<Response, String> {
    if let Some(err) = q.error {
        return Err(format!(
            "identity provider: {err} {}",
            q.error_description.unwrap_or_default()
        )
        .trim()
        .to_string());
    }
    let (code, state) = q.code.zip(q.state).ok_or("missing code or state")?;
    let (nonce, verifier, return_to, provider) = s
        .store
        .take_oidc_state(&state)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("login expired or already used; try again")?;
    let oidc = s
        .oidc
        .iter()
        .find(|o| o.cfg.id == provider)
        .ok_or("this single sign-on provider is no longer configured")?;

    let md = oidc.metadata(false).await?;
    let client = client!(oidc, md);
    let token = client
        .exchange_code(AuthorizationCode::new(code))
        .map_err(|e| e.to_string())?
        .set_pkce_verifier(PkceCodeVerifier::new(verifier))
        .request_async(&oidc.http)
        .await
        .map_err(|e| format!("token exchange failed: {e}"))?;
    let id_token = token
        .id_token()
        .ok_or("identity provider returned no ID token")?;

    // Verify signature, issuer, audience, expiry and nonce. On a signature
    // failure refresh the provider's keys once (they may have rotated).
    let nonce = Nonce::new(nonce);
    let claims = match id_token.claims(&client.id_token_verifier(), &nonce) {
        Ok(c) => c.clone(),
        Err(_) => {
            let md = oidc.metadata(true).await?;
            let client = client!(oidc, md);
            id_token
                .claims(&client.id_token_verifier(), &nonce)
                .map_err(|e| format!("invalid ID token: {e}"))?
                .clone()
        }
    };

    // The token is verified; read extra claims (groups, custom username)
    // from its payload.
    let payload: serde_json::Value = id_token
        .to_string()
        .split('.')
        .nth(1)
        .and_then(|p| B64URL.decode(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let groups: Vec<String> = match payload.get(&oidc.cfg.groups_claim) {
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str())
            .map(|g| oidc.cfg.mapped_group(g))
            .collect(),
        Some(serde_json::Value::String(g)) => vec![oidc.cfg.mapped_group(g)],
        _ => vec![],
    };
    let subject = format!("{}|{}", oidc.cfg.issuer, claims.subject().as_str());
    let email = claims.email().map(|e| e.as_str().to_string());
    let username = payload
        .get(&oidc.cfg.username_claim)
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| email.clone())
        .unwrap_or_else(|| claims.subject().as_str().to_string());
    let display_name = claims
        .name()
        .and_then(|n| n.get(None))
        .map(|n| n.as_str().to_string())
        .unwrap_or_else(|| username.clone());

    let (user_id, enabled) = s
        .store
        .sso_login(
            &subject,
            &username,
            &display_name,
            email.as_deref(),
            &groups,
            oidc.cfg.name_suffix(),
        )
        .await
        .map_err(|e| e.to_string())?;
    if !enabled {
        return Err("account disabled".into());
    }
    let user = s.store.user(user_id).await.map_err(|e| e.to_string())?;
    let jar = start_session(s, jar, user_id, client_info)
        .await
        .map_err(|e| e.message)?;
    s.store
        .audit(&AuditEntry {
            actor_user_id: Some(user_id),
            actor: user.username.clone(),
            actor_type: "user",
            action: "auth.login".into(),
            target: Some(user.username.clone()),
            success: true,
            details: Some(serde_json::json!({"method": "oidc", "provider": oidc.cfg.id, "groups": groups, "sso_roles": user.sso_roles})),
            ip: client_info.ip.clone(),
        })
        .await
        .map_err(|e| e.to_string())?;
    Ok((jar, Redirect::to(return_to.as_deref().unwrap_or("/"))).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_to_is_same_site_only() {
        assert_eq!(
            safe_return_to(Some("/devices?x=1")),
            Some("/devices?x=1".into())
        );
        assert_eq!(safe_return_to(Some("//evil.com")), None);
        assert_eq!(safe_return_to(Some("https://evil.com")), None);
        assert_eq!(safe_return_to(Some("/\\evil.com")), None);
    }

    #[test]
    fn provider_ids_and_group_names() {
        assert!(valid_provider_id("okta") && valid_provider_id("entra-2"));
        for bad in ["", "Okta", "a b", "a_b", "a:b", &"x".repeat(33)] {
            assert!(!valid_provider_id(bad), "{bad}");
        }
        let mut c = OidcConfig {
            id: DEFAULT_PROVIDER.into(),
            issuer: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            scopes: vec![],
            groups_claim: "groups".into(),
            username_claim: "sub".into(),
            display_name: String::new(),
        };
        assert_eq!(c.mapped_group("netops"), "netops");
        assert_eq!(c.name_suffix(), "sso");
        c.id = "okta".into();
        assert_eq!(c.mapped_group("netops"), "okta:netops");
        assert_eq!(c.name_suffix(), "okta");
    }
}
