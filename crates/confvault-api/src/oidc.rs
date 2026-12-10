//! OpenID Connect single sign-on (Okta, Authentik, Keycloak, Entra ID, ...).
//!
//! Authorization-code flow with PKCE and nonce. The ID token is verified
//! against the provider's published keys; groups are read from a
//! configurable claim and mapped to roles via SSO group mappings.

use crate::AppState;
use crate::error::ApiError;
use crate::routes_auth::{ClientInfo, start_session};
use axum::extract::{Query, State};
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

#[derive(Debug, Clone)]
pub struct OidcConfig {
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

pub struct Oidc {
    cfg: OidcConfig,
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

/// Start SSO: redirects the browser to the identity provider.
///
/// Permission: none (public).
#[utoipa::path(get, path = "/auth/oidc/login", tag = "auth", security(()), params(LoginParams),
    responses((status = 303, description = "Redirect to the identity provider"), (status = 404, description = "SSO not configured")))]
async fn oidc_login(State(s): State<AppState>, Query(q): Query<LoginParams>) -> Response {
    let Some(oidc) = &s.oidc else {
        return ApiError::not_found("SSO is not configured").into_response();
    };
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
    let Some(oidc) = &s.oidc else {
        return ApiError::not_found("SSO is not configured").into_response();
    };
    match callback(&s, oidc, &client_info, jar, q).await {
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
    oidc: &Oidc,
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
    let (nonce, verifier, return_to) = s
        .store
        .take_oidc_state(&state)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("login expired or already used; try again")?;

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
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(serde_json::Value::String(g)) => vec![g.clone()],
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
            details: Some(serde_json::json!({"method": "oidc", "groups": groups, "sso_roles": user.sso_roles})),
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
}
