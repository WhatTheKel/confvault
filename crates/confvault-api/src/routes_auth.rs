//! Login, logout, the current user, and own password changes.

use crate::auth::{
    Principal, Rights, client_ip, password, random_token, removal_cookie, session_cookie, sha256,
};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::{AppState, oidc};
use axum::extract::{FromRequestParts, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::{Json, http::header};
use axum_extra::extract::CookieJar;
use confvault_store::{AuditEntry, User};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(login))
        .routes(routes!(logout))
        .routes(routes!(me))
        .routes(routes!(change_password))
        .routes(routes!(sso_info))
        .routes(routes!(version_info))
        .routes(routes!(connection))
        .merge(oidc::router())
}

/// Request metadata for login auditing.
pub struct ClientInfo {
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

impl FromRequestParts<AppState> for ClientInfo {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(ClientInfo {
            ip: client_ip(parts, state.cfg.trust_proxy),
            user_agent: parts
                .headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.chars().take(300).collect()),
        })
    }
}

#[derive(Deserialize, ToSchema)]
pub struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize, ToSchema)]
pub struct Me {
    user: User,
    rights: Rights,
    /// Set when authenticated with an API key.
    api_key_id: Option<i64>,
}

/// Failed logins allowed in the window: for one username from one address,
const MAX_FAILURES: i64 = 10;
/// from one address for any usernames,
const MAX_FAILURES_PER_IP: i64 = 50;
/// and for one username from any addresses.
const MAX_FAILURES_PER_USER: i64 = 100;
const FAILURE_WINDOW_MIN: i64 = 15;

/// Start a browser session for the user, returning the cookie jar to send.
pub async fn start_session(
    state: &AppState,
    jar: CookieJar,
    user_id: i64,
    client: &ClientInfo,
) -> ApiResult<CookieJar> {
    let token = random_token();
    let expires =
        chrono::Utc::now() + chrono::Duration::from_std(state.cfg.session_ttl).unwrap_or_default();
    state
        .store
        .create_session(
            user_id,
            &sha256(&token),
            expires,
            client.ip.as_deref(),
            client.user_agent.as_deref(),
        )
        .await?;
    Ok(jar.add(session_cookie(state, token)))
}

/// Sign in with a username and password. Sets a session cookie; send the
/// CSRF token from `GET /auth/me` with changes.
///
/// Permission: none (public).
#[utoipa::path(post, path = "/auth/login", tag = "auth", request_body = LoginRequest, security(()),
    responses((status = 200, body = Me), (status = 401, body = ErrorBody), (status = 429, body = ErrorBody)))]
async fn login(
    State(s): State<AppState>,
    client: ClientInfo,
    jar: CookieJar,
    Json(req): Json<LoginRequest>,
) -> ApiResult<(CookieJar, Json<Me>)> {
    let since = chrono::Utc::now() - chrono::Duration::minutes(FAILURE_WINDOW_MIN);
    let f = s
        .store
        .login_failures_since(&req.username, client.ip.as_deref(), since)
        .await?;
    // Per username and address first, so someone guessing from elsewhere
    // cannot lock a user out; the wider limits stop spraying many names
    // from one address and guessing one name from many.
    if f.pair >= MAX_FAILURES || f.from_ip >= MAX_FAILURES_PER_IP || f.user >= MAX_FAILURES_PER_USER
    {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed logins; try again later",
        ));
    }

    let user = s.store.login_user(&req.username).await?;
    let pw = req.password.clone();
    let ok = tokio::task::spawn_blocking({
        let user = user.clone();
        move || match user.as_ref().and_then(|u| u.password_hash.as_deref()) {
            Some(h) => password::verify(&pw, h),
            None => {
                password::burn_time(&pw);
                false
            }
        }
    })
    .await
    .unwrap_or(false);

    let user = match user {
        Some(u) if ok && u.enabled => u,
        other => {
            let reason = match other {
                Some(u) if ok && !u.enabled => "account disabled",
                _ => "bad username or password",
            };
            s.store
                .audit(&AuditEntry {
                    actor: req.username.clone(),
                    actor_type: "anonymous",
                    action: "auth.login".into(),
                    target: Some(req.username.clone()),
                    success: false,
                    details: Some(serde_json::json!({"method": "password", "reason": reason})),
                    ip: client.ip.clone(),
                    ..Default::default()
                })
                .await?;
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "bad username or password",
            ));
        }
    };

    let jar = start_session(&s, jar, user.id, &client).await?;
    s.store.record_login(user.id).await?;
    s.store
        .audit(&AuditEntry {
            actor_user_id: Some(user.id),
            actor: user.username.clone(),
            actor_type: "user",
            action: "auth.login".into(),
            target: Some(user.username.clone()),
            success: true,
            details: Some(serde_json::json!({"method": "password"})),
            ip: client.ip.clone(),
        })
        .await?;
    let roles = s.store.user_roles(user.id).await?;
    let p = Principal::from_roles(user.id, user.username, None, &roles);
    Ok((
        jar,
        Json(Me {
            user: s.store.user(user.id).await?,
            rights: p.rights(),
            api_key_id: None,
        }),
    ))
}

/// Sign out and end this session.
///
/// Permission: any signed-in user.
#[utoipa::path(post, path = "/auth/logout", tag = "auth", responses((status = 204)))]
async fn logout(
    State(s): State<AppState>,
    p: Principal,
    jar: CookieJar,
) -> ApiResult<(CookieJar, StatusCode)> {
    if let Some(c) = jar.get(crate::auth::SESSION_COOKIE) {
        s.store.delete_session(&sha256(c.value())).await?;
    }
    s.store.audit(&p.audit("auth.logout", None, None)).await?;
    Ok((jar.remove(removal_cookie(&s)), StatusCode::NO_CONTENT))
}

/// The signed-in user, their permissions and device groups, and the CSRF
/// token for this session.
///
/// Permission: any signed-in user.
#[utoipa::path(get, path = "/auth/me", tag = "auth", responses((status = 200, body = Me), (status = 401, body = ErrorBody)))]
async fn me(State(s): State<AppState>, p: Principal) -> ApiResult<Json<Me>> {
    Ok(Json(Me {
        user: s.store.user(p.user_id).await?,
        rights: p.rights(),
        api_key_id: p.api_key_id,
    }))
}

#[derive(Deserialize, ToSchema)]
pub struct ChangePassword {
    current_password: String,
    new_password: String,
}

/// Change your own password. Signs out all your other sessions.
///
/// Permission: any signed-in user.
#[utoipa::path(post, path = "/auth/password", tag = "auth", request_body = ChangePassword,
    responses((status = 204), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody)))]
async fn change_password(
    State(s): State<AppState>,
    p: Principal,
    client: ClientInfo,
    jar: CookieJar,
    Json(req): Json<ChangePassword>,
) -> ApiResult<(CookieJar, StatusCode)> {
    if p.api_key_id.is_some() {
        return Err(ApiError::forbidden(
            "passwords cannot be changed with an API key",
        ));
    }
    password::check_policy(&req.new_password).map_err(ApiError::bad_request)?;
    let user = s
        .store
        .login_user(&p.username)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let Some(current_hash) = user.password_hash else {
        return Err(ApiError::bad_request(
            "this account signs in with SSO and has no password",
        ));
    };
    let (cur, new) = (req.current_password, req.new_password);
    let new_hash = tokio::task::spawn_blocking(move || {
        password::verify(&cur, &current_hash).then(|| password::hash(&new))
    })
    .await
    .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?
    .ok_or_else(|| ApiError::forbidden("current password is wrong"))?;
    s.store
        .update_user(
            p.user_id,
            &confvault_store::UserPatch {
                password_hash: Some(Some(new_hash)),
                ..Default::default()
            },
        )
        .await?;
    s.store
        .audit(&p.audit("user.password_change", Some(p.username.clone()), None))
        .await?;
    // update_user ended every session; start a fresh one for this browser.
    let jar = start_session(&s, jar, p.user_id, &client).await?;
    Ok((jar, StatusCode::NO_CONTENT))
}

#[derive(Serialize, ToSchema)]
pub struct VersionInfo {
    /// The running Confvault release, e.g. "0.1.0".
    version: &'static str,
}

/// The running Confvault version (public; shown on the login page).
///
/// Permission: none (public).
#[utoipa::path(get, path = "/version", tag = "system", security(()), responses((status = 200, body = VersionInfo)))]
async fn version_info() -> Json<VersionInfo> {
    Json(VersionInfo {
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[derive(Serialize, ToSchema)]
pub struct SsoInfo {
    enabled: bool,
    /// Label for the first provider's login button, e.g. "Okta".
    display_name: Option<String>,
    /// Where the login page should send the browser for the first provider.
    login_url: Option<String>,
    /// Every provider, in the order to show them.
    providers: Vec<SsoProvider>,
}

#[derive(Serialize, ToSchema)]
pub struct SsoProvider {
    id: String,
    /// Label for the login button.
    display_name: String,
    /// Where the login page should send the browser.
    login_url: String,
}

/// Whether single sign-on is configured (public; used by the login page).
///
/// Permission: none (public).
#[utoipa::path(get, path = "/auth/sso", tag = "auth", security(()), responses((status = 200, body = SsoInfo)))]
async fn sso_info(State(s): State<AppState>) -> Json<SsoInfo> {
    let providers: Vec<SsoProvider> = s
        .cfg
        .oidc
        .iter()
        .map(|o| SsoProvider {
            id: o.id.clone(),
            display_name: o.display_name.clone(),
            login_url: format!("/api/v1/auth/oidc/login/{}", o.id),
        })
        .collect();
    Json(SsoInfo {
        enabled: !providers.is_empty(),
        display_name: providers.first().map(|p| p.display_name.clone()),
        // Unchanged from when there was only one provider.
        login_url: (!providers.is_empty()).then(|| "/api/v1/auth/oidc/login".into()),
        providers,
    })
}

#[derive(Serialize, ToSchema)]
struct Connection {
    /// TLS terminated by Confvault itself. `false` behind a reverse proxy
    /// or load balancer that terminates HTTPS (Confvault cannot see how
    /// that hop is protected).
    tls: bool,
    /// e.g. `TLSv1_3`.
    version: Option<String>,
    /// e.g. `X25519MLKEM768` (hybrid post-quantum) or `X25519`.
    key_exchange: Option<String>,
    post_quantum: bool,
    /// Whether this server asks clients for a certificate (API keys can be
    /// bound to one).
    client_certificates: bool,
    /// SHA-256 of the client certificate this connection presented.
    client_cert_sha256: Option<String>,
}

/// How this request's connection to Confvault is protected.
///
/// Permission: none (public).
#[utoipa::path(get, path = "/connection", tag = "auth", security(()),
    responses((status = 200, body = Connection)))]
async fn connection(
    State(s): State<AppState>,
    tls: Option<axum::Extension<crate::tls::TlsInfo>>,
) -> Json<Connection> {
    let client_certificates = s.cfg.client_cert_verifier.is_some();
    Json(match tls {
        Some(axum::Extension(t)) => Connection {
            tls: true,
            version: Some(t.version),
            key_exchange: Some(t.key_exchange),
            post_quantum: t.post_quantum,
            client_certificates,
            client_cert_sha256: t.client_cert_sha256,
        },
        None => Connection {
            tls: false,
            version: None,
            key_exchange: None,
            post_quantum: false,
            client_certificates,
            client_cert_sha256: None,
        },
    })
}
