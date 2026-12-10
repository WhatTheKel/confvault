//! Jump hosts: SSH bastions that devices are reached through.

use crate::AppState;
use crate::auth::Principal;
use crate::error::{ApiError, ApiResult, ErrorBody};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use confvault_store::JumpHost;
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_jump_hosts))
        .routes(routes!(set_jump_host, delete_jump_host))
        .routes(routes!(reset_jump_host_key))
}

/// A stored jump host, in the form the transport takes.
pub fn jump_spec(j: &confvault_store::JumpLogin) -> confvault_transport::jump::JumpHost {
    confvault_transport::jump::JumpHost {
        id: j.id,
        name: j.name.clone(),
        host: j.host.clone(),
        port: j.port.and_then(|p| u16::try_from(p).ok()).unwrap_or(22),
        username: j.username.clone(),
        password: j.password.clone(),
        private_key: j.private_key.clone(),
        trusted_host_key: j.host_key.clone(),
    }
}

/// Every jump host, with how many devices and which groups use it.
///
/// Permission: `credentials:read`.
#[utoipa::path(get, path = "/jump-hosts", tag = "credentials", responses((status = 200, body = Vec<JumpHost>)))]
async fn list_jump_hosts(
    State(s): State<AppState>,
    p: Principal,
) -> ApiResult<Json<Vec<JumpHost>>> {
    p.require("credentials:read")?;
    Ok(Json(s.store.list_jump_hosts().await?))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct JumpHostInput {
    /// Address to connect to.
    host: String,
    /// SSH port (default 22).
    port: Option<i32>,
    /// Credential set to log in with (password and/or SSH key).
    credential: String,
}

/// Create or change a jump host. Changing its address or port forgets the
/// pinned host key.
///
/// Permission: `credentials:write`.
#[utoipa::path(put, path = "/jump-hosts/{name}", tag = "credentials", request_body = JumpHostInput,
    responses((status = 200, body = JumpHost), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn set_jump_host(
    State(s): State<AppState>,
    p: Principal,
    Path(name): Path<String>,
    Json(b): Json<JumpHostInput>,
) -> ApiResult<Json<JumpHost>> {
    p.require("credentials:write")?;
    if name.is_empty() || name.len() > 100 || name.contains('/') {
        return Err(ApiError::bad_request(
            "name must be 1-100 characters without '/'",
        ));
    }
    let host = b.host.trim();
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(ApiError::bad_request("host is required, without spaces"));
    }
    if b.port.is_some_and(|p| !(1..=65535).contains(&p)) {
        return Err(ApiError::bad_request("port must be 1-65535"));
    }
    s.store
        .upsert_jump_host(&name, host, b.port, &b.credential)
        .await?;
    s.store
        .audit(&p.audit(
            "jump_host.set",
            Some(name.clone()),
            Some(serde_json::json!({"host": host, "port": b.port, "credential": b.credential})),
        ))
        .await?;
    Ok(Json(s.store.jump_host(&name).await?))
}

/// Delete a jump host. Refused while devices or groups use it.
///
/// Permission: `credentials:write`.
#[utoipa::path(delete, path = "/jump-hosts/{name}", tag = "credentials",
    responses((status = 204), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn delete_jump_host(
    State(s): State<AppState>,
    p: Principal,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    p.require("credentials:write")?;
    s.store.delete_jump_host(&name).await?;
    s.store
        .audit(&p.audit("jump_host.delete", Some(name), None))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Forget the jump host's pinned SSH host key; the next connection pins
/// the key it presents. Do this only when you know why it changed.
///
/// Permission: `credentials:write`.
#[utoipa::path(post, path = "/jump-hosts/{name}/reset-host-key", tag = "credentials",
    responses((status = 204), (status = 404, body = ErrorBody)))]
async fn reset_jump_host_key(
    State(s): State<AppState>,
    p: Principal,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    p.require("credentials:write")?;
    s.store.reset_jump_host_key(&name).await?;
    s.store
        .audit(&p.audit("jump_host.reset_host_key", Some(name), None))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
