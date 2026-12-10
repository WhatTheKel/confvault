//! Git export settings: where to push, the deploy key, and status.

use crate::AppState;
use crate::auth::Principal;
use crate::error::{ApiError, ApiResult, ErrorBody};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use confvault_store::{GitExportConfig, GitExportStatus};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_git, set_git))
        .routes(routes!(new_ssh_key))
        .routes(routes!(forget_host_key))
        .routes(routes!(run_git))
}

#[derive(Serialize, ToSchema)]
struct GitExport {
    config: GitExportConfig,
    /// Where this server keeps the repository (`None`: export is not run
    /// by this server).
    repo_dir: Option<String>,
    /// Add this to the Git server as a deploy key with write access.
    ssh_public_key: Option<String>,
    has_https_token: bool,
    /// Whether the SSH remote's host key has been recorded (trusted on
    /// first connection; reset by a new remote URL or deploy key).
    host_key_known: bool,
    status: GitExportStatus,
}

/// Change the export. Omitted credentials are kept.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct GitExportUpdate {
    enabled: bool,
    remote_url: Option<String>,
    branch: Option<String>,
    author_name: Option<String>,
    author_email: Option<String>,
    https_username: Option<String>,
    /// Token for an HTTPS remote: omit to keep, empty to remove.
    https_token: Option<String>,
}

async fn current(s: &AppState) -> ApiResult<GitExport> {
    let secrets = s.store.git_secrets().await?;
    Ok(GitExport {
        config: s.store.git_export_config().await?,
        repo_dir: s.git.as_ref().map(|g| g.dir().display().to_string()),
        ssh_public_key: secrets.ssh_public_key,
        has_https_token: secrets.https_token.is_some(),
        host_key_known: secrets.known_hosts.is_some(),
        status: s.store.git_export_status().await?,
    })
}

/// Git export settings, the SSH public key to add as a deploy key, and the
/// last export's status.
///
/// Permission: any signed-in user.
#[utoipa::path(get, path = "/settings/git", tag = "settings",
    responses((status = 200, body = GitExport)))]
async fn get_git(State(s): State<AppState>, _p: Principal) -> ApiResult<Json<GitExport>> {
    Ok(Json(current(&s).await?))
}

/// Change the Git export settings. An omitted `https_token` keeps the saved
/// one.
///
/// Permission: `settings:write`.
#[utoipa::path(put, path = "/settings/git", tag = "settings", request_body = GitExportUpdate,
    responses((status = 200, body = GitExport), (status = 400, body = ErrorBody)))]
async fn set_git(
    State(s): State<AppState>,
    p: Principal,
    Json(u): Json<GitExportUpdate>,
) -> ApiResult<Json<GitExport>> {
    p.require("settings:write")?;
    let before = s.store.git_export_config().await?;
    let d = GitExportConfig::default();
    let mut config = GitExportConfig {
        enabled: u.enabled,
        remote_url: u.remote_url,
        branch: u.branch.unwrap_or(d.branch),
        author_name: u.author_name.unwrap_or(d.author_name),
        author_email: u.author_email.unwrap_or(d.author_email),
        https_username: u.https_username,
    };
    config.validate().map_err(ApiError::bad_request)?;
    let config = s
        .store
        .set_git_export_config(config, Some(&p.username))
        .await?;
    let token_change = match u.https_token.as_deref().map(str::trim) {
        None => None,
        Some("") => Some(None),
        Some(t) => Some(Some(t)),
    };
    if let Some(t) = token_change {
        s.store.set_git_https_token(t, Some(&p.username)).await?;
    }
    s.store
        .audit(&p.audit(
            "settings.git",
            None,
            Some(serde_json::json!({
                "before": before,
                "after": config,
                "https_token": match token_change {
                    None => "kept",
                    Some(None) => "removed",
                    Some(Some(_)) => "set",
                },
            })),
        ))
        .await?;
    if let Some(g) = &s.git {
        g.wake();
    }
    Ok(Json(current(&s).await?))
}

/// Create a new SSH deploy key, replacing the old one (which stops working
/// once removed from the Git server).
///
/// Permission: `settings:write`.
#[utoipa::path(post, path = "/settings/git/ssh-key", tag = "settings",
    responses((status = 200, body = GitExport)))]
async fn new_ssh_key(State(s): State<AppState>, p: Principal) -> ApiResult<Json<GitExport>> {
    p.require("settings:write")?;
    let (private, public) = confvault_transport::ssh::generate_ed25519("confvault-git-export")
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    s.store
        .set_git_ssh_key(&private, &public, Some(&p.username))
        .await?;
    s.store
        .audit(&p.audit(
            "settings.git_key",
            None,
            Some(serde_json::json!({ "public_key": public })),
        ))
        .await?;
    Ok(Json(current(&s).await?))
}

/// Forget the SSH remote's recorded host key and trust the one it presents
/// next (after the Git server was reinstalled or moved).
///
/// Permission: `settings:write`.
#[utoipa::path(delete, path = "/settings/git/host-key", tag = "settings",
    responses((status = 200, body = GitExport)))]
async fn forget_host_key(State(s): State<AppState>, p: Principal) -> ApiResult<Json<GitExport>> {
    p.require("settings:write")?;
    s.store.forget_git_host_keys(Some(&p.username)).await?;
    s.store
        .audit(&p.audit("settings.git_host_key", None, None))
        .await?;
    if let Some(g) = &s.git {
        g.wake();
    }
    Ok(Json(current(&s).await?))
}

/// Export now, in the background; watch `status` in `GET /settings/git`.
///
/// Permission: `settings:write`.
#[utoipa::path(post, path = "/settings/git/run", tag = "settings",
    responses((status = 202), (status = 409, body = ErrorBody)))]
async fn run_git(State(s): State<AppState>, p: Principal) -> ApiResult<StatusCode> {
    p.require("settings:write")?;
    let Some(git) = &s.git else {
        return Err(ApiError::conflict(
            "this server does not run the Git export",
        ));
    };
    if !s.store.git_export_config().await?.enabled {
        return Err(ApiError::conflict("Git export is turned off"));
    }
    git.wake();
    Ok(StatusCode::ACCEPTED)
}
