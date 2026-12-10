//! Settings: the retention policy (what history to keep) and pruning, and
//! backups triggered by syslog.

use crate::AppState;
use crate::auth::Principal;
use crate::error::{ApiError, ApiResult, ErrorBody};
use axum::Json;
use axum::extract::State;
use chrono::{DateTime, Utc};
use confvault_store::{PruneReport, RetentionPolicy, SyslogTriggers};
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_retention, set_retention))
        .routes(routes!(preview_retention))
        .routes(routes!(run_retention))
        .routes(routes!(get_syslog, set_syslog))
}

/// Which syslog messages trigger a backup (workers started with
/// `CONFVAULT_SYSLOG_LISTEN` receive them).
///
/// Permission: any signed-in user.
#[utoipa::path(get, path = "/settings/syslog", tag = "settings",
    responses((status = 200, body = SyslogTriggers)))]
async fn get_syslog(State(s): State<AppState>, _p: Principal) -> ApiResult<Json<SyslogTriggers>> {
    Ok(Json(s.store.syslog_triggers().await?))
}

/// Replace the syslog trigger settings. Workers use them within a minute.
///
/// Permission: `settings:write`.
#[utoipa::path(put, path = "/settings/syslog", tag = "settings", request_body = SyslogTriggers,
    responses((status = 200, body = SyslogTriggers), (status = 400, body = ErrorBody)))]
async fn set_syslog(
    State(s): State<AppState>,
    p: Principal,
    Json(t): Json<SyslogTriggers>,
) -> ApiResult<Json<SyslogTriggers>> {
    p.require("settings:write")?;
    t.validate().map_err(ApiError::bad_request)?;
    let before = s.store.syslog_triggers().await?;
    s.store.set_syslog_triggers(&t, Some(&p.username)).await?;
    s.store
        .audit(&p.audit(
            "settings.syslog",
            None,
            Some(serde_json::json!({ "before": before, "after": t })),
        ))
        .await?;
    Ok(Json(t))
}

#[derive(Serialize, ToSchema)]
struct Retention {
    policy: RetentionPolicy,
    /// The last prune (workers prune about once an hour).
    last_run: Option<PruneReport>,
    /// When the next scheduled prune may start, if one has run.
    next_run_after: Option<DateTime<Utc>>,
}

/// Workers prune at most this often.
pub const PRUNE_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

async fn current(s: &AppState) -> ApiResult<Retention> {
    let last_run = s.store.last_prune().await?;
    Ok(Retention {
        policy: s.store.retention_policy().await?,
        next_run_after: last_run
            .as_ref()
            .map(|r| r.finished_at + chrono::Duration::from_std(PRUNE_EVERY).unwrap_or_default()),
        last_run,
    })
}

fn check(p: &RetentionPolicy) -> ApiResult<()> {
    p.validate().map_err(ApiError::bad_request)
}

/// The retention policy, the last prune's report and when the next one may
/// run.
///
/// Permission: any signed-in user.
#[utoipa::path(get, path = "/settings/retention", tag = "settings",
    responses((status = 200, body = Retention)))]
async fn get_retention(State(s): State<AppState>, _p: Principal) -> ApiResult<Json<Retention>> {
    Ok(Json(current(&s).await?))
}

/// Replace the retention policy. Workers apply it at their next prune.
///
/// Permission: `settings:write`.
#[utoipa::path(put, path = "/settings/retention", tag = "settings", request_body = RetentionPolicy,
    responses((status = 200, body = Retention), (status = 400, body = ErrorBody)))]
async fn set_retention(
    State(s): State<AppState>,
    p: Principal,
    Json(policy): Json<RetentionPolicy>,
) -> ApiResult<Json<Retention>> {
    p.require("settings:write")?;
    check(&policy)?;
    let before = s.store.retention_policy().await?;
    s.store
        .set_retention_policy(&policy, Some(&p.username))
        .await?;
    s.store
        .audit(&p.audit(
            "settings.retention",
            None,
            Some(serde_json::json!({ "before": before, "after": policy })),
        ))
        .await?;
    Ok(Json(current(&s).await?))
}

/// Count what a policy would remove right now, without changing anything.
///
/// Permission: `settings:write`.
#[utoipa::path(post, path = "/settings/retention/preview", tag = "settings", request_body = RetentionPolicy,
    responses((status = 200, body = PruneReport), (status = 400, body = ErrorBody)))]
async fn preview_retention(
    State(s): State<AppState>,
    p: Principal,
    Json(policy): Json<RetentionPolicy>,
) -> ApiResult<Json<PruneReport>> {
    p.require("settings:write")?;
    check(&policy)?;
    Ok(Json(s.store.preview_prune(&policy).await?))
}

/// Apply the saved policy now.
///
/// Permission: `settings:write`.
#[utoipa::path(post, path = "/settings/retention/run", tag = "settings",
    responses((status = 200, body = PruneReport), (status = 409, body = ErrorBody)))]
async fn run_retention(State(s): State<AppState>, p: Principal) -> ApiResult<Json<PruneReport>> {
    p.require("settings:write")?;
    let Some(report) = s.store.prune(None).await? else {
        return Err(ApiError::conflict(
            "a prune is already running; try again in a minute",
        ));
    };
    s.store
        .audit(&p.audit(
            "settings.prune",
            None,
            Some(serde_json::to_value(&report).unwrap_or_default()),
        ))
        .await?;
    Ok(Json(report))
}
