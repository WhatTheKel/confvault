//! Settings: whether backups hide passwords and keys, and re-applying the
//! secret rules to stored history.

use crate::AppState;
use crate::auth::Principal;
use crate::error::{ApiError, ApiResult, ErrorBody};
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use confvault_core::Drivers;
use confvault_store::{ScrubReport, SecretPolicy, Store};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_secrets, set_secrets))
        .routes(routes!(scrub_secrets))
}

/// Re-apply each device's current driver rules and the safety net to its
/// stored history (see [`Store::scrub_history`]).
pub async fn scrub(
    store: &Store,
    drivers: &Drivers,
    dry_run: bool,
) -> confvault_store::Result<Option<ScrubReport>> {
    let mask = |driver: &str, text: &str| {
        let d = drivers.get(driver);
        confvault_core::finish_snapshot(&confvault_core::secrets::mask(d.as_deref(), text))
    };
    store.scrub_history(dry_run, &mask).await
}

#[derive(Serialize, ToSchema)]
struct Secrets {
    policy: SecretPolicy,
    /// Devices whose latest backup has lines that look like secrets.
    devices_with_warnings: i64,
    last_scrub: Option<ScrubReport>,
}

async fn current(s: &AppState, p: &Principal) -> ApiResult<Secrets> {
    Ok(Secrets {
        policy: s.store.secret_policy().await?,
        devices_with_warnings: s
            .store
            .devices_with_secret_warnings(p.groups_for("devices:read").as_deref())
            .await?,
        last_scrub: s.store.last_scrub().await?,
    })
}

/// Whether backups hide passwords and keys, how many devices have possible
/// unmasked secrets, and the last history clean-up.
///
/// Permission: any signed-in user. The warning count covers groups with `devices:read`.
#[utoipa::path(get, path = "/settings/secrets", tag = "settings",
    responses((status = 200, body = Secrets)))]
async fn get_secrets(State(s): State<AppState>, p: Principal) -> ApiResult<Json<Secrets>> {
    Ok(Json(current(&s, &p).await?))
}

/// Turn hiding of passwords and keys in backups on or off. Applies to
/// backups from the next one on; stored history is not changed.
///
/// Permission: `settings:write`.
#[utoipa::path(put, path = "/settings/secrets", tag = "settings", request_body = SecretPolicy,
    responses((status = 200, body = Secrets)))]
async fn set_secrets(
    State(s): State<AppState>,
    p: Principal,
    Json(policy): Json<SecretPolicy>,
) -> ApiResult<Json<Secrets>> {
    p.require("settings:write")?;
    let before = s.store.secret_policy().await?;
    s.store
        .set_secret_policy(&policy, Some(&p.username))
        .await?;
    s.store
        .audit(&p.audit(
            "settings.secrets",
            None,
            Some(serde_json::json!({ "before": before, "after": policy })),
        ))
        .await?;
    Ok(Json(current(&s, &p).await?))
}

#[derive(Deserialize, IntoParams)]
struct ScrubQuery {
    /// Only count the versions that would change.
    #[serde(default)]
    dry_run: bool,
}

/// Re-apply the current secret rules to all stored history. A dry run
/// counts and answers at once; a real run continues in the background
/// (see `last_scrub`).
///
/// Permission: `settings:write`.
#[utoipa::path(post, path = "/settings/secrets/scrub", tag = "settings", params(ScrubQuery),
    responses((status = 200, description = "Dry run result", body = ScrubReport),
              (status = 202, description = "Started", body = ScrubReport),
              (status = 409, body = ErrorBody)))]
async fn scrub_secrets(
    State(s): State<AppState>,
    p: Principal,
    Query(q): Query<ScrubQuery>,
) -> ApiResult<(StatusCode, Json<ScrubReport>)> {
    p.require("settings:write")?;
    if !s.store.secret_policy().await?.mask {
        return Err(ApiError::conflict(
            "secrets are kept in backups; turn hiding on before cleaning the history",
        ));
    }
    let drivers = s.drivers.current();
    if q.dry_run {
        let r = scrub(&s.store, &drivers, true).await?.ok_or_else(busy)?;
        return Ok((StatusCode::OK, Json(r)));
    }
    // A prune holds the same lock; the background run would only skip.
    if s.store.maintenance_running().await? {
        return Err(busy());
    }
    s.store
        .audit(&p.audit("settings.secrets_scrub", None, None))
        .await?;
    let store = s.store.clone();
    tokio::spawn(async move {
        match scrub(&store, &drivers, false).await {
            Ok(Some(r)) => tracing::info!(
                versions = r.versions_changed,
                devices = r.devices_changed,
                blobs = r.blobs_freed,
                ms = r.took_ms,
                "secret rules re-applied to history"
            ),
            Ok(None) => {
                tracing::warn!("history clean-up skipped: pruning or another clean-up is running")
            }
            Err(e) => tracing::error!("history clean-up failed: {e}"),
        }
    });
    let started = ScrubReport {
        started_at: Some(chrono::Utc::now()),
        running: true,
        ..Default::default()
    };
    Ok((StatusCode::ACCEPTED, Json(started)))
}

fn busy() -> ApiError {
    ApiError::conflict("a history clean-up or retention prune is running; try again in a minute")
}
