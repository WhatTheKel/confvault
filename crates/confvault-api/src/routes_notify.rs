//! Notification channels: email, Slack, Teams and webhooks.

use crate::AppState;
use crate::auth::Principal;
use crate::error::{ApiResult, ErrorBody};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use confvault_store::{Channel, ChannelInput, Delivery};
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_channels, create_channel))
        .routes(routes!(get_channel, update_channel, delete_channel))
        .routes(routes!(test_channel))
}

#[derive(Serialize, ToSchema)]
struct ChannelDetail {
    channel: Channel,
    /// Newest first (the last 50).
    deliveries: Vec<Delivery>,
}

#[derive(Serialize, ToSchema)]
struct TestResult {
    ok: bool,
    error: Option<String>,
}

/// List notification channels. Secrets show only as `has_...` flags and a
/// shortened URL.
///
/// Permission: any signed-in user.
#[utoipa::path(get, path = "/notifications/channels", tag = "notifications",
    responses((status = 200, body = Vec<Channel>)))]
async fn list_channels(State(s): State<AppState>, _p: Principal) -> ApiResult<Json<Vec<Channel>>> {
    Ok(Json(s.store.channels().await?))
}

/// Add a channel. It sends events from now on, not earlier ones.
///
/// Permission: `settings:write`.
#[utoipa::path(post, path = "/notifications/channels", tag = "notifications", request_body = ChannelInput,
    responses((status = 201, body = Channel), (status = 409, body = ErrorBody)))]
async fn create_channel(
    State(s): State<AppState>,
    p: Principal,
    Json(input): Json<ChannelInput>,
) -> ApiResult<(StatusCode, Json<Channel>)> {
    p.require("settings:write")?;
    let ch = s.store.create_channel(input, Some(&p.username)).await?;
    s.store
        .audit(&p.audit("notification.create", ch.name.clone(), Some(summary(&ch))))
        .await?;
    Ok((StatusCode::CREATED, Json(ch)))
}

/// One channel and its last 50 deliveries.
///
/// Permission: any signed-in user.
#[utoipa::path(get, path = "/notifications/channels/{id}", tag = "notifications",
    responses((status = 200, body = ChannelDetail), (status = 404, body = ErrorBody)))]
async fn get_channel(
    State(s): State<AppState>,
    _p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<Json<ChannelDetail>> {
    Ok(Json(ChannelDetail {
        channel: s.store.channel(id).await?,
        deliveries: s.store.deliveries(id, 50).await?,
    }))
}

/// Change a channel. Omitted `url`, `signing_secret` and `smtp_password`
/// are kept; empty ones are removed.
///
/// Permission: `settings:write`.
#[utoipa::path(put, path = "/notifications/channels/{id}", tag = "notifications", request_body = ChannelInput,
    responses((status = 200, body = Channel), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn update_channel(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
    Json(input): Json<ChannelInput>,
) -> ApiResult<Json<Channel>> {
    p.require("settings:write")?;
    let before = s.store.channel(id).await?;
    let ch = s.store.update_channel(id, input, Some(&p.username)).await?;
    s.store
        .audit(&p.audit(
            "notification.update",
            ch.name.clone(),
            Some(serde_json::json!({ "before": summary(&before), "after": summary(&ch) })),
        ))
        .await?;
    s.notifier.wake();
    Ok(Json(ch))
}

/// Delete a notification channel.
///
/// Permission: `settings:write`.
#[utoipa::path(delete, path = "/notifications/channels/{id}", tag = "notifications",
    responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_channel(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    p.require("settings:write")?;
    let ch = s.store.channel(id).await?;
    s.store.delete_channel(id).await?;
    s.store
        .audit(&p.audit("notification.delete", ch.name.clone(), Some(summary(&ch))))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Send a test message through a saved channel now.
///
/// Permission: `settings:write`.
#[utoipa::path(post, path = "/notifications/channels/{id}/test", tag = "notifications",
    responses((status = 200, body = TestResult), (status = 404, body = ErrorBody)))]
async fn test_channel(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<Json<TestResult>> {
    p.require("settings:write")?;
    let r = s.notifier.test(id).await?;
    Ok(Json(TestResult {
        ok: r.is_ok(),
        error: r.err(),
    }))
}

/// What the audit log keeps of a channel: no secrets, no URLs.
fn summary(c: &Channel) -> serde_json::Value {
    serde_json::json!({
        "kind": c.kind,
        "enabled": c.enabled,
        "events": c.events,
        "groups": c.groups,
        "failures_before_alert": c.failures_before_alert,
        "email": c.email,
        "url": c.url_hint,
    })
}
