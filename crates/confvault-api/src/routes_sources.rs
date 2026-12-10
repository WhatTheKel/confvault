//! Inventory sources: CRUD, sync now, preview (dry run) and webhooks.

use crate::AppState;
use crate::auth::Principal;
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::routes_admin::double_option;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use confvault_store::{Source, SourceInput, StoreError, SyncReport};
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use std::time::Duration;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_sources, create_source))
        .routes(routes!(get_source, update_source, delete_source))
        .routes(routes!(sync_source))
        .routes(routes!(preview_source))
        .routes(routes!(source_webhook))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct SourceBody {
    name: String,
    /// `netbox`, `librenms`, `csv`, `yaml` or `mysql`.
    kind: String,
    /// Kind-specific settings; see docs/reference.md. Never put secrets here.
    #[serde(default = "empty_object")]
    #[schema(value_type = std::collections::HashMap<String, serde_json::Value>)]
    config: serde_json::Value,
    /// API token (NetBox, LibreNMS) or connection URL (MySQL). Omit to keep
    /// the stored one, `null` to clear it. Never returned.
    #[serde(default, with = "double_option")]
    #[schema(value_type = Option<String>)]
    secret: Option<Option<String>>,
    /// Shared secret NetBox signs webhooks with. Omit to keep, `null` to clear.
    #[serde(default, with = "double_option")]
    #[schema(value_type = Option<String>)]
    webhook_secret: Option<Option<String>>,
    #[serde(default = "yes")]
    enabled: bool,
    /// Seconds between scheduled syncs (minimum 60, default 900).
    #[serde(default = "interval")]
    interval_secs: i32,
    /// Refuse a sync that would retire more than this share of the source's
    /// devices (default 50).
    #[serde(default = "fifty")]
    max_retire_percent: i32,
}

fn empty_object() -> serde_json::Value {
    serde_json::json!({})
}
fn yes() -> bool {
    true
}
fn interval() -> i32 {
    900
}
fn fifty() -> i32 {
    50
}

impl SourceBody {
    fn into_input(self) -> ApiResult<SourceInput> {
        let name = self.name.trim().to_string();
        if name.is_empty() || name.len() > 64 || name.contains(char::is_whitespace) {
            return Err(ApiError::bad_request(
                "name must be 1-64 characters without spaces",
            ));
        }
        confvault_inventory::validate(&self.kind, &self.config)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        if self.interval_secs < 60 {
            return Err(ApiError::bad_request("interval_secs must be at least 60"));
        }
        if !(0..=100).contains(&self.max_retire_percent) {
            return Err(ApiError::bad_request("max_retire_percent must be 0-100"));
        }
        let blank = |v: Option<Option<String>>| v.map(|o| o.filter(|s| !s.trim().is_empty()));
        Ok(SourceInput {
            name,
            kind: self.kind,
            config: self.config,
            secret: blank(self.secret),
            webhook_secret: blank(self.webhook_secret),
            enabled: self.enabled,
            interval_secs: self.interval_secs,
            max_retire_percent: self.max_retire_percent,
        })
    }
}

/// List inventory sources and their last sync.
///
/// Permission: `sources:read`.
#[utoipa::path(get, path = "/sources", tag = "sources", responses((status = 200, body = Vec<Source>)))]
async fn list_sources(State(s): State<AppState>, p: Principal) -> ApiResult<Json<Vec<Source>>> {
    p.require("sources:read")?;
    Ok(Json(s.store.list_sources().await?))
}

/// Add an inventory source (NetBox, LibreNMS, CSV, YAML or MySQL). It syncs
/// when a worker is free.
///
/// Permission: `sources:write`.
#[utoipa::path(post, path = "/sources", tag = "sources", request_body = SourceBody,
    responses((status = 201, body = Source), (status = 400, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn create_source(
    State(s): State<AppState>,
    p: Principal,
    Json(body): Json<SourceBody>,
) -> ApiResult<(StatusCode, Json<Source>)> {
    p.require("sources:write")?;
    let input = body.into_input()?;
    let src = s.store.create_source(&input).await?;
    s.store
        .audit(&p.audit(
            "source.create",
            Some(src.name.clone()),
            Some(serde_json::json!({"kind": src.kind})),
        ))
        .await?;
    Ok((StatusCode::CREATED, Json(src)))
}

/// One inventory source, with its settings and last sync report.
///
/// Permission: `sources:read`.
#[utoipa::path(get, path = "/sources/{id}", tag = "sources", responses((status = 200, body = Source), (status = 404, body = ErrorBody)))]
async fn get_source(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<Json<Source>> {
    p.require("sources:read")?;
    Ok(Json(s.store.source(id).await?))
}

/// Change an inventory source. Omitted secrets keep their saved values.
///
/// Permission: `sources:write`.
#[utoipa::path(put, path = "/sources/{id}", tag = "sources", request_body = SourceBody,
    responses((status = 200, body = Source), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn update_source(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
    Json(body): Json<SourceBody>,
) -> ApiResult<Json<Source>> {
    p.require("sources:write")?;
    let old = s.store.source(id).await?;
    let input = body.into_input()?;
    if input.kind != old.kind {
        return Err(ApiError::bad_request(
            "the kind of a source cannot change; create a new source",
        ));
    }
    let src = s.store.update_source(id, &input).await?;
    s.store
        .audit(&p.audit("source.update", Some(src.name.clone()), None))
        .await?;
    Ok(Json(src))
}

/// Delete a source. Its devices are kept and become locally managed.
///
/// Permission: `sources:write`.
#[utoipa::path(delete, path = "/sources/{id}", tag = "sources", responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_source(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    p.require("sources:write")?;
    let src = s.store.source(id).await?;
    let detached = s.store.delete_source(id).await?;
    s.store
        .audit(&p.audit(
            "source.delete",
            Some(src.name),
            Some(serde_json::json!({"devices_kept": detached})),
        ))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Sync as soon as a worker is free. The report appears on the source.
///
/// Permission: `sources:write`.
#[utoipa::path(post, path = "/sources/{id}/sync", tag = "sources", responses((status = 202), (status = 404, body = ErrorBody)))]
async fn sync_source(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    p.require("sources:write")?;
    let src = s.store.source(id).await?;
    s.store.schedule_source_sync(id, Duration::ZERO).await?;
    s.store
        .audit(&p.audit("source.sync", Some(src.name), None))
        .await?;
    Ok(StatusCode::ACCEPTED)
}

/// Fetch the source now and report what a sync would change, without
/// changing anything.
///
/// Permission: `sources:read`.
#[utoipa::path(post, path = "/sources/{id}/preview", tag = "sources",
    responses((status = 200, body = SyncReport), (status = 409, body = ErrorBody), (status = 502, body = ErrorBody)))]
async fn preview_source(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<Json<SyncReport>> {
    p.require("sources:read")?;
    let src = s.store.source(id).await?;
    let (secret, _) = s.store.source_secrets(id).await?;
    let ctx = confvault_inventory::Context {
        drivers: s.drivers.clone(),
        sources_dir: s.cfg.sources_dir.clone(),
    };
    let (devices, report) = confvault_inventory::fetch(&ctx, &src, secret.as_deref())
        .await
        .map_err(|e| ApiError {
            status: StatusCode::BAD_GATEWAY,
            message: e.to_string(),
        })?;
    Ok(Json(
        s.store
            .apply_source_devices(&src, &devices, true, report)
            .await?,
    ))
}

/// Webhook for NetBox event rules: any device change schedules a sync of
/// this source within 10 seconds (bursts are coalesced). Requires a webhook
/// secret on the source; the body must be signed with it (NetBox's
/// `X-Hook-Signature`, HMAC-SHA512 hex). No login needed.
///
/// Permission: none; the request must be signed with the source's webhook secret.
#[utoipa::path(post, path = "/sources/{id}/webhook", tag = "sources", security(()), request_body(content = Object, content_type = "application/json"),
    responses((status = 202), (status = 401, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn source_webhook(
    State(s): State<AppState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let not_found = || ApiError::not_found("no such webhook");
    let (_, secret) = s.store.source_secrets(id).await.map_err(|e| match e {
        StoreError::NotFound(_) => not_found(),
        e => e.into(),
    })?;
    let secret = secret.ok_or_else(not_found)?;
    let sig = headers
        .get("x-hook-signature")
        .and_then(|v| v.to_str().ok())
        .and_then(hex_decode)
        .ok_or_else(ApiError::unauthorized)?;
    let mut mac = Hmac::<sha2::Sha512>::new_from_slice(secret.as_bytes())
        .map_err(|_| ApiError::unauthorized())?;
    mac.update(&body);
    mac.verify_slice(&sig)
        .map_err(|_| ApiError::unauthorized())?;
    s.store
        .schedule_source_sync(id, Duration::from_secs(10))
        .await?;
    Ok(StatusCode::ACCEPTED)
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}
