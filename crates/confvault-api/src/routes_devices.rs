//! Devices, backups and stored configuration versions.

use crate::AppState;
use crate::auth::Principal;
use crate::error::{ApiError, ApiResult, ErrorBody};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use confvault_store::{Device, DeviceFilter, NewDevice, Version, unified_diff};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_devices, create_device))
        .routes(routes!(get_device, update_device, delete_device))
        .routes(routes!(trigger_backup))
        .routes(routes!(reset_host_key))
        .routes(routes!(import_devices))
        .routes(routes!(list_versions))
        .routes(routes!(get_version))
        .routes(routes!(diff_versions))
        .routes(routes!(overview))
}

/// Dashboard summary of the devices the caller can see.
///
/// Permission: `devices:read`. Only devices in groups the caller may read are included.
#[utoipa::path(get, path = "/overview", tag = "devices", responses((status = 200, body = confvault_store::Overview)))]
async fn overview(
    State(s): State<AppState>,
    p: Principal,
) -> ApiResult<Json<confvault_store::Overview>> {
    p.require("devices:read")?;
    let mut o = s
        .store
        .overview(p.groups_for("devices:read").as_deref())
        .await?;
    // Counted like the changes list: in groups whose configs the caller reads.
    if p.has("configs:read") {
        let groups = p.groups_for("configs:read");
        o.unreviewed_changes = s.store.unreviewed_count(groups.as_deref()).await?;
        o.noncompliant_devices = s.store.noncompliant_devices(groups.as_deref()).await?;
    }
    Ok(Json(o))
}

#[derive(Deserialize, IntoParams)]
struct ListParams {
    /// Substring of hostname or address.
    q: Option<String>,
    group: Option<String>,
    /// `ok`, `failed`, `never`, `disabled` or `retired`. Retired devices
    /// are listed only with `retired`.
    status: Option<String>,
    #[param(default = 100, maximum = 1000)]
    limit: Option<i64>,
    #[param(default = 0)]
    offset: Option<i64>,
}

#[derive(Serialize, ToSchema)]
struct DevicePage {
    items: Vec<Device>,
    total: i64,
}

/// List devices, filtered by search text, group or status (`ok`, `failed`,
/// `never`, `disabled`, `retired`, `secrets`), one page at a time.
///
/// Permission: `devices:read`. Only devices in groups the caller may read are included.
#[utoipa::path(get, path = "/devices", tag = "devices", params(ListParams),
    responses((status = 200, body = DevicePage), (status = 403, body = ErrorBody)))]
async fn list_devices(
    State(s): State<AppState>,
    p: Principal,
    Query(q): Query<ListParams>,
) -> ApiResult<Json<DevicePage>> {
    p.require("devices:read")?;
    let (items, total) = s
        .store
        .list_devices_page(&DeviceFilter {
            allowed_groups: p.groups_for("devices:read"),
            search: q.q.filter(|s| !s.is_empty()),
            group: q.group,
            status: q.status,
            limit: q.limit.unwrap_or(100),
            offset: q.offset.unwrap_or(0),
        })
        .await?;
    Ok(Json(DevicePage { items, total }))
}

/// Device settings for create and update.
#[derive(Deserialize, ToSchema)]
struct DeviceInput {
    /// IP address or DNS name to connect to.
    host: String,
    port: Option<i32>,
    /// `ssh` (default) or `telnet`.
    transport: Option<String>,
    driver: String,
    /// Device group (default `default`).
    group: Option<String>,
    /// Credential set name; omit to use the set named `default`.
    credential: Option<String>,
    enabled: Option<bool>,
    /// Jump host to reach the device through. Leave it out to keep the
    /// current one; `""` to use the group's (or none). Can be set on
    /// devices from an inventory source too.
    jump_host: Option<String>,
}

#[derive(Deserialize, ToSchema)]
struct NewDeviceInput {
    hostname: String,
    #[serde(flatten)]
    device: DeviceInput,
}

fn validate(s: &AppState, hostname: &str, d: DeviceInput) -> ApiResult<(NewDevice, Option<bool>)> {
    if hostname.is_empty()
        || hostname.len() > 255
        || hostname.chars().any(|c| c.is_whitespace() || c == '/')
    {
        return Err(ApiError::bad_request(
            "hostname must be 1-255 characters without spaces or '/'",
        ));
    }
    if d.host.trim().is_empty() {
        return Err(ApiError::bad_request("host is required"));
    }
    if s.drivers.current().get(&d.driver).is_none() {
        return Err(ApiError::bad_request(format!(
            "unknown driver {:?}",
            d.driver
        )));
    }
    let transport = d.transport.unwrap_or_else(|| "ssh".into());
    if !confvault_core::TRANSPORTS.contains(&transport.as_str()) {
        return Err(ApiError::bad_request(
            "transport must be ssh, telnet or ssh_telnet (SSH, then Telnet)",
        ));
    }
    if d.port.is_some_and(|p| !(1..=65535).contains(&p)) {
        return Err(ApiError::bad_request("port must be 1-65535"));
    }
    Ok((
        NewDevice {
            hostname: hostname.into(),
            host: d.host.trim().into(),
            port: d.port,
            transport,
            driver: d.driver,
            device_group: d
                .group
                .filter(|g| !g.is_empty())
                .unwrap_or_else(|| "default".into()),
            credential: d.credential.filter(|c| !c.is_empty()),
            source: "api".into(),
        },
        d.enabled,
    ))
}

/// Apply a `jump_host` field: `None` keeps the current one, `""` clears it.
async fn apply_jump_host(s: &AppState, hostname: &str, jump: Option<&str>) -> ApiResult<()> {
    if let Some(j) = jump {
        s.store
            .set_device_jump_host(hostname, Some(j).filter(|j| !j.is_empty()))
            .await
            .map_err(|e| match e {
                confvault_store::StoreError::NotFound(m) => {
                    ApiError::bad_request(format!("{m} does not exist"))
                }
                e => e.into(),
            })?;
    }
    Ok(())
}

async fn device_for(s: &AppState, p: &Principal, hostname: &str, perm: &str) -> ApiResult<Device> {
    let d = s.store.device(hostname).await?;
    p.require_in_group(perm, &d.device_group, hostname)?;
    Ok(d)
}

/// Add a device. It is backed up as soon as a worker is free.
///
/// Permission: `devices:write` in the device's group.
#[utoipa::path(post, path = "/devices", tag = "devices", request_body = NewDeviceInput,
    responses((status = 201, body = Device), (status = 400, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn create_device(
    State(s): State<AppState>,
    p: Principal,
    Json(input): Json<NewDeviceInput>,
) -> ApiResult<(StatusCode, Json<Device>)> {
    p.require("devices:write")?;
    let jump = input.device.jump_host.clone();
    if let Some(j) = jump.as_deref().filter(|j| !j.is_empty()) {
        s.store
            .jump_host(j)
            .await
            .map_err(|_| ApiError::bad_request(format!("jump host {j:?} does not exist")))?;
    }
    let (nd, enabled) = validate(&s, &input.hostname, input.device)?;
    if !p.can_in_group("devices:write", &nd.device_group) {
        return Err(ApiError::forbidden(format!(
            "missing permission devices:write for group {:?}",
            nd.device_group
        )));
    }
    s.store.insert_device(&nd).await?;
    if enabled == Some(false) {
        s.store.set_enabled(&nd.hostname, false).await?;
    }
    apply_jump_host(&s, &nd.hostname, jump.as_deref()).await?;
    s.store
        .audit(&p.audit(
            "device.create",
            Some(nd.hostname.clone()),
            Some(serde_json::json!({"group": nd.device_group, "driver": nd.driver})),
        ))
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(s.store.device(&nd.hostname).await?),
    ))
}

/// One device, with its backup status, last error and any secret warnings.
///
/// Permission: `devices:read` in the device's group.
#[utoipa::path(get, path = "/devices/{hostname}", tag = "devices",
    responses((status = 200, body = Device), (status = 404, body = ErrorBody)))]
async fn get_device(
    State(s): State<AppState>,
    p: Principal,
    Path(hostname): Path<String>,
) -> ApiResult<Json<Device>> {
    Ok(Json(device_for(&s, &p, &hostname, "devices:read").await?))
}

/// Change a device's address, driver, group, credential set, interval or
/// enabled state. Devices from an inventory source are changed there.
///
/// Permission: `devices:write` in the device's group, and in the new group if it moves.
#[utoipa::path(put, path = "/devices/{hostname}", tag = "devices", request_body = DeviceInput,
    responses((status = 200, body = Device), (status = 404, body = ErrorBody)))]
async fn update_device(
    State(s): State<AppState>,
    p: Principal,
    Path(hostname): Path<String>,
    Json(input): Json<DeviceInput>,
) -> ApiResult<Json<Device>> {
    let old = device_for(&s, &p, &hostname, "devices:write").await?;
    let jump = input.jump_host.clone();
    let (nd, enabled) = validate(&s, &hostname, input)?;
    if old.source_id.is_some() {
        // Owned by an inventory source: only the local on/off switch may change.
        let same = nd.host == old.host
            && nd.port == old.port
            && nd.transport == old.transport
            && nd.driver == old.driver
            && nd.device_group == old.device_group
            && nd.credential == old.credential;
        if !same {
            return Err(ApiError::conflict(format!(
                "device {hostname:?} is managed by inventory source {:?}; change it there (only `enabled` and `jump_host` can be set here)",
                old.source
            )));
        }
        if let Some(e) = enabled {
            s.store.set_enabled(&hostname, e).await?;
        }
        apply_jump_host(&s, &hostname, jump.as_deref()).await?;
        s.store
            .audit(&p.audit(
                "device.update",
                Some(hostname.clone()),
                Some(serde_json::json!({"enabled": enabled, "jump_host": jump})),
            ))
            .await?;
        return Ok(Json(s.store.device(&hostname).await?));
    }
    if nd.device_group != old.device_group && !p.can_in_group("devices:write", &nd.device_group) {
        return Err(ApiError::forbidden(format!(
            "missing permission devices:write for group {:?}",
            nd.device_group
        )));
    }
    s.store.upsert_device(&nd).await?;
    if let Some(e) = enabled {
        s.store.set_enabled(&hostname, e).await?;
    }
    apply_jump_host(&s, &hostname, jump.as_deref()).await?;
    s.store
        .audit(&p.audit("device.update", Some(hostname.clone()), None))
        .await?;
    Ok(Json(s.store.device(&hostname).await?))
}

/// Delete a device and its whole config history.
///
/// Permission: `devices:write` in the device's group.
#[utoipa::path(delete, path = "/devices/{hostname}", tag = "devices", responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_device(
    State(s): State<AppState>,
    p: Principal,
    Path(hostname): Path<String>,
) -> ApiResult<StatusCode> {
    let d = device_for(&s, &p, &hostname, "devices:write").await?;
    if d.source_id.is_some() && d.retired_at.is_none() {
        return Err(ApiError::conflict(format!(
            "device {hostname:?} is managed by inventory source {:?}; remove it there (retired devices can be deleted)",
            d.source
        )));
    }
    s.store.delete_device(&hostname).await?;
    s.store
        .audit(&p.audit("device.delete", Some(hostname), None))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Back up a device as soon as a worker is free.
///
/// Permission: `devices:backup` in the device's group.
#[utoipa::path(post, path = "/devices/{hostname}/backup", tag = "devices", responses((status = 202), (status = 404, body = ErrorBody), (status = 409, description = "The device is paused", body = ErrorBody)))]
async fn trigger_backup(
    State(s): State<AppState>,
    p: Principal,
    Path(hostname): Path<String>,
) -> ApiResult<StatusCode> {
    device_for(&s, &p, &hostname, "devices:backup").await?;
    s.store.trigger(&hostname).await?;
    s.store
        .audit(&p.audit("device.backup", Some(hostname), None))
        .await?;
    Ok(StatusCode::ACCEPTED)
}

/// Forget the pinned SSH host key (after replacing a device).
///
/// Permission: `devices:write` in the device's group.
#[utoipa::path(post, path = "/devices/{hostname}/reset-host-key", tag = "devices", responses((status = 204), (status = 404, body = ErrorBody)))]
async fn reset_host_key(
    State(s): State<AppState>,
    p: Principal,
    Path(hostname): Path<String>,
) -> ApiResult<StatusCode> {
    let d = device_for(&s, &p, &hostname, "devices:write").await?;
    s.store.reset_host_key(&hostname).await?;
    s.store
        .audit(&p.audit(
            "device.reset_host_key",
            Some(hostname),
            Some(serde_json::json!({"old_key": d.host_key})),
        ))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ImportRow {
    hostname: String,
    host: String,
    driver: String,
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    port: Option<i32>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    credential: Option<String>,
    #[serde(default)]
    jump_host: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct ImportResult {
    imported: usize,
}

/// Add or update devices from CSV (`text/csv` body). Columns:
/// `hostname,host,driver` and optional `transport,port,group,credential,jump_host`.
/// An empty `jump_host` keeps the device's current one.
/// All rows are validated before any is saved.
///
/// Permission: `devices:write` in each imported device's group.
#[utoipa::path(post, path = "/devices/import", tag = "devices", request_body(content = String, content_type = "text/csv"),
    responses((status = 200, body = ImportResult), (status = 400, body = ErrorBody)))]
async fn import_devices(
    State(s): State<AppState>,
    p: Principal,
    body: String,
) -> ApiResult<Json<ImportResult>> {
    p.require("devices:write")?;
    let mut rdr = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .from_reader(body.as_bytes());
    let headers = rdr
        .headers()
        .map_err(|e| ApiError::bad_request(format!("CSV: {e}")))?
        .clone();
    if headers.iter().any(|h| h.contains("password")) {
        return Err(ApiError::bad_request(
            "password columns are not accepted; use credential sets",
        ));
    }
    let jump_hosts: std::collections::HashSet<String> = s
        .store
        .list_jump_hosts()
        .await?
        .into_iter()
        .map(|j| j.name)
        .collect();
    let mut devices = Vec::new();
    for (i, row) in rdr.deserialize::<ImportRow>().enumerate() {
        let line = i + 2;
        let r = row.map_err(|e| ApiError::bad_request(format!("line {line}: {e}")))?;
        let (nd, _) = validate(
            &s,
            &r.hostname,
            DeviceInput {
                host: r.host,
                port: r.port,
                transport: r.transport.filter(|t| !t.is_empty()),
                driver: r.driver,
                group: r.group,
                credential: r.credential,
                enabled: None,
                jump_host: None,
            },
        )
        .map_err(|e| ApiError::bad_request(format!("line {line}: {}", e.message)))?;
        if let Some(j) = r.jump_host.as_deref().filter(|j| !j.is_empty())
            && !jump_hosts.contains(j)
        {
            return Err(ApiError::bad_request(format!(
                "line {line}: jump host {j:?} does not exist"
            )));
        }
        if !p.can_in_group("devices:write", &nd.device_group) {
            return Err(ApiError::forbidden(format!(
                "line {line}: missing permission devices:write for group {:?}",
                nd.device_group
            )));
        }
        if let Ok(existing) = s.store.device(&nd.hostname).await
            && !p.can_in_group("devices:write", &existing.device_group)
        {
            return Err(ApiError::forbidden(format!(
                "line {line}: device {:?} belongs to a group you cannot change",
                nd.hostname
            )));
        }
        if let Ok(existing) = s.store.device(&nd.hostname).await
            && existing.source_id.is_some()
        {
            return Err(ApiError::conflict(format!(
                "line {line}: device {:?} is managed by inventory source {:?}",
                nd.hostname, existing.source
            )));
        }
        devices.push((nd, r.jump_host));
    }
    for (mut nd, jump) in devices.iter().cloned() {
        nd.source = "csv".into();
        s.store.upsert_device(&nd).await?;
        apply_jump_host(&s, &nd.hostname, jump.as_deref()).await?;
    }
    s.store
        .audit(&p.audit(
            "device.import",
            None,
            Some(serde_json::json!({"count": devices.len()})),
        ))
        .await?;
    Ok(Json(ImportResult {
        imported: devices.len(),
    }))
}

/// The device's stored config versions, newest first, with lines added and
/// removed.
///
/// Permission: `configs:read` in the device's group.
#[utoipa::path(get, path = "/devices/{hostname}/versions", tag = "configs",
    responses((status = 200, body = Vec<Version>), (status = 404, body = ErrorBody)))]
async fn list_versions(
    State(s): State<AppState>,
    p: Principal,
    Path(hostname): Path<String>,
) -> ApiResult<Json<Vec<Version>>> {
    device_for(&s, &p, &hostname, "configs:read").await?;
    Ok(Json(s.store.versions(&hostname).await?))
}

#[derive(Serialize, ToSchema)]
struct VersionContent {
    seq: i32,
    content: String,
}

/// A stored config. Use `latest` as the version for the newest one.
///
/// Permission: `configs:read` in the device's group.
#[utoipa::path(get, path = "/devices/{hostname}/versions/{version}", tag = "configs",
    params(("hostname" = String, Path), ("version" = String, Path, description = "Version number or `latest`")),
    responses((status = 200, body = VersionContent), (status = 404, body = ErrorBody)))]
async fn get_version(
    State(s): State<AppState>,
    p: Principal,
    Path((hostname, version)): Path<(String, String)>,
) -> ApiResult<Json<VersionContent>> {
    device_for(&s, &p, &hostname, "configs:read").await?;
    let seq = parse_version(&version)?;
    let (seq, content) = s.store.version_content(&hostname, seq).await?;
    Ok(Json(VersionContent { seq, content }))
}

fn parse_version(v: &str) -> ApiResult<Option<i32>> {
    if v == "latest" {
        return Ok(None);
    }
    v.parse()
        .map(Some)
        .map_err(|_| ApiError::bad_request("version must be a number or `latest`"))
}

#[derive(Deserialize, IntoParams)]
struct DiffParams {
    /// Older version (default: the newest one stored before `to`).
    from: Option<i32>,
    /// Newer version (default: latest).
    to: Option<i32>,
}

#[derive(Serialize, ToSchema)]
struct Diff {
    from: i32,
    to: i32,
    /// Unified diff (`git diff` format); empty when identical.
    unified: String,
}

/// Unified diff between two versions (`from` and `to`; default: the latest
/// and the one before).
///
/// Permission: `configs:read` in the device's group.
#[utoipa::path(get, path = "/devices/{hostname}/diff", tag = "configs", params(DiffParams),
    responses((status = 200, body = Diff), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn diff_versions(
    State(s): State<AppState>,
    p: Principal,
    Path(hostname): Path<String>,
    Query(q): Query<DiffParams>,
) -> ApiResult<Json<Diff>> {
    device_for(&s, &p, &hostname, "configs:read").await?;
    let (to, new) = s.store.version_content(&hostname, q.to).await?;
    let (from, old) = match q.from {
        Some(from) => s.store.version_content(&hostname, Some(from)).await?,
        None => s
            .store
            .version_before(&hostname, to)
            .await?
            .ok_or_else(|| ApiError::bad_request("there is no earlier version to compare with"))?,
    };
    let unified = unified_diff(
        &old,
        &new,
        &format!("{hostname} v{from}"),
        &format!("{hostname} v{to}"),
    );
    Ok(Json(Diff { from, to, unified }))
}
