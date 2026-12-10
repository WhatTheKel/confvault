//! Device groups: live counts and the per-group concurrency limit.

use crate::AppState;
use crate::auth::Principal;
use crate::error::{ApiError, ApiResult, ErrorBody};
use axum::Json;
use axum::extract::{Path, State};
use confvault_store::DeviceGroup;
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_groups))
        .routes(routes!(set_group))
}

/// Groups the caller can read devices in, with device, running and waiting
/// counts.
///
/// Permission: `devices:read`. Only devices in groups the caller may read are included.
#[utoipa::path(get, path = "/groups", tag = "devices", responses((status = 200, body = Vec<DeviceGroup>)))]
async fn list_groups(State(s): State<AppState>, p: Principal) -> ApiResult<Json<Vec<DeviceGroup>>> {
    p.require("devices:read")?;
    let scope = p.groups_for("devices:read");
    Ok(Json(s.store.device_groups(scope.as_deref()).await?))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct GroupBody {
    /// Most devices of the group backed up at the same time, across all
    /// workers; `null` removes the limit, leaving it out keeps it.
    #[serde(default, deserialize_with = "crate::present")]
    #[schema(value_type = Option<i32>)]
    max_concurrent: Option<Option<i32>>,
    /// Jump host the group's devices go through, unless a device names its
    /// own; `null` removes it, leaving it out keeps it.
    #[serde(default, deserialize_with = "crate::present")]
    #[schema(value_type = Option<String>)]
    jump_host: Option<Option<String>>,
}

/// Change a group's settings: its concurrency limit and default jump host.
/// The group need not have devices yet.
///
/// Permission: `settings:write`.
#[utoipa::path(put, path = "/groups/{name}", tag = "devices", request_body = GroupBody,
    responses((status = 200, body = DeviceGroup), (status = 400, body = ErrorBody)))]
async fn set_group(
    State(s): State<AppState>,
    p: Principal,
    Path(name): Path<String>,
    Json(b): Json<GroupBody>,
) -> ApiResult<Json<DeviceGroup>> {
    p.require("settings:write")?;
    if name.trim().is_empty() || name.len() > 200 {
        return Err(ApiError::bad_request("invalid group name"));
    }
    if let Some(Some(n)) = b.max_concurrent
        && !(1..=100_000).contains(&n)
    {
        return Err(ApiError::bad_request(
            "max_concurrent must be between 1 and 100000",
        ));
    }
    if let Some(max) = b.max_concurrent {
        s.store
            .set_group_limit(&name, max, Some(&p.username))
            .await?;
        s.store
            .audit(&p.audit(
                "group.limit",
                Some(name.clone()),
                Some(serde_json::json!({ "max_concurrent": max })),
            ))
            .await?;
    }
    if let Some(jump) = b.jump_host {
        let jump = jump.filter(|j| !j.is_empty());
        s.store
            .set_group_jump_host(&name, jump.as_deref(), Some(&p.username))
            .await?;
        s.store
            .audit(&p.audit(
                "group.jump_host",
                Some(name.clone()),
                Some(serde_json::json!({ "jump_host": jump })),
            ))
            .await?;
    }
    let groups = s
        .store
        .device_groups(Some(std::slice::from_ref(&name)))
        .await?;
    Ok(Json(groups.into_iter().next().unwrap_or(DeviceGroup {
        name,
        devices: 0,
        running: 0,
        waiting: 0,
        max_concurrent: None,
        jump_host: None,
        updated_at: None,
        updated_by: None,
    })))
}
