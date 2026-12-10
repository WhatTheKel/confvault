//! Reviewing configuration changes, and change windows (expected changes).

use crate::AppState;
use crate::auth::Principal;
use crate::error::{ApiError, ApiResult, ErrorBody};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use confvault_store::{ChangeFilter, ChangeWindow, ConfigChange, NewChangeWindow, ReviewSelection};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_changes))
        .routes(routes!(review))
        .routes(routes!(list_windows, create_window))
        .routes(routes!(delete_window))
}

#[derive(Deserialize, IntoParams)]
struct ChangeParams {
    /// Only this device group.
    group: Option<String>,
    /// `false`: only changes still to review; `true`: only reviewed ones.
    reviewed: Option<bool>,
    /// At most this many (1 to 500, default 100).
    limit: Option<i64>,
}

#[derive(Serialize, ToSchema)]
struct ChangeList {
    changes: Vec<ConfigChange>,
    /// More changes match than were returned.
    more: bool,
    /// Changes still to review, in every group the caller can read.
    unreviewed: i64,
}

/// Configuration changes (versions after a device's first), newest first.
///
/// Permission: `configs:read`; only changes in groups where it is granted.
#[utoipa::path(get, path = "/changes", tag = "configs", params(ChangeParams),
    responses((status = 200, body = ChangeList)))]
async fn list_changes(
    State(s): State<AppState>,
    p: Principal,
    Query(q): Query<ChangeParams>,
) -> ApiResult<Json<ChangeList>> {
    p.require("configs:read")?;
    let allowed = p.groups_for("configs:read");
    let (changes, more) = s
        .store
        .changes(&ChangeFilter {
            allowed_groups: allowed.clone(),
            group: q.group,
            reviewed: q.reviewed,
            limit: q.limit.unwrap_or(100).clamp(1, 500),
        })
        .await?;
    let unreviewed = s.store.unreviewed_count(allowed.as_deref()).await?;
    Ok(Json(ChangeList {
        changes,
        more,
        unreviewed,
    }))
}

#[derive(Deserialize, ToSchema)]
struct ChangeRef {
    hostname: String,
    seq: i32,
}

/// Choose exactly one of `changes`, `hostname`, `group` or `all`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct ReviewRequest {
    /// Particular changes.
    changes: Option<Vec<ChangeRef>>,
    /// Every change of this device still to review.
    hostname: Option<String>,
    /// Every change in this group still to review.
    group: Option<String>,
    /// Every change still to review (in the caller's groups).
    #[serde(default)]
    all: bool,
    /// Why, e.g. a ticket number.
    note: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct ReviewResult {
    /// Changes marked reviewed (already reviewed ones are left as they were).
    reviewed: u64,
}

/// Mark changes reviewed.
///
/// Permission: `changes:review`; only changes in groups where it is granted.
#[utoipa::path(post, path = "/changes/review", tag = "configs", request_body = ReviewRequest,
    responses((status = 200, body = ReviewResult), (status = 400, body = ErrorBody)))]
async fn review(
    State(s): State<AppState>,
    p: Principal,
    Json(r): Json<ReviewRequest>,
) -> ApiResult<Json<ReviewResult>> {
    p.require("changes:review")?;
    let chosen = [
        r.changes.is_some(),
        r.hostname.is_some(),
        r.group.is_some(),
        r.all,
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if chosen != 1 {
        return Err(ApiError::bad_request(
            "choose exactly one of changes, hostname, group or all",
        ));
    }
    let note = r.note.as_deref().map(str::trim).filter(|n| !n.is_empty());
    if note.is_some_and(|n| n.len() > 500) {
        return Err(ApiError::bad_request(
            "the note can be at most 500 characters",
        ));
    }
    if r.changes
        .as_ref()
        .is_some_and(|c| c.is_empty() || c.len() > 1000)
    {
        return Err(ApiError::bad_request("give 1 to 1000 changes"));
    }
    let sel = ReviewSelection {
        allowed_groups: p.groups_for("changes:review"),
        items: r
            .changes
            .map(|c| c.into_iter().map(|c| (c.hostname, c.seq)).collect()),
        hostname: r.hostname,
        group: r.group,
    };
    let n = s.store.review_changes(&sel, &p.username, note).await?;
    s.store
        .audit(&p.audit(
            "changes.review",
            sel.hostname.clone(),
            Some(serde_json::json!({
                "changes": sel.items.as_ref().map(|i| i.iter().map(|(h, s)| format!("{h}#{s}")).collect::<Vec<_>>()),
                "group": sel.group,
                "all": r.all,
                "note": note,
                "reviewed": n,
            })),
        ))
        .await?;
    Ok(Json(ReviewResult { reviewed: n }))
}

/// Change windows: open, planned, and ended in the last 30 days.
///
/// Permission: `configs:read`.
#[utoipa::path(get, path = "/change-windows", tag = "configs",
    responses((status = 200, body = Vec<ChangeWindow>)))]
async fn list_windows(
    State(s): State<AppState>,
    p: Principal,
) -> ApiResult<Json<Vec<ChangeWindow>>> {
    p.require("configs:read")?;
    let allowed = p.groups_for("configs:read");
    let mut windows = s.store.change_windows().await?;
    if let Some(allowed) = allowed {
        windows.retain(|w| {
            w.groups
                .as_ref()
                .is_some_and(|g| g.iter().all(|g| allowed.contains(g)))
        });
    }
    Ok(Json(windows))
}

/// The caller may act on a window covering `groups` (`None` = every group).
fn check_scope(p: &Principal, groups: Option<&[String]>) -> ApiResult<()> {
    match (p.groups_for("changes:review"), groups) {
        (None, _) => Ok(()),
        (Some(_), None) => Err(ApiError::forbidden(
            "a window for every group needs changes:review in every group",
        )),
        (Some(allowed), Some(gs)) => match gs.iter().find(|g| !allowed.contains(g)) {
            Some(g) => Err(ApiError::forbidden(format!(
                "missing permission changes:review for group {g:?}"
            ))),
            None => Ok(()),
        },
    }
}

/// Plan a change window: changes saved in it are marked reviewed with its
/// note and send no change notification. Leave `groups` out for every group
/// and `hostnames` out for every device of those groups.
///
/// Permission: `changes:review` in every group it covers.
#[utoipa::path(post, path = "/change-windows", tag = "configs", request_body = NewChangeWindow,
    responses((status = 201, body = ChangeWindow), (status = 400, body = ErrorBody)))]
async fn create_window(
    State(s): State<AppState>,
    p: Principal,
    Json(w): Json<NewChangeWindow>,
) -> ApiResult<(StatusCode, Json<ChangeWindow>)> {
    p.require("changes:review")?;
    let groups = w.groups.as_ref().filter(|g| !g.is_empty());
    check_scope(&p, groups.map(Vec::as_slice))?;
    let created = s.store.create_change_window(&w, &p.username).await?;
    s.store
        .audit(&p.audit(
            "change_window.create",
            None,
            Some(serde_json::to_value(&created).unwrap_or_default()),
        ))
        .await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// Delete a change window. Changes it already marked stay reviewed.
///
/// Permission: `changes:review` in every group it covers.
#[utoipa::path(delete, path = "/change-windows/{id}", tag = "configs",
    responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_window(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    p.require("changes:review")?;
    let w = s.store.change_window(id).await?;
    check_scope(&p, w.groups.as_deref())?;
    s.store.delete_change_window(id).await?;
    s.store
        .audit(&p.audit(
            "change_window.delete",
            None,
            Some(serde_json::to_value(&w).unwrap_or_default()),
        ))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
