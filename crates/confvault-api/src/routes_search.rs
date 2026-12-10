//! Search inside configurations.

use crate::AppState;
use crate::auth::Principal;
use crate::error::{ApiResult, ErrorBody};
use axum::Json;
use axum::extract::{Query, State};
use confvault_store::{SearchPage, SearchQuery};
use serde::Deserialize;
use utoipa::IntoParams;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(search_configs))
}

#[derive(Deserialize, IntoParams)]
struct SearchParams {
    /// Text to find (at least 3 characters), or a regular expression with
    /// `regex=true`. Case is ignored; matches are within one line.
    q: String,
    #[param(default = false)]
    regex: Option<bool>,
    /// Only this device group.
    group: Option<String>,
    #[param(default = 50, maximum = 200)]
    limit: Option<i64>,
}

/// Find devices whose newest configuration contains some text, with the
/// matching lines, sorted by hostname. When more devices match than
/// `limit`, `more` is true and the page holds the first ones found (not
/// the first by name): narrow the search. Retired devices are not searched. Stored configurations
/// have passwords hidden unless full backups were chosen, and search sees
/// only what is stored.
///
/// Permission: `configs:read`. Only devices in groups the caller may read configs of are searched.
#[utoipa::path(get, path = "/search", tag = "configs", params(SearchParams),
    responses((status = 200, body = SearchPage), (status = 400, body = ErrorBody)))]
async fn search_configs(
    State(s): State<AppState>,
    p: Principal,
    Query(q): Query<SearchParams>,
) -> ApiResult<Json<SearchPage>> {
    p.require("configs:read")?;
    Ok(Json(
        s.store
            .search_configs(&SearchQuery {
                text: q.q,
                regex: q.regex.unwrap_or(false),
                allowed_groups: p.groups_for("configs:read"),
                group: q.group.filter(|g| !g.is_empty()),
                limit: q.limit.unwrap_or(50),
            })
            .await?,
    ))
}
