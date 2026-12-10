//! Fleet-wide figures for the Prometheus `/metrics` endpoint.

use crate::{Result, Store};

/// One device group's state, as of now.
#[derive(Debug, sqlx::FromRow)]
pub struct GroupMetrics {
    pub name: String,
    /// Active devices by last result.
    pub ok: i64,
    pub failed: i64,
    pub never: i64,
    /// Active devices switched off.
    pub disabled: i64,
    /// Devices being backed up now (holding an unexpired lease).
    pub running: i64,
    /// Enabled devices whose next backup is overdue and not yet claimed.
    pub due: i64,
    /// Devices whose newest backup has lines that look like secrets.
    pub secret_warnings: i64,
    /// Seconds since the oldest last good backup of an enabled device
    /// (devices never backed up count from when they were added).
    pub oldest_success_age_s: Option<f64>,
    /// Config changes stored in the last hour (first versions excluded).
    pub changes_1h: i64,
}

impl Store {
    /// One row per device group with active devices.
    pub async fn group_metrics(&self) -> Result<Vec<GroupMetrics>> {
        Ok(sqlx::query_as(
            "SELECT d.device_group AS name,
                    count(*) FILTER (WHERE enabled AND last_status = 'ok') AS ok,
                    count(*) FILTER (WHERE enabled AND last_status = 'failed') AS failed,
                    count(*) FILTER (WHERE enabled AND last_status IS NULL) AS never,
                    count(*) FILTER (WHERE NOT enabled) AS disabled,
                    count(*) FILTER (WHERE leased_by IS NOT NULL AND lease_until > now()) AS running,
                    count(*) FILTER (WHERE enabled AND next_run_at <= now()
                                       AND (lease_until IS NULL OR lease_until < now())) AS due,
                    count(*) FILTER (WHERE secret_warnings IS NOT NULL) AS secret_warnings,
                    extract(epoch FROM now() - min(coalesce(last_success_at, created_at))
                                               FILTER (WHERE enabled))::float8 AS oldest_success_age_s,
                    coalesce(max(c.n), 0) AS changes_1h
             FROM devices d
             LEFT JOIN (
                 SELECT d2.device_group, count(*) AS n
                 FROM config_versions v JOIN devices d2 ON d2.id = v.device_id
                 WHERE v.seq > 1 AND v.created_at > now() - interval '1 hour'
                 GROUP BY d2.device_group
             ) c ON c.device_group = d.device_group
             WHERE d.retired_at IS NULL
             GROUP BY d.device_group
             ORDER BY d.device_group",
        )
        .fetch_all(&self.pool)
        .await?)
    }
}
