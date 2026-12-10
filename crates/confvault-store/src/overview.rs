//! Dashboard summary.

use crate::{Result, Store};
use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct StatusCounts {
    /// Active (not retired) devices.
    pub total: i64,
    pub ok: i64,
    pub failed: i64,
    pub never: i64,
    pub disabled: i64,
    pub retired: i64,
    /// Config changes stored in the last 24 hours.
    pub changes_24h: i64,
    /// Devices whose latest backup has lines that look like secrets.
    pub secret_warnings: i64,
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct GroupCount {
    pub name: String,
    pub devices: i64,
    pub failed: i64,
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct RecentChange {
    pub hostname: String,
    pub device_group: String,
    pub seq: i32,
    pub lines_added: i32,
    pub lines_removed: i32,
    pub created_at: DateTime<Utc>,
    pub reviewed: bool,
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct RecentFailure {
    pub hostname: String,
    pub device_group: String,
    pub last_error: Option<String>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub consecutive_failures: i32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Overview {
    pub counts: StatusCounts,
    pub groups: Vec<GroupCount>,
    /// Latest config changes (first version of a device excluded).
    pub recent_changes: Vec<RecentChange>,
    /// Changes still to review, in groups whose configs the caller can read.
    pub unreviewed_changes: i64,
    /// Devices failing a compliance rule, in groups whose configs the
    /// caller can read.
    pub noncompliant_devices: i64,
    /// Devices failing now, most recent first.
    pub failures: Vec<RecentFailure>,
}

impl Store {
    /// Summary of the devices in `groups` (`None` = all).
    pub async fn overview(&self, groups: Option<&[String]>) -> Result<Overview> {
        let groups = groups.map(<[String]>::to_vec);
        let counts: StatusCounts = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE retired_at IS NULL) AS total,
                    count(*) FILTER (WHERE retired_at IS NULL AND last_status = 'ok') AS ok,
                    count(*) FILTER (WHERE retired_at IS NULL AND last_status = 'failed') AS failed,
                    count(*) FILTER (WHERE retired_at IS NULL AND last_status IS NULL) AS never,
                    count(*) FILTER (WHERE retired_at IS NULL AND NOT enabled) AS disabled,
                    count(*) FILTER (WHERE retired_at IS NOT NULL) AS retired,
                    count(*) FILTER (WHERE retired_at IS NULL AND secret_warnings IS NOT NULL) AS secret_warnings,
                    (SELECT count(*) FROM config_versions v JOIN devices d2 ON d2.id = v.device_id
                      WHERE v.seq > 1 AND v.created_at > now() - interval '24 hours'
                        AND ($1::text[] IS NULL OR d2.device_group = ANY($1))) AS changes_24h
             FROM devices WHERE $1::text[] IS NULL OR device_group = ANY($1)",
        )
        .bind(&groups)
        .fetch_one(&self.pool)
        .await?;
        let groups_list: Vec<GroupCount> = sqlx::query_as(
            "SELECT device_group AS name, count(*) AS devices, count(*) FILTER (WHERE last_status = 'failed') AS failed
             FROM devices WHERE retired_at IS NULL AND ($1::text[] IS NULL OR device_group = ANY($1))
             GROUP BY device_group ORDER BY device_group",
        )
        .bind(&groups)
        .fetch_all(&self.pool)
        .await?;
        let recent_changes: Vec<RecentChange> = sqlx::query_as(
            "SELECT d.hostname, d.device_group, v.seq, v.lines_added, v.lines_removed, v.created_at,
                    v.reviewed_at IS NOT NULL AS reviewed
             FROM config_versions v JOIN devices d ON d.id = v.device_id
             WHERE v.seq > 1 AND ($1::text[] IS NULL OR d.device_group = ANY($1))
             ORDER BY v.created_at DESC, v.id DESC LIMIT 12",
        )
        .bind(&groups)
        .fetch_all(&self.pool)
        .await?;
        let failures: Vec<RecentFailure> = sqlx::query_as(
            "SELECT hostname, device_group, last_error, last_attempt_at, consecutive_failures
             FROM devices WHERE last_status = 'failed' AND retired_at IS NULL AND enabled
               AND ($1::text[] IS NULL OR device_group = ANY($1))
             ORDER BY last_attempt_at DESC NULLS LAST LIMIT 12",
        )
        .bind(&groups)
        .fetch_all(&self.pool)
        .await?;
        Ok(Overview {
            counts,
            groups: groups_list,
            recent_changes,
            unreviewed_changes: 0,
            noncompliant_devices: 0,
            failures,
        })
    }
}
