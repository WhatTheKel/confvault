//! Device groups: per-group settings (the concurrency limit) and live counts.

use crate::{Result, Store, StoreError};
use chrono::{DateTime, Utc};

#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema, sqlx::FromRow)]
pub struct DeviceGroup {
    pub name: String,
    /// Active (not retired) devices.
    pub devices: i64,
    /// Devices being backed up right now.
    pub running: i64,
    /// Devices due and waiting for a worker (or for a free slot in this
    /// group).
    pub waiting: i64,
    /// Most devices of this group backed up at the same time; `null` = no
    /// limit beyond the workers' own concurrency.
    pub max_concurrent: Option<i32>,
    /// Jump host the group's devices go through, unless a device names its own.
    pub jump_host: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
    pub updated_by: Option<String>,
}

impl Store {
    /// Every group that has devices or a setting, limited to `groups`
    /// (`None` = all).
    pub async fn device_groups(&self, groups: Option<&[String]>) -> Result<Vec<DeviceGroup>> {
        Ok(sqlx::query_as(
            "WITH counts AS (
                SELECT device_group AS name,
                       count(*) FILTER (WHERE retired_at IS NULL) AS devices,
                       count(*) FILTER (WHERE leased_by IS NOT NULL AND lease_until > now()) AS running,
                       count(*) FILTER (WHERE enabled AND retired_at IS NULL AND next_run_at <= now()
                                        AND (lease_until IS NULL OR lease_until < now())) AS waiting
                FROM devices GROUP BY device_group
            )
            SELECT COALESCE(c.name, g.name) AS name,
                   COALESCE(c.devices, 0) AS devices, COALESCE(c.running, 0) AS running,
                   COALESCE(c.waiting, 0) AS waiting,
                   g.max_concurrent, j.name AS jump_host, g.updated_at, g.updated_by
            FROM counts c FULL JOIN device_groups g ON g.name = c.name
            LEFT JOIN jump_hosts j ON j.id = g.jump_host_id
            WHERE $1::text[] IS NULL OR COALESCE(c.name, g.name) = ANY($1)
            ORDER BY 1",
        )
        .bind(groups)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Set (or with `None`, remove) a group's concurrency limit.
    pub async fn set_group_limit(
        &self,
        name: &str,
        max: Option<i32>,
        by: Option<&str>,
    ) -> Result<()> {
        match max {
            Some(n) if n < 1 => Err(StoreError::Conflict("the limit must be at least 1".into())),
            Some(n) => {
                sqlx::query(
                    "INSERT INTO device_groups (name, max_concurrent, updated_by) VALUES ($1, $2, $3)
                     ON CONFLICT (name) DO UPDATE SET max_concurrent = $2, updated_by = $3, updated_at = now()",
                )
                .bind(name)
                .bind(n)
                .bind(by)
                .execute(&self.pool)
                .await?;
                Ok(())
            }
            None => {
                sqlx::query(
                    "UPDATE device_groups SET max_concurrent = NULL, updated_by = $2, updated_at = now()
                     WHERE name = $1",
                )
                .bind(name)
                .bind(by)
                .execute(&self.pool)
                .await?;
                self.drop_empty_group_rows().await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{NewDevice, testing};
    use std::collections::HashMap;
    use std::time::Duration;

    #[tokio::test]
    async fn group_limits_cap_concurrent_claims_across_workers() {
        let Some(s) = testing::store().await else {
            return;
        };
        s.upsert_credential("default", "admin", "pw", None)
            .await
            .unwrap();
        for (prefix, group, n) in [("br", "branch", 10), ("core", "core", 10)] {
            for i in 0..n {
                s.upsert_device(&NewDevice {
                    hostname: format!("{prefix}{i}"),
                    host: "192.0.2.1".into(),
                    port: None,
                    transport: "ssh".into(),
                    driver: "cisco_ios".into(),
                    device_group: group.into(),
                    credential: None,
                    source: "local".into(),
                })
                .await
                .unwrap();
            }
        }
        s.set_group_limit("branch", Some(3), Some("t"))
            .await
            .unwrap();
        assert!(s.set_group_limit("branch", Some(0), None).await.is_err());

        // Eight workers race for everything at once: the branch group never
        // gets more than 3 running; core is unlimited.
        let mut set = tokio::task::JoinSet::new();
        for w in 0..8 {
            let s = s.clone();
            set.spawn(async move {
                let worker = format!("w{w}");
                let jobs = s
                    .claim_due(&worker, 100, Duration::from_secs(60))
                    .await
                    .unwrap();
                jobs.into_iter()
                    .map(move |j| (worker.clone(), j))
                    .collect::<Vec<_>>()
            });
        }
        let claims: Vec<_> = set.join_all().await.into_iter().flatten().collect();
        let mut per_group: HashMap<String, usize> = HashMap::new();
        for (_, j) in &claims {
            *per_group.entry(j.device.device_group.clone()).or_default() += 1;
        }
        assert_eq!(per_group.get("branch"), Some(&3), "{per_group:?}");
        assert_eq!(per_group.get("core"), Some(&10), "{per_group:?}");

        let g = s.device_groups(None).await.unwrap();
        let branch = g.iter().find(|g| g.name == "branch").unwrap();
        assert_eq!(
            (
                branch.devices,
                branch.running,
                branch.waiting,
                branch.max_concurrent
            ),
            (10, 3, 7, Some(3))
        );

        // A finished backup frees one slot.
        let (worker, done) = claims
            .iter()
            .find(|(_, j)| j.device.device_group == "branch")
            .unwrap();
        s.finish_failure(
            done.device.id,
            worker,
            "x",
            Duration::ZERO,
            chrono::Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .unwrap();
        let next = s
            .claim_due("w9", 100, Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].device.device_group, "branch");

        // Removing the limit releases the rest; scoped listing.
        s.set_group_limit("branch", None, None).await.unwrap();
        let rest = s
            .claim_due("w9", 100, Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(rest.len(), 6);
        let only = s.device_groups(Some(&["core".to_string()])).await.unwrap();
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].max_concurrent, None);
    }
}
