//! Retention: pruning old config versions and long-retired devices, and
//! freeing stored contents nothing refers to any more.
//!
//! The newest version of every device is never removed.

use crate::{Result, Store, StoreError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// What to keep. Every limit is optional; an empty policy keeps everything.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RetentionPolicy {
    /// Remove versions older than this many days...
    pub max_age_days: Option<i32>,
    /// ...but always keep at least this many of each device's newest
    /// versions, however old.
    pub min_versions: Option<i32>,
    /// Keep at most this many versions per device.
    pub max_versions: Option<i32>,
    /// Delete devices (and their history) retired by an inventory source
    /// this many days ago.
    pub retired_device_days: Option<i32>,
}

impl RetentionPolicy {
    pub fn validate(&self) -> std::result::Result<(), String> {
        let check = |v: Option<i32>, what: &str, max: i32| match v {
            Some(n) if !(1..=max).contains(&n) => {
                Err(format!("{what} must be between 1 and {max}"))
            }
            _ => Ok(()),
        };
        check(self.max_age_days, "max_age_days", 36_500)?;
        check(self.min_versions, "min_versions", 1_000_000)?;
        check(self.max_versions, "max_versions", 1_000_000)?;
        check(self.retired_device_days, "retired_device_days", 36_500)?;
        if let (Some(min), Some(max)) = (self.min_versions, self.max_versions)
            && min > max
        {
            return Err("min_versions cannot be more than max_versions".into());
        }
        if self.min_versions.is_some() && self.max_age_days.is_none() {
            return Err("min_versions only applies together with max_age_days".into());
        }
        Ok(())
    }
}

/// What a prune removed (or, for a preview, would remove).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PruneReport {
    pub versions: i64,
    pub devices: i64,
    /// Stored config contents freed (only counted by a real run).
    pub blobs: i64,
    pub took_ms: i64,
    pub finished_at: DateTime<Utc>,
}

const POLICY_KEY: &str = "retention";
const LAST_RUN_KEY: &str = "retention_last_run";
/// Arbitrary constant: one pruner at a time across all workers.
pub(crate) const LOCK_ID: i64 = 0x636f_6e66_7661_7531;
/// Devices per batch: keeps each delete transaction short.
const DEVICE_BATCH: i64 = 1_000;
const BLOB_BATCH: i64 = 5_000;

/// Which versions a policy removes, for devices with ids in `($4, $5]`.
/// Parameters: $1 max_age_days, $2 min_versions, $3 max_versions.
const DOOMED: &str = "
    SELECT id FROM (
        SELECT id, created_at,
               row_number() OVER (PARTITION BY device_id ORDER BY seq DESC) AS rank
        FROM config_versions WHERE device_id > $4 AND device_id <= $5
    ) r
    WHERE rank > 1 AND (
        ($3::int IS NOT NULL AND rank > $3)
        OR ($1::int IS NOT NULL AND created_at < now() - make_interval(days => $1)
            AND rank > COALESCE($2, 1))
    )";

impl Store {
    pub async fn retention_policy(&self) -> Result<RetentionPolicy> {
        Ok(self.setting(POLICY_KEY).await?.unwrap_or_default())
    }

    pub async fn set_retention_policy(&self, p: &RetentionPolicy, by: Option<&str>) -> Result<()> {
        p.validate().map_err(StoreError::Conflict)?;
        self.put_setting(POLICY_KEY, p, by).await
    }

    pub async fn last_prune(&self) -> Result<Option<PruneReport>> {
        self.setting(LAST_RUN_KEY).await
    }

    pub(crate) async fn setting<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<T>> {
        let v: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?;
        v.map(|v| {
            serde_json::from_value(v)
                .map_err(|e| StoreError::Corrupt(format!("setting {key}: {e}")))
        })
        .transpose()
    }

    pub(crate) async fn put_setting<T: Serialize>(
        &self,
        key: &str,
        v: &T,
        by: Option<&str>,
    ) -> Result<()> {
        let v = serde_json::to_value(v).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        sqlx::query(
            "INSERT INTO settings (key, value, updated_by) VALUES ($1, $2, $3)
             ON CONFLICT (key) DO UPDATE SET value = $2, updated_by = $3, updated_at = now()",
        )
        .bind(key)
        .bind(v)
        .bind(by)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Count what `policy` would remove now, without changing anything.
    pub async fn preview_prune(&self, policy: &RetentionPolicy) -> Result<PruneReport> {
        policy.validate().map_err(StoreError::Conflict)?;
        let started = Instant::now();
        let mut report = PruneReport::default();
        for (lo, hi) in self.device_batches().await? {
            report.versions += sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
                "SELECT count(*) FROM ({DOOMED}) d"
            )))
            .bind(policy.max_age_days)
            .bind(policy.min_versions)
            .bind(policy.max_versions)
            .bind(lo)
            .bind(hi)
            .fetch_one(&self.pool)
            .await?;
        }
        if let Some(days) = policy.retired_device_days {
            report.devices = sqlx::query_scalar(
                "SELECT count(*) FROM devices WHERE retired_at < now() - make_interval(days => $1)",
            )
            .bind(days)
            .fetch_one(&self.pool)
            .await?;
        }
        report.took_ms = started.elapsed().as_millis() as i64;
        report.finished_at = Utc::now();
        Ok(report)
    }

    /// Apply the stored policy and free unreferenced contents. Returns
    /// `None` when another process is already pruning, or when `skip_if_within`
    /// is given and the last run finished more recently than that.
    pub async fn prune(&self, skip_if_within: Option<Duration>) -> Result<Option<PruneReport>> {
        // A session lock on one dedicated connection. That connection is
        // closed, not returned to the pool, when this ends, so the lock is
        // released even if the caller is cancelled half-way (or this process
        // dies).
        let mut conn = self.pool.acquire().await?;
        conn.close_on_drop();
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(LOCK_ID)
            .fetch_one(&mut *conn)
            .await?;
        if !locked {
            return Ok(None);
        }
        let result = self.prune_locked(skip_if_within).await;
        drop(conn);
        result
    }

    async fn prune_locked(&self, skip_if_within: Option<Duration>) -> Result<Option<PruneReport>> {
        if let (Some(within), Some(last)) = (skip_if_within, self.last_prune().await?)
            && Utc::now() - last.finished_at
                < chrono::Duration::from_std(within).unwrap_or_default()
        {
            return Ok(None);
        }
        let policy = self.retention_policy().await?;
        let started = Instant::now();
        let mut report = PruneReport::default();

        if policy.max_age_days.is_some() || policy.max_versions.is_some() {
            for (lo, hi) in self.device_batches().await? {
                report.versions += sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DELETE FROM config_versions WHERE id IN ({DOOMED})"
                )))
                .bind(policy.max_age_days)
                .bind(policy.min_versions)
                .bind(policy.max_versions)
                .bind(lo)
                .bind(hi)
                .execute(&self.pool)
                .await?
                .rows_affected() as i64;
            }
        }
        if let Some(days) = policy.retired_device_days {
            report.devices = sqlx::query(
                "DELETE FROM devices WHERE retired_at < now() - make_interval(days => $1)",
            )
            .bind(days)
            .execute(&self.pool)
            .await?
            .rows_affected() as i64;
        }
        report.blobs = self.free_unreferenced_blobs().await?;
        report.took_ms = started.elapsed().as_millis() as i64;
        report.finished_at = Utc::now();
        self.put_setting(LAST_RUN_KEY, &report, None).await?;
        Ok(Some(report))
    }

    /// Delete contents no version refers to (left by pruning and by deleted
    /// devices). Walks the blobs in hash order, one short batch at a time.
    pub(crate) async fn free_unreferenced_blobs(&self) -> Result<i64> {
        let mut total = 0;
        let mut after: Vec<u8> = Vec::new();
        loop {
            let upto: Option<Vec<u8>> = sqlx::query_scalar(
                "SELECT hash FROM (
                    SELECT hash FROM config_blobs WHERE hash > $1 ORDER BY hash LIMIT $2) b
                 ORDER BY hash DESC LIMIT 1",
            )
            .bind(&after)
            .bind(BLOB_BATCH)
            .fetch_optional(&self.pool)
            .await?;
            let Some(upto) = upto else {
                return Ok(total);
            };
            let res = sqlx::query(
                "DELETE FROM config_blobs b WHERE b.hash > $1 AND b.hash <= $2
                   AND NOT EXISTS (SELECT 1 FROM config_versions v WHERE v.blob_hash = b.hash)",
            )
            .bind(&after)
            .bind(&upto)
            .execute(&self.pool)
            .await;
            match res {
                Ok(r) => total += r.rows_affected() as i64,
                // A backup just stored a version with one of these contents
                // again; it is in use, so leave this batch for the next run.
                Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("23503") => {}
                Err(e) => return Err(e.into()),
            }
            after = upto;
        }
    }

    /// Device id ranges `(lo, hi]` covering every device with versions.
    async fn device_batches(&self) -> Result<Vec<(i64, i64)>> {
        let (min, max): (Option<i64>, Option<i64>) =
            sqlx::query_as("SELECT min(device_id), max(device_id) FROM config_versions")
                .fetch_one(&self.pool)
                .await?;
        let (Some(min), Some(max)) = (min, max) else {
            return Ok(Vec::new());
        };
        Ok((min - 1..max)
            .step_by(DEVICE_BATCH as usize)
            .map(|lo| (lo, (lo + DEVICE_BATCH).min(max)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NewDevice, testing};
    use sha2::Digest;

    #[test]
    fn policy_validation() {
        assert!(RetentionPolicy::default().validate().is_ok());
        let p = RetentionPolicy {
            max_age_days: Some(0),
            ..Default::default()
        };
        assert!(p.validate().is_err());
        let p = RetentionPolicy {
            min_versions: Some(5),
            ..Default::default()
        };
        assert!(p.validate().is_err(), "min_versions needs max_age_days");
        let p = RetentionPolicy {
            max_age_days: Some(30),
            min_versions: Some(10),
            max_versions: Some(5),
            ..Default::default()
        };
        assert!(p.validate().is_err());
    }

    #[tokio::test]
    async fn prune_versions_devices_and_blobs() {
        let Some(s) = testing::store().await else {
            return;
        };
        s.upsert_credential("default", "admin", "pw", None)
            .await
            .unwrap();
        let dev = |h: &str| NewDevice {
            hostname: h.into(),
            host: "192.0.2.1".into(),
            port: None,
            transport: "ssh".into(),
            driver: "cisco_ios".into(),
            device_group: "default".into(),
            credential: None,
            source: "local".into(),
        };
        for h in ["a", "b"] {
            s.upsert_device(&dev(h)).await.unwrap();
        }
        let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM devices ORDER BY hostname")
            .fetch_all(s.pool())
            .await
            .unwrap();
        // Six versions per device, aged 6..1 days; device b's contents differ.
        for (i, id) in ids.iter().enumerate() {
            for n in 1..=6 {
                let text = format!("dev {i} v{n}\n");
                let hash = sha2::Sha256::digest(text.as_bytes()).to_vec();
                sqlx::query("INSERT INTO config_blobs (hash, content, size) VALUES ($1, $2, 1) ON CONFLICT DO NOTHING")
                    .bind(&hash)
                    .bind(zstd::encode_all(text.as_bytes(), 1).unwrap())
                    .execute(s.pool())
                    .await
                    .unwrap();
                sqlx::query(
                    "INSERT INTO config_versions (device_id, seq, blob_hash, lines_added, lines_removed, created_at)
                     VALUES ($1, $2, $3, 1, 0, now() - make_interval(days => $4))",
                )
                .bind(id)
                .bind(n)
                .bind(&hash)
                .bind(7 - n)
                .execute(s.pool())
                .await
                .unwrap();
            }
        }
        let count = async |sql: &'static str| -> i64 {
            sqlx::query_scalar(sql).fetch_one(s.pool()).await.unwrap()
        };

        // Nothing configured: nothing removed.
        let r = s.prune(None).await.unwrap().unwrap();
        assert_eq!((r.versions, r.devices, r.blobs), (0, 0, 0));

        // Older than 3 days, keeping at least 4: removes v1 and v2 (6 and 5
        // days old) of each device; v3 (4 days) is protected by min_versions.
        let p = RetentionPolicy {
            max_age_days: Some(3),
            min_versions: Some(4),
            ..Default::default()
        };
        assert_eq!(s.preview_prune(&p).await.unwrap().versions, 4);
        s.set_retention_policy(&p, Some("t")).await.unwrap();
        assert_eq!(s.retention_policy().await.unwrap(), p);
        let r = s.prune(None).await.unwrap().unwrap();
        assert_eq!((r.versions, r.blobs), (4, 4));
        assert_eq!(count("SELECT count(*) FROM config_versions").await, 8);
        assert_eq!(count("SELECT count(*) FROM config_blobs").await, 8);

        // Ran just now: a scheduled run is skipped.
        assert_eq!(
            s.prune(Some(Duration::from_secs(3600))).await.unwrap(),
            None
        );

        // Cap of 1: only the newest of each device is left; device b is
        // retired long ago and goes entirely.
        sqlx::query(
            "UPDATE devices SET retired_at = now() - interval '40 days' WHERE hostname = 'b'",
        )
        .execute(s.pool())
        .await
        .unwrap();
        let p = RetentionPolicy {
            max_versions: Some(1),
            retired_device_days: Some(30),
            ..Default::default()
        };
        s.set_retention_policy(&p, None).await.unwrap();
        let preview = s.preview_prune(&p).await.unwrap();
        assert_eq!((preview.versions, preview.devices), (6, 1));
        let r = s.prune(None).await.unwrap().unwrap();
        assert_eq!((r.versions, r.devices), (6, 1));
        assert_eq!(r.blobs, 7, "pruned versions plus device b's last one");
        assert_eq!(count("SELECT count(*) FROM config_versions").await, 1);
        assert_eq!(count("SELECT count(*) FROM config_blobs").await, 1);
        let hist = s.versions("a").await.unwrap();
        assert_eq!(hist.iter().map(|v| v.seq).collect::<Vec<_>>(), vec![6]);
        assert_eq!(s.last_prune().await.unwrap(), Some(r));

        // Prunes cancelled at any point never leave the lock held.
        for us in (0..3000).step_by(50) {
            let _ = tokio::time::timeout(Duration::from_micros(us), s.prune(None)).await;
        }
        assert!(s.prune(None).await.unwrap().is_some(), "lock was released");
    }
}
