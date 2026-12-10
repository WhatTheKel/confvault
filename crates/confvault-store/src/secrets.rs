//! Whether backups hide secrets, warnings about lines that still look like
//! secrets, and re-applying the secret rules to stored history.

use crate::{Result, Store};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::Instant;
use utoipa::ToSchema;

const POLICY_KEY: &str = "secrets";
const LAST_SCRUB_KEY: &str = "secrets_last_scrub";
const PAGE: i64 = 200;

/// How backups treat passwords and keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretPolicy {
    /// Hide passwords and keys before a backup is stored (default). When
    /// false, backups keep every secret in clear text.
    #[serde(default = "yes")]
    pub mask: bool,
}

fn yes() -> bool {
    true
}

impl Default for SecretPolicy {
    fn default() -> Self {
        Self { mask: true }
    }
}

/// A line of a device's latest backup that still looks like a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SecretWarning {
    /// 1-based line number.
    pub line: i32,
    /// What it looks like, e.g. "Cisco type 7 password". Never the value.
    pub kind: String,
}

/// The last time the secret rules were re-applied to stored history.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ScrubReport {
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    /// True while it runs.
    pub running: bool,
    /// Counted only, nothing changed.
    pub dry_run: bool,
    pub versions_checked: i64,
    /// Versions whose stored text changed (secrets newly hidden).
    pub versions_changed: i64,
    pub devices_changed: i64,
    /// Old stored contents deleted because no version uses them any more.
    pub blobs_freed: i64,
    pub took_ms: i64,
    pub error: Option<String>,
}

/// One summary line for a notification: kinds and line numbers.
pub fn warning_summary(w: &[SecretWarning]) -> String {
    let mut kinds: Vec<&str> = w.iter().map(|w| w.kind.as_str()).collect();
    kinds.sort_unstable();
    kinds.dedup();
    let lines: Vec<String> = w.iter().take(10).map(|w| w.line.to_string()).collect();
    let more = if w.len() > 10 { ", ..." } else { "" };
    format!(
        "{} line{} may hold an unmasked secret ({}): line {}{more}",
        w.len(),
        if w.len() == 1 { "" } else { "s" },
        kinds.join(", "),
        lines.join(", ")
    )
}

/// (version id, device id, driver, blob hash, compressed content)
type VersionRow = (i64, i64, String, Vec<u8>, Vec<u8>);

impl Store {
    pub async fn secret_policy(&self) -> Result<SecretPolicy> {
        Ok(self.setting(POLICY_KEY).await?.unwrap_or_default())
    }

    pub async fn set_secret_policy(&self, p: &SecretPolicy, by: Option<&str>) -> Result<()> {
        self.put_setting(POLICY_KEY, p, by).await?;
        if !p.mask {
            // Warnings mean nothing once secrets are kept on purpose.
            sqlx::query(
                "UPDATE devices SET secret_warnings = NULL WHERE secret_warnings IS NOT NULL",
            )
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    /// The last clean-up. One marked running whose lock nobody holds was cut
    /// off (the server stopped mid-run): report it as interrupted, so it
    /// doesn't block new clean-ups forever.
    pub async fn last_scrub(&self) -> Result<Option<ScrubReport>> {
        let Some(mut r) = self.setting::<ScrubReport>(LAST_SCRUB_KEY).await? else {
            return Ok(None);
        };
        if r.running && !self.maintenance_running().await? {
            r.running = false;
            r.error = Some(
                "interrupted: the server stopped before the clean-up finished; run it again".into(),
            );
        }
        Ok(Some(r))
    }

    /// Whether a history clean-up or a retention prune holds the lock
    /// that both take (in this database; others on the server don't count).
    pub async fn maintenance_running(&self) -> Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' \
             AND objsubid = 1 AND granted \
             AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
             AND ((classid::bigint << 32) | objid::bigint) = $1)",
        )
        .bind(crate::retention::LOCK_ID)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Devices whose latest backup has lines that look like secrets.
    pub async fn devices_with_secret_warnings(&self, groups: Option<&[String]>) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM devices WHERE secret_warnings IS NOT NULL AND retired_at IS NULL
               AND ($1::text[] IS NULL OR device_group = ANY($1))",
        )
        .bind(groups.map(<[String]>::to_vec))
        .fetch_one(&self.pool)
        .await?)
    }

    /// Re-apply the secret rules to every stored version: `mask(driver,
    /// text)` returns the text as a backup would store it now. Versions keep
    /// their numbers and dates; only their text changes. Old contents no
    /// version uses any more are deleted.
    ///
    /// Returns `None` when retention pruning or another run holds the lock.
    pub async fn scrub_history(
        &self,
        dry_run: bool,
        mask: &(dyn Fn(&str, &str) -> String + Sync),
    ) -> Result<Option<ScrubReport>> {
        // Same lock as pruning: both rewrite versions and free contents.
        let mut conn = self.pool.acquire().await?;
        conn.close_on_drop();
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(crate::retention::LOCK_ID)
            .fetch_one(&mut *conn)
            .await?;
        if !locked {
            return Ok(None);
        }
        let started = Instant::now();
        let mut report = ScrubReport {
            started_at: Some(Utc::now()),
            running: true,
            dry_run,
            ..Default::default()
        };
        if !dry_run {
            self.put_setting(LAST_SCRUB_KEY, &report, None).await?;
        }
        let result = self.scrub_locked(dry_run, mask, &mut report).await;
        report.running = false;
        report.finished_at = Some(Utc::now());
        report.took_ms = started.elapsed().as_millis() as i64;
        if let Err(e) = &result {
            report.error = Some(e.to_string());
        }
        if !dry_run {
            self.put_setting(LAST_SCRUB_KEY, &report, None).await?;
        }
        drop(conn);
        result.map(|()| Some(report))
    }

    async fn scrub_locked(
        &self,
        dry_run: bool,
        mask: &(dyn Fn(&str, &str) -> String + Sync),
        report: &mut ScrubReport,
    ) -> Result<()> {
        // (driver, old hash) -> new hash, if the text changes. Identical
        // contents are shared across versions and devices.
        let mut done: HashMap<(String, Vec<u8>), Option<Vec<u8>>> = HashMap::new();
        let mut devices = HashSet::new();
        let mut after = 0i64;
        loop {
            let rows: Vec<VersionRow> = sqlx::query_as(
                "SELECT v.id, v.device_id, d.driver, v.blob_hash, b.content
                 FROM config_versions v
                 JOIN devices d ON d.id = v.device_id
                 JOIN config_blobs b ON b.hash = v.blob_hash
                 WHERE v.id > $1 ORDER BY v.id LIMIT $2",
            )
            .bind(after)
            .bind(PAGE)
            .fetch_all(&self.pool)
            .await?;
            let Some(last) = rows.last() else {
                break;
            };
            after = last.0;
            for (version_id, device_id, driver, hash, content) in rows {
                report.versions_checked += 1;
                let key = (driver, hash);
                let new_hash = match done.get(&key) {
                    Some(h) => h.clone(),
                    None => {
                        let text = crate::versions::decompress(&content)?;
                        let masked = mask(&key.0, &text);
                        let h = if masked == text {
                            None
                        } else {
                            let h = Sha256::digest(masked.as_bytes()).to_vec();
                            if !dry_run {
                                self.store_blob(&h, &masked).await?;
                            }
                            Some(h)
                        };
                        done.insert(key, h.clone());
                        h
                    }
                };
                let Some(new_hash) = new_hash else { continue };
                report.versions_changed += 1;
                devices.insert(device_id);
                if !dry_run {
                    // Re-store the blob in the same transaction, so pruning
                    // cannot free it between the two statements.
                    let mut tx = self.pool.begin().await?;
                    sqlx::query("UPDATE config_blobs SET size = size WHERE hash = $1")
                        .bind(&new_hash)
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("UPDATE config_versions SET blob_hash = $2 WHERE id = $1")
                        .bind(version_id)
                        .bind(&new_hash)
                        .execute(&mut *tx)
                        .await?;
                    tx.commit().await?;
                }
            }
        }
        report.devices_changed = devices.len() as i64;
        if !dry_run {
            // Every device, not only the ones changed now: a clean-up from
            // before counts were kept in step left them stale. Unchanged
            // versions keep the same numbers.
            let ids: Vec<i64> =
                sqlx::query_scalar("SELECT DISTINCT device_id FROM config_versions")
                    .fetch_all(&self.pool)
                    .await?;
            for device_id in ids {
                self.recount_lines(device_id).await?;
            }
        }
        if !dry_run && report.versions_changed > 0 {
            // Search keeps its own copy of each newest version: replace the
            // old text now, before the clean-up reports done, so search
            // cannot show what was just removed.
            self.sync_search().await?;
            report.blobs_freed = self.free_unreferenced_blobs().await?;
        }
        Ok(())
    }

    /// Recompute each version's added/removed line counts against the
    /// version just before it, after their texts changed. A version whose
    /// predecessor was pruned keeps its counts.
    async fn recount_lines(&self, device_id: i64) -> Result<()> {
        let rows: Vec<(i64, i32, i32, i32, Vec<u8>)> = sqlx::query_as(
            "SELECT v.id, v.seq, v.lines_added, v.lines_removed, b.content
             FROM config_versions v JOIN config_blobs b ON b.hash = v.blob_hash
             WHERE v.device_id = $1 ORDER BY v.seq",
        )
        .bind(device_id)
        .fetch_all(&self.pool)
        .await?;
        let mut prev: Option<(i32, String)> = None;
        for (id, seq, added, removed, content) in rows {
            let text = crate::versions::decompress(&content)?;
            if let Some((prev_seq, prev_text)) = &prev
                && *prev_seq + 1 == seq
            {
                let (a, r) = crate::versions::line_stats(prev_text, &text);
                if (a, r) != (added, removed) {
                    sqlx::query(
                        "UPDATE config_versions SET lines_added = $2, lines_removed = $3 WHERE id = $1",
                    )
                    .bind(id)
                    .bind(a)
                    .bind(r)
                    .execute(&self.pool)
                    .await?;
                }
            }
            prev = Some((seq, text));
        }
        Ok(())
    }

    async fn store_blob(&self, hash: &[u8], text: &str) -> Result<()> {
        let compressed = crate::versions::compress(text)?;
        sqlx::query(
            "INSERT INTO config_blobs (hash, content, size) VALUES ($1, $2, $3)
             ON CONFLICT (hash) DO NOTHING",
        )
        .bind(hash)
        .bind(compressed)
        .bind(text.len() as i32)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::store;
    use std::time::Duration;

    #[test]
    fn summary_names_kinds_and_lines_only() {
        let w = [
            SecretWarning {
                line: 12,
                kind: "SNMP community".into(),
            },
            SecretWarning {
                line: 40,
                kind: "Cisco type 7 password".into(),
            },
        ];
        assert_eq!(
            warning_summary(&w),
            "2 lines may hold an unmasked secret (Cisco type 7 password, SNMP community): line 12, 40"
        );
    }

    #[tokio::test]
    async fn scrub_rewrites_history_and_frees_old_contents() {
        let Some(s) = store().await else { return };
        s.upsert_credential("default", "admin", "pw", None)
            .await
            .unwrap();
        s.insert_device(&crate::testing::device("r1"))
            .await
            .unwrap();
        for snapshot in [
            "hostname r1\npassword 7 AAA\n",
            "hostname r1\npassword 7 BBB\n",
        ] {
            let job = s
                .claim_due("w", 1, Duration::from_secs(60))
                .await
                .unwrap()
                .pop()
                .unwrap();
            let due_again = Utc::now() - chrono::Duration::seconds(1);
            s.finish_success(
                job.device.id,
                "w",
                snapshot,
                None,
                Duration::ZERO,
                due_again,
                None,
            )
            .await
            .unwrap();
        }
        let mask = |_: &str, t: &str| t.replace("AAA", "<removed>").replace("BBB", "<removed>");

        let dry = s.scrub_history(true, &mask).await.unwrap().unwrap();
        assert_eq!(
            (dry.versions_checked, dry.versions_changed, dry.blobs_freed),
            (2, 2, 0)
        );
        assert!(
            s.last_scrub().await.unwrap().is_none(),
            "dry runs are not recorded"
        );

        let r = s.scrub_history(false, &mask).await.unwrap().unwrap();
        assert_eq!((r.versions_changed, r.devices_changed), (2, 1));
        // Both versions now share one masked text; the two old ones are gone.
        assert_eq!(r.blobs_freed, 2);
        for seq in [1, 2] {
            let (_, text) = s.version_content("r1", Some(seq)).await.unwrap();
            assert_eq!(text, "hostname r1\npassword 7 <removed>\n");
        }
        // Version 2 differed only by the secret: its counts follow the text.
        let counts: Vec<(i32, i32, i32)> = sqlx::query_as(
            "SELECT seq, lines_added, lines_removed FROM config_versions ORDER BY seq",
        )
        .fetch_all(&s.pool)
        .await
        .unwrap();
        assert_eq!(counts, vec![(1, 2, 0), (2, 0, 0)]);
        assert_eq!(
            s.scrub_history(false, &mask)
                .await
                .unwrap()
                .unwrap()
                .versions_changed,
            0
        );
        assert!(!s.last_scrub().await.unwrap().unwrap().running);

        // A report left "running" by a server that stopped mid-run.
        let stale = ScrubReport {
            running: true,
            ..Default::default()
        };
        s.put_setting(LAST_SCRUB_KEY, &stale, None).await.unwrap();
        let r = s.last_scrub().await.unwrap().unwrap();
        assert!(!r.running && r.error.is_some(), "{r:?}");
    }
}
