//! Configuration history: deduplicated, compressed snapshots and diffs.

use crate::{Result, Store, StoreError};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use similar::{ChangeTag, TextDiff};
use std::time::Duration;

#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema, sqlx::FromRow)]
pub struct Version {
    pub seq: i32,
    pub lines_added: i32,
    pub lines_removed: i32,
    pub size: i32,
    pub created_at: DateTime<Utc>,
    /// When the change was marked reviewed (`null`: still to review).
    pub reviewed_at: Option<DateTime<Utc>>,
    pub reviewed_by: Option<String>,
    pub review_note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveOutcome {
    /// A new version was stored.
    Changed {
        seq: i32,
        lines_added: i32,
        lines_removed: i32,
    },
    /// Identical to the latest version; only the device status was updated.
    Unchanged,
    /// Another worker took over this device's lease; result discarded.
    LeaseLost,
}

const ZSTD_LEVEL: i32 = 9;

impl Store {
    /// Record a successful backup: store a new version if the snapshot
    /// changed, trust the SSH host key on first use, release the lease and
    /// schedule the next run.
    ///
    /// `warnings`: lines of the snapshot that still look like secrets
    /// (`None` when secrets are kept on purpose). A device that starts
    /// showing them raises a `secret_unmasked` notification.
    #[allow(clippy::too_many_arguments)]
    pub async fn finish_success(
        &self,
        device_id: i64,
        worker: &str,
        snapshot: &str,
        host_key: Option<&str>,
        took: Duration,
        next_run_at: DateTime<Utc>,
        warnings: Option<&[crate::SecretWarning]>,
    ) -> Result<SaveOutcome> {
        let warnings = warnings.filter(|w| !w.is_empty());
        let hash = Sha256::digest(snapshot.as_bytes()).to_vec();
        let mut tx = self.pool.begin().await?;

        // Locks the device row; fails if our lease was taken over.
        let owned: Option<(i32, String, String, bool)> = sqlx::query_as(
            "WITH prev AS (
                SELECT id, consecutive_failures, secret_warnings IS NOT NULL AS warned FROM devices
                WHERE id = $1 AND leased_by = $2 FOR UPDATE)
             UPDATE devices d SET leased_by = NULL, lease_until = NULL,
                next_run_at = LEAST($3, COALESCE(d.run_again_at, 'infinity')), run_again_at = NULL,
                last_attempt_at = now(), last_success_at = now(), last_status = 'ok', last_error = NULL,
                last_duration_ms = $4, consecutive_failures = 0,
                host_key = COALESCE(host_key, $5), secret_warnings = $6, updated_at = now()
             FROM prev WHERE d.id = prev.id
             RETURNING prev.consecutive_failures, d.hostname, d.device_group, prev.warned",
        )
        .bind(device_id)
        .bind(worker)
        .bind(next_run_at)
        .bind(took.as_millis().min(i32::MAX as u128) as i32)
        .bind(host_key)
        .bind(warnings.map(sqlx::types::Json))
        .fetch_optional(&mut *tx)
        .await?;
        let Some((failures_before, hostname, group, warned_before)) = owned else {
            return Ok(SaveOutcome::LeaseLost);
        };
        if let Some(w) = warnings
            && !warned_before
        {
            crate::notify::emit(
                &mut tx,
                crate::notify::Emit {
                    kind: "secret_unmasked",
                    hostname: &hostname,
                    group: &group,
                    error: Some(&crate::warning_summary(w)),
                    ..Default::default()
                },
            )
            .await?;
        }
        if failures_before > 0 {
            crate::notify::emit(
                &mut tx,
                crate::notify::Emit {
                    kind: "backup_recovered",
                    hostname: &hostname,
                    group: &group,
                    failures: Some(failures_before),
                    ..Default::default()
                },
            )
            .await?;
        }

        let latest: Option<(i32, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT v.seq, v.blob_hash, b.content FROM config_versions v
             JOIN config_blobs b ON b.hash = v.blob_hash
             WHERE v.device_id = $1 ORDER BY v.seq DESC LIMIT 1",
        )
        .bind(device_id)
        .fetch_optional(&mut *tx)
        .await?;

        let (seq, added, removed) = match &latest {
            Some((_, latest_hash, _)) if *latest_hash == hash => {
                tx.commit().await?;
                return Ok(SaveOutcome::Unchanged);
            }
            Some((seq, _, content)) => {
                let (a, r) = line_stats(&decompress(content)?, snapshot);
                (seq + 1, a, r)
            }
            None => (1, snapshot.lines().count() as i32, 0),
        };

        let compressed = compress(snapshot)?;
        // DO UPDATE (not DO NOTHING) locks an existing row, so pruning
        // cannot free it between here and the version insert below.
        sqlx::query(
            "INSERT INTO config_blobs (hash, content, size) VALUES ($1, $2, $3)
         ON CONFLICT (hash) DO UPDATE SET size = EXCLUDED.size",
        )
        .bind(&hash)
        .bind(compressed)
        .bind(snapshot.len() as i32)
        .execute(&mut *tx)
        .await?;
        // A first backup is not a change, and a change in a change window
        // was expected: neither needs a review.
        let expected = if seq > 1 {
            crate::reviews::expected(&mut tx, &hostname, &group).await?
        } else {
            None
        };
        let reviewed = seq == 1 || expected.is_some();
        let (reviewed_by, note) = match &expected {
            Some((note, by)) => (Some(by.as_str()), Some(format!("Change window: {note}"))),
            None => (None, None),
        };
        sqlx::query(
            "INSERT INTO config_versions (device_id, seq, blob_hash, lines_added, lines_removed,
                                          reviewed_at, reviewed_by, review_note)
             VALUES ($1, $2, $3, $4, $5, CASE WHEN $6 THEN now() END, $7, $8)",
        )
        .bind(device_id)
        .bind(seq)
        .bind(&hash)
        .bind(added)
        .bind(removed)
        .bind(reviewed)
        .bind(reviewed_by)
        .bind(note)
        .execute(&mut *tx)
        .await?;
        crate::search::put(&mut tx, device_id, seq, &hash, snapshot).await?;
        if !reviewed {
            crate::notify::emit(
                &mut tx,
                crate::notify::Emit {
                    kind: "config_changed",
                    hostname: &hostname,
                    group: &group,
                    seq: Some(seq),
                    lines: Some((added, removed)),
                    ..Default::default()
                },
            )
            .await?;
        }
        tx.commit().await?;
        Ok(SaveOutcome::Changed {
            seq,
            lines_added: added,
            lines_removed: removed,
        })
    }

    /// All versions of a device, newest first.
    pub async fn versions(&self, hostname: &str) -> Result<Vec<Version>> {
        let device = self.device(hostname).await?;
        Ok(sqlx::query_as(
            "SELECT v.seq, v.lines_added, v.lines_removed, b.size, v.created_at,
                    v.reviewed_at, v.reviewed_by, v.review_note
             FROM config_versions v JOIN config_blobs b ON b.hash = v.blob_hash
             WHERE v.device_id = $1 ORDER BY v.seq DESC",
        )
        .bind(device.id)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Content of a version (`None` = latest).
    pub async fn version_content(&self, hostname: &str, seq: Option<i32>) -> Result<(i32, String)> {
        let row: Option<(i32, Vec<u8>)> = sqlx::query_as(
            "SELECT v.seq, b.content FROM config_versions v
             JOIN config_blobs b ON b.hash = v.blob_hash
             JOIN devices d ON d.id = v.device_id
             WHERE d.hostname = $1 AND ($2::int IS NULL OR v.seq = $2)
             ORDER BY v.seq DESC LIMIT 1",
        )
        .bind(hostname)
        .bind(seq)
        .fetch_optional(&self.pool)
        .await?;
        let (seq, content) = row.ok_or_else(|| match seq {
            Some(s) => StoreError::NotFound(format!("version {s} of {hostname:?}")),
            None => StoreError::NotFound(format!("no versions of {hostname:?}")),
        })?;
        Ok((seq, decompress(&content)?))
    }

    /// The newest stored version older than `seq` (retention may leave gaps
    /// in the numbering).
    pub async fn version_before(&self, hostname: &str, seq: i32) -> Result<Option<(i32, String)>> {
        let row: Option<(i32, Vec<u8>)> = sqlx::query_as(
            "SELECT v.seq, b.content FROM config_versions v
             JOIN config_blobs b ON b.hash = v.blob_hash
             JOIN devices d ON d.id = v.device_id
             WHERE d.hostname = $1 AND v.seq < $2
             ORDER BY v.seq DESC LIMIT 1",
        )
        .bind(hostname)
        .bind(seq)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(seq, c)| Ok((seq, decompress(&c)?))).transpose()
    }
}

pub(crate) fn compress(text: &str) -> Result<Vec<u8>> {
    zstd::encode_all(text.as_bytes(), ZSTD_LEVEL).map_err(|e| StoreError::Corrupt(e.to_string()))
}

pub(crate) fn decompress(data: &[u8]) -> Result<String> {
    let bytes = zstd::decode_all(data).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| StoreError::Corrupt(e.to_string()))
}

pub(crate) fn line_stats(old: &str, new: &str) -> (i32, i32) {
    let diff = TextDiff::from_lines(old, new);
    let (mut added, mut removed) = (0, 0);
    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Insert => added += 1,
            ChangeTag::Delete => removed += 1,
            ChangeTag::Equal => {}
        }
    }
    (added, removed)
}

/// A `git diff`-style unified diff with 3 lines of context.
pub fn unified_diff(old: &str, new: &str, old_label: &str, new_label: &str) -> String {
    TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .header(old_label, new_label)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NewDevice, testing};

    #[test]
    fn stats_and_unified_diff() {
        let old = "hostname a\ninterface x\n description old\n";
        let new = "hostname a\ninterface x\n description new\n mtu 9000\n";
        assert_eq!(line_stats(old, new), (2, 1));
        let d = unified_diff(old, new, "v1", "v2");
        assert!(d.contains("--- v1\n+++ v2\n"), "{d}");
        assert!(
            d.contains("- description old\n+ description new\n+ mtu 9000\n"),
            "{d}"
        );
    }

    #[tokio::test]
    async fn versions_are_stored_only_on_change_and_deduplicated() {
        let Some(s) = testing::store().await else {
            return;
        };
        s.upsert_credential("default", "admin", "pw", None)
            .await
            .unwrap();
        let add = |h: &str| NewDevice {
            hostname: h.into(),
            host: "192.0.2.1".into(),
            port: None,
            transport: "ssh".into(),
            driver: "cisco_ios".into(),
            device_group: "default".into(),
            credential: None,
            source: "local".into(),
        };
        // Claim the single enabled device and record a successful backup.
        let backup = async |snap: &str, key: Option<&str>| {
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
                snap,
                key,
                Duration::from_millis(5),
                due_again,
                None,
            )
            .await
            .unwrap()
        };
        let a = "hostname x\nvlan 10\n";
        let b = "hostname x\nvlan 10\nvlan 20\n";

        s.upsert_device(&add("sw1")).await.unwrap();
        assert_eq!(
            backup(a, Some("ssh-ed25519 KEY1")).await,
            SaveOutcome::Changed {
                seq: 1,
                lines_added: 2,
                lines_removed: 0
            }
        );
        assert_eq!(
            backup(a, Some("ssh-ed25519 KEY2")).await,
            SaveOutcome::Unchanged
        );
        assert_eq!(
            backup(b, None).await,
            SaveOutcome::Changed {
                seq: 2,
                lines_added: 1,
                lines_removed: 0
            }
        );
        assert_eq!(
            s.device("sw1").await.unwrap().host_key.as_deref(),
            Some("ssh-ed25519 KEY1"),
            "first key kept"
        );

        s.set_enabled("sw1", false).await.unwrap();
        s.upsert_device(&add("sw2")).await.unwrap();
        assert_eq!(
            backup(a, None).await,
            SaveOutcome::Changed {
                seq: 1,
                lines_added: 2,
                lines_removed: 0
            }
        );

        let count = async |sql: &'static str| -> i64 {
            sqlx::query_scalar(sql).fetch_one(s.pool()).await.unwrap()
        };
        assert_eq!(count("SELECT count(*) FROM config_versions").await, 3);
        assert_eq!(
            count("SELECT count(*) FROM config_blobs").await,
            2,
            "identical configs share a blob"
        );

        assert_eq!(
            s.version_content("sw1", None).await.unwrap(),
            (2, b.to_string())
        );
        assert_eq!(
            s.version_content("sw1", Some(1)).await.unwrap(),
            (1, a.to_string())
        );
        assert!(s.version_content("sw1", Some(9)).await.is_err());
        let hist = s.versions("sw1").await.unwrap();
        assert_eq!(hist.iter().map(|v| v.seq).collect::<Vec<_>>(), vec![2, 1]);
    }
}
