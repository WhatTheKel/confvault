//! History brought in from elsewhere (an existing Git repository).

use crate::versions::{compress, line_stats};
use crate::{Result, Store};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
pub enum ImportOutcome {
    /// Versions stored (repeats of the previous one are skipped).
    Imported(usize),
    /// The device already has versions: imported history would have to go
    /// before them, so nothing was stored.
    HasHistory,
}

impl Store {
    /// Store `versions` (oldest first, each with its original time) as a
    /// device's history, in one transaction. Only for devices with no
    /// stored versions; no notifications are sent.
    pub async fn import_history(
        &self,
        device_id: i64,
        versions: &[(DateTime<Utc>, String)],
    ) -> Result<ImportOutcome> {
        let mut tx = self.pool.begin().await?;
        // The same row lock a finishing backup takes: the two cannot mix.
        sqlx::query("SELECT id FROM devices WHERE id = $1 FOR UPDATE")
            .bind(device_id)
            .fetch_one(&mut *tx)
            .await?;
        let has: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM config_versions WHERE device_id = $1)",
        )
        .bind(device_id)
        .fetch_one(&mut *tx)
        .await?;
        if has {
            return Ok(ImportOutcome::HasHistory);
        }
        let mut prev: Option<(Vec<u8>, &str)> = None;
        let mut seq = 0;
        for (at, text) in versions {
            let hash = Sha256::digest(text.as_bytes()).to_vec();
            if prev.as_ref().is_some_and(|(h, _)| *h == hash) {
                continue;
            }
            let (added, removed) = match &prev {
                Some((_, p)) => line_stats(p, text),
                None => (text.lines().count() as i32, 0),
            };
            seq += 1;
            sqlx::query(
                "INSERT INTO config_blobs (hash, content, size) VALUES ($1, $2, $3)
                 ON CONFLICT (hash) DO UPDATE SET size = EXCLUDED.size",
            )
            .bind(&hash)
            .bind(compress(text)?)
            .bind(text.len() as i32)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO config_versions (device_id, seq, blob_hash, lines_added, lines_removed, created_at,
                                              reviewed_at, review_note)
                 VALUES ($1, $2, $3, $4, $5, $6, now(), 'Imported from Git')",
            )
            .bind(device_id)
            .bind(seq)
            .bind(&hash)
            .bind(added)
            .bind(removed)
            .bind(at)
            .execute(&mut *tx)
            .await?;
            prev = Some((hash, text));
        }
        if let Some((hash, text)) = &prev {
            crate::search::put(&mut tx, device_id, seq, hash, text).await?;
        }
        tx.commit().await?;
        Ok(ImportOutcome::Imported(seq as usize))
    }
}
