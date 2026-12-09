//! Inventory source syncing, run by workers next to backups.

use chrono::Utc;
use confvault_inventory::Context;
use confvault_store::{Source, Store, SyncReport};
use std::time::Duration;

/// Fetch a source and apply it (or only report, with `dry_run`).
pub async fn sync_source(
    store: &Store,
    ctx: &Context,
    src: &Source,
    dry_run: bool,
) -> Result<SyncReport, String> {
    let (secret, _) = store
        .source_secrets(src.id)
        .await
        .map_err(|e| e.to_string())?;
    let (devices, report) = confvault_inventory::fetch(ctx, src, secret.as_deref())
        .await
        .map_err(|e| e.to_string())?;
    store
        .apply_source_devices(src, &devices, dry_run, report)
        .await
        .map_err(|e| e.to_string())
}

/// A sync of 50,000 NetBox devices takes well under this.
const LEASE: Duration = Duration::from_secs(600);

/// Sync a source this worker has leased and record the result, releasing
/// the lease.
pub async fn sync_leased(
    store: &Store,
    ctx: &Context,
    src: &Source,
    worker: &str,
) -> Result<SyncReport, String> {
    let started = std::time::Instant::now();
    let result = sync_source(store, ctx, src, false).await;
    match &result {
        Ok(r) => tracing::info!(
            source = %src.name, added = r.added, updated = r.updated, retired = r.retired,
            restored = r.restored, skipped = r.skipped, took_ms = started.elapsed().as_millis() as u64,
            "source synced"
        ),
        Err(e) => tracing::warn!(source = %src.name, "source sync failed: {e}"),
    }
    let next = Utc::now() + chrono::Duration::seconds(src.interval_secs as i64);
    // On failure, retry sooner than the full interval, but not in a tight loop.
    let next = if result.is_err() {
        next.min(Utc::now() + chrono::Duration::minutes(5))
    } else {
        next
    };
    if let Err(e) = store
        .finish_source_sync(
            src.id,
            worker,
            result.as_ref().map_err(String::as_str),
            next,
        )
        .await
    {
        tracing::error!(source = %src.name, "recording sync result failed: {e}");
    }
    result
}

/// Sync one source now from the command line, with a lease so it never runs
/// at the same time as a worker's sync of it, and record the report.
pub async fn sync_now(store: &Store, ctx: &Context, src: &Source) -> anyhow::Result<SyncReport> {
    let me = format!("cli-{}", std::process::id());
    if !store.claim_source(src.id, &me, LEASE).await? {
        anyhow::bail!(
            "a worker is syncing {:?} right now; try again shortly",
            src.name
        );
    }
    sync_leased(store, ctx, src, &me)
        .await
        .map_err(anyhow::Error::msg)
}

/// Sync due sources one at a time, forever. Several workers share the work
/// through leases, like device backups.
pub async fn run(store: Store, ctx: Context, worker: String, poll: Duration) {
    loop {
        match store.claim_due_source(&worker, LEASE).await {
            Ok(Some(src)) => {
                let _ = sync_leased(&store, &ctx, &src, &worker).await;
                continue;
            }
            Ok(None) => {}
            Err(e) => tracing::error!("claiming sources failed: {e}"),
        }
        tokio::time::sleep(poll).await;
    }
}
