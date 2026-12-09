//! The backup worker: claims due devices from Postgres and backs them up.
//!
//! Any number of workers can share one database. Each claims devices with a
//! lease; a worker that dies loses its leases when they expire and another
//! worker picks the devices up.

use anyhow::Result;
use chrono::Utc;
use confvault_core::{Credentials, Drivers, LiveDrivers};
use confvault_store::{Job, SaveOutcome, Store};
use confvault_transport::fetch::{Target, fetch};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub concurrency: usize,
    pub interval: Duration,
    pub io_timeout: Duration,
    pub device_timeout: Duration,
    pub poll: Duration,
    pub sources_dir: std::path::PathBuf,
    /// Serve `GET /healthz` here (for Kubernetes liveness probes).
    pub health_listen: Option<std::net::SocketAddr>,
}

pub async fn run(store: Store, drivers: Arc<LiveDrivers>, cfg: WorkerConfig) -> Result<()> {
    let id = format!(
        "{}-{}",
        std::env::var("HOSTNAME").unwrap_or_else(|_| "worker".into()),
        std::process::id()
    );
    // Long enough that a healthy backup never outlives its lease.
    let lease = cfg.device_timeout + Duration::from_secs(60);
    let slots = Arc::new(Semaphore::new(cfg.concurrency.max(1)));
    let mut tasks = JoinSet::new();
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let sync_ctx = confvault_inventory::Context {
        drivers: drivers.clone(),
        sources_dir: cfg.sources_dir.clone(),
    };
    let syncer = tokio::spawn(crate::sync::run(
        store.clone(),
        sync_ctx,
        id.clone(),
        cfg.poll,
    ));
    let pruner = tokio::spawn(prune_loop(store.clone()));
    // Liveness: the claim loop records when it last went round.
    let beat = Arc::new(std::sync::atomic::AtomicI64::new(Utc::now().timestamp()));
    if let Some(addr) = cfg.health_listen {
        let stale_after = (cfg.poll + cfg.device_timeout).as_secs() as i64 + 60;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        tokio::spawn(health_server(listener, beat.clone(), stale_after));
    }
    tracing::info!(worker = %id, concurrency = cfg.concurrency, interval_s = cfg.interval.as_secs(), "worker started");

    loop {
        beat.store(Utc::now().timestamp(), std::sync::atomic::Ordering::Relaxed);
        while tasks.try_join_next().is_some() {}

        let free = slots.available_permits();
        let mut claimed = 0;
        if free > 0 {
            match store.claim_due(&id, free as i64, lease).await {
                Ok(jobs) => {
                    claimed = jobs.len();
                    // Read per batch: a change applies within one poll.
                    // If it cannot be read, hide secrets (the safe choice).
                    let mask = if jobs.is_empty() {
                        true
                    } else {
                        store.secret_policy().await.map_or(true, |p| p.mask)
                    };
                    for job in jobs {
                        let permit = slots.clone().acquire_owned().await?;
                        let (store, drivers, cfg, id) =
                            (store.clone(), drivers.current(), cfg.clone(), id.clone());
                        tasks.spawn(async move {
                            process(&store, &drivers, &cfg, &id, job, mask).await;
                            drop(permit);
                        });
                    }
                }
                Err(e) => tracing::error!("claiming jobs failed: {e}"),
            }
        }

        // Claim again right away while there is work and free capacity;
        // otherwise wait for a slot, the poll interval, or shutdown.
        if claimed == 0 || slots.available_permits() == 0 {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                _ = tokio::time::sleep(cfg.poll) => {}
            }
        }
    }

    syncer.abort();
    pruner.abort();
    tracing::info!(
        in_flight = tasks.len(),
        "shutting down; finishing in-flight backups"
    );
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(cfg.device_timeout, drain)
        .await
        .is_err()
    {
        tracing::warn!("gave up waiting; unfinished devices are retried when their lease expires");
    }
    Ok(())
}

async fn process(
    store: &Store,
    drivers: &Drivers,
    cfg: &WorkerConfig,
    worker: &str,
    job: Job,
    mask: bool,
) {
    let d = &job.device;
    let started = Instant::now();
    let interval = d
        .interval_secs
        .map_or(cfg.interval, |s| Duration::from_secs(s as u64));

    let result = async {
        let driver = drivers
            .get(&d.driver)
            .ok_or_else(|| anyhow::anyhow!("unknown driver {:?}", d.driver))?;
        let creds = Credentials {
            username: job.username.clone(),
            password: job.password.clone(),
            enable_password: job.enable_password.clone(),
        };
        let target = Target {
            host: &d.host,
            port: d.port.and_then(|p| u16::try_from(p).ok()),
            transport: &d.transport,
            trusted_host_key: d.host_key.as_deref(),
        };
        tokio::time::timeout(
            cfg.device_timeout,
            fetch(&target, &driver, &creds, cfg.io_timeout, mask),
        )
        .await
        .map_err(|_| anyhow::anyhow!("device timeout after {:?}", cfg.device_timeout))?
    }
    .await;
    let took = started.elapsed();

    match result {
        Ok(f) => {
            // Up to 5% jitter keeps a fleet imported at once from staying in
            // lockstep.
            let jitter = rand::random_range(0.0..0.05);
            let next = Utc::now() + interval.mul_f64(1.0 + jitter);
            let warnings = mask.then(|| secret_warnings(&f.snapshot));
            if let Some(w) = warnings.as_ref().filter(|w| !w.is_empty()) {
                tracing::warn!(device = %d.hostname, "{}", confvault_store::warning_summary(w));
            }
            match store
                .finish_success(
                    d.id,
                    worker,
                    &f.snapshot,
                    f.host_key.as_deref(),
                    took,
                    next,
                    warnings.as_deref(),
                )
                .await
            {
                Ok(SaveOutcome::Changed {
                    seq,
                    lines_added,
                    lines_removed,
                }) => {
                    tracing::info!(device = %d.hostname, ms = took.as_millis() as u64, version = seq, added = lines_added, removed = lines_removed, "changed")
                }
                Ok(SaveOutcome::Unchanged) => {
                    tracing::info!(device = %d.hostname, ms = took.as_millis() as u64, "unchanged")
                }
                Ok(SaveOutcome::LeaseLost) => {
                    tracing::warn!(device = %d.hostname, "lease expired before finishing; result discarded")
                }
                Err(e) => tracing::error!(device = %d.hostname, "saving failed: {e}"),
            }
        }
        Err(e) => {
            // Retry sooner than the full interval: 1, 2, 4 ... 64 minutes.
            let backoff = Duration::from_secs(60 << d.consecutive_failures.clamp(0, 6));
            let next = Utc::now() + backoff.min(interval);
            let msg = format!("{e:#}");
            tracing::warn!(device = %d.hostname, "failed: {msg}");
            if let Err(e) = store.finish_failure(d.id, worker, &msg, took, next).await {
                tracing::error!(device = %d.hostname, "recording failure failed: {e}");
            }
        }
    }
}

/// Lines of a snapshot that still look like secrets (positions only).
pub fn secret_warnings(snapshot: &str) -> Vec<confvault_store::SecretWarning> {
    confvault_core::secrets::find_unmasked(snapshot)
        .into_iter()
        .map(|w| confvault_store::SecretWarning {
            line: i32::try_from(w.line).unwrap_or(i32::MAX),
            kind: w.kind,
        })
        .collect()
}

/// Apply the retention policy about once an hour. Every worker checks; the
/// first to find it due does it, under a database lock.
async fn prune_loop(store: Store) {
    use confvault_api::routes_settings::PRUNE_EVERY;
    // Don't prune the moment a fleet of workers starts.
    tokio::time::sleep(Duration::from_secs(60 + rand::random_range(0..120))).await;
    loop {
        match store.prune(Some(PRUNE_EVERY)).await {
            Ok(Some(r)) if r.versions + r.devices + r.blobs > 0 => tracing::info!(
                versions = r.versions,
                devices = r.devices,
                blobs = r.blobs,
                ms = r.took_ms,
                "pruned history"
            ),
            Ok(_) => {}
            Err(e) => tracing::error!("pruning failed: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(300)).await;
    }
}

/// A minimal HTTP responder: 200 while the worker loop is alive, else 503.
async fn health_server(
    listener: tokio::net::TcpListener,
    beat: Arc<std::sync::atomic::AtomicI64>,
    stale_after: i64,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            // e.g. out of file descriptors: back off instead of spinning.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let age = Utc::now().timestamp() - beat.load(std::sync::atomic::Ordering::Relaxed);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf)).await;
            let (status, body) = if age <= stale_after {
                ("200 OK", "ok\n")
            } else {
                ("503 Service Unavailable", "worker loop stalled\n")
            };
            let res = format!(
                "HTTP/1.1 {status}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(res.as_bytes()).await;
        });
    }
}

pub async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = ctrl_c.await;
}
