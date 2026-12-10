//! The backup worker: claims due devices from Postgres and backs them up.
//!
//! Any number of workers can share one database. Each claims devices with a
//! lease; a worker that dies loses its leases when they expire and another
//! worker picks the devices up.

use anyhow::{Context, Result};
use chrono::Utc;
use confvault_core::{Credentials, Drivers, LiveDrivers};
use confvault_store::DeviceLogin;
use confvault_store::{Job, SaveOutcome, Store};
use confvault_transport::fetch::{Target, fetch, is_auth_failure};
use confvault_transport::jump::JumpPool;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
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
    /// Receive syslog over UDP here (see `crate::syslog`).
    pub syslog_listen: Option<std::net::SocketAddr>,
}

/// This worker's own counters, served at `/metrics` on the health port.
/// Fleet-wide figures are on the API's `/metrics`.
#[derive(Default)]
struct Stats {
    changed: AtomicU64,
    unchanged: AtomicU64,
    failed: AtomicU64,
    /// Results thrown away because the lease ran out first.
    lease_lost: AtomicU64,
    /// Backup durations: counts per bucket of `BUCKETS`, then the sum in ms.
    buckets: [AtomicU64; BUCKETS.len()],
    duration_ms_sum: AtomicU64,
    busy: AtomicU64,
    slots: AtomicU64,
    syslog: Arc<crate::syslog::SyslogStats>,
}

/// Upper bounds of the duration histogram, in seconds.
const BUCKETS: [f64; 10] = [1.0, 2.5, 5.0, 10.0, 20.0, 30.0, 60.0, 120.0, 300.0, 600.0];

impl Stats {
    fn observe(&self, took: Duration) {
        let s = took.as_secs_f64();
        if let Some(i) = BUCKETS.iter().position(|b| s <= *b) {
            self.buckets[i].fetch_add(1, Relaxed);
        }
        self.duration_ms_sum
            .fetch_add(took.as_millis() as u64, Relaxed);
    }

    fn render(&self) -> String {
        use confvault_api::metrics::head;
        use std::fmt::Write;
        let mut out = String::new();
        head(
            &mut out,
            "confvault_worker_backups_total",
            "counter",
            "Backups finished by this worker, by result.",
        );
        for (r, v) in [
            ("changed", &self.changed),
            ("unchanged", &self.unchanged),
            ("failed", &self.failed),
            ("lease_lost", &self.lease_lost),
        ] {
            let _ = writeln!(
                out,
                "confvault_worker_backups_total{{result=\"{r}\"}} {}",
                v.load(Relaxed)
            );
        }
        head(
            &mut out,
            "confvault_worker_backup_duration_seconds",
            "histogram",
            "Time to back up one device, from connecting to the snapshot.",
        );
        let mut total = 0;
        for (b, n) in BUCKETS.iter().zip(&self.buckets) {
            total += n.load(Relaxed);
            let _ = writeln!(
                out,
                "confvault_worker_backup_duration_seconds_bucket{{le=\"{b}\"}} {total}"
            );
        }
        // Backups longer than the last bucket only reach +Inf.
        let all = self.changed.load(Relaxed)
            + self.unchanged.load(Relaxed)
            + self.failed.load(Relaxed)
            + self.lease_lost.load(Relaxed);
        let _ = writeln!(
            out,
            "confvault_worker_backup_duration_seconds_bucket{{le=\"+Inf\"}} {all}\n\
             confvault_worker_backup_duration_seconds_sum {}\n\
             confvault_worker_backup_duration_seconds_count {all}",
            self.duration_ms_sum.load(Relaxed) as f64 / 1000.0
        );
        head(
            &mut out,
            "confvault_worker_slots",
            "gauge",
            "Devices this worker may back up at the same time (CONFVAULT_CONCURRENCY).",
        );
        let _ = writeln!(out, "confvault_worker_slots {}", self.slots.load(Relaxed));
        head(
            &mut out,
            "confvault_worker_slots_busy",
            "gauge",
            "Devices this worker is backing up now.",
        );
        let _ = writeln!(
            out,
            "confvault_worker_slots_busy {}",
            self.busy.load(Relaxed)
        );
        head(
            &mut out,
            "confvault_worker_syslog_messages_total",
            "counter",
            "Syslog messages received.",
        );
        let _ = writeln!(
            out,
            "confvault_worker_syslog_messages_total {}",
            self.syslog.messages.load(Relaxed)
        );
        head(
            &mut out,
            "confvault_worker_syslog_changes_total",
            "counter",
            "Syslog messages reporting a configuration change.",
        );
        let _ = writeln!(
            out,
            "confvault_worker_syslog_changes_total {}",
            self.syslog.changes.load(Relaxed)
        );
        out
    }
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
    let stats = Arc::new(Stats::default());
    let jumps = Arc::new(JumpPool::new());
    stats.slots.store(cfg.concurrency.max(1) as u64, Relaxed);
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
    let searcher = tokio::spawn(search_sync_loop(store.clone()));
    let checker = tokio::spawn(compliance_loop(store.clone()));
    let syslog = match cfg.syslog_listen {
        Some(addr) => {
            let socket = tokio::net::UdpSocket::bind(addr)
                .await
                .with_context(|| format!("listening for syslog on {addr}"))?;
            tracing::info!(%addr, "listening for syslog (UDP)");
            Some(tokio::spawn(crate::syslog::listen(
                store.clone(),
                socket,
                stats.syslog.clone(),
            )))
        }
        None => None,
    };
    // Liveness: the claim loop records when it last went round.
    let beat = Arc::new(std::sync::atomic::AtomicI64::new(Utc::now().timestamp()));
    if let Some(addr) = cfg.health_listen {
        let stale_after = (cfg.poll + cfg.device_timeout).as_secs() as i64 + 60;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        tokio::spawn(health_server(
            listener,
            beat.clone(),
            stale_after,
            stats.clone(),
        ));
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
                        let (store, drivers, cfg, id, stats, jumps) = (
                            store.clone(),
                            drivers.current(),
                            cfg.clone(),
                            id.clone(),
                            stats.clone(),
                            jumps.clone(),
                        );
                        stats.busy.fetch_add(1, Relaxed);
                        tasks.spawn(async move {
                            let ctx = Ctx {
                                store: &store,
                                drivers: &drivers,
                                cfg: &cfg,
                                worker: &id,
                                stats: &stats,
                                jumps: &jumps,
                            };
                            process(&ctx, job, mask).await;
                            stats.busy.fetch_sub(1, Relaxed);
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
    searcher.abort();
    checker.abort();
    if let Some(s) = syslog {
        s.abort();
    }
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

/// What one backup needs from its worker.
struct Ctx<'a> {
    store: &'a Store,
    drivers: &'a Drivers,
    cfg: &'a WorkerConfig,
    worker: &'a str,
    stats: &'a Stats,
    jumps: &'a JumpPool,
}

async fn process(ctx: &Ctx<'_>, job: Job, mask: bool) {
    let Ctx {
        store,
        drivers,
        cfg,
        worker,
        stats,
        jumps,
    } = *ctx;
    let d = &job.device;
    let started = Instant::now();
    let interval = d
        .interval_secs
        .map_or(cfg.interval, |s| Duration::from_secs(s as u64));

    let result = async {
        let driver = drivers
            .get(&d.driver)
            .ok_or_else(|| anyhow::anyhow!("unknown driver {:?}", d.driver))?;
        let jump = job.jump.as_ref().map(confvault_api::jump_spec);
        try_logins(&job.logins, &d.hostname, |login| {
            let creds = Credentials {
                username: login.username.clone(),
                password: login.password.clone(),
                enable_password: login.enable_password.clone(),
            };
            let target = Target {
                host: &d.host,
                port: d.port.and_then(|p| u16::try_from(p).ok()),
                transport: &d.transport,
                trusted_host_key: d.host_key.as_deref(),
                private_key: login.private_key.as_deref(),
                via: jump.as_ref().map(|j| (jumps, j)),
            };
            let driver = &driver;
            async move { fetch(&target, driver, &creds, cfg.io_timeout, mask).await }
        })
        .await
    };
    let result = tokio::time::timeout(cfg.device_timeout, result)
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::anyhow!(
                "device timeout after {:?}",
                cfg.device_timeout
            ))
        });
    let took = started.elapsed();
    stats.observe(took);

    match result {
        Ok((f, login)) => {
            if f.transport == "telnet" && d.transport == "ssh_telnet" {
                tracing::warn!(device = %d.hostname, "SSH failed, used Telnet: {}", f.ssh_error.as_deref().unwrap_or("?"));
            }
            if let Err(e) = store
                .record_device_login(d.id, login.credential_id, f.transport)
                .await
            {
                tracing::warn!(device = %d.hostname, "recording the login failed: {e}");
            }
            if let (Some(j), Some(key)) = (&job.jump, &f.jump_host_key)
                && j.host_key.is_none()
                && let Err(e) = store.pin_jump_host_key(j.id, key).await
            {
                tracing::warn!(jump_host = %j.name, "pinning the host key failed: {e}");
            }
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
                    stats.changed.fetch_add(1, Relaxed);
                    tracing::info!(device = %d.hostname, ms = took.as_millis() as u64, version = seq, added = lines_added, removed = lines_removed, "changed")
                }
                Ok(SaveOutcome::Unchanged) => {
                    stats.unchanged.fetch_add(1, Relaxed);
                    tracing::info!(device = %d.hostname, ms = took.as_millis() as u64, "unchanged")
                }
                Ok(SaveOutcome::LeaseLost) => {
                    stats.lease_lost.fetch_add(1, Relaxed);
                    tracing::warn!(device = %d.hostname, "lease expired before finishing; result discarded")
                }
                Err(e) => {
                    stats.failed.fetch_add(1, Relaxed);
                    tracing::error!(device = %d.hostname, "saving failed: {e}")
                }
            }
        }
        Err(e) => {
            // Retry sooner than the full interval: 1, 2, 4 ... 64 minutes.
            let backoff = Duration::from_secs(60 << d.consecutive_failures.clamp(0, 6));
            let next = Utc::now() + backoff.min(interval);
            stats.failed.fetch_add(1, Relaxed);
            let msg = format!("{e:#}");
            tracing::warn!(device = %d.hostname, "failed: {msg}");
            if let Err(e) = store.finish_failure(d.id, worker, &msg, took, next).await {
                tracing::error!(device = %d.hostname, "recording failure failed: {e}");
            }
        }
    }
}

/// Back up with each credential set in turn until one is not refused. Only
/// a refused login moves on: anything else would fail the same way with
/// every set, and each refused login can count towards a lockout.
async fn try_logins<'a, T, F, Fut>(
    logins: &'a [DeviceLogin],
    hostname: &str,
    mut attempt: F,
) -> anyhow::Result<(T, &'a DeviceLogin)>
where
    F: FnMut(&'a DeviceLogin) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    let mut refused = Vec::new();
    for (i, login) in logins.iter().enumerate() {
        match attempt(login).await {
            Ok(v) => return Ok((v, login)),
            Err(e) if i + 1 < logins.len() && is_auth_failure(&e) => {
                tracing::info!(device = %hostname, credential = %login.credential, "login refused, trying the next credential set");
                refused.push(login.credential.as_str());
            }
            Err(e) if refused.is_empty() => return Err(e),
            Err(e) => {
                return Err(e.context(format!("login refused with {} first", refused.join(", "))));
            }
        }
    }
    Err(anyhow::anyhow!("no credentials"))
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

/// Keep config search in step with stored history: fills it for history
/// saved before search existed, and follows the history clean-up. New
/// backups update it themselves.
async fn search_sync_loop(store: Store) {
    tokio::time::sleep(Duration::from_secs(rand::random_range(5..30))).await;
    loop {
        match store.sync_search_all().await {
            Ok(Some(n)) if n > 0 => tracing::info!(devices = n, "config search updated"),
            Ok(_) => {}
            Err(e) => tracing::error!("updating config search failed: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(120)).await;
    }
}

/// Check devices against the compliance rules: after new versions, rule
/// changes and group moves. One worker at a time does it.
async fn compliance_loop(store: Store) {
    tokio::time::sleep(Duration::from_secs(rand::random_range(5..20))).await;
    loop {
        match store.sync_compliance_all().await {
            Ok(Some(n)) if n > 0 => tracing::info!(devices = n, "compliance checked"),
            Ok(_) => {}
            Err(e) => tracing::error!("checking compliance failed: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

/// A minimal HTTP responder. `GET /metrics`: this worker's counters.
/// Anything else: 200 while the worker loop is alive, else 503.
async fn health_server(
    listener: tokio::net::TcpListener,
    beat: Arc<std::sync::atomic::AtomicI64>,
    stale_after: i64,
    stats: Arc<Stats>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            // e.g. out of file descriptors: back off instead of spinning.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let age = Utc::now().timestamp() - beat.load(std::sync::atomic::Ordering::Relaxed);
        let stats = stats.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf)).await;
            let (status, ctype, body) = if buf.starts_with(b"GET /metrics ") {
                (
                    "200 OK",
                    confvault_api::metrics::CONTENT_TYPE,
                    stats.render(),
                )
            } else if age <= stale_after {
                ("200 OK", "text/plain", "ok\n".into())
            } else {
                (
                    "503 Service Unavailable",
                    "text/plain",
                    "worker loop stalled\n".into(),
                )
            };
            let res = format!(
                "HTTP/1.1 {status}\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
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

#[cfg(test)]
mod tests {
    use super::*;

    fn login(name: &str) -> DeviceLogin {
        DeviceLogin {
            credential_id: 0,
            credential: name.into(),
            username: name.into(),
            password: String::new(),
            enable_password: None,
            private_key: None,
        }
    }

    #[tokio::test]
    async fn next_credential_set_only_after_a_refused_login() {
        use confvault_transport::TransportError;
        let sets = [login("a"), login("b"), login("c")];
        let tried = std::sync::Mutex::new(Vec::new());
        let run = |ok: &'static str, other_error_at: Option<&'static str>| {
            tried.lock().unwrap().clear();
            let tried = &tried;
            try_logins(&sets, "r1", move |l: &DeviceLogin| {
                tried.lock().unwrap().push(l.credential.clone());
                let name = l.credential.clone();
                async move {
                    if name == ok {
                        Ok(name)
                    } else if Some(name.as_str()) == other_error_at {
                        Err(anyhow::Error::from(TransportError::ConnectTimeout))
                    } else {
                        Err(TransportError::AuthRejected(name).into())
                    }
                }
            })
        };
        let (v, used) = run("b", None).await.unwrap();
        assert_eq!((v.as_str(), used.credential.as_str()), ("b", "b"));
        assert_eq!(*tried.lock().unwrap(), ["a", "b"]);

        // Not a refused login: stop there.
        let e = run("c", Some("a")).await.unwrap_err();
        assert!(format!("{e:#}").contains("timed out"), "{e:#}");
        assert_eq!(*tried.lock().unwrap(), ["a"]);
        let e = run("c", Some("b")).await.unwrap_err();
        assert!(
            format!("{e:#}").starts_with("login refused with a first: connect timed out"),
            "{e:#}"
        );

        // All refused.
        let e = run("none", None).await.unwrap_err();
        assert!(
            format!("{e:#}").starts_with("login refused with a, b first"),
            "{e:#}"
        );
        assert_eq!(*tried.lock().unwrap(), ["a", "b", "c"]);
    }

    #[test]
    fn worker_metrics_histogram_is_cumulative() {
        let s = Stats::default();
        s.slots.store(4, Relaxed);
        for (secs, r) in [(0.5, &s.unchanged), (3.0, &s.changed), (900.0, &s.failed)] {
            s.observe(Duration::from_secs_f64(secs));
            r.fetch_add(1, Relaxed);
        }
        let out = s.render();
        for line in [
            r#"confvault_worker_backups_total{result="changed"} 1"#,
            r#"confvault_worker_backups_total{result="failed"} 1"#,
            r#"confvault_worker_backup_duration_seconds_bucket{le="1"} 1"#,
            r#"confvault_worker_backup_duration_seconds_bucket{le="5"} 2"#,
            r#"confvault_worker_backup_duration_seconds_bucket{le="600"} 2"#,
            r#"confvault_worker_backup_duration_seconds_bucket{le="+Inf"} 3"#,
            "confvault_worker_backup_duration_seconds_sum 903.5",
            "confvault_worker_backup_duration_seconds_count 3",
            "confvault_worker_slots 4",
        ] {
            assert!(out.lines().any(|l| l == line), "missing {line:?} in\n{out}");
        }
    }
}
