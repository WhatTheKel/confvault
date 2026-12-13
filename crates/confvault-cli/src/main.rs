//! `confvault` command-line tool.

mod sync;
mod syslog;
mod worker;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use confvault_core::{Credentials, Driver, Drivers, LiveDrivers};
use confvault_store::{Crypto, NewDevice, Store, unified_diff};
use confvault_transport::fetch::{Target, fetch};
use futures::StreamExt;
use serde::Deserialize;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(
    name = "confvault",
    version,
    about = "Network device configuration backup"
)]
struct Cli {
    /// Extra driver directory; drivers here override built-ins with the same name.
    #[arg(long, global = true, env = "CONFVAULT_DRIVERS_DIR")]
    drivers_dir: Option<PathBuf>,
    /// Directory file inventory sources (CSV/YAML `path`) are read from.
    #[arg(
        long,
        global = true,
        env = "CONFVAULT_SOURCES_DIR",
        default_value = "data/sources"
    )]
    sources_dir: PathBuf,
    /// PostgreSQL connection URL.
    #[arg(long, global = true, env = "DATABASE_URL", hide_env_values = true)]
    database_url: Option<String>,
    /// Base64 32-byte key encrypting device credentials (see `confvault keygen`).
    #[arg(
        long,
        global = true,
        env = "CONFVAULT_MASTER_KEY",
        hide_env_values = true
    )]
    master_key: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum SourceCmd {
    /// List sources and their last sync.
    List,
    /// Sync a source now and print the report.
    Sync {
        name: String,
        /// Only report what would change.
        #[arg(long)]
        dry_run: bool,
    },
}

async fn source(store: &Store, ctx: &confvault_inventory::Context, c: SourceCmd) -> Result<()> {
    match c {
        SourceCmd::List => {
            for s in store.list_sources().await? {
                println!(
                    "{:<24} {:<9} {:>6} devices  last sync: {} {}",
                    s.name,
                    s.kind,
                    s.device_count,
                    s.last_sync_at.map_or("never".into(), |t| t.to_rfc3339()),
                    s.last_error.unwrap_or_default()
                );
            }
        }
        SourceCmd::Sync { name, dry_run } => {
            let src = store.source(store.source_id_by_name(&name).await?).await?;
            let report = if dry_run {
                crate::sync::sync_source(store, ctx, &src, true)
                    .await
                    .map_err(anyhow::Error::msg)?
            } else {
                crate::sync::sync_now(store, ctx, &src).await?
            };
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the backup worker: back up due devices from the database, forever.
    Worker {
        /// Devices backed up at the same time by this worker.
        #[arg(long, env = "CONFVAULT_CONCURRENCY", default_value_t = 200)]
        concurrency: usize,
        /// Default seconds between backups of a device.
        #[arg(long, env = "CONFVAULT_INTERVAL", default_value_t = 3600)]
        interval: u64,
        /// Seconds to wait for a connection or for the next prompt.
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        /// Seconds allowed for one whole device.
        #[arg(long, default_value_t = 300)]
        device_timeout: u64,
        /// Seconds between checks for due devices when idle.
        #[arg(long, default_value_t = 5)]
        poll: u64,
        /// Serve GET /healthz on this address (e.g. 0.0.0.0:8081) for liveness probes.
        #[arg(long, env = "CONFVAULT_HEALTH_LISTEN")]
        health_listen: Option<std::net::SocketAddr>,
        /// Receive syslog over UDP here (e.g. 0.0.0.0:514) and back up a
        /// device soon after it reports a configuration change.
        #[arg(long, env = "CONFVAULT_SYSLOG_LISTEN")]
        syslog_listen: Option<std::net::SocketAddr>,
    },
    /// Print the REST API's OpenAPI document (JSON).
    Openapi,
    /// Inventory sources (NetBox, LibreNMS, CSV, YAML, MySQL).
    #[command(subcommand)]
    Source(SourceCmd),
    /// Run the REST API server.
    Serve {
        /// Address to listen on.
        #[arg(long, env = "CONFVAULT_LISTEN", default_value = "0.0.0.0:8080")]
        listen: std::net::SocketAddr,
        /// External URL users reach Confvault at (required for SSO).
        #[arg(long, env = "CONFVAULT_PUBLIC_URL")]
        public_url: Option<String>,
        /// Browser session lifetime in hours.
        #[arg(long, env = "CONFVAULT_SESSION_HOURS", default_value_t = 12)]
        session_hours: u64,
        /// Trust X-Forwarded-For (only behind your own reverse proxy).
        #[arg(long, env = "CONFVAULT_TRUST_PROXY", default_value_t = false)]
        trust_proxy: bool,
        /// Serve HTTPS with this certificate chain (PEM). Reloaded when the
        /// file changes.
        #[arg(long, env = "CONFVAULT_TLS_CERT", requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        /// Private key for --tls-cert (PEM).
        #[arg(long, env = "CONFVAULT_TLS_KEY", requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        /// Serve HTTPS with a self-signed certificate, created once in
        /// --tls-dir (for labs, or until a trusted one is installed).
        #[arg(
            long,
            env = "CONFVAULT_TLS_SELF_SIGNED",
            default_value_t = false,
            conflicts_with = "tls_cert"
        )]
        tls_self_signed: bool,
        /// Where --tls-self-signed keeps its certificate.
        #[arg(long, env = "CONFVAULT_TLS_DIR", default_value = "data/tls")]
        tls_dir: PathBuf,
        /// Post-quantum key exchange: `prefer` (hybrid ML-KEM first, classical
        /// allowed) or `require` (TLS 1.3 with hybrid ML-KEM only).
        #[arg(long, env = "CONFVAULT_TLS_PQ", default_value = "prefer")]
        tls_pq: confvault_api::tls::PqMode,
        /// Ask clients for a certificate signed by these CA certificates
        /// (PEM). API keys can then be bound to a client certificate.
        #[arg(long, env = "CONFVAULT_TLS_CLIENT_CA")]
        tls_client_ca: Option<PathBuf>,
        /// Refuse connections without a client certificate (browsers too).
        #[arg(
            long,
            env = "CONFVAULT_TLS_CLIENT_CERT_REQUIRED",
            default_value_t = false,
            requires = "tls_client_ca"
        )]
        tls_client_cert_required: bool,
        /// Where the Git export repository is kept (when Git export is
        /// turned on in settings).
        #[arg(long, env = "CONFVAULT_GIT_DIR", default_value = "data/git")]
        git_dir: PathBuf,
    },
    /// Manage users from the command line (e.g. the first administrator).
    #[command(subcommand)]
    User(UserCmd),
    /// Apply database migrations and exit.
    Migrate,
    /// Whether backups hide passwords and keys; clean stored history.
    #[command(subcommand)]
    Secrets(SecretsCmd),
    /// Apply the retention policy now (workers also do this hourly).
    Prune {
        /// Only show what the saved policy would remove.
        #[arg(long)]
        dry_run: bool,
    },
    /// Run the Git export once now (`serve` also does this every minute).
    GitExport {
        /// The repository to export into.
        #[arg(long, env = "CONFVAULT_GIT_DIR", default_value = "data/git")]
        git_dir: PathBuf,
    },
    /// Print a new random master key.
    Keygen,
    /// Device groups and their concurrency limits.
    #[command(subcommand)]
    Group(GroupCmd),
    /// Manage credential sets.
    #[command(subcommand)]
    Credential(CredentialCmd),
    /// Manage devices in the database.
    #[command(subcommand)]
    Device(DeviceCmd),
    /// List stored versions of a device.
    History { hostname: String },
    /// Import the history of a Git repository of configurations: each file
    /// named after a device's hostname (with or without an extension)
    /// becomes its history. Only devices without stored versions; run it
    /// before their first backup.
    ImportGit {
        repo: PathBuf,
        /// Branch or commit to import (default: the checked-out one).
        #[arg(long)]
        branch: Option<String>,
        /// Only report what would be imported.
        #[arg(long)]
        dry_run: bool,
    },
    /// Print a stored version (latest by default).
    Show {
        hostname: String,
        #[arg(long)]
        version: Option<i32>,
    },
    /// Diff two versions (default: previous vs latest).
    Diff {
        hostname: String,
        #[arg(long)]
        from: Option<i32>,
        #[arg(long)]
        to: Option<i32>,
    },
    /// One-off backup of a CSV inventory to files, without a database.
    Run {
        /// CSV with columns: hostname,host,driver[,transport,port,username,password,enable_password]
        #[arg(long)]
        inventory: PathBuf,
        /// Directory for `<hostname>.cfg` snapshots.
        #[arg(long, default_value = "backups")]
        out: PathBuf,
        #[arg(long, default_value_t = 200)]
        concurrency: usize,
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        #[arg(long, default_value_t = 300)]
        device_timeout: u64,
        /// Keep passwords and keys in the files (they are hidden by default).
        #[arg(long)]
        keep_secrets: bool,
    },
    /// List available drivers.
    Drivers,
    /// Validate driver YAML files.
    CheckDriver { files: Vec<PathBuf> },
}

#[derive(Subcommand)]
enum SecretsCmd {
    /// Show the setting and the last history clean-up.
    Status,
    /// Hide passwords and keys in backups (the default).
    Hide,
    /// Keep passwords and keys in backups, in clear text.
    Keep,
    /// Re-apply the current secret rules to all stored history.
    Scrub {
        /// Only count the versions that would change.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum CredentialCmd {
    /// Create or update a credential set. The password is read from
    /// CONFVAULT_CRED_PASSWORD or, if unset, the first line of stdin; the
    /// optional enable password from CONFVAULT_CRED_ENABLE_PASSWORD.
    Set {
        name: String,
        #[arg(long)]
        username: String,
    },
    List,
}

#[derive(Subcommand)]
enum GroupCmd {
    /// Device groups with device, running and waiting counts and limits.
    List,
    /// Limit how many devices of a group are backed up at once, across all
    /// workers (`none` removes the limit).
    Limit { name: String, max: String },
}

#[derive(Subcommand)]
enum UserCmd {
    /// Create a local user. Password from CONFVAULT_USER_PASSWORD or stdin.
    Create {
        username: String,
        /// Role names (repeatable), e.g. --role admin.
        #[arg(long = "role")]
        roles: Vec<String>,
    },
    /// Set a user's password (signs them out everywhere).
    SetPassword {
        username: String,
    },
    List,
}

#[derive(Subcommand)]
enum DeviceCmd {
    /// Add or update devices from a CSV: hostname,host,driver[,transport,port,group,credential]
    Import {
        file: PathBuf,
    },
    List,
    /// Back up a device as soon as a worker is free.
    Trigger {
        hostname: String,
    },
    Enable {
        hostname: String,
    },
    Disable {
        hostname: String,
    },
    /// Forget the trusted SSH host key (after replacing a device).
    ResetHostkey {
        hostname: String,
    },
}

fn main() -> Result<()> {
    // Docker Compose passes every optional setting, empty when unused, and
    // clap treats an empty variable as a missing value. Empty means unset.
    let empty: Vec<_> = std::env::vars_os()
        .filter(|(k, v)| v.is_empty() && k.to_string_lossy().starts_with("CONFVAULT_"))
        .map(|(k, _)| k)
        .collect();
    for k in empty {
        // SAFETY: still single-threaded; the Tokio runtime starts below.
        unsafe { std::env::remove_var(k) };
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run())
}

async fn run() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,russh=warn,sqlx=warn".into()),
        )
        .with_target(false)
        .init();

    // One TLS crypto provider for the whole process: aws-lc-rs, which offers
    // the post-quantum hybrid X25519MLKEM768 key exchange.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let cli = Cli::parse();
    let mut drivers = Drivers::builtin()?;
    if let Some(dir) = &cli.drivers_dir {
        drivers.load_dir(dir)?;
    }

    let store = async |max_conns: u32| -> Result<Store> {
        let url = cli
            .database_url
            .as_deref()
            .context("DATABASE_URL is not set")?;
        // The database may start after us (Kubernetes has no depends_on):
        // retry connection failures for a while before giving up.
        let wait = std::env::var("CONFVAULT_DB_WAIT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60u64);
        let deadline = Instant::now() + Duration::from_secs(wait);
        let mut store = loop {
            match Store::connect(url, max_conns).await {
                Ok(s) => break s,
                Err(e) if e.is_unreachable() && Instant::now() < deadline => {
                    tracing::warn!("PostgreSQL not reachable yet ({e}); retrying");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Err(e) => return Err(anyhow::Error::new(e).context("connecting to PostgreSQL")),
            }
        };
        if let Some(key) = &cli.master_key {
            store = store.with_crypto(Crypto::from_base64(key)?);
        }
        Ok(store)
    };

    match cli.cmd {
        Cmd::Worker {
            concurrency,
            interval,
            timeout,
            device_timeout,
            poll,
            health_listen,
            syslog_listen,
        } => {
            if cli.master_key.is_none() {
                bail!("CONFVAULT_MASTER_KEY is required to decrypt device credentials");
            }
            let cfg = worker::WorkerConfig {
                concurrency,
                interval: Duration::from_secs(interval),
                io_timeout: Duration::from_secs(timeout),
                device_timeout: Duration::from_secs(device_timeout),
                poll: Duration::from_secs(poll),
                sources_dir: cli.sources_dir.clone(),
                health_listen,
                syslog_listen,
            };
            // Backups hold a connection only briefly, to save results.
            let conns = (concurrency / 10).clamp(5, 50) as u32;
            let store = store(conns).await?;
            let live = Arc::new(LiveDrivers::new(drivers));
            confvault_api::refresh_drivers(&store, &live).await?;
            confvault_api::spawn_driver_refresh(
                store.clone(),
                live.clone(),
                Duration::from_secs(10),
            );
            worker::run(store, live, cfg).await
        }
        Cmd::Serve {
            listen,
            public_url,
            session_hours,
            trust_proxy,
            tls_cert,
            tls_key,
            tls_self_signed,
            tls_dir,
            tls_pq,
            tls_client_ca,
            tls_client_cert_required,
            git_dir,
        } => {
            let files = match (tls_cert, tls_key) {
                (Some(c), Some(k)) => Some((c, k)),
                _ if tls_self_signed => {
                    let names = confvault_api::tls::self_signed_names(public_url.as_deref());
                    Some(confvault_api::tls::ensure_self_signed(&tls_dir, names)?)
                }
                _ => None,
            };
            let client_verifier = match &tls_client_ca {
                Some(_) if files.is_none() => bail!(
                    "--tls-client-ca needs built-in HTTPS (--tls-cert and --tls-key, or --tls-self-signed)"
                ),
                Some(ca) => Some(confvault_api::tls::client_verifier(
                    ca,
                    tls_client_cert_required,
                )?),
                None => None,
            };
            let tls = files
                .map(|(cert, key)| {
                    confvault_api::tls::server_config(&confvault_api::tls::TlsConfig {
                        cert,
                        key,
                        pq: tls_pq,
                        client_verifier: client_verifier.clone(),
                    })
                })
                .transpose()?;
            let store = store(20).await?;
            let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
            if let Some(pw) = env("CONFVAULT_ADMIN_PASSWORD") {
                let name = env("CONFVAULT_ADMIN_USERNAME").unwrap_or_else(|| "admin".into());
                if confvault_api::bootstrap_admin(&store, &name, &pw).await? {
                    tracing::info!(user = %name, "created the first administrator from CONFVAULT_ADMIN_PASSWORD");
                }
            }
            if store.count_users().await? == 0 {
                tracing::warn!(
                    "no users yet: set CONFVAULT_ADMIN_PASSWORD, or run `confvault user create admin --role admin`"
                );
            }
            let oidc = oidc_providers(&env)?;
            let cfg = confvault_api::ApiConfig {
                public_url: public_url.map(|u| u.trim_end_matches('/').to_string()),
                session_ttl: Duration::from_secs(session_hours.max(1) * 3600),
                trust_proxy,
                oidc,
                sources_dir: cli.sources_dir.clone(),
                tls: tls.is_some(),
                client_cert_verifier: client_verifier,
                git_dir: Some(git_dir),
            };
            let live = Arc::new(LiveDrivers::new(drivers));
            confvault_api::refresh_drivers(&store, &live).await?;
            confvault_api::spawn_driver_refresh(
                store.clone(),
                live.clone(),
                Duration::from_secs(10),
            );
            let state = confvault_api::AppState::new(store, live, cfg)?;
            if let Some(git) = &state.git {
                git.spawn();
            }
            state.notifier.spawn();
            confvault_api::serve(state, listen, tls, worker::shutdown_signal()).await?;
            Ok(())
        }
        Cmd::User(c) => user(&store(2).await?, c).await,
        Cmd::Migrate => {
            store(1).await?;
            println!("database is up to date");
            Ok(())
        }
        Cmd::Prune { dry_run } => {
            let s = store(2).await?;
            let policy = s.retention_policy().await?;
            println!("policy: {}", serde_json::to_string(&policy)?);
            if dry_run {
                let r = s.preview_prune(&policy).await?;
                println!(
                    "would remove {} version(s) and {} retired device(s)",
                    r.versions, r.devices
                );
            } else {
                let r = s
                    .prune(None)
                    .await?
                    .context("another process is pruning right now; try again later")?;
                println!(
                    "removed {} version(s), {} retired device(s); freed {} stored config(s) in {} ms",
                    r.versions, r.devices, r.blobs, r.took_ms
                );
            }
            Ok(())
        }
        Cmd::GitExport { git_dir } => {
            let s = store(2).await?;
            let git = confvault_api::gitexport::GitExporter::new(s, git_dir);
            let st = git
                .run_once()
                .await?
                .context("Git export is turned off, or another process is exporting right now")?;
            if let Some(e) = st.error {
                anyhow::bail!(e);
            }
            println!(
                "committed {} version(s){}; head {}",
                st.committed,
                if st.pushed { ", pushed" } else { "" },
                st.head.as_deref().unwrap_or("(none)")
            );
            Ok(())
        }
        Cmd::Openapi => {
            println!("{}", confvault_api::openapi_json());
            Ok(())
        }
        Cmd::Keygen => {
            println!("{}", Crypto::generate_key());
            Ok(())
        }
        Cmd::Credential(c) => credential(&store(2).await?, c).await,
        Cmd::Group(c) => group(&store(2).await?, c).await,
        Cmd::Source(c) => {
            let store = store(2).await?;
            let live = Arc::new(LiveDrivers::new(drivers));
            confvault_api::refresh_drivers(&store, &live).await?;
            let ctx = confvault_inventory::Context {
                drivers: live,
                sources_dir: cli.sources_dir.clone(),
            };
            source(&store, &ctx, c).await
        }
        Cmd::Device(c) => {
            let store = store(2).await?;
            let live = LiveDrivers::new(drivers);
            confvault_api::refresh_drivers(&store, &live).await?;
            device(&store, &live.current(), c).await
        }
        Cmd::ImportGit {
            repo,
            branch,
            dry_run,
        } => {
            let s = store(2).await?;
            let live = LiveDrivers::new(drivers);
            confvault_api::refresh_drivers(&s, &live).await?;
            let r = confvault_api::import_git::import(
                &s,
                &live.current(),
                &repo,
                branch.as_deref(),
                dry_run,
            )
            .await?;
            let versions: usize = r.imported.values().sum();
            println!(
                "{} commits read; {} {} version(s) for {} device(s)",
                r.commits,
                if dry_run {
                    "would import up to"
                } else {
                    "imported"
                },
                versions,
                r.imported.len()
            );
            for (host, n) in &r.imported {
                println!("  {host}: {n}");
            }
            if !r.has_history.is_empty() {
                println!(
                    "skipped {} device(s) that already have versions: {}",
                    r.has_history.len(),
                    r.has_history.join(", ")
                );
            }
            if r.unmatched_count > 0 {
                println!(
                    "{} file(s) match no device (add the devices first, named like the files): {}{}",
                    r.unmatched_count,
                    r.unmatched.join(", "),
                    if r.unmatched_count > r.unmatched.len() {
                        ", ..."
                    } else {
                        ""
                    }
                );
            }
            if r.skipped_files > 0 {
                println!(
                    "{} file version(s) skipped: not text, or unusual paths",
                    r.skipped_files
                );
            }
            Ok(())
        }
        Cmd::History { hostname } => {
            let s = store(2).await?;
            let d = s.device(&hostname).await?;
            println!("{} ({}, {})", d.hostname, d.host, d.driver);
            println!(
                "last attempt: {}  status: {}{}",
                fmt_time(d.last_attempt_at),
                d.last_status.as_deref().unwrap_or("never run"),
                d.last_error.map(|e| format!(" ({e})")).unwrap_or_default()
            );
            println!(
                "\n{:>5}  {:<20}  {:>8}  {:>8}  {:>9}",
                "VER", "SAVED (UTC)", "ADDED", "REMOVED", "BYTES"
            );
            for v in s.versions(&hostname).await? {
                println!(
                    "{:>5}  {:<20}  {:>8}  {:>8}  {:>9}",
                    v.seq,
                    v.created_at.format("%Y-%m-%d %H:%M:%S"),
                    format!("+{}", v.lines_added),
                    format!("-{}", v.lines_removed),
                    v.size
                );
            }
            Ok(())
        }
        Cmd::Show { hostname, version } => {
            let (_, content) = store(2).await?.version_content(&hostname, version).await?;
            print!("{content}");
            Ok(())
        }
        Cmd::Diff { hostname, from, to } => {
            let s = store(2).await?;
            let (to_seq, new) = s.version_content(&hostname, to).await?;
            let (from_seq, old) = match from {
                Some(f) => s.version_content(&hostname, Some(f)).await?,
                None => s
                    .version_before(&hostname, to_seq)
                    .await?
                    .with_context(|| format!("{hostname} has no version before {to_seq}"))?,
            };
            let diff = unified_diff(
                &old,
                &new,
                &format!("{hostname} v{from_seq}"),
                &format!("{hostname} v{to_seq}"),
            );
            if diff.is_empty() {
                println!("no differences");
            } else {
                print!("{diff}");
            }
            Ok(())
        }
        Cmd::Run {
            inventory,
            out,
            concurrency,
            timeout,
            device_timeout,
            keep_secrets,
        } => {
            let live = with_stored(drivers, cli.database_url.as_deref()).await;
            run_csv(
                &live.current(),
                &inventory,
                &out,
                concurrency,
                Duration::from_secs(timeout),
                Duration::from_secs(device_timeout),
                !keep_secrets,
            )
            .await
        }
        Cmd::Secrets(cmd) => {
            let s = store(2).await?;
            match cmd {
                SecretsCmd::Status => {
                    let p = s.secret_policy().await?;
                    println!(
                        "passwords and keys in backups: {}",
                        if p.mask {
                            "hidden"
                        } else {
                            "KEPT in clear text"
                        }
                    );
                    println!(
                        "devices with possible unmasked secrets: {}",
                        s.devices_with_secret_warnings(None).await?
                    );
                    match s.last_scrub().await? {
                        Some(r) => {
                            println!("last history clean-up: {}", serde_json::to_string(&r)?)
                        }
                        None => println!("last history clean-up: never"),
                    }
                }
                SecretsCmd::Hide | SecretsCmd::Keep => {
                    let mask = matches!(cmd, SecretsCmd::Hide);
                    let before = s.secret_policy().await?;
                    let after = confvault_store::SecretPolicy { mask };
                    s.set_secret_policy(&after, Some("cli")).await?;
                    s.audit(&confvault_store::AuditEntry {
                        actor: "cli".into(),
                        actor_type: "system",
                        action: "settings.secrets".into(),
                        success: true,
                        details: Some(serde_json::json!({ "before": before, "after": after })),
                        ..Default::default()
                    })
                    .await?;
                    println!(
                        "{}",
                        if mask {
                            "passwords and keys will be hidden from the next backup on"
                        } else {
                            "passwords and keys will be KEPT in clear text from the next backup on"
                        }
                    );
                }
                SecretsCmd::Scrub { dry_run } => {
                    anyhow::ensure!(
                        s.secret_policy().await?.mask,
                        "secrets are kept in backups; run `confvault secrets hide` first"
                    );
                    let live = LiveDrivers::new(drivers);
                    confvault_api::refresh_drivers(&s, &live).await?;
                    let r = confvault_api::routes_secrets::scrub(&s, &live.current(), dry_run)
                        .await?
                        .context("pruning or another clean-up is running; try again later")?;
                    println!(
                        "{} {} of {} version(s) on {} device(s){}",
                        if dry_run { "would change" } else { "changed" },
                        r.versions_changed,
                        r.versions_checked,
                        r.devices_changed,
                        if dry_run {
                            String::new()
                        } else {
                            format!(
                                "; freed {} old stored config(s) in {} ms",
                                r.blobs_freed, r.took_ms
                            )
                        }
                    );
                }
            }
            Ok(())
        }
        Cmd::Drivers => {
            let live = with_stored(drivers, cli.database_url.as_deref()).await;
            for e in live.current().entries() {
                println!(
                    "{:<24} {:<9} {}",
                    e.driver.name,
                    e.origin.as_str(),
                    e.driver.description
                );
            }
            Ok(())
        }
        Cmd::CheckDriver { files } => {
            let mut bad = 0;
            for f in &files {
                let yaml = std::fs::read_to_string(f).with_context(|| f.display().to_string())?;
                match Driver::from_yaml(&yaml, &f.display().to_string()) {
                    Ok(d) => println!("ok   {} ({})", f.display(), d.name),
                    Err(e) => {
                        bad += 1;
                        println!("FAIL {e}");
                    }
                }
            }
            if bad > 0 {
                bail!("{bad} driver file(s) invalid");
            }
            Ok(())
        }
    }
}

fn fmt_time(t: Option<DateTime<Utc>>) -> String {
    t.map_or("never".into(), |t| {
        t.format("%Y-%m-%d %H:%M:%S UTC").to_string()
    })
}

fn read_secret(env_var: &str, prompt: &str) -> Result<String> {
    match std::env::var(env_var) {
        Ok(p) if !p.is_empty() => Ok(p),
        _ => {
            eprintln!("{prompt} (one line on stdin):");
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            Ok(line.trim_end_matches(['\r', '\n']).to_string())
        }
    }
}

async fn user(s: &Store, cmd: UserCmd) -> Result<()> {
    use confvault_api::password;
    let hash = |pw: String| async move {
        password::check_policy(&pw).map_err(anyhow::Error::msg)?;
        Ok::<_, anyhow::Error>(tokio::task::spawn_blocking(move || password::hash(&pw)).await?)
    };
    match cmd {
        UserCmd::Create { username, roles } => {
            let role_ids = s.role_ids_by_name(&roles).await?;
            let h = hash(read_secret("CONFVAULT_USER_PASSWORD", "password")?).await?;
            let id = s.create_user(&username, "", None, Some(&h)).await?;
            s.set_user_roles(id, &role_ids).await?;
            s.audit(&cli_audit(
                "user.create",
                &username,
                serde_json::json!({"roles": roles}),
            ))
            .await?;
            println!("user {username:?} created");
        }
        UserCmd::SetPassword { username } => {
            let id = s.user_id_by_name(&username).await?;
            let h = hash(read_secret("CONFVAULT_USER_PASSWORD", "new password")?).await?;
            s.update_user(
                id,
                &confvault_store::UserPatch {
                    password_hash: Some(Some(h)),
                    ..Default::default()
                },
            )
            .await?;
            s.audit(&cli_audit(
                "user.update",
                &username,
                serde_json::json!({"password_changed": true}),
            ))
            .await?;
            println!("password updated; {username} was signed out everywhere");
        }
        UserCmd::List => {
            println!(
                "{:<24} {:<6} {:<8} {:<30} LAST LOGIN",
                "USERNAME", "SOURCE", "ENABLED", "ROLES"
            );
            for u in s.list_users().await? {
                let roles: Vec<String> = u
                    .roles
                    .iter()
                    .cloned()
                    .chain(u.sso_roles.iter().map(|r| format!("{r} (sso)")))
                    .collect();
                println!(
                    "{:<24} {:<6} {:<8} {:<30} {}",
                    u.username,
                    u.auth_source,
                    if u.enabled { "yes" } else { "no" },
                    roles.join(","),
                    fmt_time(u.last_login_at)
                );
            }
        }
    }
    Ok(())
}

fn cli_audit(
    action: &str,
    target: &str,
    details: serde_json::Value,
) -> confvault_store::AuditEntry {
    confvault_store::AuditEntry {
        actor: "cli".into(),
        actor_type: "system",
        action: action.into(),
        target: Some(target.into()),
        success: true,
        details: Some(details),
        ..Default::default()
    }
}

async fn group(s: &Store, cmd: GroupCmd) -> Result<()> {
    match cmd {
        GroupCmd::List => {
            println!(
                "{:<24} {:>8} {:>8} {:>8} {:>6}",
                "GROUP", "DEVICES", "RUNNING", "WAITING", "LIMIT"
            );
            for g in s.device_groups(None).await? {
                let limit = g.max_concurrent.map_or("-".to_string(), |n| n.to_string());
                println!(
                    "{:<24} {:>8} {:>8} {:>8} {:>6}",
                    g.name, g.devices, g.running, g.waiting, limit
                );
            }
        }
        GroupCmd::Limit { name, max } => {
            let max = match max.as_str() {
                "none" => None,
                n => Some(
                    n.parse::<i32>()
                        .ok()
                        .filter(|n| *n >= 1)
                        .context("the limit must be a whole number of at least 1, or `none`")?,
                ),
            };
            s.set_group_limit(&name, max, None).await?;
            match max {
                Some(n) => println!("group {name:?}: at most {n} at a time"),
                None => println!("group {name:?}: no limit"),
            }
        }
    }
    Ok(())
}

async fn credential(s: &Store, cmd: CredentialCmd) -> Result<()> {
    match cmd {
        CredentialCmd::Set { name, username } => {
            let password = match std::env::var("CONFVAULT_CRED_PASSWORD") {
                Ok(p) if !p.is_empty() => p,
                _ => {
                    eprintln!("password (one line on stdin):");
                    let mut line = String::new();
                    std::io::stdin().lock().read_line(&mut line)?;
                    line.trim_end_matches(['\r', '\n']).to_string()
                }
            };
            if password.is_empty() {
                bail!("empty password");
            }
            let enable = std::env::var("CONFVAULT_CRED_ENABLE_PASSWORD")
                .ok()
                .filter(|p| !p.is_empty());
            s.upsert_credential(&name, &username, &password, enable.as_deref())
                .await?;
            println!("credential {name:?} saved");
        }
        CredentialCmd::List => {
            println!("{:<20} {:<20} ENABLE", "NAME", "USERNAME");
            for c in s.list_credentials().await? {
                println!(
                    "{:<20} {:<20} {}",
                    c.name,
                    c.username,
                    if c.has_enable_password { "yes" } else { "-" }
                );
            }
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ImportRow {
    hostname: String,
    host: String,
    driver: String,
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    port: Option<i32>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    credential: Option<String>,
    #[serde(default)]
    jump_host: Option<String>,
}

async fn device(s: &Store, drivers: &Drivers, cmd: DeviceCmd) -> Result<()> {
    match cmd {
        DeviceCmd::Import { file } => {
            let mut rdr = csv::ReaderBuilder::new()
                .trim(csv::Trim::All)
                .from_path(&file)?;
            if rdr.headers()?.iter().any(|h| h.contains("password")) {
                bail!(
                    "password columns are not imported; create credential sets with `confvault credential set`"
                );
            }
            let mut n = 0;
            for (i, row) in rdr.deserialize::<ImportRow>().enumerate() {
                let row = row.with_context(|| format!("{} row {}", file.display(), i + 2))?;
                if drivers.get(&row.driver).is_none() {
                    bail!("row {}: unknown driver {:?}", i + 2, row.driver);
                }
                let transport = row
                    .transport
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| "ssh".into());
                if !confvault_core::TRANSPORTS.contains(&transport.as_str()) {
                    bail!("row {}: transport must be ssh, telnet or ssh_telnet", i + 2);
                }
                let hostname = row.hostname.clone();
                s.upsert_device(&NewDevice {
                    hostname: row.hostname,
                    host: row.host,
                    port: row.port,
                    transport,
                    driver: row.driver,
                    device_group: row
                        .group
                        .filter(|g| !g.is_empty())
                        .unwrap_or_else(|| "default".into()),
                    credential: row.credential.filter(|c| !c.is_empty()),
                    source: "csv".into(),
                })
                .await
                .with_context(|| format!("row {}", i + 2))?;
                if let Some(j) = row.jump_host.as_deref().filter(|j| !j.is_empty()) {
                    s.set_device_jump_host(&hostname, Some(j))
                        .await
                        .with_context(|| format!("row {}", i + 2))?;
                }
                n += 1;
            }
            println!("{n} devices imported");
        }
        DeviceCmd::List => {
            println!(
                "{:<24} {:<16} {:<17} {:<10} {:<7} {:<20} ERROR",
                "HOSTNAME", "HOST", "DRIVER", "GROUP", "STATUS", "LAST SUCCESS"
            );
            for d in s.list_devices().await? {
                let status = if !d.enabled {
                    "off"
                } else {
                    d.last_status.as_deref().unwrap_or("new")
                };
                println!(
                    "{:<24} {:<16} {:<17} {:<10} {:<7} {:<20} {}",
                    d.hostname,
                    d.host,
                    d.driver,
                    d.device_group,
                    status,
                    d.last_success_at
                        .map_or("never".into(), |t| t.format("%Y-%m-%d %H:%M").to_string()),
                    d.last_error.unwrap_or_default()
                );
            }
        }
        DeviceCmd::Trigger { hostname } => {
            s.trigger(&hostname).await?;
            println!("{hostname} will be backed up when a worker is free");
        }
        DeviceCmd::Enable { hostname } => s.set_enabled(&hostname, true).await?,
        DeviceCmd::Disable { hostname } => s.set_enabled(&hostname, false).await?,
        DeviceCmd::ResetHostkey { hostname } => {
            s.reset_host_key(&hostname).await?;
            println!("host key forgotten; the next key presented by {hostname} will be trusted");
        }
    }
    Ok(())
}

// ---------- one-off CSV mode (no database) ----------

#[derive(Debug, Deserialize)]
struct CsvDevice {
    hostname: String,
    host: String,
    driver: String,
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    enable_password: Option<String>,
}

enum Outcome {
    Changed,
    Unchanged,
}

async fn run_csv(
    drivers: &Drivers,
    inventory: &Path,
    out: &Path,
    concurrency: usize,
    io_timeout: Duration,
    device_timeout: Duration,
    mask_secrets: bool,
) -> Result<()> {
    let mut rdr = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .from_path(inventory)
        .with_context(|| format!("reading {}", inventory.display()))?;
    let devices: Vec<CsvDevice> = rdr
        .deserialize()
        .collect::<Result<_, _>>()
        .context("parsing inventory")?;
    std::fs::create_dir_all(out)?;

    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let default_user = env("CONFVAULT_USERNAME");
    let default_pass = env("CONFVAULT_PASSWORD");
    let default_enable = env("CONFVAULT_ENABLE_PASSWORD");

    let started = Instant::now();
    let total = devices.len();
    let results: Vec<(String, Result<Outcome>)> = futures::stream::iter(devices)
        .map(|dev| {
            let driver = drivers.get(&dev.driver);
            let creds = match (
                dev.username.clone().or(default_user.clone()),
                dev.password.clone().or(default_pass.clone()),
            ) {
                (Some(username), Some(password)) => Some(Credentials {
                    username,
                    password,
                    enable_password: dev.enable_password.clone().or(default_enable.clone()),
                }),
                _ => None,
            };
            async move {
                let name = dev.hostname.clone();
                let res = async {
                    let driver =
                        driver.with_context(|| format!("unknown driver {:?}", dev.driver))?;
                    let creds = creds
                        .context("no credentials (set columns or CONFVAULT_USERNAME/PASSWORD)")?;
                    let target = Target {
                        host: &dev.host,
                        port: dev.port,
                        transport: dev
                            .transport
                            .as_deref()
                            .filter(|t| !t.is_empty())
                            .unwrap_or("ssh"),
                        trusted_host_key: None,
                        private_key: None,
                        via: None,
                    };
                    let t0 = Instant::now();
                    let f = tokio::time::timeout(
                        device_timeout,
                        fetch(&target, &driver, &creds, io_timeout, mask_secrets),
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!("device timeout after {device_timeout:?}"))??;
                    let outcome = store_file(out, &dev.hostname, &f.snapshot)?;
                    tracing::info!(
                        device = %dev.hostname,
                        ms = t0.elapsed().as_millis() as u64,
                        changed = matches!(outcome, Outcome::Changed),
                        "ok"
                    );
                    Ok(outcome)
                }
                .await;
                if let Err(e) = &res {
                    tracing::warn!(device = %name, "failed: {e:#}");
                }
                (name, res)
            }
        })
        .buffer_unordered(concurrency.max(1))
        .collect()
        .await;

    let failed: Vec<_> = results.iter().filter(|(_, r)| r.is_err()).collect();
    let changed = results
        .iter()
        .filter(|(_, r)| matches!(r, Ok(Outcome::Changed)))
        .count();
    let unchanged = results
        .iter()
        .filter(|(_, r)| matches!(r, Ok(Outcome::Unchanged)))
        .count();
    println!(
        "\n{total} devices in {:.1}s: {changed} changed, {unchanged} unchanged, {} failed",
        started.elapsed().as_secs_f64(),
        failed.len()
    );
    for (name, r) in &failed {
        if let Err(e) = r {
            println!("  FAILED {name}: {e:#}");
        }
    }
    if !failed.is_empty() {
        std::process::exit(2);
    }
    Ok(())
}

/// Write `<out>/<hostname>.cfg` atomically, only when the content changed.
fn store_file(out: &Path, hostname: &str, snapshot: &str) -> Result<Outcome> {
    if hostname.is_empty() || hostname.starts_with('.') || hostname.contains(['/', '\\']) {
        bail!("hostname {hostname:?} is not usable as a file name");
    }
    let path = out.join(format!("{hostname}.cfg"));
    if std::fs::read_to_string(&path).is_ok_and(|old| old == snapshot) {
        return Ok(Outcome::Unchanged);
    }
    let tmp = out.join(format!(".{hostname}.cfg.tmp"));
    std::fs::write(&tmp, snapshot)?;
    std::fs::rename(&tmp, &path)?;
    Ok(Outcome::Changed)
}

/// Built-in and file drivers, plus those saved in the database when
/// `DATABASE_URL` is set. These commands also work without a database: one
/// that cannot be reached is reported, not fatal, and not waited for.
async fn with_stored(drivers: Drivers, url: Option<&str>) -> LiveDrivers {
    let live = LiveDrivers::new(drivers);
    if let Some(url) = url {
        let load = async {
            let store = Store::connect_without_migrating(url).await?;
            confvault_api::refresh_drivers(&store, &live).await
        };
        match tokio::time::timeout(Duration::from_secs(5), load).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                eprintln!("warning: drivers saved in the database were not loaded: {e}")
            }
            Err(_) => eprintln!(
                "warning: drivers saved in the database were not loaded: no answer within 5 s"
            ),
        }
    }
    live
}

/// Single sign-on providers from the environment: the unprefixed
/// `CONFVAULT_OIDC_*` settings (provider `default`), then each provider
/// named in `CONFVAULT_OIDC_PROVIDERS` (comma-separated ids) with settings
/// `CONFVAULT_OIDC_<ID>_*`, the id upper-cased with `-` as `_`.
fn oidc_providers(env: &dyn Fn(&str) -> Option<String>) -> Result<Vec<confvault_api::OidcConfig>> {
    let one = |id: &str, prefix: &str| -> Result<Option<confvault_api::OidcConfig>> {
        let var = |name: &str| env(&format!("{prefix}{name}"));
        let Some(issuer) = var("ISSUER") else {
            return Ok(None);
        };
        let need = |name: &str| {
            var(name).with_context(|| format!("{prefix}{name} is required for single sign-on"))
        };
        Ok(Some(confvault_api::OidcConfig {
            id: id.to_string(),
            issuer,
            client_id: need("CLIENT_ID")?,
            client_secret: need("CLIENT_SECRET")?,
            scopes: var("SCOPES")
                .unwrap_or_else(|| "profile email".into())
                .split_whitespace()
                .map(str::to_string)
                .collect(),
            groups_claim: var("GROUPS_CLAIM").unwrap_or_else(|| "groups".into()),
            username_claim: var("USERNAME_CLAIM").unwrap_or_else(|| "preferred_username".into()),
            display_name: var("NAME").unwrap_or_else(|| {
                if id == confvault_api::DEFAULT_PROVIDER {
                    "Single sign-on".into()
                } else {
                    id.to_string()
                }
            }),
        }))
    };
    let mut providers: Vec<_> = one(confvault_api::DEFAULT_PROVIDER, "CONFVAULT_OIDC_")?
        .into_iter()
        .collect();
    for id in env("CONFVAULT_OIDC_PROVIDERS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        if !confvault_api::valid_provider_id(id) || id == confvault_api::DEFAULT_PROVIDER {
            bail!(
                "CONFVAULT_OIDC_PROVIDERS: {id:?} is not a valid provider id \
                 (lowercase letters, digits and -; not \"default\")"
            );
        }
        let prefix = format!("CONFVAULT_OIDC_{}_", id.to_uppercase().replace('-', "_"));
        match one(id, &prefix)? {
            Some(p) => providers.push(p),
            None => bail!("{prefix}ISSUER is required for single sign-on provider {id:?}"),
        }
    }
    Ok(providers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn providers(vars: &[(&str, &str)]) -> Result<Vec<confvault_api::OidcConfig>> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        oidc_providers(&|k: &str| map.get(k).cloned())
    }

    #[test]
    fn oidc_providers_from_the_environment() {
        assert!(providers(&[]).unwrap().is_empty());
        let p = providers(&[
            ("CONFVAULT_OIDC_ISSUER", "https://a.example"),
            ("CONFVAULT_OIDC_CLIENT_ID", "a"),
            ("CONFVAULT_OIDC_CLIENT_SECRET", "x"),
            ("CONFVAULT_OIDC_PROVIDERS", "entra-2, okta"),
            ("CONFVAULT_OIDC_ENTRA_2_ISSUER", "https://e.example"),
            ("CONFVAULT_OIDC_ENTRA_2_CLIENT_ID", "e"),
            ("CONFVAULT_OIDC_ENTRA_2_CLIENT_SECRET", "x"),
            ("CONFVAULT_OIDC_ENTRA_2_NAME", "Entra ID"),
            ("CONFVAULT_OIDC_OKTA_ISSUER", "https://o.example"),
            ("CONFVAULT_OIDC_OKTA_CLIENT_ID", "o"),
            ("CONFVAULT_OIDC_OKTA_CLIENT_SECRET", "x"),
            ("CONFVAULT_OIDC_OKTA_SCOPES", "profile groups"),
        ])
        .unwrap();
        let ids: Vec<_> = p.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["default", "entra-2", "okta"]);
        assert_eq!(p[1].display_name, "Entra ID");
        assert_eq!(p[1].client_id, "e");
        assert_eq!(p[2].display_name, "okta");
        assert_eq!(p[2].scopes, ["profile", "groups"]);
        assert_eq!(p[0].display_name, "Single sign-on");

        let err = |vars: &[(&str, &str)]| providers(vars).unwrap_err().to_string();
        assert!(
            err(&[("CONFVAULT_OIDC_PROVIDERS", "okta")]).contains("CONFVAULT_OIDC_OKTA_ISSUER")
        );
        assert!(
            err(&[("CONFVAULT_OIDC_PROVIDERS", "Okta")])
                .contains("not a valid provider id (lowercase")
        );
        assert!(err(&[("CONFVAULT_OIDC_PROVIDERS", "default")]).contains("not a valid"));
        assert!(
            err(&[
                ("CONFVAULT_OIDC_PROVIDERS", "okta"),
                ("CONFVAULT_OIDC_OKTA_ISSUER", "https://o.example"),
                ("CONFVAULT_OIDC_OKTA_CLIENT_ID", "o"),
            ])
            .contains("CONFVAULT_OIDC_OKTA_CLIENT_SECRET is required")
        );
    }
}
