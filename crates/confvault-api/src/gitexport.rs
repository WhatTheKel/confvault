//! Git export: every config version becomes a commit in a Git repository
//! (`<group>/<hostname>`), optionally pushed to a remote.
//!
//! The repository is a cache that can be rebuilt from the database at any
//! time. What has been exported is read from the commits themselves (a
//! `Confvault-Version` trailer), so a lost repository, or another API
//! replica with its own, picks up from the remote or starts again.
//!
//! Uses the `git` program: `git fast-import` writes compact packs quickly,
//! and `git push` brings Git's own SSH and HTTPS support (and credentials
//! never appear on a command line).

use anyhow::{Context, Result, anyhow, bail};
use chrono::Utc;
use confvault_store::{
    ExportVersion, GitExportConfig, GitExportStatus, GitSecrets, RemoteKind, Store, remote_kind,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Notify;

/// How often to look for new versions.
const EVERY: Duration = Duration::from_secs(60);
/// How long a saved version waits before export (see `versions_to_export`).
const SETTLE: Duration = Duration::from_secs(30);
/// Versions read from the database at a time.
const BATCH: i64 = 2_000;
/// Network operations (fetch, push) give up after this.
const NETWORK_TIMEOUT: Duration = Duration::from_secs(300);
const TRAILER: &str = "Confvault-Version";

/// The exporter of one process: its repository and a way to wake it.
pub struct GitExporter {
    store: Store,
    dir: PathBuf,
    wake: Notify,
    settle: Duration,
}

impl GitExporter {
    pub fn new(store: Store, dir: PathBuf) -> Arc<GitExporter> {
        Arc::new(GitExporter {
            store,
            dir,
            wake: Notify::new(),
            settle: SETTLE,
        })
    }

    /// For tests: export versions as soon as they are saved.
    #[doc(hidden)]
    pub fn without_settle(store: Store, dir: PathBuf) -> Arc<GitExporter> {
        Arc::new(GitExporter {
            store,
            dir,
            wake: Notify::new(),
            settle: Duration::ZERO,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Run in the background: every minute, and when woken.
    pub fn spawn(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            // Let startup finish first.
            tokio::time::sleep(Duration::from_secs(5)).await;
            loop {
                if let Err(e) = me.run_once().await {
                    tracing::warn!("git export: {e:#}");
                }
                tokio::select! {
                    _ = tokio::time::sleep(EVERY) => {}
                    _ = me.wake.notified() => {}
                }
            }
        });
    }

    /// Ask the background task to run now.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// One export, unless it is disabled or another process is exporting.
    /// Failures are recorded in the status; `Err` only when even that failed.
    pub async fn run_once(&self) -> confvault_store::Result<Option<GitExportStatus>> {
        let Some(_lock) = self.store.try_lock_git_export().await? else {
            return Ok(None);
        };
        let cfg = self.store.git_export_config().await?;
        let mut status = self.store.git_export_status().await?;
        if !cfg.enabled {
            // Nobody else holds the lock: a run that crashed left this set.
            if status.running_since.take().is_some() {
                self.store.set_git_export_status(&status).await?;
            }
            return Ok(None);
        }
        let started = Utc::now();
        status.running_since = Some(started);
        self.store.set_git_export_status(&status).await?;

        let result = self.export(&cfg).await;
        status.running_since = None;
        status.last_run = Some(started);
        match result {
            Ok(done) => {
                if done.committed > 0 || done.pushed {
                    tracing::info!(
                        committed = done.committed,
                        pushed = done.pushed,
                        head = done.head.as_deref().unwrap_or(""),
                        "git export"
                    );
                }
                status.last_success = Some(Utc::now());
                status.error = None;
                status.committed = done.committed;
                status.pushed = done.pushed;
                status.head = done.head;
                status.exported_through = done.exported_through;
            }
            Err(e) => {
                status.error = Some(format!("{e:#}"));
                status.committed = 0;
                status.pushed = false;
            }
        }
        self.store.set_git_export_status(&status).await?;
        Ok(Some(status))
    }

    async fn export(&self, cfg: &GitExportConfig) -> Result<Done> {
        let secrets = self.store.git_secrets().await?;
        let git = Git::new(&self.dir, cfg, &secrets)?;
        let result = self.export_with(&git, cfg).await;
        // Remember host keys accepted on first use, even if the run failed.
        if let Some(kh) = git.known_hosts()? {
            self.store
                .set_git_known_hosts(secrets.known_hosts.as_deref(), &kh)
                .await?;
        }
        result
    }

    async fn export_with(&self, git: &Git, cfg: &GitExportConfig) -> Result<Done> {
        git.ensure_repo(&cfg.branch).await?;
        let branch = format!("refs/heads/{}", cfg.branch);
        let tracking = format!("refs/confvault/remote/{}", cfg.branch);

        // Start from the remote when it is ahead (another replica, or a lost
        // local repository); refuse to overwrite history we did not write.
        let mut remote_tip = None;
        if let Some(url) = &cfg.remote_url {
            remote_tip = git.fetch(url, &cfg.branch, &tracking).await?;
            let local_tip = git.rev(&branch).await?;
            if let Some(r) = &remote_tip {
                match &local_tip {
                    None => git.set_ref(&branch, r).await?,
                    Some(l) if l == r => {}
                    Some(l) if git.is_ancestor(r, l).await? => {}
                    Some(l) if git.is_ancestor(l, r).await? => git.set_ref(&branch, r).await?,
                    Some(_) => bail!(
                        "branch {} on the remote has commits that are not in the local \
                         repository; point the export at an empty repository or branch \
                         (Confvault never force-pushes)",
                        cfg.branch
                    ),
                }
            }
        }

        let tip = git.rev(&branch).await?;
        let mut after = match &tip {
            Some(_) => git.exported_through(&branch).await?,
            None => None,
        };
        let mut files = match &tip {
            Some(_) => git.files(&branch).await?,
            None => HashMap::new(),
        };

        let mut committed = 0;
        let mut import = git.fast_import(&branch, tip.clone()).await?;
        loop {
            let batch = self
                .store
                .versions_to_export(after.unwrap_or(0), self.settle, BATCH)
                .await?;
            let Some(last) = batch.last() else { break };
            after = Some(last.id);
            for v in &batch {
                import.commit_version(cfg, v, &mut files).await?;
                committed += 1;
            }
            if (batch.len() as i64) < BATCH {
                break;
            }
        }

        // Follow the inventory: drop retired or deleted devices, move
        // devices whose group changed.
        let mut moves = Vec::new();
        let mut deletes = Vec::new();
        let active: HashMap<String, String> = self
            .store
            .active_device_groups()
            .await?
            .into_iter()
            .map(|(h, g)| (path_part(&h), path_part(&g)))
            .collect();
        for (name, path) in &files {
            match active.get(name) {
                None => deletes.push(path.clone()),
                Some(group) => {
                    let want = format!("{group}/{name}");
                    if &want != path {
                        moves.push((path.clone(), want));
                    }
                }
            }
        }
        if !moves.is_empty() || !deletes.is_empty() {
            deletes.sort();
            moves.sort();
            import
                .commit_inventory(cfg, after, &deletes, &moves)
                .await?;
        }
        let made_commits = import.finish().await?;
        if made_commits {
            git.gc_auto().await;
        }

        let head = git.rev(&branch).await?;
        let mut pushed = false;
        if let (Some(url), Some(h)) = (&cfg.remote_url, &head)
            && remote_tip.as_ref() != Some(h)
        {
            git.push(url, &cfg.branch).await?;
            pushed = true;
        }
        Ok(Done {
            committed,
            pushed,
            head,
            exported_through: after,
        })
    }
}

struct Done {
    committed: i64,
    pushed: bool,
    head: Option<String>,
    exported_through: Option<i64>,
}

/// A file or folder name from a host or group name: no `/`, nothing hidden,
/// nothing Git or a shell treats specially.
pub fn path_part(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || "._-@+=,".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.starts_with('.') {
        out.insert(0, '_');
    }
    out
}

/// `git`, run with a clean environment: none of Confvault's own secrets
/// (database URL, master key) reach it or the SSH client it starts.
struct Git {
    dir: PathBuf,
    /// Private files for this run (deploy key, known hosts); removed on drop.
    tmp: TempDir,
    env: Vec<(String, String)>,
}

impl Git {
    fn new(dir: &Path, cfg: &GitExportConfig, secrets: &GitSecrets) -> Result<Git> {
        // Inside the repository folder: the one place surely writable (the
        // root filesystem is read-only in Kubernetes). Git ignores it.
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        // A run that was killed may have left its key behind; only one run
        // at a time holds the export lock, so any found are stale.
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                if e.file_name()
                    .to_string_lossy()
                    .starts_with(".confvault-run-")
                {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
        let tmp = TempDir::new_in(dir)
            .with_context(|| format!("cannot write to {} (it must be writable by the Confvault user, uid 65532 in the container image)", dir.display()))?;
        let mut env = vec![
            (
                "PATH".into(),
                std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
            ),
            ("HOME".into(), tmp.0.display().to_string()),
            ("LANG".into(), "C".into()),
            ("GIT_TERMINAL_PROMPT".into(), "0".into()),
            ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
            // Never ext::, file:// or other transports, whatever the URL.
            ("GIT_ALLOW_PROTOCOL".into(), "ssh:https".into()),
        ];
        // A private CA and a proxy, if the deployment sets them.
        for k in [
            "GIT_SSL_CAINFO",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
        ] {
            if let Some(v) = std::env::var(k).ok().filter(|v| !v.is_empty()) {
                env.push((k.into(), v));
            }
        }
        if let Some(url) = &cfg.remote_url {
            match remote_kind(url).map_err(|e| anyhow!(e))? {
                RemoteKind::Ssh => {
                    let key = tmp.0.join("id_ed25519");
                    let known = tmp.0.join("known_hosts");
                    let private = secrets.ssh_private_key.as_deref().context(
                        "an SSH remote needs a deploy key: create one in Git export settings",
                    )?;
                    write_private(&key, private.as_bytes())?;
                    write_private(
                        &known,
                        secrets.known_hosts.as_deref().unwrap_or("").as_bytes(),
                    )?;
                    env.push((
                        "GIT_SSH_COMMAND".into(),
                        format!(
                            "ssh -F none -i {} -o IdentitiesOnly=yes -o UserKnownHostsFile={} \
                             -o StrictHostKeyChecking=accept-new -o BatchMode=yes \
                             -o ConnectTimeout=20 -o ServerAliveInterval=15",
                            shell_quote(&key),
                            shell_quote(&known)
                        ),
                    ));
                }
                RemoteKind::Https => {
                    if let Some(token) = &secrets.https_token {
                        use base64::Engine;
                        let user = cfg.https_username.as_deref().unwrap_or("confvault");
                        let basic = base64::engine::general_purpose::STANDARD
                            .encode(format!("{user}:{token}"));
                        // Scoped to the remote's origin, passed in the
                        // environment rather than on the command line.
                        env.push(("GIT_CONFIG_COUNT".into(), "1".into()));
                        env.push((
                            "GIT_CONFIG_KEY_0".into(),
                            format!("http.{}.extraHeader", origin(url)),
                        ));
                        env.push((
                            "GIT_CONFIG_VALUE_0".into(),
                            format!("Authorization: Basic {basic}"),
                        ));
                    }
                }
            }
        }
        Ok(Git {
            dir: dir.to_path_buf(),
            tmp,
            env,
        })
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new("git");
        c.env_clear()
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .arg("--git-dir")
            .arg(&self.dir)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        c
    }

    /// Run to completion; stdout on success, stderr in the error.
    async fn run(&self, args: &[&str], timeout: Option<Duration>) -> Result<String> {
        let mut c = self.cmd();
        c.args(args);
        let out = c.output();
        let out = match timeout {
            Some(t) => tokio::time::timeout(t, out)
                .await
                .map_err(|_| anyhow!("git {} timed out after {} s", args[0], t.as_secs()))?,
            None => out.await,
        }
        .map_err(not_installed)?;
        if !out.status.success() {
            bail!(
                "git {} failed: {}",
                args[0],
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    async fn ensure_repo(&self, branch: &str) -> Result<()> {
        if self.dir.join("HEAD").exists() {
            // Keep the default branch (what a clone checks out) in step.
            let head = format!("refs/heads/{branch}");
            if self.run(&["symbolic-ref", "HEAD"], None).await?.trim() != head {
                self.run(&["symbolic-ref", "HEAD", &head], None).await?;
            }
            return Ok(());
        }
        let mut c = Command::new("git");
        c.env_clear()
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .args(["init", "--quiet", "--bare", "--initial-branch", branch])
            .arg(&self.dir)
            .kill_on_drop(true);
        let out = c.output().await.map_err(not_installed)?;
        if !out.status.success() {
            bail!(
                "git init {} failed: {}",
                self.dir.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        // Finish `git gc --auto` before returning, not in the background.
        self.run(&["config", "gc.autoDetach", "false"], None)
            .await?;
        tracing::info!(dir = %self.dir.display(), "created the git export repository");
        Ok(())
    }

    async fn rev(&self, r: &str) -> Result<Option<String>> {
        let mut c = self.cmd();
        c.args([
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{r}^{{commit}}"),
        ]);
        let out = c.output().await.map_err(not_installed)?;
        Ok(out
            .status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string()))
    }

    async fn set_ref(&self, r: &str, to: &str) -> Result<()> {
        self.run(&["update-ref", r, to], None).await.map(drop)
    }

    async fn is_ancestor(&self, a: &str, b: &str) -> Result<bool> {
        let mut c = self.cmd();
        c.args(["merge-base", "--is-ancestor", a, b]);
        let out = c.output().await.map_err(not_installed)?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => bail!(
                "git merge-base failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        }
    }

    /// The remote branch's tip, or `None` when it does not exist yet.
    async fn fetch(&self, url: &str, branch: &str, into: &str) -> Result<Option<String>> {
        let mut c = self.cmd();
        c.args([
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            "--",
        ])
        .arg(url)
        .arg(format!("+refs/heads/{branch}:{into}"));
        let out = tokio::time::timeout(NETWORK_TIMEOUT, c.output())
            .await
            .map_err(|_| anyhow!("fetching from the remote timed out"))?
            .map_err(not_installed)?;
        if out.status.success() {
            return self.rev(into).await;
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("couldn't find remote ref") {
            // An empty repository, or a new branch.
            let mut d = self.cmd();
            d.args(["update-ref", "-d", into]);
            let _ = d.output().await;
            return Ok(None);
        }
        bail!("fetching from the remote failed: {}", explain(&err))
    }

    async fn push(&self, url: &str, branch: &str) -> Result<()> {
        let r = format!("refs/heads/{branch}");
        let mut c = self.cmd();
        c.args(["push", "--quiet", "--"])
            .arg(url)
            .arg(format!("{r}:{r}"));
        let out = tokio::time::timeout(NETWORK_TIMEOUT, c.output())
            .await
            .map_err(|_| anyhow!("pushing to the remote timed out"))?
            .map_err(not_installed)?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("pushing to the remote failed: {}", explain(&err));
        }
        Ok(())
    }

    /// The newest version id recorded in the branch's commits.
    async fn exported_through(&self, branch: &str) -> Result<Option<i64>> {
        let out = self
            .run(
                &[
                    "log",
                    "-1",
                    "--format=%(trailers:key=Confvault-Version,valueonly,separator=%x2C)",
                    &format!("--grep=^{TRAILER}: "),
                    branch,
                    "--",
                ],
                None,
            )
            .await?;
        Ok(out
            .trim()
            .split(',')
            .filter_map(|v| v.trim().parse().ok())
            .max())
    }

    /// Exported device files by file name (`hostname`): their path.
    async fn files(&self, branch: &str) -> Result<HashMap<String, String>> {
        let out = self
            .run(&["ls-tree", "-r", "-z", "--name-only", branch], None)
            .await?;
        // Only `<group>/<hostname>`: files elsewhere (a README at the top,
        // or anything deeper) are someone else's and left alone.
        Ok(out
            .split('\0')
            .filter_map(|p| {
                let (group, name) = p.split_once('/')?;
                (!group.is_empty() && !name.is_empty() && !name.contains('/'))
                    .then(|| (name.to_string(), p.to_string()))
            })
            .collect())
    }

    async fn fast_import(&self, branch: &str, tip: Option<String>) -> Result<FastImport> {
        let mut c = self.cmd();
        c.args(["fast-import", "--quiet", "--done"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = c.spawn().map_err(not_installed)?;
        let stdin = child.stdin.take().expect("piped");
        let mut stderr = child.stderr.take().expect("piped");
        // Read errors as they come, so a chatty failure cannot block us.
        let errors = tokio::spawn(async move {
            let mut s = String::new();
            let _ = tokio::io::AsyncReadExt::read_to_string(&mut stderr, &mut s).await;
            s
        });
        Ok(FastImport {
            child,
            stdin: tokio::io::BufWriter::with_capacity(1 << 20, stdin),
            errors,
            branch: branch.to_string(),
            from: tip,
            commits: 0,
        })
    }

    async fn gc_auto(&self) {
        if let Err(e) = self.run(&["gc", "--auto", "--quiet"], None).await {
            tracing::warn!("git export: {e:#}");
        }
    }

    /// Host keys learned this run, if SSH was used.
    fn known_hosts(&self) -> Result<Option<String>> {
        match std::fs::read_to_string(self.tmp.0.join("known_hosts")) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

/// A running `git fast-import`. Nothing changes in the repository unless
/// `finish` succeeds.
struct FastImport {
    child: tokio::process::Child,
    stdin: tokio::io::BufWriter<tokio::process::ChildStdin>,
    errors: tokio::task::JoinHandle<String>,
    branch: String,
    /// Parent of the next commit (only needed for the first one).
    from: Option<String>,
    commits: u64,
}

impl FastImport {
    async fn header(
        &mut self,
        cfg: &GitExportConfig,
        when: chrono::DateTime<Utc>,
        message: &str,
    ) -> Result<()> {
        let who = format!(
            "{} <{}> {} +0000",
            cfg.author_name,
            cfg.author_email,
            when.timestamp()
        );
        let mut h = format!(
            "commit {}\nauthor {who}\ncommitter {who}\ndata {}\n{message}\n",
            self.branch,
            message.len()
        );
        if let Some(from) = self.from.take() {
            h.push_str(&format!("from {from}\n"));
        }
        self.write(h.as_bytes()).await
    }

    async fn commit_version(
        &mut self,
        cfg: &GitExportConfig,
        v: &ExportVersion,
        files: &mut HashMap<String, String>,
    ) -> Result<()> {
        let content = v.content()?;
        let host = v.hostname.replace(['\n', '\r'], " ");
        let name = path_part(&v.hostname);
        let path = format!("{}/{name}", path_part(&v.device_group));
        let previous = files.insert(name, path.clone());
        let summary = match &previous {
            None => format!("{host}: first backup"),
            Some(_) => format!("{host}: +{} -{} lines", v.lines_added, v.lines_removed),
        };
        let message = format!(
            "{summary}\n\nConfvault-Device: {host}\nConfvault-Seq: {}\n{TRAILER}: {}\n",
            v.seq, v.id
        );
        self.header(cfg, v.created_at, &message).await?;
        let mut body = String::new();
        if let Some(old) = previous.filter(|p| p != &path) {
            body.push_str(&format!("D {old}\n"));
        }
        body.push_str(&format!("M 100644 inline {path}\ndata {}\n", content.len()));
        self.write(body.as_bytes()).await?;
        self.write(content.as_bytes()).await?;
        self.write(b"\n").await?;
        self.commits += 1;
        Ok(())
    }

    async fn commit_inventory(
        &mut self,
        cfg: &GitExportConfig,
        through: Option<i64>,
        deletes: &[String],
        moves: &[(String, String)],
    ) -> Result<()> {
        let mut summary = Vec::new();
        if !deletes.is_empty() {
            summary.push(format!(
                "remove {} retired or deleted device(s)",
                deletes.len()
            ));
        }
        if !moves.is_empty() {
            summary.push(format!("move {} device(s) to a new group", moves.len()));
        }
        let mut message = format!("Inventory: {}\n", summary.join(", "));
        if let Some(t) = through {
            message.push_str(&format!("\n{TRAILER}: {t}\n"));
        }
        self.header(cfg, Utc::now(), &message).await?;
        let mut body = String::new();
        for d in deletes {
            body.push_str(&format!("D {d}\n"));
        }
        for (from, to) in moves {
            body.push_str(&format!("R {from} {to}\n"));
        }
        self.write(body.as_bytes()).await?;
        self.commits += 1;
        Ok(())
    }

    async fn write(&mut self, b: &[u8]) -> Result<()> {
        if self.stdin.write_all(b).await.is_err() {
            // fast-import stopped: its error says why.
            return Err(self.fail().await);
        }
        Ok(())
    }

    async fn fail(&mut self) -> anyhow::Error {
        let _ = self.child.kill().await;
        let err = (&mut self.errors).await.unwrap_or_default();
        anyhow!("git fast-import failed: {}", err.trim())
    }

    /// Whether any commit was made.
    async fn finish(mut self) -> Result<bool> {
        self.stdin.write_all(b"done\n").await?;
        self.stdin.flush().await?;
        self.stdin.shutdown().await?;
        let status = self.child.wait().await?;
        let err = (&mut self.errors).await.unwrap_or_default();
        if !status.success() {
            bail!("git fast-import failed: {}", err.trim());
        }
        Ok(self.commits > 0)
    }
}

/// A remote error in a line or two, with what to do about it.
fn explain(err: &str) -> String {
    if err.contains("HOST IDENTIFICATION HAS CHANGED") {
        let fingerprint = err
            .split_once("sent by the remote host is")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .map(|f| format!(" (it now presents {})", f.trim_end_matches('.')))
            .unwrap_or_default();
        return format!(
            "the remote's SSH host key is not the one trusted before{fingerprint}; if the \
             server really changed, choose \"Trust new host key\" in Git export settings"
        );
    }
    let hint = if err.contains("Permission denied (publickey") {
        " (add the deploy key shown in Git export settings to the repository, with write access)"
    } else if err.contains("could not read Username")
        || err.contains("Authentication failed")
        || err.contains("could not read Password")
    {
        " (the remote did not accept the HTTPS token: check it and the user name)"
    } else if err.contains("non-fast-forward") || err.contains("fetch first") {
        " (someone else pushed to the branch; Confvault catches up on the next run)"
    } else if err.contains("SSL certificate problem")
        || err.contains("server certificate verification failed")
    {
        " (the remote's certificate is not trusted: set GIT_SSL_CAINFO to your CA bundle)"
    } else {
        ""
    };
    // Git's last lines carry the cause; its long advice adds nothing here.
    let lines: Vec<&str> = err
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with("Please make sure")
                && !l.starts_with("and the repository exists")
        })
        .collect();
    let tail = lines[lines.len().saturating_sub(3)..].join(" ");
    format!("{tail}{hint}")
}

fn not_installed(e: std::io::Error) -> anyhow::Error {
    if e.kind() == std::io::ErrorKind::NotFound {
        anyhow!("the git program is not installed")
    } else {
        anyhow!("running git: {e}")
    }
}

/// A path as one shell word (Git runs `GIT_SSH_COMMAND` through `sh`).
fn shell_quote(p: &Path) -> String {
    format!("'{}'", p.display().to_string().replace('\'', "'\\''"))
}

/// `https://host[:port]` of an HTTPS URL, without user info or path.
fn origin(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) => {
            let mut o = format!("{}://{}", u.scheme(), u.host_str().unwrap_or(""));
            if let Some(p) = u.port() {
                o.push_str(&format!(":{p}"));
            }
            o
        }
        Err(_) => url.to_string(),
    }
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)?.write_all(data)
}

/// A private temporary directory, removed when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new_in(dir: &Path) -> std::io::Result<TempDir> {
        let p = dir.join(format!(
            ".confvault-run-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(&p)?;
        Ok(TempDir(p))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_parts() {
        assert_eq!(path_part("core-sw1.example.net"), "core-sw1.example.net");
        assert_eq!(path_part("a/b"), "a_b");
        assert_eq!(path_part(".git"), "_.git");
        assert_eq!(path_part(".."), "_..");
        assert_eq!(path_part(""), "_");
        assert_eq!(path_part("dc 1"), "dc_1");
        assert_eq!(path_part("\"q\"\n"), "_q__");
    }

    #[test]
    fn explains_remote_errors() {
        let changed = "@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\nThe fingerprint for the ED25519 key sent by the remote host is\nSHA256:abc+/def.\nPlease contact your system administrator.\nHost key verification failed.\nfatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.\n";
        assert_eq!(
            explain(changed),
            "the remote's SSH host key is not the one trusted before (it now presents SHA256:abc+/def); if the server really changed, choose \"Trust new host key\" in Git export settings"
        );
        let denied = "git@host: Permission denied (publickey).\nfatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.\n";
        assert!(explain(denied).starts_with("git@host: Permission denied (publickey). fatal: Could not read from remote repository. (add the deploy key"));
    }

    #[test]
    fn quotes_paths_for_the_shell() {
        assert_eq!(shell_quote(Path::new("/a b/c")), "'/a b/c'");
        assert_eq!(shell_quote(Path::new("/it's")), "'/it'\\''s'");
    }

    #[test]
    fn origins() {
        assert_eq!(
            origin("https://user@git.example.com:8443/a/b.git"),
            "https://git.example.com:8443"
        );
        assert_eq!(origin("https://github.com/a/b.git"), "https://github.com");
    }
}
