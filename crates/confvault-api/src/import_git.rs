//! Import the history of an existing Git repository of configurations.
//!
//! Each file whose name is a device's hostname (with or without its last
//! extension, in any folder) becomes that device's history: one version per
//! commit that changed it, with the commit's time.

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use confvault_core::Drivers;
use confvault_store::{ImportOutcome, Store};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

#[derive(Debug, Default)]
pub struct ImportReport {
    pub commits: usize,
    /// Devices whose history was stored, with how many versions.
    pub imported: BTreeMap<String, usize>,
    /// Devices skipped because they already have versions.
    pub has_history: Vec<String>,
    /// Files matching no device (first 20 shown, all counted).
    pub unmatched: Vec<String>,
    pub unmatched_count: usize,
    /// File versions that were not text, or had unusual paths.
    pub skipped_files: usize,
}

/// A file change in a commit.
struct Change {
    commit: String,
    at: DateTime<Utc>,
    path: String,
}

/// Import `repo` at `branch` (`HEAD` by default). With `dry_run` nothing is
/// read or stored beyond the list of changes.
pub async fn import(
    store: &Store,
    drivers: &Drivers,
    repo: &Path,
    branch: Option<&str>,
    dry_run: bool,
) -> Result<ImportReport> {
    let branch = branch.unwrap_or("HEAD");
    ensure!(
        !branch.starts_with('-'),
        "branch {branch:?} is not a branch name"
    );
    let out = git(repo)
        .args([
            "log",
            "--reverse",
            "--first-parent",
            "--no-renames",
            "--format=%x01%H %ct",
            "--name-status",
            branch,
            "--",
        ])
        .output()
        .await
        .context("running git (is it installed?)")?;
    if !out.status.success() {
        bail!("git log: {}", String::from_utf8_lossy(&out.stderr).trim());
    }

    let devices = store.list_devices().await?;
    let exact: HashMap<&str, usize> = devices
        .iter()
        .enumerate()
        .map(|(i, d)| (d.hostname.as_str(), i))
        .collect();
    let lower: HashMap<String, usize> = devices
        .iter()
        .enumerate()
        .map(|(i, d)| (d.hostname.to_lowercase(), i))
        .collect();
    let find = |name: &str| {
        let stem = name.rsplit_once('.').map(|(s, _)| s);
        [Some(name), stem].into_iter().flatten().find_map(|n| {
            exact
                .get(n)
                .copied()
                .or_else(|| lower.get(&n.to_lowercase()).copied())
        })
    };

    let mut report = ImportReport::default();
    let mut changes: BTreeMap<usize, Vec<Change>> = BTreeMap::new();
    let mut unmatched = std::collections::BTreeSet::new();
    let mut commit: Option<(String, DateTime<Utc>)> = None;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(c) = line.strip_prefix('\u{1}') {
            let (hash, ts) = c.split_once(' ').context("unexpected git log output")?;
            let at = DateTime::from_timestamp(ts.parse()?, 0).context("bad commit time")?;
            commit = Some((hash.to_string(), at));
            report.commits += 1;
            continue;
        }
        let Some((status, path)) = line.split_once('\t') else {
            continue;
        };
        let Some((hash, at)) = &commit else { continue };
        // Deleted files end a history; it goes on if they come back.
        if !(status.starts_with('A') || status.starts_with('M')) {
            continue;
        }
        // Git quotes unusual paths; they are not hostnames.
        if path.starts_with('"') {
            report.skipped_files += 1;
            continue;
        }
        let name = path.rsplit('/').next().unwrap_or(path);
        // .gitignore and the like are not configurations.
        if name.starts_with('.') {
            continue;
        }
        match find(name) {
            Some(i) => changes.entry(i).or_default().push(Change {
                commit: hash.clone(),
                at: *at,
                path: path.to_string(),
            }),
            None => {
                unmatched.insert(path.to_string());
            }
        }
    }
    report.unmatched_count = unmatched.len();
    report.unmatched = unmatched.into_iter().take(20).collect();

    // A device's changes are in commit order, even across folders (a file
    // moved from one to another stays one history).
    let mask = store.secret_policy().await?.mask;
    // Git export takes versions by id once they are 30 s old, and imported
    // ones look old at once: an export while a device's import is still
    // being saved could pass over it for good. So no export runs meanwhile.
    let _export_lock = if dry_run {
        None
    } else {
        let mut waited = 0;
        loop {
            if let Some(l) = store.try_lock_git_export().await? {
                break Some(l);
            }
            ensure!(
                waited < 300,
                "a Git export has been running for 5 minutes; try again later"
            );
            if waited == 0 {
                eprintln!("waiting for a Git export run to finish ...");
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            waited += 1;
        }
    };
    let mut reader = if dry_run {
        None
    } else {
        Some(Blobs::start(repo)?)
    };
    for (i, list) in changes {
        let d = &devices[i];
        if dry_run {
            report.imported.insert(d.hostname.clone(), list.len());
            continue;
        }
        let blobs = reader.as_mut().expect("started");
        let driver = drivers.get(&d.driver);
        let mut versions = Vec::with_capacity(list.len());
        for c in &list {
            let Some(bytes) = blobs.get(&format!("{}:{}", c.commit, c.path)).await? else {
                report.skipped_files += 1;
                continue;
            };
            let Ok(text) = String::from_utf8(bytes) else {
                report.skipped_files += 1;
                continue;
            };
            let text = if mask {
                confvault_core::secrets::mask(driver.as_deref(), &text)
            } else {
                text
            };
            versions.push((c.at, confvault_core::finish_snapshot(&text)));
        }
        match store.import_history(d.id, &versions).await? {
            ImportOutcome::Imported(n) => {
                report.imported.insert(d.hostname.clone(), n);
            }
            ImportOutcome::HasHistory => report.has_history.push(d.hostname.clone()),
        }
    }
    Ok(report)
}

fn git(repo: &Path) -> Command {
    let mut c = Command::new("git");
    c.arg("-C")
        .arg(repo)
        .args(["-c", "core.quotePath=false"])
        // Never prompt, and ignore the user's and system git settings.
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    c
}

/// File contents through one `git cat-file --batch`.
struct Blobs {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Blobs {
    fn start(repo: &Path) -> Result<Self> {
        let mut child = git(repo)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("running git cat-file")?;
        Ok(Self {
            stdin: child.stdin.take().expect("piped"),
            stdout: BufReader::new(child.stdout.take().expect("piped")),
            _child: child,
        })
    }

    /// `commit:path`'s content; `None` if it is not a file there.
    async fn get(&mut self, spec: &str) -> Result<Option<Vec<u8>>> {
        self.stdin.write_all(format!("{spec}\n").as_bytes()).await?;
        self.stdin.flush().await?;
        let mut header = String::new();
        self.stdout.read_line(&mut header).await?;
        let parts: Vec<&str> = header.split_whitespace().collect();
        match parts.as_slice() {
            [_, "blob", size] => {
                let size: usize = size.parse()?;
                let mut data = vec![0; size + 1]; // and the newline after it
                self.stdout.read_exact(&mut data).await?;
                data.pop();
                Ok(Some(data))
            }
            [_, "missing"] | [_, "ambiguous"] => Ok(None),
            [_, _, size] => {
                // Not a file (a submodule or tree): skip its content.
                let mut skip = vec![0; size.parse::<usize>()? + 1];
                self.stdout.read_exact(&mut skip).await?;
                Ok(None)
            }
            _ => bail!("git cat-file: unexpected reply {header:?}"),
        }
    }
}
