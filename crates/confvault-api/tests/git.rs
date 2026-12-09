//! Git export into a local repository (needs DATABASE_URL and `git`).

use confvault_api::gitexport::GitExporter;
use confvault_store::{GitExportConfig, NewDevice, Store};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

async fn device(s: &Store, hostname: &str, group: &str) {
    s.upsert_device(&NewDevice {
        hostname: hostname.into(),
        host: "192.0.2.1".into(),
        port: None,
        transport: "ssh".into(),
        driver: "cisco_ios".into(),
        device_group: group.into(),
        credential: None,
        source: "local".into(),
    })
    .await
    .unwrap();
}

async fn backup(s: &Store, hostname: &str, config: &str) {
    s.trigger(hostname).await.unwrap();
    let job = s
        .claim_due("w", 100, Duration::from_secs(60))
        .await
        .unwrap()
        .into_iter()
        .find(|j| j.device.hostname == hostname)
        .unwrap();
    s.finish_success(
        job.device.id,
        "w",
        config,
        None,
        Duration::ZERO,
        chrono::Utc::now() + chrono::Duration::hours(1),
        None,
    )
    .await
    .unwrap();
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[tokio::test]
async fn exports_history_follows_inventory_and_rebuilds() {
    let Some(s) = confvault_store::testing::store().await else {
        return;
    };
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("git not installed; skipping");
        return;
    }
    s.upsert_credential("default", "u", "p", None)
        .await
        .unwrap();
    // One at a time: a claim takes every due device.
    device(&s, "sw1", "dc1").await;
    backup(&s, "sw1", "hostname sw1\nvlan 10\n").await;
    device(&s, "sw2", "dc 2/core").await;
    backup(&s, "sw2", "hostname sw2\n").await;
    backup(&s, "sw1", "hostname sw1\nvlan 20\n").await;

    let dir = std::env::temp_dir().join(format!("cv-git-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ex = GitExporter::without_settle(s.clone(), dir.clone());

    // Off: nothing happens.
    assert!(ex.run_once().await.unwrap().is_none());
    assert!(!dir.exists());

    s.set_git_export_config(
        GitExportConfig {
            enabled: true,
            author_name: "Net Ops".into(),
            ..Default::default()
        },
        Some("admin"),
    )
    .await
    .unwrap();
    let st = ex.run_once().await.unwrap().unwrap();
    assert_eq!(st.error, None);
    assert_eq!(st.committed, 3);
    assert!(!st.pushed);
    let head = st.head.clone().unwrap();
    assert_eq!(
        git(&dir, &["log", "--format=%s|%an", "main"]),
        "sw1: +1 -1 lines|Net Ops\nsw2: first backup|Net Ops\nsw1: first backup|Net Ops\n"
    );
    assert_eq!(
        git(&dir, &["show", "main:dc1/sw1"]),
        "hostname sw1\nvlan 20\n"
    );
    assert_eq!(git(&dir, &["show", "main:dc_2_core/sw2"]), "hostname sw2\n");
    assert_eq!(
        s.git_export_status().await.unwrap().running_since,
        None,
        "status saved"
    );

    // Nothing new: no commit.
    let st = ex.run_once().await.unwrap().unwrap();
    assert_eq!((st.committed, st.head.as_deref()), (0, Some(head.as_str())));

    // A new version, a group change and a deleted device.
    backup(&s, "sw2", "hostname sw2\nntp server 192.0.2.9\n").await;
    device(&s, "sw2", "dc3").await;
    s.delete_device("sw1").await.unwrap();
    let st = ex.run_once().await.unwrap().unwrap();
    assert_eq!(st.error, None);
    assert_eq!(st.committed, 1);
    assert_eq!(
        git(&dir, &["ls-tree", "-r", "--name-only", "main"]),
        "dc3/sw2\n"
    );
    assert_eq!(
        git(&dir, &["show", "main:dc3/sw2"]),
        "hostname sw2\nntp server 192.0.2.9\n"
    );
    assert_eq!(
        git(&dir, &["log", "--format=%s", "-2", "main"]),
        "Inventory: remove 1 retired or deleted device(s)\nsw2: +1 -0 lines\n"
    );
    // A group change on its own moves the file.
    device(&s, "sw2", "dc4").await;
    let st = ex.run_once().await.unwrap().unwrap();
    assert_eq!(st.committed, 0);
    assert_eq!(
        git(&dir, &["ls-tree", "-r", "--name-only", "main"]),
        "dc4/sw2\n"
    );
    assert_eq!(
        git(&dir, &["log", "--format=%s", "-1", "main"]),
        "Inventory: move 1 device(s) to a new group\n"
    );
    let through = st.exported_through.unwrap();

    // The repository is only a cache: lose it and it is rebuilt from what
    // the database still has (sw1 and its history were deleted).
    std::fs::remove_dir_all(&dir).unwrap();
    let st = ex.run_once().await.unwrap().unwrap();
    assert_eq!(st.error, None);
    assert_eq!(st.committed, 2);
    assert_eq!(st.exported_through, Some(through));
    assert_eq!(
        git(&dir, &["ls-tree", "-r", "--name-only", "main"]),
        "dc4/sw2\n"
    );

    // Export failures are reported in the status, not lost.
    s.set_git_export_config(
        GitExportConfig {
            enabled: true,
            remote_url: Some("git@192.0.2.1:x.git".into()),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    let st = ex.run_once().await.unwrap().unwrap();
    assert!(st.error.unwrap().contains("deploy key"));
    assert_eq!(s.git_export_status().await.unwrap().head, st.head);

    std::fs::remove_dir_all(&dir).unwrap();
}

/// Scale check (run by hand): `GIT_SCALE_DB=<url of an empty database>
/// cargo test --release --test git scale -- --ignored --nocapture`.
#[tokio::test]
#[ignore]
async fn scale() {
    use sha2::Digest;
    use std::time::Instant;
    let url = std::env::var("GIT_SCALE_DB").expect("GIT_SCALE_DB");
    let devices: i64 = std::env::var("GIT_SCALE_DEVICES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(50_000);
    let s = Store::connect(&url, 8).await.unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::query(
        "INSERT INTO devices (hostname, host, driver, device_group)
         SELECT 'sw' || i || '.example.net', '192.0.2.1', 'cisco_ios', 'site' || (i % 25)
         FROM generate_series(1, $1) i ON CONFLICT DO NOTHING",
    )
    .bind(devices)
    .execute(&pool)
    .await
    .unwrap();
    let base: String = (0..150)
        .map(|i| format!("interface GigabitEthernet1/0/{i}\n description access port {i}\n switchport access vlan {}\n!\n", i % 40))
        .collect();
    let started = Instant::now();
    let save = |seq: i32| {
        let (pool, base) = (pool.clone(), base.clone());
        async move {
            for chunk in (1..=devices).collect::<Vec<_>>().chunks(5_000) {
                let (mut ids, mut hashes, mut blobs, mut sizes) = (vec![], vec![], vec![], vec![]);
                for &id in chunk {
                    let text = format!("hostname sw{id}\n! version {seq}\n{base}");
                    ids.push(id);
                    hashes.push(sha2::Sha256::digest(text.as_bytes()).to_vec());
                    blobs.push(zstd::encode_all(text.as_bytes(), 3).unwrap());
                    sizes.push(text.len() as i32);
                }
                sqlx::query(
                    "WITH b AS (INSERT INTO config_blobs (hash, content, size)
                       SELECT * FROM unnest($2::bytea[], $3::bytea[], $4::int[]) ON CONFLICT DO NOTHING)
                     INSERT INTO config_versions (device_id, seq, blob_hash, lines_added, lines_removed, created_at)
                     SELECT d.id, $5, h, 1, 1, now() - interval '1 hour'
                     FROM unnest($1::bigint[], $2::bytea[]) AS x(n, h)
                     JOIN devices d ON d.hostname = 'sw' || x.n || '.example.net'",
                )
                .bind(&ids)
                .bind(&hashes)
                .bind(&blobs)
                .bind(&sizes)
                .bind(seq)
                .execute(&pool)
                .await
                .unwrap();
            }
        }
    };
    save(1).await;
    save(2).await;
    eprintln!("seeded {} versions in {:?}", devices * 2, started.elapsed());

    let dir = std::env::temp_dir().join(format!("cv-git-scale-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    s.set_git_export_config(
        GitExportConfig {
            enabled: true,
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    let ex = GitExporter::without_settle(s.clone(), dir.clone());
    let t = Instant::now();
    let st = ex.run_once().await.unwrap().unwrap();
    assert_eq!(st.error, None);
    eprintln!(
        "initial export: {} commits in {:?}",
        st.committed,
        t.elapsed()
    );
    let size = Command::new("du").arg("-sh").arg(&dir).output().unwrap();
    eprintln!(
        "repository: {}",
        String::from_utf8_lossy(&size.stdout).trim()
    );

    let t = Instant::now();
    let st = ex.run_once().await.unwrap().unwrap();
    eprintln!("no-op run: {:?} ({} commits)", t.elapsed(), st.committed);

    // A typical hour: 1% of devices change.
    let n = devices / 100;
    sqlx::query(
        "INSERT INTO config_versions (device_id, seq, blob_hash, lines_added, lines_removed, created_at)
         SELECT device_id, 3, blob_hash, 1, 1, now() - interval '1 minute'
         FROM config_versions WHERE seq = 1 AND device_id % 100 = 0",
    )
    .execute(&pool)
    .await
    .unwrap();
    let t = Instant::now();
    let st = ex.run_once().await.unwrap().unwrap();
    assert_eq!(st.error, None);
    eprintln!(
        "incremental: {} commits (~{n} expected) in {:?}",
        st.committed,
        t.elapsed()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn leaves_files_it_did_not_write() {
    let Some(s) = confvault_store::testing::store().await else {
        return;
    };
    if Command::new("git").arg("--version").output().is_err() {
        return;
    }
    s.upsert_credential("default", "u", "p", None)
        .await
        .unwrap();
    device(&s, "sw1", "dc1").await;
    backup(&s, "sw1", "hostname sw1\n").await;
    let dir = std::env::temp_dir().join(format!("cv-git-test2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    s.set_git_export_config(
        GitExportConfig {
            enabled: true,
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    let ex = GitExporter::without_settle(s.clone(), dir.clone());
    ex.run_once().await.unwrap().unwrap();

    // Someone adds a README and notes deeper down.
    let mut fi = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(&dir)
        .args(["fast-import", "--quiet"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    let head = git(&dir, &["rev-parse", "main"]).trim().to_string();
    write!(
        fi.stdin.as_mut().unwrap(),
        "commit refs/heads/main\ncommitter o <o@x> 1700000000 +0000\ndata 4\nnote\nfrom {head}\nM 100644 inline README.md\ndata 2\nhi\nM 100644 inline docs/notes/a.txt\ndata 2\nhi\n"
    )
    .unwrap();
    drop(fi.stdin.take());
    assert!(fi.wait().unwrap().success());

    s.delete_device("sw1").await.unwrap();
    let st = ex.run_once().await.unwrap().unwrap();
    assert_eq!(st.error, None);
    assert_eq!(
        git(&dir, &["ls-tree", "-r", "--name-only", "main"]),
        "README.md\ndocs/notes/a.txt\n"
    );
    // A new branch starts over, and becomes the repository's default.
    s.set_git_export_config(
        GitExportConfig {
            enabled: true,
            branch: "configs".into(),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    let st = ex.run_once().await.unwrap().unwrap();
    assert_eq!(st.error, None);
    assert_eq!(git(&dir, &["symbolic-ref", "HEAD"]), "refs/heads/configs\n");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn host_key_reset_during_a_run_is_kept() {
    let Some(s) = confvault_store::testing::store().await else {
        return;
    };
    s.set_git_ssh_key("PRIVATE", "ssh-ed25519 AAAA test", None)
        .await
        .unwrap();
    s.set_git_https_token(Some("tok"), None).await.unwrap();
    // A run that started with no host key learns one.
    s.set_git_known_hosts(None, "host ssh-ed25519 K1\n")
        .await
        .unwrap();
    let g = s.git_secrets().await.unwrap();
    assert_eq!(g.known_hosts.as_deref(), Some("host ssh-ed25519 K1\n"));
    assert_eq!(g.ssh_private_key.as_deref(), Some("PRIVATE"));
    assert_eq!(g.https_token.as_deref(), Some("tok"));

    // The user resets trust while a run that began with K1 is going; the
    // run ending must not bring K1 back.
    s.forget_git_host_keys(None).await.unwrap();
    s.set_git_known_hosts(Some("host ssh-ed25519 K1\n"), "host ssh-ed25519 K1\n")
        .await
        .unwrap();
    s.set_git_known_hosts(
        Some("host ssh-ed25519 K1\n"),
        "host ssh-ed25519 K1\nother x\n",
    )
    .await
    .unwrap();
    let g = s.git_secrets().await.unwrap();
    assert_eq!(g.known_hosts, None);
    // Other fields untouched; removing the token leaves the key.
    s.set_git_https_token(None, None).await.unwrap();
    let g = s.git_secrets().await.unwrap();
    assert_eq!(
        (g.https_token, g.ssh_private_key.as_deref()),
        (None, Some("PRIVATE"))
    );
}
