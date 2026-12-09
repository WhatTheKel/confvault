//! Notifications end to end: backups produce events, the dispatcher
//! delivers digests to a webhook and a mail server (needs DATABASE_URL).

use confvault_api::notify::Notifier;
use confvault_store::{ChannelInput, ChannelKind, EmailSettings, NewDevice, SmtpSecurity, Store};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

async fn device(s: &Store, hostname: &str) -> i64 {
    s.upsert_device(&NewDevice {
        hostname: hostname.into(),
        host: "192.0.2.1".into(),
        port: None,
        transport: "ssh".into(),
        driver: "cisco_ios".into(),
        device_group: "dc1".into(),
        credential: None,
        source: "local".into(),
    })
    .await
    .unwrap()
}

async fn claim(s: &Store, hostname: &str) -> i64 {
    s.trigger(hostname).await.unwrap();
    s.claim_due("w", 100, Duration::from_secs(60))
        .await
        .unwrap()
        .into_iter()
        .find(|j| j.device.hostname == hostname)
        .unwrap()
        .device
        .id
}

async fn ok(s: &Store, hostname: &str, config: &str) {
    let id = claim(s, hostname).await;
    s.finish_success(
        id,
        "w",
        config,
        None,
        Duration::ZERO,
        chrono::Utc::now(),
        None,
    )
    .await
    .unwrap();
}

async fn fail(s: &Store, hostname: &str, error: &str) {
    let id = claim(s, hostname).await;
    assert!(
        s.finish_failure(id, "w", error, Duration::ZERO, chrono::Utc::now())
            .await
            .unwrap()
    );
}

#[derive(Default)]
struct Received {
    requests: Vec<(Vec<(String, String)>, String)>,
    status: u16,
}

/// A webhook receiver: records each request, answers with `status`.
async fn webhook_server() -> (String, Arc<Mutex<Received>>) {
    let got = Arc::new(Mutex::new(Received {
        status: 200,
        ..Default::default()
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    let g = got.clone();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            let g = g.clone();
            tokio::spawn(async move {
                let mut r = BufReader::new(sock);
                let mut headers = vec![];
                let mut len = 0;
                loop {
                    let mut line = String::new();
                    r.read_line(&mut line).await.unwrap();
                    let line = line.trim_end();
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(": ") {
                        if k.eq_ignore_ascii_case("content-length") {
                            len = v.parse().unwrap();
                        }
                        headers.push((k.to_ascii_lowercase(), v.to_string()));
                    }
                }
                let mut body = vec![0; len];
                r.read_exact(&mut body).await.unwrap();
                let status = {
                    let mut g = g.lock().unwrap();
                    g.requests.push((headers, String::from_utf8(body).unwrap()));
                    g.status
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
                );
                r.get_mut().write_all(resp.as_bytes()).await.unwrap();
            });
        }
    });
    (url, got)
}

/// Just enough SMTP to accept mail; returns each message's data.
async fn smtp_server() -> (u16, Arc<Mutex<Vec<String>>>) {
    let got = Arc::new(Mutex::new(vec![]));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let g = got.clone();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            let g = g.clone();
            tokio::spawn(async move {
                let mut r = BufReader::new(sock);
                r.get_mut().write_all(b"220 test ESMTP\r\n").await.unwrap();
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).await.unwrap() == 0 {
                        return;
                    }
                    let cmd = line.to_ascii_uppercase();
                    let reply: &[u8] = if cmd.starts_with("EHLO") {
                        b"250 test\r\n"
                    } else if cmd.starts_with("DATA") {
                        r.get_mut().write_all(b"354 go\r\n").await.unwrap();
                        let mut data = String::new();
                        loop {
                            let mut l = String::new();
                            r.read_line(&mut l).await.unwrap();
                            if l == ".\r\n" {
                                break;
                            }
                            data.push_str(&l);
                        }
                        g.lock().unwrap().push(data);
                        b"250 queued\r\n"
                    } else if cmd.starts_with("QUIT") {
                        r.get_mut().write_all(b"221 bye\r\n").await.unwrap();
                        return;
                    } else {
                        b"250 ok\r\n"
                    };
                    r.get_mut().write_all(reply).await.unwrap();
                }
            });
        }
    });
    (port, got)
}

fn webhook(url: &str) -> ChannelInput {
    ChannelInput {
        name: "hook".into(),
        kind: ChannelKind::Webhook,
        enabled: true,
        events: vec![
            "backup_failed".into(),
            "backup_recovered".into(),
            "config_changed".into(),
        ],
        groups: vec![],
        failures_before_alert: 2,
        email: None,
        url: Some(url.into()),
        signing_secret: Some("s3cret".into()),
        smtp_password: None,
    }
}

#[tokio::test]
async fn events_are_delivered_as_digests() {
    let Some(s) = confvault_store::testing::store().await else {
        return;
    };
    s.upsert_credential("default", "u", "p", None)
        .await
        .unwrap();
    device(&s, "sw1").await;

    // No channel yet: nothing is recorded.
    ok(&s, "sw1", "v1\n").await;
    fail(&s, "sw1", "timed out").await;
    ok(&s, "sw1", "v2\n").await;
    assert!(s.events_after(0, 100).await.unwrap().is_empty());

    let (url, got) = webhook_server().await;
    let ch = s
        .create_channel(webhook(&url), Some("admin"))
        .await
        .unwrap();
    assert!(ch.has_signing_secret);
    assert_eq!(
        ch.url_hint.as_deref(),
        Some(&*format!("{}/…", url.trim_end_matches("/hook")))
    );
    let n = Notifier::new(s.clone(), Some("https://cv.example.com".into()));

    // One failure is under the threshold of 2; the second alerts; the third
    // does not repeat it; recovery and the change follow.
    fail(&s, "sw1", "timed out\nafter 30 s").await;
    fail(&s, "sw1", "timed out\nafter 30 s").await;
    fail(&s, "sw1", "auth failed").await;
    ok(&s, "sw1", "v3\n").await;
    assert_eq!(n.run_once().await.unwrap(), Some(1));
    let (headers, body) = got.lock().unwrap().requests[0].clone();
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v["summary"],
        "Confvault: 1 backup failing, 1 backup recovered, 1 config changed"
    );
    let kinds: Vec<_> = v["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        ["backup_failed", "backup_recovered", "config_changed"]
    );
    assert_eq!(v["events"][0]["failures"], 2);
    assert_eq!(
        v["events"][2]["url"],
        "https://cv.example.com/devices/sw1?view=changes&v=3"
    );
    // The signature checks out.
    let h = |k: &str| headers.iter().find(|(n, _)| n == k).unwrap().1.clone();
    let ts = h("x-confvault-timestamp");
    let sig = std::process::Command::new("sh")
        .arg("-c")
        .arg("printf '%s.%s' \"$1\" \"$2\" | openssl dgst -sha256 -hmac s3cret | awk '{print $NF}'")
        .arg("sh")
        .arg(&ts)
        .arg(&body)
        .output()
        .unwrap();
    assert_eq!(
        h("x-confvault-signature"),
        format!("sha256={}", String::from_utf8(sig.stdout).unwrap().trim())
    );

    // Nothing new: nothing sent.
    assert_eq!(n.run_once().await.unwrap(), Some(0));

    // The receiver fails: the delivery is retried later, with the error kept.
    got.lock().unwrap().status = 500;
    ok(&s, "sw1", "v4\n").await;
    assert_eq!(n.run_once().await.unwrap(), Some(0));
    let ch = s.channel(ch.id).await.unwrap();
    assert!(
        ch.last_error
            .as_deref()
            .unwrap()
            .starts_with("the server answered 500"),
        "{:?}",
        ch.last_error
    );
    assert!(ch.retry_at.is_some());
    assert_eq!(n.run_once().await.unwrap(), Some(0), "waits for retry_at");
    assert_eq!(got.lock().unwrap().requests.len(), 2);
    // Saving the channel retries at once; the missed event is still there.
    got.lock().unwrap().status = 200;
    s.update_channel(ch.id, webhook(&url), None).await.unwrap();
    assert_eq!(n.run_once().await.unwrap(), Some(1));
    let last = got.lock().unwrap().requests.last().unwrap().1.clone();
    assert!(last.contains("\"version\":4"), "{last}");
    let d = s.deliveries(ch.id, 10).await.unwrap();
    assert_eq!(
        (d[0].events, d[0].error.is_none(), d[1].error.is_some()),
        (1, true, true)
    );

    // A test message.
    assert_eq!(n.test(ch.id).await.unwrap(), Ok(()));
    assert!(
        got.lock()
            .unwrap()
            .requests
            .last()
            .unwrap()
            .1
            .contains("\"test\":true")
    );

    // Delivered events are forgotten.
    s.prune_notifications().await.unwrap();
    assert!(s.events_after(0, 100).await.unwrap().is_empty());

    // Group filter: a channel for another group gets nothing.
    let mut other = webhook(&url);
    other.name = "other".into();
    other.groups = vec!["dc9".into()];
    other.events = vec!["config_changed".into()];
    let other = s.create_channel(other, None).await.unwrap();
    ok(&s, "sw1", "v5\n").await;
    let before = got.lock().unwrap().requests.len();
    assert_eq!(
        n.run_once().await.unwrap(),
        Some(1),
        "only the first channel"
    );
    assert_eq!(got.lock().unwrap().requests.len(), before + 1);
    assert!(s.deliveries(other.id, 10).await.unwrap().is_empty());
}

#[tokio::test]
async fn email_channel_sends_mail() {
    let Some(s) = confvault_store::testing::store().await else {
        return;
    };
    s.upsert_credential("default", "u", "p", None)
        .await
        .unwrap();
    device(&s, "core-sw1").await;
    let (port, mail) = smtp_server().await;
    let ch = s
        .create_channel(
            ChannelInput {
                name: "noc mail".into(),
                kind: ChannelKind::Email,
                enabled: true,
                events: vec!["backup_failed".into()],
                groups: vec![],
                failures_before_alert: 1,
                email: Some(EmailSettings {
                    smtp_host: "127.0.0.1".into(),
                    smtp_port: Some(port),
                    security: SmtpSecurity::None,
                    username: None,
                    from: "confvault@example.com".into(),
                    to: vec!["noc@example.com".into(), "oncall@example.com".into()],
                }),
                url: None,
                signing_secret: None,
                smtp_password: None,
            },
            None,
        )
        .await
        .unwrap();
    let n = Notifier::new(s.clone(), None);
    assert_eq!(n.test(ch.id).await.unwrap(), Ok(()));
    fail(&s, "core-sw1", "connection refused").await;
    assert_eq!(n.run_once().await.unwrap(), Some(1));
    let mail = mail.lock().unwrap().clone();
    assert_eq!(mail.len(), 2);
    assert!(mail[0].contains("Subject: Confvault: test notification"));
    assert!(
        mail[1].contains("Subject: Confvault: 1 backup failing"),
        "{}",
        mail[1]
    );
    assert!(
        mail[1].contains("FAILED     core-sw1 (dc1): backup failed: connection refused"),
        "{}",
        mail[1]
    );
    assert!(
        mail[1].contains("To: noc@example.com, oncall@example.com"),
        "{}",
        mail[1]
    );
}
