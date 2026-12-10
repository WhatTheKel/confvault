//! Sends notifications: a digest per channel of the events recorded since
//! its last delivery, so a burst of changes is one message, not hundreds.

use anyhow::{Context, Result, anyhow, bail};
use chrono::Utc;
use confvault_store::{
    Channel, ChannelKind, ChannelSecret, NotificationEvent, SmtpSecurity, Store,
};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

/// How often to look for events.
const EVERY: Duration = Duration::from_secs(15);
/// Events read at a time per channel.
const PAGE: i64 = 5_000;
/// Lines listed in one message; the rest are counted.
const MAX_LINES: usize = 25;
/// Undeliverable events older than this are dropped rather than retried.
const GIVE_UP_AFTER: chrono::Duration = chrono::Duration::hours(24);

pub struct Notifier {
    store: Store,
    http: reqwest::Client,
    public_url: Option<String>,
    wake: Notify,
}

impl Notifier {
    pub fn new(store: Store, public_url: Option<String>) -> Arc<Notifier> {
        // Tests and tools may not have installed one; harmless if done.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .connect_timeout(Duration::from_secs(10))
            // A webhook that redirects is misconfigured; don't follow it
            // somewhere else with the payload.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("Confvault/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("HTTP client");
        Arc::new(Notifier {
            store,
            http,
            public_url,
            wake: Notify::new(),
        })
    }

    /// Run in the background: every 15 seconds, and when woken.
    pub fn spawn(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            let mut last_prune = std::time::Instant::now();
            loop {
                if let Err(e) = me.run_once().await {
                    tracing::warn!("notifications: {e:#}");
                }
                if last_prune.elapsed() > Duration::from_secs(3600) {
                    last_prune = std::time::Instant::now();
                    if let Err(e) = me.store.prune_notifications().await {
                        tracing::warn!("notifications: pruning: {e}");
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(EVERY) => {}
                    _ = me.wake.notified() => {}
                }
            }
        });
    }

    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// Deliver what is due on every channel. Returns how many messages were
    /// sent (`None` when another process is delivering).
    pub async fn run_once(&self) -> confvault_store::Result<Option<usize>> {
        let Some(_lock) = self.store.try_lock_notifications().await? else {
            return Ok(None);
        };
        let mut sent = 0;
        for (channel, secret) in self.store.channels_due().await? {
            sent += self.deliver(&channel, &secret).await?;
        }
        Ok(Some(sent))
    }

    async fn deliver(
        &self,
        ch: &Channel,
        secret: &ChannelSecret,
    ) -> confvault_store::Result<usize> {
        let mut cursor = ch.cursor;
        let mut sent = 0;
        loop {
            let events = self.store.events_after(cursor, PAGE).await?;
            let Some(last) = events.last().map(|e| e.id) else {
                return Ok(sent);
            };
            let matched: Vec<&NotificationEvent> = events.iter().filter(|e| wants(ch, e)).collect();
            if matched.is_empty() {
                self.store.channel_advanced(ch.id, last, 0).await?;
            } else {
                let digest = Digest {
                    events: matched,
                    test: false,
                };
                match self.send(ch, secret, &digest).await {
                    Ok(()) => {
                        self.store
                            .channel_advanced(ch.id, last, digest.events.len() as i32)
                            .await?;
                        sent += 1;
                    }
                    Err(e) => {
                        let oldest = digest.events[0].created_at;
                        let give_up = Utc::now() - oldest > GIVE_UP_AFTER;
                        let mut error = format!("{e:#}");
                        if give_up {
                            error.push_str(&format!(
                                " (gave up on {} event(s) older than a day)",
                                digest.events.len()
                            ));
                        }
                        let retry = Utc::now() + backoff(ch.attempts + 1);
                        tracing::warn!(channel = %ch.name, "notification failed: {error}");
                        self.store
                            .channel_failed(
                                ch.id,
                                &error,
                                digest.events.len() as i32,
                                retry,
                                give_up.then_some(last),
                            )
                            .await?;
                        return Ok(sent);
                    }
                }
            }
            cursor = last;
            if (events.len() as i64) < PAGE {
                return Ok(sent);
            }
        }
    }

    /// Send a test message now; records the attempt.
    pub async fn test(&self, id: i64) -> confvault_store::Result<Result<(), String>> {
        let (ch, secret) = self.store.channel_with_secret(id).await?;
        let result = self
            .send(
                &ch,
                &secret,
                &Digest {
                    events: vec![],
                    test: true,
                },
            )
            .await
            .map_err(|e| format!("{e:#}"));
        self.store
            .record_test_delivery(id, result.as_ref().err().map(String::as_str))
            .await?;
        Ok(result)
    }

    async fn send(&self, ch: &Channel, secret: &ChannelSecret, d: &Digest<'_>) -> Result<()> {
        let links = Links(self.public_url.as_deref());
        match ch.kind {
            ChannelKind::Email => {
                let mail = ch.email.as_ref().context("email settings missing")?;
                send_email(
                    mail,
                    secret.smtp_password.as_deref(),
                    &d.title(),
                    &d.plain(&links),
                )
                .await
            }
            ChannelKind::Slack => self.post(secret, slack(d, &links), None).await,
            ChannelKind::Teams => self.post(secret, teams(d, &links), None).await,
            ChannelKind::Webhook => {
                self.post(secret, webhook(d, &links), secret.signing_secret.as_deref())
                    .await
            }
        }
    }

    async fn post(
        &self,
        secret: &ChannelSecret,
        body: serde_json::Value,
        sign: Option<&str>,
    ) -> Result<()> {
        let url = secret.url.as_deref().context("the channel has no URL")?;
        let body = serde_json::to_vec(&body)?;
        let mut req = self
            .http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        if let Some(key) = sign {
            let ts = Utc::now().timestamp().to_string();
            req = req.header("X-Confvault-Timestamp", &ts).header(
                "X-Confvault-Signature",
                format!("sha256={}", signature(key, &ts, &body)),
            );
        }
        // Errors from reqwest include the URL; Slack and Teams URLs are
        // credentials, so report only what went wrong.
        let res = req.body(body).send().await.map_err(|e| {
            let kind = if e.is_timeout() {
                "timed out"
            } else if e.is_connect() {
                "could not connect"
            } else {
                "request failed"
            };
            // The innermost cause says what happened ("Connection refused").
            let mut cause = String::new();
            let mut source = std::error::Error::source(&e);
            while let Some(s) = source {
                cause = format!(": {s}");
                source = s.source();
            }
            anyhow!("{kind}{}", cause.replace(url, "<url>"))
        })?;
        let status = res.status();
        if !status.is_success() {
            let text = res.text().await.unwrap_or_default();
            let text: String = text.chars().take(300).collect();
            bail!(
                "the server answered {status}{}",
                if text.trim().is_empty() {
                    String::new()
                } else {
                    format!(": {}", text.trim())
                }
            );
        }
        Ok(())
    }
}

/// Whether a channel sends this event.
fn wants(ch: &Channel, e: &NotificationEvent) -> bool {
    ch.events.iter().any(|k| k == &e.kind)
        && (ch.groups.is_empty() || ch.groups.contains(&e.device_group))
        && match e.kind.as_str() {
            "backup_failed" => e.failures == Some(ch.failures_before_alert),
            "backup_recovered" => e.failures.unwrap_or(0) >= ch.failures_before_alert,
            _ => true,
        }
}

/// 30 s, 1 min, 2 min, … up to 30 min.
fn backoff(attempt: i32) -> chrono::Duration {
    let secs = 30i64 << (attempt.clamp(1, 7) - 1);
    chrono::Duration::seconds(secs.min(1800))
}

fn signature(key: &str, ts: &str, body: &[u8]) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()).expect("any key length");
    mac.update(ts.as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct Links<'a>(Option<&'a str>);

impl Links<'_> {
    fn device(&self, e: &NotificationEvent) -> Option<String> {
        let base = self.0?;
        let host: String = e
            .hostname
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        Some(match (e.kind.as_str(), e.seq) {
            ("config_changed", Some(seq)) => format!("{base}/devices/{host}?view=changes&v={seq}"),
            _ => format!("{base}/devices/{host}"),
        })
    }
}

/// The events of one message, failures first.
struct Digest<'a> {
    events: Vec<&'a NotificationEvent>,
    test: bool,
}

impl Digest<'_> {
    fn count(&self, kind: &str) -> usize {
        self.events.iter().filter(|e| e.kind == kind).count()
    }

    fn title(&self) -> String {
        if self.test {
            return "Confvault: test notification".into();
        }
        let plural =
            |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
        let mut parts = Vec::new();
        let (f, r, c, x, k) = (
            self.count("backup_failed"),
            self.count("backup_recovered"),
            self.count("config_changed"),
            self.count("secret_unmasked"),
            self.count("compliance_failed"),
        );
        if x > 0 {
            parts.push(plural(
                x,
                "possible unmasked secret",
                "possible unmasked secrets",
            ));
        }
        if k > 0 {
            parts.push(plural(
                k,
                "compliance rule broken",
                "compliance rules broken",
            ));
        }
        if f > 0 {
            parts.push(plural(f, "backup failing", "backups failing"));
        }
        if r > 0 {
            parts.push(plural(r, "backup recovered", "backups recovered"));
        }
        if c > 0 {
            parts.push(plural(c, "config changed", "configs changed"));
        }
        format!("Confvault: {}", parts.join(", "))
    }

    /// Events in display order: secrets, compliance, failures, recoveries,
    /// changes.
    fn ordered(&self) -> Vec<&NotificationEvent> {
        let rank = |k: &str| match k {
            "secret_unmasked" => 0,
            "compliance_failed" => 1,
            "backup_failed" => 2,
            "backup_recovered" => 3,
            _ => 4,
        };
        let mut v = self.events.clone();
        v.sort_by_key(|e| (rank(&e.kind), e.id));
        v
    }

    fn more(&self) -> Option<String> {
        (self.events.len() > MAX_LINES)
            .then(|| format!("…and {} more", self.events.len() - MAX_LINES))
    }

    fn plain(&self, links: &Links) -> String {
        if self.test {
            return "This is a test from Confvault. Notifications for this channel are working.\n"
                .into();
        }
        let mut out = format!("{}\n\n", self.title());
        for e in self.ordered().into_iter().take(MAX_LINES) {
            let l = Line::of(e);
            out.push_str(&format!(
                "{:<10} {} ({}): {}\n",
                l.label, e.hostname, e.device_group, l.text
            ));
            if let Some(u) = links.device(e) {
                out.push_str(&format!("{:<10} {u}\n", ""));
            }
        }
        if let Some(m) = self.more() {
            out.push_str(&format!("\n{m}\n"));
        }
        out
    }
}

/// How one event reads.
struct Line {
    label: &'static str,
    text: String,
}

impl Line {
    fn of(e: &NotificationEvent) -> Line {
        let n = e.failures.unwrap_or(0);
        match e.kind.as_str() {
            "backup_failed" => {
                let first = e
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .lines()
                    .next()
                    .unwrap_or("");
                let first: String = first.chars().take(200).collect();
                Line {
                    label: "FAILED",
                    text: if n > 1 {
                        format!("{n} failures in a row: {first}")
                    } else {
                        format!("backup failed: {first}")
                    },
                }
            }
            "secret_unmasked" => Line {
                label: "SECRET?",
                text: e.error.clone().unwrap_or_default(),
            },
            "compliance_failed" => Line {
                label: "COMPLIANCE",
                text: e.error.as_deref().unwrap_or("").chars().take(300).collect(),
            },
            "backup_recovered" => Line {
                label: "RECOVERED",
                text: format!(
                    "backing up again after {n} failure{}",
                    if n == 1 { "" } else { "s" }
                ),
            },
            _ => Line {
                label: "CHANGED",
                text: format!(
                    "version {}, +{} -{} lines",
                    e.seq.unwrap_or(0),
                    e.lines_added.unwrap_or(0),
                    e.lines_removed.unwrap_or(0)
                ),
            },
        }
    }
}

fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn slack(d: &Digest, links: &Links) -> serde_json::Value {
    if d.test {
        return json!({ "text": "*Confvault:* test notification. This channel is working." });
    }
    let mut text = format!("*{}*\n", slack_escape(&d.title()));
    for e in d.ordered().into_iter().take(MAX_LINES) {
        let l = Line::of(e);
        let host = slack_escape(&e.hostname);
        let host = match links.device(e) {
            Some(u) => format!("<{u}|{host}>"),
            None => host,
        };
        text.push_str(&format!(
            "• *{}* {host} ({}): {}\n",
            l.label,
            slack_escape(&e.device_group),
            slack_escape(&l.text)
        ));
    }
    if let Some(m) = d.more() {
        text.push_str(&format!("_{m}_\n"));
    }
    json!({ "text": text })
}

fn md_escape(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            let escape = "\\`*_[]()#<>".contains(c);
            escape.then_some('\\').into_iter().chain(std::iter::once(c))
        })
        .collect()
}

/// An Adaptive Card, as Teams "Workflows" webhooks take.
fn teams(d: &Digest, links: &Links) -> serde_json::Value {
    let mut body = vec![json!({
        "type": "TextBlock", "text": d.title(), "weight": "Bolder", "size": "Medium", "wrap": true
    })];
    if d.test {
        body.push(json!({ "type": "TextBlock", "text": "This channel is working.", "wrap": true }));
    }
    for e in d.ordered().into_iter().take(MAX_LINES) {
        let l = Line::of(e);
        let host = md_escape(&e.hostname);
        let host = match links.device(e) {
            Some(u) => format!("[{host}]({u})"),
            None => host,
        };
        body.push(json!({
            "type": "TextBlock", "wrap": true, "spacing": "Small",
            "text": format!("**{}** {host} ({}): {}", l.label, md_escape(&e.device_group), md_escape(&l.text)),
        }));
    }
    if let Some(m) = d.more() {
        body.push(json!({ "type": "TextBlock", "text": m, "isSubtle": true, "wrap": true }));
    }
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": body,
            }
        }]
    })
}

/// Every event, structured (no line limit).
fn webhook(d: &Digest, links: &Links) -> serde_json::Value {
    let events: Vec<_> = d
        .ordered()
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id,
                "kind": e.kind,
                "hostname": e.hostname,
                "group": e.device_group,
                "failures": e.failures,
                "error": e.error,
                "version": e.seq,
                "lines_added": e.lines_added,
                "lines_removed": e.lines_removed,
                "at": e.created_at,
                "url": links.device(e),
            })
        })
        .collect();
    json!({ "source": "confvault", "test": d.test, "summary": d.title(), "events": events })
}

async fn send_email(
    m: &confvault_store::EmailSettings,
    password: Option<&str>,
    subject: &str,
    body: &str,
) -> Result<()> {
    use lettre::message::{Mailbox, header::ContentType};
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

    let mut msg = Message::builder()
        .from(m.from.parse::<Mailbox>().context("the From address")?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN);
    for to in &m.to {
        msg = msg.to(to
            .parse::<Mailbox>()
            .with_context(|| format!("recipient {to}"))?);
    }
    let msg = msg.body(body.to_string())?;
    let builder = match m.security {
        SmtpSecurity::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&m.smtp_host)?,
        SmtpSecurity::Starttls => {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&m.smtp_host)?
        }
        SmtpSecurity::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&m.smtp_host),
    };
    let port = m.smtp_port.unwrap_or(match m.security {
        SmtpSecurity::Tls => 465,
        SmtpSecurity::Starttls => 587,
        SmtpSecurity::None => 25,
    });
    let mut builder = builder.port(port).timeout(Some(Duration::from_secs(20)));
    if let (Some(user), Some(pw)) = (&m.username, password) {
        builder = builder.credentials(Credentials::new(user.clone(), pw.to_string()));
    }
    builder
        .build()
        .send(msg)
        .await
        .with_context(|| format!("sending through {}:{port}", m.smtp_host))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(id: i64, kind: &str, host: &str, failures: Option<i32>) -> NotificationEvent {
        NotificationEvent {
            id,
            kind: kind.into(),
            hostname: host.into(),
            device_group: "dc1".into(),
            failures,
            error: Some("timed out after 30 s\nmore".into()),
            seq: Some(7),
            lines_added: Some(3),
            lines_removed: Some(1),
            created_at: Utc::now(),
        }
    }

    #[test]
    fn digest_text() {
        let events = [
            ev(1, "config_changed", "sw<1>", None),
            ev(2, "backup_failed", "core 1", Some(3)),
            ev(3, "backup_recovered", "sw2", Some(1)),
            NotificationEvent {
                error: Some("1 line may hold an unmasked secret (SNMP community): line 12".into()),
                ..ev(4, "secret_unmasked", "fw1", None)
            },
        ];
        let d = Digest {
            events: events.iter().collect(),
            test: false,
        };
        assert_eq!(
            d.title(),
            "Confvault: 1 possible unmasked secret, 1 backup failing, 1 backup recovered, 1 config changed"
        );
        let links = Links(Some("https://cv.example.com"));
        let plain = d.plain(&links);
        assert!(
            plain.contains("FAILED     core 1 (dc1): 3 failures in a row: timed out after 30 s\n"),
            "{plain}"
        );
        assert!(plain.contains("https://cv.example.com/devices/core%201\n"));
        assert!(
            plain.contains("SECRET?    fw1 (dc1): 1 line may hold an unmasked secret (SNMP community): line 12\n"),
            "{plain}"
        );
        assert!(
            plain.find("SECRET?") < plain.find("FAILED"),
            "secrets first: {plain}"
        );
        assert!(plain.contains("https://cv.example.com/devices/sw%3C1%3E?view=changes&v=7"));
        let s = slack(&d, &links)["text"].as_str().unwrap().to_string();
        assert!(
            s.contains("<https://cv.example.com/devices/sw%3C1%3E?view=changes&v=7|sw&lt;1&gt;>"),
            "{s}"
        );
        let t = teams(&d, &links).to_string();
        assert!(
            t.contains(
                "[sw\\\\<1\\\\>](https://cv.example.com/devices/sw%3C1%3E?view=changes&v=7)"
            ),
            "{t}"
        );
        let w = webhook(&d, &Links(None));
        assert_eq!(w["events"][0]["kind"], "secret_unmasked");
        assert_eq!(w["events"][1]["kind"], "backup_failed");
        assert_eq!(w["events"][0]["url"], serde_json::Value::Null);
    }

    #[test]
    fn long_digests_are_cut() {
        let events: Vec<_> = (0..30)
            .map(|i| ev(i, "config_changed", "x", None))
            .collect();
        let d = Digest {
            events: events.iter().collect(),
            test: false,
        };
        assert!(d.plain(&Links(None)).ends_with("…and 5 more\n"));
        assert_eq!(
            webhook(&d, &Links(None))["events"]
                .as_array()
                .unwrap()
                .len(),
            30
        );
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff(1).num_seconds(), 30);
        assert_eq!(backoff(3).num_seconds(), 120);
        assert_eq!(backoff(50).num_seconds(), 1800);
    }

    #[test]
    fn signs_timestamp_and_body() {
        // printf '1700000000.{}' | openssl dgst -sha256 -hmac key
        assert_eq!(
            signature("key", "1700000000", b"{}"),
            "9d713ed406bb7076d4123f0dc2c39d2df5c654ed4b0cd56b52c8b4c940bd63ae"
        );
    }
}
