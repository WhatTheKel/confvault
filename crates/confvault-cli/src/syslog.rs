//! Back up a device soon after it reports a configuration change in syslog.

use confvault_store::{Store, SyslogTriggers};
use regex::RegexSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;

/// How often the patterns are read again from the database.
const RELOAD: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct SyslogStats {
    pub messages: AtomicU64,
    /// Messages that matched a pattern.
    pub changes: AtomicU64,
}

/// Listen for syslog over UDP until the task is aborted.
pub async fn listen(store: Store, socket: UdpSocket, stats: Arc<SyslogStats>) {
    let current: Arc<Mutex<Option<(SyslogTriggers, RegexSet)>>> = Arc::default();
    let reloader = {
        let (store, current) = (store.clone(), current.clone());
        tokio::spawn(async move {
            loop {
                match store.syslog_triggers().await {
                    Ok(t) => match t.validate() {
                        Ok(set) => *current.lock().unwrap() = Some((t, set)),
                        Err(e) => tracing::warn!("syslog trigger patterns: {e}"),
                    },
                    Err(e) => tracing::warn!("reading syslog trigger settings: {e}"),
                }
                tokio::time::sleep(RELOAD).await;
            }
        })
    };
    let _stop = AbortOnDrop(reloader);
    let mut buf = vec![0u8; 8192];
    loop {
        let (n, peer) = match socket.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("syslog: {e}");
                continue;
            }
        };
        stats.messages.fetch_add(1, Relaxed);
        let msg = String::from_utf8_lossy(&buf[..n]);
        let triggers = {
            let c = current.lock().unwrap();
            match c.as_ref() {
                Some((t, set)) if set.is_match(&msg) => t.clone(),
                _ => continue,
            }
        };
        stats.changes.fetch_add(1, Relaxed);
        let address = sender(peer);
        let host = hostname(&msg);
        match store.trigger_from_syslog(&address, host, &triggers).await {
            Ok(devices) if devices.is_empty() => tracing::info!(
                from = %address,
                hostname = host.unwrap_or("-"),
                "syslog: a configuration change from an unknown device"
            ),
            Ok(devices) => tracing::info!(
                from = %address,
                devices = %devices.join(", "),
                "syslog: configuration changed, backup scheduled"
            ),
            Err(e) => tracing::warn!("syslog: scheduling a backup failed: {e}"),
        }
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The sender's address as devices store it (no IPv4-mapped IPv6 form).
fn sender(peer: SocketAddr) -> String {
    peer.ip().to_canonical().to_string()
}

/// The HOSTNAME field of an RFC 5424 or RFC 3164 message, when it has one.
pub fn hostname(msg: &str) -> Option<&str> {
    let rest = msg.trim_start();
    let rest = match rest.strip_prefix('<') {
        Some(r) => &r[r.find('>')? + 1..],
        None => rest,
    };
    let fields: Vec<&str> = rest.split_whitespace().take(5).collect();
    let host = match fields.as_slice() {
        // RFC 5424: VERSION TIMESTAMP HOSTNAME ...
        ["1", ts, host, ..] if ts.contains('T') || *ts == "-" => *host,
        // RFC 3164: "Mmm dd hh:mm:ss HOSTNAME ..."
        [mon, day, time, host, ..]
            if mon.len() == 3
                && mon.chars().all(|c| c.is_ascii_alphabetic())
                && day.parse::<u8>().is_ok()
                && time.len() == 8
                && time.as_bytes()[2] == b':' =>
        {
            *host
        }
        _ => return None,
    };
    let ok = host != "-"
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
    ok.then_some(host)
}

#[cfg(test)]
mod tests {
    use super::hostname;

    #[test]
    fn finds_the_hostname_field() {
        assert_eq!(
            hostname("<189>Mar  1 10:00:00 sw1 Ebra: %SYS-5-CONFIG_I: x"),
            Some("sw1")
        );
        assert_eq!(
            hostname("<165>1 2024-03-01T10:00:00Z mx1.example.net mgd 123 - - UI_COMMIT_COMPLETED"),
            Some("mx1.example.net")
        );
        // Cisco IOS without "logging origin-id": no hostname, the address decides.
        assert_eq!(
            hostname("<189>34: *Mar  1 10:00:00.123: %SYS-5-CONFIG_I: Configured"),
            None
        );
        assert_eq!(hostname("<189>Mar  1 10:00:00 %SYS-5-CONFIG_I: x"), None);
        assert_eq!(hostname("<165>1 - - - - - - x"), None);
    }
}
