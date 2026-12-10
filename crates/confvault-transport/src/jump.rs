//! Jump hosts: SSH bastions that devices are reached through.
//!
//! A worker keeps one SSH connection per jump host and opens a tunnel
//! (`direct-tcpip` channel) on it for each device, so a bastion sees one
//! login per worker, not one per device. A connection that went away, or
//! whose settings changed, is replaced on the next use.

use crate::TransportError;
use crate::ssh::{self, Client, Login, Tunnel};
use russh::client::Handle;
use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::time::timeout;

/// Where a jump host is and how to log in to it.
#[derive(Clone, PartialEq, Eq)]
pub struct JumpHost {
    /// Identifies the jump host (its database id).
    pub id: i64,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub private_key: Option<String>,
    /// Pinned host key; `None` trusts the first one seen.
    pub trusted_host_key: Option<String>,
}

impl std::fmt::Debug for JumpHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JumpHost")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

struct Session {
    /// The settings it was opened with: different settings mean a new one.
    spec: JumpHost,
    handle: Handle<Client>,
    host_key: String,
    /// Used since with its key pinned: a later unpinned request means the
    /// key was reset.
    seen_pinned: AtomicBool,
}

impl Session {
    /// Can serve a backup with these settings. A key pinned since it was
    /// opened (from its own first use) is fine; a key reset since then is
    /// not: the next connection must show, and pin, the current key.
    fn serves(&self, jump: &JumpHost) -> bool {
        let key_ok = match jump.trusted_host_key.as_deref() {
            Some(k) => k.trim() == self.host_key.trim(),
            None => self.spec.trusted_host_key.is_none() && !self.seen_pinned.load(Relaxed),
        };
        let ok = key_ok && unpinned(jump) == unpinned(&self.spec) && !self.handle.is_closed();
        if ok && jump.trusted_host_key.is_some() {
            self.seen_pinned.store(true, Relaxed);
        }
        ok
    }
}

fn unpinned(j: &JumpHost) -> JumpHost {
    JumpHost {
        trusted_host_key: None,
        ..j.clone()
    }
}

/// After a failed login, backups through the same jump host fail at once
/// for this long instead of each waiting for its own timeout.
const FAIL_FAST: Duration = Duration::from_secs(30);

#[derive(Default)]
struct SlotState {
    session: Option<Arc<Session>>,
    /// The last failed login: when, the error, and the settings it used.
    failed: Option<(Instant, String, JumpHost)>,
}

/// The current connection to one jump host, if any.
type Slot = Arc<tokio::sync::Mutex<SlotState>>;

/// One SSH connection per jump host, shared by all backups of a worker.
#[derive(Default)]
pub struct JumpPool {
    /// Per jump host id; the async lock makes concurrent backups wait for a
    /// single login instead of each opening its own.
    slots: Mutex<HashMap<i64, Slot>>,
}

/// A tunnel to a device, and the jump host's key (to pin on first use).
pub struct Opened {
    pub tunnel: Tunnel,
    pub jump_host_key: String,
}

impl JumpPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open a tunnel through `jump` to `host:port`.
    pub async fn open(
        &self,
        jump: &JumpHost,
        host: &str,
        port: u16,
        io_timeout: Duration,
    ) -> Result<Opened, TransportError> {
        let slot = self
            .slots
            .lock()
            .unwrap()
            .entry(jump.id)
            .or_default()
            .clone();
        let mut retried = false;
        loop {
            let (session, reused) = {
                let mut st = slot.lock().await;
                match st.session.clone().filter(|s| s.serves(jump)) {
                    Some(s) => (s, true),
                    None => {
                        if let Some((at, err, spec)) = &st.failed
                            && at.elapsed() < FAIL_FAST
                            && spec == jump
                        {
                            return Err(TransportError::Jump(err.clone()));
                        }
                        match login(jump, io_timeout).await {
                            Ok(s) => {
                                let s = Arc::new(s);
                                *st = SlotState {
                                    session: Some(s.clone()),
                                    failed: None,
                                };
                                (s, false)
                            }
                            Err(e) => {
                                st.session = None;
                                st.failed = Some((Instant::now(), e.to_string(), jump.clone()));
                                return Err(e);
                            }
                        }
                    }
                }
            };
            let res = timeout(
                io_timeout,
                session
                    .handle
                    .channel_open_direct_tcpip(host, port.into(), "127.0.0.1", 0),
            )
            .await;
            match res {
                Ok(Ok(ch)) => {
                    return Ok(Opened {
                        tunnel: ch.into_stream(),
                        jump_host_key: session.host_key.clone(),
                    });
                }
                // The bastion refused this destination: a new login won't help.
                Ok(Err(russh::Error::ChannelOpenFailure(reason))) => {
                    return Err(TransportError::JumpTarget(format!(
                        "jump host {:?} could not connect to {host}:{port} ({reason:?})",
                        jump.name
                    )));
                }
                // A shared connection can die between uses (idle timeout,
                // bastion restart): drop it and log in again, once.
                _ if reused && !retried => {
                    retried = true;
                    let mut st = slot.lock().await;
                    if st
                        .session
                        .as_ref()
                        .is_some_and(|s| Arc::ptr_eq(s, &session))
                    {
                        st.session = None;
                    }
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => {
                    return Err(TransportError::Jump(format!(
                        "jump host {:?} did not open a tunnel to {host}:{port} in time",
                        jump.name
                    )));
                }
            }
        }
    }
}

async fn login(jump: &JumpHost, io_timeout: Duration) -> Result<Session, TransportError> {
    let login = Login {
        username: &jump.username,
        password: &jump.password,
        private_key: jump.private_key.as_deref(),
    };
    let (handle, host_key) = ssh::session(
        &jump.host,
        jump.port,
        None,
        &login,
        jump.trusted_host_key.as_deref(),
        io_timeout,
    )
    .await
    .map_err(|e| match e {
        TransportError::HostKeyChanged { expected, got } => TransportError::Jump(format!(
            "jump host {:?}: SSH host key changed (possible man-in-the-middle, or the host was replaced): \
             trusted {expected:?}, got {got:?}. If expected, reset it on the Jump hosts page",
            jump.name
        )),
        e => TransportError::Jump(format!("jump host {:?}: {e}", jump.name)),
    })?;
    Ok(Session {
        spec: jump.clone(),
        handle,
        host_key,
        seen_pinned: AtomicBool::new(false),
    })
}
