//! Many simulated Cisco IOS devices behind one SSH listener, for load tests.
//!
//! Linux delivers all of 127.0.0.0/8 to the loopback interface, so a listener
//! on 0.0.0.0 answers for 127.0.0.1, 127.0.0.2 ... 127.255.255.254. The
//! address a client dialled picks the device: 127.0.0.5 is "sim-5",
//! 127.0.1.0 is "sim-256". Connections to other addresses are refused.
//!
//! ```sh
//! cargo run --release -p confvault-transport --example ssh_sim -- \
//!     --listen 0.0.0.0:2222 --delay-ms 20 --change-percent 5
//! ```
//!
//! Log in with any username and the password `sim`. Each device answers
//! `show version`, `show inventory` and `show running-config` (about 9 KB);
//! other commands print nothing. `--delay-ms` waits before each answer, like
//! a slow device CPU. `--change-percent` is the chance that a device's
//! configuration changed since its previous login.

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

struct Opts {
    listen: SocketAddr,
    delay: Duration,
    change_percent: u64,
}

fn opts() -> Opts {
    let mut o = Opts {
        listen: "0.0.0.0:2222".parse().unwrap(),
        delay: Duration::ZERO,
        change_percent: 5,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| panic!("{a} needs a value"));
        match a.as_str() {
            "--listen" => o.listen = value().parse().expect("--listen ADDR:PORT"),
            "--delay-ms" => o.delay = Duration::from_millis(value().parse().expect("--delay-ms N")),
            "--change-percent" => o.change_percent = value().parse().expect("--change-percent N"),
            other => panic!("unknown option {other}"),
        }
    }
    o
}

/// Shared by all connections.
struct Sim {
    delay: Duration,
    change_percent: u64,
    /// Per device: logins so far, and the generation of its configuration.
    logins: Mutex<HashMap<u32, (u64, u64)>>,
    sessions: AtomicU64,
    open: AtomicU64,
}

/// One connection, to one device.
struct Conn {
    sim: Arc<Sim>,
    device: u32,
    /// Bumped when the configuration "changed" before this login.
    generation: u64,
    line: Vec<u8>,
}

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ceb9fe1a85ec53);
    x ^ (x >> 33)
}

fn running_config(device: u32, generation: u64) -> String {
    let mut c = format!(
        "Building configuration...\r\n\r\nCurrent configuration : 9000 bytes\r\n!\r\n\
         ! Last configuration change at 10:00:{:02} UTC Mon Dec 7 2026\r\n!\r\n\
         version 17.9\r\nservice timestamps log datetime msec\r\nservice password-encryption\r\n\
         hostname sim-{device}\r\n!\r\nenable secret 9 $9$simsalt{device}$hash\r\n\
         username admin privilege 15 secret 9 $9$simuser{device}$hash\r\naaa new-model\r\n!\r\n",
        generation % 60
    );
    for i in 1..=48 {
        c.push_str(&format!(
            "interface GigabitEthernet1/0/{i}\r\n description access port {i} for sim-{device}\r\n \
             switchport access vlan {}\r\n switchport mode access\r\n spanning-tree portfast\r\n!\r\n",
            100 + (i + device as usize) % 20
        ));
    }
    c.push_str(&format!(
        "ip route 0.0.0.0 0.0.0.0 10.{}.{}.1\r\n! change {generation}\r\n\
         snmp-server community simcomm{device} RO\r\nntp server 10.0.0.10\r\n\
         line vty 0 4\r\n transport input ssh\r\nend",
        (device >> 8) & 255,
        device & 255
    ));
    c
}

impl Conn {
    fn prompt(&self) -> String {
        format!("sim-{}#", self.device)
    }

    fn answer(&self, line: &str) -> Option<String> {
        let d = self.device;
        let body = match line.trim() {
            "exit" | "quit" | "logout" => return None,
            "show version" => format!(
                "Cisco IOS XE Software, Version 17.09.04a\r\nsim-{d} uptime is {} minutes\r\n\
                 cisco C9300-48P (X86) processor with 1331245K/6147K bytes of memory.\r\n\
                 Processor board ID SIM{d:08}\r\n",
                mix(d as u64) % 100000
            ),
            "show inventory" => format!(
                "NAME: \"c93xx Stack\", DESCR: \"c93xx Stack\"\r\nPID: C9300-48P , VID: V02 , SN: SIM{d:08}\r\n"
            ),
            "show running-config" => running_config(d, self.generation) + "\r\n",
            _ => String::new(),
        };
        Some(format!("{body}{}", self.prompt()))
    }
}

impl server::Handler for Conn {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, Self::Error> {
        if password != "sim" {
            return Ok(Auth::reject());
        }
        let mut logins = self.sim.logins.lock().unwrap();
        let (n, generation) = logins.entry(self.device).or_insert((0, 0));
        *n += 1;
        // After the first login, changed since the last one with the
        // chance given; otherwise the same configuration as before.
        if *n > 1 && mix(((self.device as u64) << 32) | *n) % 100 < self.sim.change_percent {
            *generation = *n;
        }
        self.generation = *generation;
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, format!("\r\n{}", self.prompt()))
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        for &b in data {
            if b != b'\r' && b != b'\n' {
                self.line.push(b);
                continue;
            }
            let line = String::from_utf8_lossy(&std::mem::take(&mut self.line)).into_owned();
            session.data(channel, format!("{line}\r\n"))?;
            if !self.sim.delay.is_zero() {
                tokio::time::sleep(self.sim.delay).await;
            }
            match self.answer(&line) {
                Some(a) => session.data(channel, a)?,
                None => {
                    session.close(channel)?;
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

/// The device a loopback address stands for (127.0.0.1 is device 1).
fn device_of(local: IpAddr) -> Option<u32> {
    match local {
        IpAddr::V4(v4) if v4.is_loopback() => Some(u32::from(v4) & 0x00ff_ffff),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().and_then(|v4| device_of(IpAddr::V4(v4))),
        _ => None,
    }
}

#[tokio::main]
async fn main() {
    let o = opts();
    let config = Arc::new(server::Config {
        keys: vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        inactivity_timeout: Some(Duration::from_secs(120)),
        ..Default::default()
    });
    let sim = Arc::new(Sim {
        delay: o.delay,
        change_percent: o.change_percent,
        logins: Mutex::default(),
        sessions: AtomicU64::new(0),
        open: AtomicU64::new(0),
    });
    let listener = TcpListener::bind(o.listen).await.expect("listening");
    println!(
        "simulating devices on {} (127.0.0.N is sim-N; password \"sim\")",
        o.listen
    );
    {
        let sim = sim.clone();
        tokio::spawn(async move {
            let start = Instant::now();
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                println!(
                    "{:>5}s  sessions {:>8}  open {:>6}",
                    start.elapsed().as_secs(),
                    sim.sessions.load(Relaxed),
                    sim.open.load(Relaxed)
                );
            }
        });
    }
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Some(device) = stream.local_addr().ok().and_then(|a| device_of(a.ip())) else {
            continue; // Not a loopback address: refuse.
        };
        let _ = stream.set_nodelay(true);
        let conn = Conn {
            sim: sim.clone(),
            device,
            generation: 0,
            line: Vec::new(),
        };
        let (config, sim) = (config.clone(), sim.clone());
        sim.sessions.fetch_add(1, Relaxed);
        sim.open.fetch_add(1, Relaxed);
        tokio::spawn(async move {
            if let Ok(running) = server::run_stream(config, stream, conn).await {
                let _ = running.await;
            }
            sim.open.fetch_sub(1, Relaxed);
        });
    }
}
