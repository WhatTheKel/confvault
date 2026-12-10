//! Confvault core: driver definitions, terminal text handling and the
//! transport-agnostic session engine that turns a device CLI into a clean
//! configuration snapshot.

pub mod driver;
pub mod secrets;
pub mod session;
pub mod text;
pub mod xml;

pub use driver::{
    Driver, DriverError, Drivers, Entry as DriverEntry, LiveDrivers, Origin as DriverOrigin,
};
pub use secrets::SecretWarning;

/// How a device can be reached. `ssh_telnet` tries SSH and uses Telnet
/// only when SSH cannot be spoken at all.
pub const TRANSPORTS: &[&str] = &["ssh", "telnet", "ssh_telnet"];
pub use session::{
    Conn, Credentials, Part, SessionError, SessionOptions, assemble, backup, finish_snapshot,
    run_commands,
};
