//! Confvault core: driver definitions, terminal text handling and the
//! transport-agnostic session engine that turns a device CLI into a clean
//! configuration snapshot.

pub mod driver;
pub mod session;
pub mod text;

pub use driver::{
    Driver, DriverError, Drivers, Entry as DriverEntry, LiveDrivers, Origin as DriverOrigin,
};
pub use session::{Conn, Credentials, SessionError, SessionOptions, backup};
