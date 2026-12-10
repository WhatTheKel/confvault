//! Transports that give Confvault an interactive CLI byte stream.

pub mod fetch;
pub mod http;
pub mod jump;
pub mod netconf;
pub mod ssh;
pub mod telnet;

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("connect timed out")]
    ConnectTimeout,
    #[error(
        "SSH host key changed (possible man-in-the-middle, or the device was replaced): \
         trusted {expected:?}, got {got:?}. If expected, reset it with `confvault device reset-hostkey`"
    )]
    HostKeyChanged { expected: String, got: String },
    #[error("{0}")]
    Key(String),
    #[error("{0}")]
    Jump(String),
    /// The jump host could not reach the device's port.
    #[error("{0}")]
    JumpTarget(String),
    /// A file could not be copied.
    #[error("{0}")]
    File(String),
    #[error(
        "TLS certificate changed (possible man-in-the-middle, or the certificate was renewed): \
         trusted {expected:?}, got {got:?}. If expected, reset the device's host key"
    )]
    TlsCertChanged { expected: String, got: String },
    #[error("authentication rejected for user {0:?}")]
    AuthRejected(String),
    #[error("ssh: {0}")]
    Ssh(#[from] russh::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
