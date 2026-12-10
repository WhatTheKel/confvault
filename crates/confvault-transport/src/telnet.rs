//! Minimal Telnet client: enough option negotiation to get a plain CLI.
//! The server is asked to echo and suppress go-ahead; everything else is
//! refused. Login happens in-band (see `SessionOptions::inband_login`).

use crate::TransportError;
use confvault_core::Conn;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;

#[derive(Clone, Copy)]
enum State {
    Data,
    Iac,
    Opt(u8),
    Sub,
    SubIac,
}

/// A byte stream Telnet can run over: TCP, or a tunnel through a jump host.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub struct TelnetConn {
    stream: Box<dyn Stream>,
    state: State,
}

pub async fn connect(
    host: &str,
    port: u16,
    connect_timeout: Duration,
) -> Result<TelnetConn, TransportError> {
    let stream = timeout(connect_timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| TransportError::ConnectTimeout)??;
    stream.set_nodelay(true)?;
    Ok(over(Box::new(stream)))
}

/// Telnet over an already open stream.
pub fn over(stream: Box<dyn Stream>) -> TelnetConn {
    TelnetConn {
        stream,
        state: State::Data,
    }
}

/// Split raw bytes into data and the negotiation replies they require.
fn process(state: &mut State, input: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut data = Vec::with_capacity(input.len());
    let mut reply = Vec::new();
    for &b in input {
        *state = match (*state, b) {
            (State::Data, IAC) => State::Iac,
            (State::Data, _) => {
                data.push(b);
                State::Data
            }
            (State::Iac, IAC) => {
                data.push(IAC);
                State::Data
            }
            (State::Iac, DO | DONT | WILL | WONT) => State::Opt(b),
            (State::Iac, SB) => State::Sub,
            (State::Iac, _) => State::Data, // NOP, GA, etc.
            (State::Opt(cmd), opt) => {
                let answer = match cmd {
                    WILL if opt == OPT_ECHO || opt == OPT_SGA => Some(DO),
                    WILL => Some(DONT),
                    DO if opt == OPT_SGA => Some(WILL),
                    DO => Some(WONT),
                    _ => None, // DONT / WONT need no answer
                };
                if let Some(a) = answer {
                    reply.extend_from_slice(&[IAC, a, opt]);
                }
                State::Data
            }
            (State::Sub, IAC) => State::SubIac,
            (State::Sub, _) => State::Sub,
            (State::SubIac, SE) => State::Data,
            (State::SubIac, _) => State::Sub,
        };
    }
    (data, reply)
}

impl Conn for TelnetConn {
    async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = self.stream.read(&mut buf).await?;
            if n == 0 {
                return Ok(None);
            }
            let (data, reply) = process(&mut self.state, &buf[..n]);
            if !reply.is_empty() {
                self.stream.write_all(&reply).await?;
            }
            if !data.is_empty() {
                return Ok(Some(data));
            }
        }
    }

    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        // Telnet wants CR LF line endings and IAC bytes doubled.
        let mut out = Vec::with_capacity(data.len() + 8);
        for &b in data {
            match b {
                b'\n' => out.extend_from_slice(b"\r\n"),
                IAC => out.extend_from_slice(&[IAC, IAC]),
                _ => out.push(b),
            }
        }
        self.stream.write_all(&out).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiates_and_strips_commands() {
        let mut st = State::Data;
        let input = [
            b'h', IAC, WILL, OPT_ECHO, IAC, DO, 24, b'i', IAC, SB, 24, 1, IAC, SE, IAC, IAC,
        ];
        let (data, reply) = process(&mut st, &input);
        assert_eq!(data, vec![b'h', b'i', IAC]);
        assert_eq!(reply, vec![IAC, DO, OPT_ECHO, IAC, WONT, 24]);
    }

    #[test]
    fn handles_sequences_split_across_reads() {
        let mut st = State::Data;
        let (d1, r1) = process(&mut st, &[b'a', IAC]);
        let (d2, r2) = process(&mut st, &[WILL, OPT_SGA, b'b']);
        assert_eq!((d1, r1), (vec![b'a'], vec![]));
        assert_eq!((d2, r2), (vec![b'b'], vec![IAC, DO, OPT_SGA]));
    }
}
