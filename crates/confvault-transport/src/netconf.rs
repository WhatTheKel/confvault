//! Backups with NETCONF over SSH (RFC 6241, RFC 6242).

use crate::TransportError;
use crate::fetch::Target;
use crate::ssh::{self, Tunnel};
use anyhow::{Result, anyhow, bail};
use confvault_core::driver::{Netconf, rpc_name};
use confvault_core::{Credentials, Part};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

/// Largest message kept.
const MAX_MESSAGE: usize = 64 << 20;
const END: &[u8] = b"]]>]]>";
const BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const BASE_1_1: &str = "urn:ietf:params:netconf:base:1.1";

/// Log in, run the driver's RPCs and return each reply's data, indented;
/// with the device's and the jump host's SSH keys.
pub async fn fetch(
    t: &Target<'_>,
    nc: &Netconf,
    creds: &Credentials,
    io_timeout: Duration,
) -> Result<(Vec<Part>, Option<String>, Option<String>)> {
    let port = t.port.unwrap_or(830);
    let (tunnel, jump_host_key) = match t.via {
        Some((pool, jump)) => {
            let o = pool.open(jump, t.host, port, io_timeout).await?;
            (Some(o.tunnel), Some(o.jump_host_key))
        }
        None => (None, None),
    };
    let login = ssh::Login {
        username: &creds.username,
        password: &creds.password,
        private_key: t.private_key,
    };
    let client = ssh::connect(t.host, port, tunnel, &login, t.trusted_host_key, io_timeout).await?;
    let host_key = client.host_key.clone();
    let res: Result<Vec<Part>> = async {
        let stream = client
            .subsystem("netconf")
            .await
            .map_err(|e| anyhow!("NETCONF: {e}"))?;
        let mut s = Session {
            stream,
            chunked: false,
            buf: Vec::new(),
            io_timeout,
        };
        s.hello().await?;
        let mut parts = Vec::new();
        for (i, rpc) in nc.rpcs.iter().enumerate() {
            let reply = s
                .send(&format!(
                    r#"<rpc message-id="{}" xmlns="{BASE}">{rpc}</rpc>"#,
                    i + 1
                ))
                .await?;
            parts.push(Part {
                title: format!("netconf {}", rpc_name(rpc)),
                text: confvault_core::xml::indent(&data_of(&reply)?),
            });
        }
        // Best effort: the session ends with the connection anyway.
        let _ = s
            .send(&format!(
                r#"<rpc message-id="close" xmlns="{BASE}"><close-session/></rpc>"#
            ))
            .await;
        Ok(parts)
    }
    .await;
    client.close().await;
    Ok((res?, Some(host_key), jump_host_key))
}

struct Session {
    stream: Tunnel,
    /// Chunked framing (base:1.1, RFC 6242 section 4.2) after the hellos.
    chunked: bool,
    buf: Vec<u8>,
    io_timeout: Duration,
}

impl Session {
    async fn hello(&mut self) -> Result<()> {
        let hello = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><hello xmlns="{BASE}"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability><capability>{BASE_1_1}</capability></capabilities></hello>"#
        );
        self.write(&hello).await?;
        let theirs = self.read().await?;
        if !theirs.contains("<hello") && !theirs.contains(":hello") {
            bail!("the device did not answer with a NETCONF hello");
        }
        self.chunked = theirs.contains(BASE_1_1);
        Ok(())
    }

    async fn send(&mut self, msg: &str) -> Result<String> {
        self.write(msg).await?;
        self.read().await
    }

    async fn write(&mut self, msg: &str) -> Result<()> {
        let framed = if self.chunked {
            format!("\n#{}\n{msg}\n##\n", msg.len())
        } else {
            format!("{msg}{}", String::from_utf8_lossy(END))
        };
        self.stream.write_all(framed.as_bytes()).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// More bytes into the buffer.
    async fn fill(&mut self) -> Result<()> {
        let mut chunk = [0u8; 16 * 1024];
        let n = timeout(self.io_timeout, self.stream.read(&mut chunk))
            .await
            .map_err(|_| anyhow!("NETCONF: no reply within {:?}", self.io_timeout))??;
        if n == 0 {
            bail!("NETCONF: the device closed the session");
        }
        if self.buf.len() + n > MAX_MESSAGE {
            bail!("NETCONF: reply larger than {MAX_MESSAGE} bytes");
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(())
    }

    async fn read(&mut self) -> Result<String> {
        let msg = if self.chunked {
            self.read_chunked().await?
        } else {
            loop {
                if let Some(i) = self.buf.windows(END.len()).position(|w| w == END) {
                    let msg = self.buf[..i].to_vec();
                    self.buf.drain(..i + END.len());
                    break msg;
                }
                self.fill().await?;
            }
        };
        String::from_utf8(msg).map_err(|_| anyhow!("NETCONF: the reply is not UTF-8"))
    }

    async fn read_chunked(&mut self) -> Result<Vec<u8>> {
        let mut msg = Vec::new();
        loop {
            // "\n#<size>\n" or the end "\n##\n".
            let header_end = loop {
                if let Some(i) = self.buf.iter().skip(1).position(|&b| b == b'\n') {
                    break i + 1;
                }
                if self.buf.len() > 32 {
                    bail!("NETCONF: bad chunk header");
                }
                self.fill().await?;
            };
            let header = String::from_utf8_lossy(&self.buf[..header_end]).into_owned();
            let Some(size) = header.strip_prefix("\n#") else {
                bail!("NETCONF: bad chunk header {header:?}");
            };
            if size == "#" {
                self.buf.drain(..=header_end);
                return Ok(msg);
            }
            let size: usize = size
                .parse()
                .map_err(|_| anyhow!("NETCONF: bad chunk header {header:?}"))?;
            if msg.len() + size > MAX_MESSAGE {
                bail!("NETCONF: reply larger than {MAX_MESSAGE} bytes");
            }
            while self.buf.len() < header_end + 1 + size {
                self.fill().await?;
            }
            msg.extend_from_slice(&self.buf[header_end + 1..header_end + 1 + size]);
            self.buf.drain(..header_end + 1 + size);
        }
    }
}

/// What a reply holds: the content of `<data>`, or the whole reply when it
/// has none. An `<rpc-error>` is an error.
fn data_of(reply: &str) -> Result<String> {
    if let Some(i) = find_tag(reply, "rpc-error") {
        let msg = find_tag(&reply[i..], "error-message")
            .and_then(|j| text_of(&reply[i + j..]))
            .or_else(|| find_tag(&reply[i..], "error-tag").and_then(|j| text_of(&reply[i + j..])))
            .unwrap_or_else(|| "rpc-error".into());
        return Err(TransportError::File(format!("NETCONF: {}", msg.trim())).into());
    }
    let Some(start) = find_tag(reply, "data") else {
        return Ok(reply.trim().to_string());
    };
    let open_end = start + reply[start..].find('>').unwrap_or(0) + 1;
    if reply[..open_end].ends_with("/>") {
        return Ok(String::new());
    }
    // The last closing tag that is </data> or </prefix:data>.
    let mut end = None;
    let mut search = &reply[open_end..];
    let mut offset = open_end;
    while let Some(c) = search.find("</") {
        let tag_end = search[c..].find('>').map(|e| c + e);
        if let Some(e) = tag_end {
            let name = &search[c + 2..e];
            if name == "data" || name.ends_with(":data") {
                end = Some(offset + c);
            }
            offset += e + 1;
            search = &search[e + 1..];
        } else {
            break;
        }
    }
    let end = end.ok_or_else(|| anyhow!("NETCONF: <data> is not closed"))?;
    Ok(reply[open_end..end].to_string())
}

/// Where an element named `name` (any prefix) starts.
fn find_tag(s: &str, name: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = s[from..].find('<').map(|i| from + i) {
        let rest = &s[i + 1..];
        let end = rest
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        let tag = &rest[..end];
        if tag == name || tag.rsplit_once(':').is_some_and(|(_, n)| n == name) {
            return Some(i);
        }
        from = i + 1;
    }
    None
}

/// The text inside the element starting at `s`.
fn text_of(s: &str) -> Option<String> {
    let start = s.find('>')? + 1;
    let end = s[start..].find('<')? + start;
    Some(s[start..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::data_of;

    #[test]
    fn data_errors_and_prefixes() {
        assert_eq!(
            data_of(r#"<rpc-reply message-id="1"><data><a>1</a></data></rpc-reply>"#).unwrap(),
            "<a>1</a>"
        );
        assert_eq!(
            data_of(r#"<nc:rpc-reply xmlns:nc="x"><nc:data xmlns:x="y"><a><data>in</data></a></nc:data></nc:rpc-reply>"#).unwrap(),
            "<a><data>in</data></a>"
        );
        assert_eq!(data_of("<rpc-reply><data/></rpc-reply>").unwrap(), "");
        assert_eq!(
            data_of("<rpc-reply><ok/></rpc-reply>").unwrap(),
            "<rpc-reply><ok/></rpc-reply>"
        );
        let e = data_of("<rpc-reply><rpc-error><error-tag>access-denied</error-tag><error-message xml:lang=\"en\">not allowed</error-message></rpc-error></rpc-reply>")
            .unwrap_err();
        assert_eq!(e.to_string(), "NETCONF: not allowed");
    }
}
