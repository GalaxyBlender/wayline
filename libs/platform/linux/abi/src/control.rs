use crate::{DatagramRoute, Destination, RelayPeer, UDP_SLOTS};
use serde::{Deserialize, Serialize};
use std::{io, vec::Vec};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const VERSION: u16 = 5;
pub const MAX_FRAME: u64 = 4096;
pub const RESOLVED_SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve";

#[derive(Serialize, Deserialize)]
pub struct Hello {
    pub version: u16,
    pub tcp4: u16,
    pub tcp6: u16,
    pub udp4: [u16; UDP_SLOTS],
    pub udp6: [u16; UDP_SLOTS],
    pub resolver_socket: Option<std::string::String>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Configure {
        enabled: bool,
        bypass_loopback: bool,
    },
    Lookup {
        peer: RelayPeer,
    },
    Datagram {
        peer: RelayPeer,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Reply {
    Alive,
    Ready { version: u16, native_dns: bool },
    Configured,
    Destination { destination: Option<Destination> },
    Datagram { route: Option<DatagramRoute> },
}

pub async fn read<T: serde::de::DeserializeOwned>(
    reader: &mut (impl AsyncBufRead + Unpin),
) -> io::Result<Option<T>> {
    let mut bytes = Vec::new();
    if reader.take(MAX_FRAME).read_until(b'\n', &mut bytes).await? == 0 {
        return Ok(None);
    }
    if bytes.last() != Some(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid helper frame",
        ));
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

pub async fn write(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &impl Serialize,
) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(message)?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await
}
