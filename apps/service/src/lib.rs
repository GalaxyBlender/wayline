use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

mod capture;
mod control;
mod dns_wire;
mod downloads;
mod egress;
mod https;
pub mod local;
mod node;
mod outbound;
mod probe;
mod server;
mod store;
mod subscriptions;
mod updates;
mod upstream;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use capture::Backend;
pub use capture::Capture;
pub use capture::tunnel;
pub use control::{serve, serve_host};
#[cfg(any(target_os = "android", target_os = "ios"))]
pub use egress::set_host_dns;
pub use server::Server;
pub use updates::refresh_due;

pub const VERSION: u16 = 1;
pub const LIMIT: u64 = 3_000_000;

pub async fn read<T: DeserializeOwned>(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<T> {
    let bytes = read_frame(reader).await?;
    serde_json::from_slice(&bytes).context("Invalid control message")
}

async fn read_frame(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(LIMIT).read_until(b'\n', &mut bytes).await?;
    ensure!(
        bytes.last() == Some(&b'\n'),
        "Truncated or oversized control message"
    );
    Ok(bytes)
}

pub async fn write(writer: &mut (impl AsyncWrite + Unpin), value: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    ensure!((bytes.len() as u64) < LIMIT, "Control message too large");
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    Ok(())
}
