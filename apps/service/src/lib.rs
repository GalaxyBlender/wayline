use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub mod local;

pub const VERSION: u16 = 1;
pub const LIMIT: u64 = 3_000_000;

pub async fn read<T: DeserializeOwned>(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<T> {
    let mut bytes = Vec::new();
    reader.take(LIMIT).read_until(b'\n', &mut bytes).await?;
    ensure!(
        bytes.last() == Some(&b'\n'),
        "Truncated or oversized control message"
    );
    serde_json::from_slice(&bytes).context("Invalid control message")
}

pub async fn write(writer: &mut (impl AsyncWrite + Unpin), value: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    ensure!((bytes.len() as u64) < LIMIT, "Control message too large");
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    Ok(())
}
