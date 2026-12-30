//! Private, length-delimited IP packet channel. The unprivileged side cannot
//! specify commands, interface names, routes, files or DNS settings.
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const HELLO: &[u8; 4] = b"WLT1";
pub const MTU: usize = 1500;
pub const DNS: [&str; 2] = ["10.73.0.2", "fd73::2"];
pub const ROUTES: [&str; 4] = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];

pub async fn read(input: &mut (impl AsyncRead + Unpin), buf: &mut [u8]) -> io::Result<usize> {
    let len = input.read_u16().await? as usize;
    if len > MTU || len > buf.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    input.read_exact(&mut buf[..len]).await?;
    if len != 0 && !matches!((buf[0] >> 4, len), (4, 20..) | (6, 40..)) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(len)
}

pub async fn write(output: &mut (impl AsyncWrite + Unpin), packet: &[u8]) -> io::Result<()> {
    if packet.len() > MTU {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut frame = [0; MTU + 2];
    frame[..2].copy_from_slice(&(packet.len() as u16).to_be_bytes());
    frame[2..][..packet.len()].copy_from_slice(packet);
    output.write_all(&frame[..packet.len() + 2]).await
}

#[cfg(windows)]
pub fn pipe(pid: u32) -> String {
    format!(r"\\.\pipe\dev.wayline.tun.{pid}")
}
