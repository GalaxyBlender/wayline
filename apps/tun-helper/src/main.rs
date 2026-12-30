//! One privileged device per authorized connection. EOF also covers daemon crashes.
#![cfg_attr(windows, windows_subsystem = "windows")]
use anyhow::{Result, ensure};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use wayline_tun_helper::{self as wire, HELLO, MTU};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(any(windows, target_os = "macos"))]
mod desktop;
#[cfg(any(windows, target_os = "macos"))]
use desktop as platform;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut channel = platform::channel().await?;
    let mut hello = [0; 4];
    tokio::time::timeout(Duration::from_secs(5), channel.read_exact(&mut hello)).await??;
    ensure!(&hello == HELLO, "Wrong packet protocol");
    let device = match platform::Interface::open().await {
        Ok(device) => device,
        Err(error) => {
            let message = format!("{error:#}");
            channel.write_u8(0).await?;
            channel.write_all(message.as_bytes()).await?;
            return Err(error);
        }
    };
    let result = relay(&mut channel, &device).await;
    device.close().await?;
    result?;
    // A zero frame acknowledges removal of the device and its routes.
    channel.write_u16(0).await?;
    Ok(())
}

async fn relay(
    channel: &mut (impl AsyncRead + AsyncWrite + Unpin),
    device: &platform::Interface,
) -> Result<()> {
    channel
        .write_u8(if device.native_dns() { 2 } else { 1 })
        .await?;
    let (mut reader, mut writer) = tokio::io::split(channel);
    let (stop, mut stopped) = tokio::sync::oneshot::channel();
    let incoming = async {
        let mut packet = [0; MTU];
        loop {
            let n = tokio::select! {
                biased;
                _ = &mut stopped => return Ok::<_, anyhow::Error>(()),
                n = device.recv(&mut packet) => n?,
            };
            ensure!(n > 0, "TUN closed");
            wire::write(&mut writer, &packet[..n]).await?;
        }
    };
    let outgoing = async {
        let mut packet = [0; MTU];
        loop {
            let n = wire::read(&mut reader, &mut packet).await?;
            if n == 0 {
                return Ok::<_, anyhow::Error>(());
            }
            ensure!(device.send(&packet[..n]).await? == n, "Short TUN write");
        }
    };
    tokio::pin!(incoming);
    tokio::select! {
        result = &mut incoming => result,
        result = outgoing => {
            result?;
            // Never splice the shutdown acknowledgement into a partial IP frame.
            let _ = stop.send(());
            tokio::time::timeout(Duration::from_secs(2), incoming).await?
        }
    }
}
