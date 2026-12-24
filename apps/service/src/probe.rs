//! Tests whether a proxy reaches a destination.

use crate::{
    https,
    upstream::{Resolve, Upstream, connect_host},
};
use anyhow::{Context, Result, ensure};
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use wayline_policy::{Code, Error};

/// How long it takes to reach `target`, given as host and port.
pub async fn latency(upstream: &Upstream, target: &str) -> Result<Duration> {
    let (host, port) = destination(target).context(Error::new(
        Code::InvalidTarget,
        "Enter a destination and port",
    ))?;
    let start = Instant::now();
    timeout(Duration::from_secs(15), reach(upstream, host, port))
        .await
        .context("Proxy test timed out")??;
    Ok(start.elapsed())
}

fn destination(target: &str) -> Option<(&str, u16)> {
    let (host, port) = target.rsplit_once(':')?;
    let host = host.trim_matches(['[', ']']);
    let name = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte));
    let port = port.parse().ok().filter(|port| *port > 0)?;
    (name || host.parse::<IpAddr>().is_ok()).then_some((host, port))
}

/// Reaches a destination through a proxy.
///
/// SOCKS5 and HTTP proxies confirm the connection. Most other protocols report
/// success before their server answered, so those also need a response.
async fn reach(upstream: &Upstream, host: &str, port: u16) -> Result<()> {
    let mut stream = connect_host(host, port, Some(upstream), Resolve::AsConfigured).await?;
    if matches!(upstream.proxy().protocol.as_str(), "socks" | "http") {
        return Ok(());
    }
    if port == 443 {
        https::handshake(host, stream).await?;
        return Ok(());
    }
    let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    ensure!(
        stream.read(&mut [0; 64]).await? > 0,
        "The destination sent no response"
    );
    Ok(())
}
