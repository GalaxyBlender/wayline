//! Carries a captured TCP connection to its destination.

use super::Active;
use crate::upstream::{Ruleset, Upstream};
use anyhow::{Context, Result};
use std::{
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Notify,
    time::timeout,
};
use wayline_policy::{Decision, Flow, Route};

/// Decides the route of a connection and finds the proxy it selects.
pub(super) fn select_route(
    ruleset: &Ruleset,
    facts: &Flow<'_>,
) -> Result<(Decision, Option<Upstream>)> {
    let decision = ruleset.policy.decide(facts);
    let upstream = match &decision.route {
        Route::Proxy { id, .. } => Some(ruleset.proxy(id).context("Selected proxy disappeared")?),
        _ => None,
    };
    Ok((decision, upstream))
}

pub(super) async fn relay_tcp(
    client: impl AsyncRead + AsyncWrite + Unpin,
    target: Result<(SocketAddr, Option<String>)>,
    proxy: Option<&Upstream>,
    mut flow: Active<'_>,
) {
    if flow.blocked() {
        return;
    }
    let upstream = match target {
        Ok((address, hostname)) => {
            crate::upstream::connect(address, hostname.as_deref(), proxy).await
        }
        Err(error) => Err(error),
    };
    let upstream = match upstream {
        Ok(upstream) => upstream,
        Err(error) => {
            flow.fail(&error);
            return;
        }
    };
    flow.open();
    exchange(client, upstream, proxy.is_some(), flow).await;
}

pub(super) async fn exchange(
    client: impl AsyncRead + AsyncWrite + Unpin,
    upstream: impl AsyncRead + AsyncWrite + Unpin,
    proxied: bool,
    mut flow: Active<'_>,
) {
    let (client_rx, client_tx) = tokio::io::split(client);
    let (upstream_rx, upstream_tx) = tokio::io::split(upstream);
    let proxy_total = proxied.then_some(&flow.traffic.proxy_bytes);
    // Set once the client is done but the upstream can't be told.
    let unfinished = Notify::new();
    let send = async {
        match copy(client_rx, upstream_tx, &flow.entry.sent, proxy_total, None).await {
            Err(error) if error.kind() == std::io::ErrorKind::Unsupported => {
                unfinished.notify_one();
                Ok(())
            }
            result => result,
        }
    };
    let receive = copy(
        upstream_rx,
        client_tx,
        &flow.entry.received,
        proxy_total,
        Some(&unfinished),
    );
    match tokio::try_join!(send, receive) {
        Ok(_) => flow.entry.status = "closed",
        Err(error) => flow.fail(&error.into()),
    }
}

/// How long a response may stall after the client finished sending through a
/// proxy protocol that can't signal the end of the request.
const UNFINISHED_IDLE: Duration = Duration::from_secs(30);

async fn copy(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    count: &AtomicU64,
    proxy_total: Option<&AtomicU64>,
    unfinished: Option<&Notify>,
) -> std::io::Result<()> {
    let mut buffer = [0; 8192];
    let mut idle_limit = false;
    loop {
        let len = match unfinished {
            Some(_) if idle_limit => timeout(UNFINISHED_IDLE, reader.read(&mut buffer))
                .await
                .unwrap_or(Ok(0))?,
            Some(unfinished) => tokio::select! {
                len = reader.read(&mut buffer) => len?,
                () = unfinished.notified() => {
                    idle_limit = true;
                    continue;
                }
            },
            None => reader.read(&mut buffer).await?,
        };
        if len == 0 {
            return writer.shutdown().await;
        }
        let mut remaining = &buffer[..len];
        while !remaining.is_empty() {
            let written = writer.write(remaining).await?;
            if written == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            count.fetch_add(written as u64, Relaxed);
            if let Some(proxy_total) = proxy_total {
                proxy_total.fetch_add(written as u64, Relaxed);
            }
            remaining = &remaining[written..];
        }
    }
}
