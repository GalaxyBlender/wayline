//! Carries captured TCP connections to their destination. The same on every
//! platform.

use super::{
    Active, MAX_FLOWS,
    dns::{self, DNS_PORT},
    routing::{Captured, Session},
};
use crate::upstream::Upstream;
use anyhow::Result;
use std::{
    convert::Infallible,
    future::pending,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Notify,
    task::JoinSet,
    time::timeout,
};
use wayline_policy::Protocol;

/// How long a DNS connection may wait for the next query.
const DNS_IDLE: Duration = Duration::from_secs(30);
/// How long a response may stall after the client finished sending through a
/// proxy protocol that can't signal the end of the request.
const UNFINISHED_IDLE: Duration = Duration::from_secs(30);

/// The connections that a platform reports.
pub(super) struct Connections {
    session: Arc<Session>,
    relays: JoinSet<()>,
}

impl Connections {
    pub fn new(session: Arc<Session>) -> Self {
        Self {
            session,
            relays: JoinSet::new(),
        }
    }

    /// Forgets connections that ended. Never finishes on its own, so it belongs
    /// next to the source of the connections in a `select!`.
    pub async fn clean(&mut self) -> Infallible {
        while self.relays.join_next().await.is_some() {}
        pending().await
    }

    /// Runs a relay, which fails if it can't tell what the application opened.
    pub fn spawn<F>(&mut self, relay: impl FnOnce(Arc<Session>) -> F)
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        if self.relays.len() >= MAX_FLOWS {
            self.session.reject();
            return;
        }
        let session = self.session.clone();
        let relay = relay(session.clone());
        self.relays.spawn(async move {
            if let Err(error) = relay.await {
                session.reject();
                tracing::debug!(%error, "Could not relay captured connection");
            }
        });
    }
}

impl Session {
    /// Carries a TCP connection to its destination, or answers its DNS queries.
    pub async fn relay(
        &self,
        mut client: impl AsyncRead + AsyncWrite + Unpin,
        captured: Captured,
    ) -> Result<()> {
        if captured.target.port() != DNS_PORT {
            let routed = self.route(&captured, Protocol::Tcp).await?;
            relay_tcp(client, routed.target, routed.proxy.as_ref(), routed.flow).await;
            return Ok(());
        }
        while let Some(packet) = timeout(DNS_IDLE, dns::read_message(&mut client)).await?? {
            let response = self
                .dns
                .answer(&self.ruleset, &captured, Protocol::Tcp, &packet)
                .await?;
            dns::write_message(&mut client, &response).await?;
        }
        Ok(())
    }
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
            // A gRPC peer can finish its response and reset the request
            // with NO_ERROR (RFC 9113 §8.1). Only the final write shutdown
            // is redundant. The other half still has to read a clean EOF.
            return match writer.shutdown().await {
                Err(error) if unfinished.is_none() && request_ended(&error) => Ok(()),
                result => result,
            };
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

fn request_ended(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<h2::Error>())
        .is_some_and(|e| e.is_remote() && e.is_reset() && e.reason() == Some(h2::Reason::NO_ERROR))
}
