//! Carries captured datagrams to their destination. The same on every platform.

use super::{
    Active, Traffic,
    dns::DNS_PORT,
    routing::{Captured, Session},
};
use crate::upstream::{Address, UdpSession, Upstream, target};
use anyhow::Result;
use std::{
    collections::HashMap,
    convert::Infallible,
    future::pending,
    hash::Hash,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};
use wayline_policy::Protocol;

pub(super) const UDP_MAX: usize = 65535;
/// How many datagrams of a flow may wait for the relay.
const QUEUE: usize = 8;
const IDLE: Duration = Duration::from_secs(30);

/// Returns datagrams to the application, from the address it sent to.
pub(super) trait ReplyTo: Send + Sync + 'static {
    fn send(&self, packet: &[u8]) -> impl Future<Output = Result<()>> + Send;
}

/// The relays of the datagrams that a platform reports. Each `K` stands for
/// one socket of an application and one destination.
pub(super) struct Flows<K> {
    queue: usize,
    session: Arc<Session>,
    available: Arc<Semaphore>,
    senders: HashMap<K, mpsc::Sender<Vec<u8>>>,
    relays: JoinSet<()>,
}

impl<K: Eq + Hash> Flows<K> {
    /// `available` limits the relays, also across several of these.
    pub fn new(session: Arc<Session>, available: Arc<Semaphore>) -> Self {
        Self {
            queue: QUEUE,
            session,
            available,
            senders: HashMap::new(),
            relays: JoinSet::new(),
        }
    }

    /// A batch is delivered synchronously, before the relay can drain it.
    pub fn with_batch_size(mut self, size: usize) -> Self {
        self.queue = self.queue.max(size);
        self
    }

    /// Forgets relays that ended. Never finishes on its own, so it belongs
    /// next to the source of the datagrams in a `select!`.
    pub async fn clean(&mut self) -> Infallible {
        loop {
            if self.relays.join_next().await.is_none() {
                pending::<()>().await;
            }
            self.senders.retain(|_, sender| !sender.is_closed());
        }
    }

    /// Ends the relays of a closed socket, after the datagrams so far.
    #[cfg(target_os = "macos")]
    pub fn close(&mut self, closed: impl Fn(&K) -> bool) {
        self.senders.retain(|key, _| !closed(key));
    }

    /// Passes a datagram to its relay. `open` describes the flow if there is
    /// no relay yet.
    pub fn send<R: ReplyTo>(
        &mut self,
        key: K,
        packet: Vec<u8>,
        open: impl FnOnce() -> Result<(Captured, R)>,
    ) {
        if let Some(sender) = self.senders.get(&key).filter(|sender| !sender.is_closed()) {
            let _ = sender.try_send(packet);
            return;
        }
        let Ok(permit) = self.available.clone().try_acquire_owned() else {
            self.session.reject();
            return;
        };
        let (captured, reply) = match open() {
            Ok(flow) => flow,
            Err(error) => {
                self.session.reject();
                tracing::debug!(%error, "Could not identify captured datagram");
                return;
            }
        };
        let (sender, receiver) = mpsc::channel(self.queue);
        self.senders.insert(key, sender);
        let session = self.session.clone();
        self.relays.spawn(async move {
            let _permit = permit;
            if let Err(error) = session
                .relay_datagrams(&reply, captured, packet, receiver)
                .await
            {
                tracing::debug!(%error, "Could not relay UDP traffic");
            }
        });
    }
}

impl Session {
    /// Carries the datagrams between an application's socket and one
    /// destination until neither side has sent for a while.
    async fn relay_datagrams(
        &self,
        local: &impl ReplyTo,
        captured: Captured,
        first: Vec<u8>,
        mut pending: mpsc::Receiver<Vec<u8>>,
    ) -> Result<()> {
        if captured.target.port() == DNS_PORT {
            let mut packet = Some(first);
            while let Some(query) = packet {
                let response = self
                    .dns
                    .answer(&self.ruleset, &captured, Protocol::Udp, &query)
                    .await?;
                local.send(&response).await?;
                packet = timeout(IDLE, pending.recv()).await.unwrap_or(None);
            }
            return Ok(());
        }
        let routed = self.route(&captured, Protocol::Udp).await?;
        let mut flow = routed.flow;
        if flow.blocked() {
            return Ok(());
        }
        let result = async {
            let (destination, hostname) = routed.target?;
            let peer = Peer::open(destination, hostname.as_deref(), routed.proxy.as_ref()).await?;
            flow.open();
            exchange(local, &peer, &self.traffic, &flow, first, pending).await
        }
        .await;
        match result {
            Ok(()) => flow.entry.status = "closed",
            Err(error) => flow.fail(&error),
        }
        Ok(())
    }
}

/// The far side of a flow. Its datagrams come only from the flow's target.
enum Peer {
    Direct(UdpSocket),
    Proxied {
        session: UdpSession,
        target: Address,
    },
}

impl Peer {
    async fn open(
        destination: SocketAddr,
        hostname: Option<&str>,
        upstream: Option<&Upstream>,
    ) -> Result<Self> {
        if let Some(upstream) = upstream {
            let target = target(destination, hostname);
            let session = upstream.open_udp(&target).await?;
            return Ok(Self::Proxied { session, target });
        }
        let any: IpAddr = if destination.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let socket = UdpSocket::bind((any, 0)).await?;
        socket.connect(destination).await?;
        Ok(Self::Direct(socket))
    }

    fn proxied(&self) -> bool {
        matches!(self, Self::Proxied { .. })
    }

    async fn send(&self, payload: &[u8]) -> Result<()> {
        match self {
            Self::Direct(socket) => {
                socket.send(payload).await?;
            }
            // Proxy protocols can't carry an empty datagram.
            Self::Proxied { .. } if payload.is_empty() => {}
            Self::Proxied { session, .. } => {
                session.send(payload).await?;
            }
        }
        Ok(())
    }

    /// Receives a datagram, or `None` for one from another source.
    async fn receive(&self, buffer: &mut [u8]) -> Result<Option<usize>> {
        match self {
            Self::Direct(socket) => Ok(Some(socket.recv(buffer).await?)),
            Self::Proxied { session, target } => {
                let (len, source) = session.recv_from(buffer).await?;
                let expected = match (target, &source) {
                    (Address::Ip(target), Address::Ip(source)) => {
                        target.port() == source.port()
                            && target.ip().to_canonical() == source.ip().to_canonical()
                    }
                    // Only the proxy knows the address behind a name.
                    _ => target.port() == source.port(),
                };
                Ok(expected.then_some(len))
            }
        }
    }
}

async fn exchange(
    local: &impl ReplyTo,
    peer: &Peer,
    traffic: &Traffic,
    flow: &Active<'_>,
    first: Vec<u8>,
    mut pending: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let mut buffer = vec![0; UDP_MAX];
    send(peer, &first, flow, traffic).await?;
    loop {
        let next = timeout(IDLE, async {
            tokio::select! {
                packet = pending.recv() => {
                    let Some(packet) = packet else { return Ok(false); };
                    send(peer, &packet, flow, traffic).await?;
                }
                len = peer.receive(&mut buffer) => {
                    if let Some(len) = len? {
                        local.send(&buffer[..len]).await?;
                        flow.entry.received.fetch_add(len as u64, Relaxed);
                        if peer.proxied() {
                            traffic.proxy_bytes.fetch_add(len as u64, Relaxed);
                        }
                    }
                }
            }
            Ok::<_, anyhow::Error>(true)
        })
        .await;
        if !next.unwrap_or(Ok(false))? {
            return Ok(());
        }
    }
}

async fn send(peer: &Peer, payload: &[u8], flow: &Active<'_>, traffic: &Traffic) -> Result<()> {
    peer.send(payload).await?;
    if peer.proxied() {
        traffic.proxy_bytes.fetch_add(payload.len() as u64, Relaxed);
    }
    flow.entry.sent.fetch_add(payload.len() as u64, Relaxed);
    Ok(())
}
