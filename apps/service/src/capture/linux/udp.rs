use super::{Helper, Identity, Session, destination_address};
use crate::{
    capture::{Active, Traffic},
    upstream::{Upstream, target},
};
use anyhow::{Context, Result, ensure};
use libbox::{Address, UdpSession};
use std::{
    collections::{HashMap, HashSet},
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
use wayline_linux_abi::{
    DatagramRoute, RelayPeer, UDP_SLOTS,
    control::{Reply, Request},
};
use wayline_policy::Protocol;

const LIMIT: usize = 256;
const UDP_MAX: usize = 65535;
const IDLE: Duration = Duration::from_secs(30);

pub struct Listeners {
    pub ports4: [u16; UDP_SLOTS],
    pub ports6: [u16; UDP_SLOTS],
    sockets: Vec<UdpSocket>,
}

impl Listeners {
    pub async fn bind() -> Result<Self> {
        let mut sockets = Vec::new();
        let mut used = HashSet::new();
        let mut ports4 = [0; UDP_SLOTS];
        let mut ports6 = [0; UDP_SLOTS];
        for (ip, ports) in [
            (IpAddr::V4(Ipv4Addr::LOCALHOST), &mut ports4),
            (IpAddr::V6(Ipv6Addr::LOCALHOST), &mut ports6),
        ] {
            for port in ports {
                loop {
                    let listener = UdpSocket::bind((ip, 0)).await?;
                    let chosen = listener.local_addr()?.port();
                    if used.insert(chosen) {
                        *port = chosen;
                        sockets.push(listener);
                        break;
                    }
                }
            }
        }
        Ok(Self {
            ports4,
            ports6,
            sockets,
        })
    }

    pub async fn serve(self, helper: &Arc<Helper>, session: Arc<Session>) -> Result<()> {
        let mut listeners = JoinSet::new();
        let available = Arc::new(Semaphore::new(LIMIT));
        for socket in self.sockets {
            listeners.spawn(listen(
                Arc::new(socket),
                helper.clone(),
                session.clone(),
                available.clone(),
            ));
        }
        listeners
            .join_next()
            .await
            .context("UDP listeners unavailable")??
    }
}

async fn listen(
    socket: Arc<UdpSocket>,
    helper: Arc<Helper>,
    session: Arc<Session>,
    available: Arc<Semaphore>,
) -> Result<()> {
    let port = socket.local_addr()?.port();
    let mut workers = JoinSet::new();
    let mut flows: HashMap<(SocketAddr, u64), mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut buffer = vec![0; UDP_MAX];
    loop {
        let (size, source) = tokio::select! {
            _ = workers.join_next(), if !workers.is_empty() => {
                flows.retain(|_, sender| !sender.is_closed());
                continue;
            }
            packet = socket.recv_from(&mut buffer) => packet?,
        };
        let peer = RelayPeer {
            client_port: source.port(),
            relay_port: port,
        };
        let Reply::Datagram { route: Some(route) } =
            helper.call(Request::Datagram { peer }).await?
        else {
            session.traffic.rejected.fetch_add(1, Relaxed);
            continue;
        };
        let key = (source, route.cookie);
        if let Some(sender) = flows.get(&key).filter(|sender| !sender.is_closed()) {
            let _ = sender.try_send(buffer[..size].to_vec());
            continue;
        }
        let Ok(permit) = available.clone().try_acquire_owned() else {
            session.traffic.rejected.fetch_add(1, Relaxed);
            continue;
        };
        let (sender, receiver) = mpsc::channel(8);
        let first = buffer[..size].to_vec();
        flows.insert(key, sender);
        let reply = ReplyTo {
            socket: socket.clone(),
            helper: helper.clone(),
            peer,
            source,
            cookie: route.cookie,
        };
        let session = session.clone();
        workers.spawn(async move {
            let _permit = permit;
            if let Err(error) = relay(&reply, route, &session, first, receiver).await {
                tracing::debug!(%error, "Could not relay UDP traffic");
            }
        });
    }
}

struct ReplyTo {
    socket: Arc<UdpSocket>,
    helper: Arc<Helper>,
    peer: RelayPeer,
    source: SocketAddr,
    cookie: u64,
}

impl ReplyTo {
    async fn send(&self, packet: &[u8]) -> Result<()> {
        let reply = self
            .helper
            .call(Request::Datagram { peer: self.peer })
            .await?;
        ensure!(
            matches!(reply, Reply::Datagram { route: Some(route) } if route.cookie == self.cookie),
            "UDP socket closed before the reply"
        );
        self.socket.send_to(packet, self.source).await?;
        Ok(())
    }
}

async fn relay(
    local: &ReplyTo,
    route: DatagramRoute,
    session: &Session,
    first: Vec<u8>,
    mut pending: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    if route.destination.port == wayline_linux_abi::DNS_PORT {
        let resolver = destination_address(&route.destination)?;
        let identity = Identity::from_socket(&route.destination);
        let mut packet = Some(first);
        while let Some(query) = packet {
            let response = session
                .dns
                .answer(
                    &session.ruleset,
                    identity.as_ref(),
                    resolver,
                    Protocol::Udp,
                    &query,
                )
                .await?;
            local.send(&response).await?;
            packet = timeout(IDLE, pending.recv()).await.unwrap_or(None);
        }
        return Ok(());
    }
    let routed = session.route(&route.destination, Protocol::Udp).await?;
    let mut flow = routed.flow;
    if flow.blocked() {
        return Ok(());
    }
    let result = async {
        let (destination, hostname) = routed.target?;
        let peer = Peer::open(destination, hostname.as_deref(), routed.proxy.as_ref()).await?;
        flow.open();
        exchange(local, &peer, &session.traffic, &flow, first, pending).await
    }
    .await;
    match result {
        Ok(()) => flow.entry.status = "closed",
        Err(error) => flow.fail(&error),
    }
    Ok(())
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
    local: &ReplyTo,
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
