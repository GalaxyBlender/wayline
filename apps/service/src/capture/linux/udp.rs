use super::{Helper, captured};
use crate::capture::{
    MAX_FLOWS,
    routing::Session,
    udp::{self, Flows, UDP_MAX},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};
use tokio::{net::UdpSocket, sync::Semaphore, task::JoinSet};
use wayline_linux_abi::{
    RelayPeer, UDP_SLOTS,
    control::{Reply, Request},
};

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
        let available = Arc::new(Semaphore::new(MAX_FLOWS));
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
    let mut flows = Flows::new(session.clone(), available);
    let mut buffer = vec![0; UDP_MAX];
    loop {
        let (size, source) = tokio::select! {
            never = flows.clean() => match never {},
            packet = socket.recv_from(&mut buffer) => packet?,
        };
        let peer = RelayPeer {
            client_port: source.port(),
            relay_port: port,
        };
        let Reply::Datagram { route: Some(route) } =
            helper.call(Request::Datagram { peer }).await?
        else {
            session.reject();
            continue;
        };
        flows.send((source, route.cookie), buffer[..size].to_vec(), || {
            let reply = ReplyTo {
                socket: socket.clone(),
                helper: helper.clone(),
                peer,
                source,
                cookie: route.cookie,
            };
            Ok((captured(&route.destination)?, reply))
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

impl udp::ReplyTo for ReplyTo {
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
