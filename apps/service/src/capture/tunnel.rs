//! Shared packet ingress. The host supplies an already isolated device and a
//! socket owner provider. This module never writes routes or system DNS.
use super::{
    Identity, MAX_FLOWS,
    routing::{Captured, Session},
    tcp::Connections,
    udp::{Flows, ReplyTo},
};
use anyhow::{Result, bail};
use std::{future::poll_fn, net::SocketAddr, path::PathBuf, pin::Pin, sync::Arc, task::Poll};
use tokio::sync::{Semaphore, mpsc, watch};
use wayline_concord::tunnel::{self, Payload, Reply};
use wayline_policy::Protocol;

pub use wayline_concord::tunnel::{Device, TunDevice};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(super) mod desktop;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::linux_owner;

/// A host must return None for ambiguous or stale matches. Package identity
/// includes the OS user and UID for isolation across Android profiles.
pub enum Owner {
    Process {
        pid: u32,
        socket: Option<u64>,
    },
    Package {
        uid: u32,
        name: String,
    },
    #[cfg(target_os = "linux")]
    LinuxSocket(linux::Socket),
}

struct DatagramReply {
    reply: Reply,
    owner: Option<Owner>,
    recheck: Option<(Arc<Lookup>, Query, Option<super::Process>)>,
}

impl Owner {
    fn identity(&self) -> Option<Identity> {
        match self {
            Self::Process { pid, .. } => Identity::read(*pid),
            Self::Package { uid, name } => Identity::package(*uid, name.clone()),
            #[cfg(target_os = "linux")]
            Self::LinuxSocket(socket) => Identity::read(socket.pid).filter(|_| socket.live()),
        }
    }

    fn socket_id(&self) -> Option<u64> {
        match self {
            Self::Process { socket, .. } => *socket,
            #[cfg(target_os = "linux")]
            Self::LinuxSocket(socket) => Some(socket.inode),
            _ => None,
        }
    }

    fn live(&self) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxSocket(socket) => socket.live(),
            _ => true,
        }
    }
}

impl ReplyTo for DatagramReply {
    async fn send(&self, packet: &[u8]) -> Result<()> {
        if let Some((lookup, query, key)) = &self.recheck {
            lookup
                .clone()
                .verify_owner(*query, self.owner.as_ref(), *key)
                .await?;
        }
        anyhow::ensure!(
            self.owner.as_ref().is_none_or(Owner::live),
            "UDP socket closed"
        );
        Ok(self.reply.send(packet).await?)
    }
}

pub(super) struct Worker {
    pub native_dns: bool,
    pub stop: Option<tokio::sync::oneshot::Sender<()>>,
    pub task: tokio::task::JoinHandle<Result<()>>,
    pub exit: watch::Receiver<()>,
}

type Pump = Pin<Box<dyn Future<Output = Result<()>> + Send>>;
pub(super) type Start = Box<dyn Fn(Arc<Session>) -> Result<Pump> + Send + Sync>;

impl Worker {
    pub async fn start(mut pump: Pump) -> Result<Self> {
        // The pinned stack prepares the device on its first poll. Return
        // synchronous setup failures before publishing a running session.
        if let Poll::Ready(result) = poll_fn(|cx| Poll::Ready(pump.as_mut().poll(cx))).await {
            result?;
            bail!("Packet capture ended during startup");
        }
        let (alive, exit) = watch::channel(());
        let task = tokio::spawn(async move {
            let _alive = alive;
            let result = pump.await;
            if let Err(error) = &result {
                tracing::warn!(%error, "Packet capture stopped");
            }
            result
        });
        Ok(Self {
            task,
            exit,
            native_dns: cfg!(any(target_os = "android", target_os = "ios")),
            stop: None,
        })
    }
}

type Query = (Protocol, SocketAddr, SocketAddr);
type Resolve = dyn Fn(&[Query]) -> Vec<Option<Owner>> + Send + Sync;

struct Lookup {
    limit: usize,
    recheck_owner: bool,
    resolve: Box<Resolve>,
}

impl Lookup {
    async fn verify_owner(
        self: Arc<Self>,
        query: Query,
        previous: Option<&Owner>,
        key: Option<super::Process>,
    ) -> Result<()> {
        let (identity, current) = self.identify(vec![query]).await?.pop().unwrap();
        match (previous, current) {
            (
                Some(Owner::Package { uid, name }),
                Some(Owner::Package {
                    uid: next,
                    name: package,
                }),
            ) if *uid == next && *name == package => Ok(()),
            (
                Some(Owner::Process { pid, socket }),
                Some(Owner::Process {
                    pid: next,
                    socket: current,
                }),
            ) if *pid == next && *socket == current && identity.map(|i| i.key) == key => Ok(()),
            (None, None) => Ok(()),
            _ => bail!("UDP application changed"),
        }
    }

    async fn identify(
        self: Arc<Self>,
        queries: Vec<Query>,
    ) -> Result<Vec<(Option<Identity>, Option<Owner>)>> {
        let count = queries.len();
        let owners = tokio::task::spawn_blocking(move || {
            (self.resolve)(&queries)
                .into_iter()
                .map(|holder| (holder.as_ref().and_then(Owner::identity), holder))
                .collect::<Vec<_>>()
        })
        .await?;
        anyhow::ensure!(owners.len() == count, "Incomplete socket ownership batch");
        Ok(owners)
    }
}

impl super::Capture {
    /// The host must exclude the service's sockets from the tunnel and
    /// withdraw the routes when the device closes.
    pub fn package_tunnel<D: Device>(
        runtime: PathBuf,
        open: impl Fn() -> Result<D> + Send + Sync + 'static,
        mtu: usize,
        owner: impl Fn(Protocol, SocketAddr, SocketAddr) -> Option<Owner> + Send + Sync + 'static,
    ) -> Self {
        let lookup = Lookup {
            limit: 1,
            recheck_owner: true,
            resolve: Box::new(move |queries| {
                queries
                    .iter()
                    .map(|&(p, src, dst)| owner(p, src, dst))
                    .collect()
            }),
        };
        Self::packet_source(runtime, open, mtu, Some(Arc::new(lookup)))
    }

    /// A device-wide VPN has one DNS scope and cannot accept application rules.
    pub fn device_tunnel<D: Device>(
        runtime: PathBuf,
        open: impl Fn() -> Result<D> + Send + Sync + 'static,
        mtu: usize,
    ) -> Self {
        Self::packet_source(runtime, open, mtu, None)
    }

    fn packet_source<D: Device>(
        runtime: PathBuf,
        open: impl Fn() -> Result<D> + Send + Sync + 'static,
        mtu: usize,
        owner: Option<Arc<Lookup>>,
    ) -> Self {
        let app_rules = owner.is_some();
        let start: Start = Box::new(move |session| {
            anyhow::ensure!((1280..=65535).contains(&mtu), "Invalid TUN MTU");
            Ok(Box::pin(run(session, open()?, mtu, owner.clone())))
        });
        Self {
            source: super::Source::Tunnel(start),
            app_rules,
            running: None,
            aliases: runtime.join("dns-alias-next"),
        }
    }

    pub(crate) fn tunnel_exit(&self) -> Option<watch::Receiver<()>> {
        match &self.running.as_ref()?.engine {
            super::Engine::Tunnel(worker) => Some(worker.exit.clone()),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            super::Engine::Native(_) => None,
        }
    }
}

async fn run(
    session: Arc<Session>,
    device: impl Device,
    mtu: usize,
    owner: Option<Arc<Lookup>>,
) -> Result<()> {
    let (tx, mut rx) = mpsc::channel(256);
    let stack = tunnel::run(device, mtu, tx);
    tokio::pin!(stack);
    let mut tcp = Connections::new(session.clone());
    let limit = owner.as_ref().map_or(1, |lookup| lookup.limit);
    let mut udp =
        Flows::new(session.clone(), Arc::new(Semaphore::new(MAX_FLOWS))).with_batch_size(limit);
    let relay = async {
        let mut packets = Vec::with_capacity(limit);
        loop {
            let count = tokio::select! {
                _ = tcp.clean() => unreachable!(),
                _ = udp.clean() => unreachable!(),
                count = rx.recv_many(&mut packets, limit) => count,
            };
            if count == 0 {
                bail!("TUN input stopped")
            }
            let mut owners = match owner.clone() {
                Some(lookup) => {
                    let queries = packets
                        .iter()
                        .map(|flow| {
                            let protocol = match flow.payload {
                                Payload::Tcp(_) => Protocol::Tcp,
                                Payload::Udp(..) => Protocol::Udp,
                            };
                            (protocol, flow.source, flow.target)
                        })
                        .collect();
                    Some(lookup.identify(queries).await?.into_iter())
                }
                None => None,
            };
            for tunnel::Flow {
                source,
                target,
                payload,
            } in packets.drain(..)
            {
                let (identity, holder) = match &mut owners {
                    Some(batch) => batch.next().expect("one owner per packet"),
                    None => (Some(Identity::device()), None),
                };
                let key = identity.as_ref().map(|i| i.key);
                if key.is_some_and(|p| p.pid == std::process::id())
                    && crate::egress::interface().is_some()
                    && target.port() != 53
                {
                    session.reject();
                    continue;
                }
                let captured = Captured {
                    target,
                    pid: key.map_or(0, |p| p.pid),
                    identity,
                    hostname: None,
                };
                match payload {
                    Payload::Tcp(stream) => tcp
                        .spawn(move |session| async move { session.relay(stream, captured).await }),
                    Payload::Udp(bytes, reply) => {
                        let socket = holder.as_ref().and_then(Owner::socket_id);
                        udp.send((source, target, key, socket), bytes, || {
                            Ok((
                                captured,
                                DatagramReply {
                                    reply,
                                    owner: holder,
                                    recheck: owner
                                        .as_ref()
                                        .filter(|o| o.recheck_owner)
                                        .map(|o| (o.clone(), (Protocol::Udp, source, target), key)),
                                },
                            ))
                        })
                    }
                }
            }
        }
    };
    tokio::select! {
        biased;
        result = &mut stack => Ok(result?),
        result = relay => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn late_udp_reply_requires_the_original_package() {
        let owner = |uid| Owner::Package {
            uid,
            name: "org.example.mail".into(),
        };
        let lookup = Arc::new(Lookup {
            limit: 1,
            recheck_owner: true,
            resolve: Box::new(move |_| vec![Some(owner(10123))]),
        });
        let query = (
            Protocol::Udp,
            "10.73.0.1:1234".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
        );
        assert!(
            lookup
                .clone()
                .verify_owner(query, Some(&owner(10123)), None)
                .await
                .is_ok()
        );
        assert!(
            lookup
                .clone()
                .verify_owner(query, Some(&owner(10124)), None)
                .await
                .is_err()
        );
        assert!(lookup.verify_owner(query, None, None).await.is_err());
    }

    #[tokio::test]
    async fn device_setup_error_is_reported_before_startup() {
        let pump = Box::pin(async { bail!("device unavailable") });
        assert_eq!(
            Worker::start(pump).await.err().unwrap().to_string(),
            "device unavailable"
        );
    }
}
