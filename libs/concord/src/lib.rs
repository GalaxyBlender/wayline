//! Host adapter for the pinned Concord outbound and IP stack.

use anyhow::{Result, ensure};
use async_trait::async_trait;
use concord_common::{
    BoxStream, DialCx, DialEnv, HostResolver, Initiator, IpVersion, LookupIps, NodeDialer,
    NullSink, Outbound, PacketBuf, PacketSession, PacketSessionExt, Tasks,
};
use concord_config::{Capabilities, Map, ProxyParse, parse_proxy};
use concord_net::Sockets;
use concord_platform::NativePlatform;
use concord_proxy::{BuildCtx, build_outbound};
use concord_tls::TrustStore;
use std::{
    future::poll_fn,
    io,
    sync::{Arc, LazyLock},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

pub use concord_common::Address;
pub mod tunnel;

// All nodes use the same set of trusted roots. Do not reload the system
// certificate store for each node in a subscription.
static TRUST: LazyLock<Arc<TrustStore>> = LazyLock::new(|| {
    #[cfg(target_os = "ios")]
    let bundle = include_bytes!(env!("WAYLINE_IOS_CA_BUNDLE"));
    #[cfg(not(target_os = "ios"))]
    let bundle = &[];
    TrustStore::new(bundle, vec![])
});

struct Resolver<F>(F);

#[async_trait]
impl<F, Fut> HostResolver for Resolver<F>
where
    F: Fn(String) -> Fut + Send + Sync,
    Fut: Future<Output = io::Result<Vec<std::net::IpAddr>>> + Send,
{
    async fn lookup(&self, host: &str, _: IpVersion, _: Initiator) -> io::Result<LookupIps> {
        let (v4, v6) = (self.0)(host.to_owned())
            .await?
            .into_iter()
            .partition(|ip| ip.is_ipv4());
        Ok(LookupIps { v4, v6 })
    }
}

struct NoChains;

#[async_trait]
impl NodeDialer for NoChains {
    async fn dial_via(&self, _: &str, _: &DialCx<'_>, _: &Address) -> io::Result<BoxStream> {
        Err(io::ErrorKind::Unsupported.into())
    }
    async fn associate_via(
        &self,
        _: &str,
        _: &DialCx<'_>,
        _: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Only receives the fields produced by WayLine's typed converter. Never pass
/// through provider maps: Concord also supports local files and chained nodes.
pub struct Dialer {
    node: Arc<dyn Outbound>,
    env: DialEnv,
    stop: CancellationToken,
}

impl Dialer {
    pub fn open(options: &Map) -> Result<Self> {
        Self::open_on(options, None, |host| async move {
            Ok(tokio::net::lookup_host((host, 0))
                .await?
                .map(|a| a.ip())
                .collect())
        })
    }

    pub fn open_on<F, Fut>(options: &Map, interface: Option<Arc<str>>, lookup: F) -> Result<Self>
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<Vec<std::net::IpAddr>>> + Send,
    {
        let Ok(ProxyParse::Ok(def)) = parse_proxy(options, &Capabilities::full()) else {
            anyhow::bail!("Invalid Concord node");
        };
        ensure!(def.ignored.is_empty(), "Concord would ignore node options");
        let stop = CancellationToken::new();
        let tasks = Tasks::current(TaskTracker::new(), stop.clone());
        let ctx = BuildCtx::new(TRUST.clone(), tasks);
        let env = DialEnv {
            sockets: Arc::new(Sockets::new(Arc::new(NativePlatform::new()))),
            nodes: Arc::new(NoChains),
            resolver: Arc::new(Resolver(lookup)),
            events: Arc::new(NullSink),
            sock_opts: concord_common::SockOpts {
                interface,
                ..Default::default()
            },
            tcp_concurrent: false,
            ipv6: true,
            mesh: None,
        };
        ctx.underlay.bind(&env);
        let node =
            build_outbound(&def, &ctx).map_err(|_| anyhow::anyhow!("Invalid Concord outbound"))?;
        Ok(Self { node, env, stop })
    }

    pub async fn connect(&self, target: &Address) -> io::Result<BoxStream> {
        self.node
            .connect(&DialCx::new(&self.env, Initiator::App, None), target)
            .await
    }

    pub async fn associate(&self, target: Address) -> io::Result<Datagrams> {
        let session = self
            .node
            .associate(&DialCx::new(&self.env, Initiator::App, None), &target)
            .await?;
        Ok(Datagrams { session, target })
    }
}

impl Drop for Dialer {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

pub struct Datagrams {
    session: Arc<dyn PacketSession>,
    target: Address,
}

impl Datagrams {
    pub async fn send(&self, bytes: &[u8]) -> io::Result<()> {
        self.session
            .send(&mut PacketBuf::from_slice(bytes), &self.target)
            .await
    }

    pub async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut packet = PacketBuf::take();
        let source = poll_fn(|cx| self.session.poll_recv(cx, &mut packet)).await?;
        let dest = buffer
            .get_mut(..packet.len())
            .ok_or(io::ErrorKind::InvalidData)?;
        dest.copy_from_slice(packet.as_slice());
        Ok((packet.len(), source))
    }
}
