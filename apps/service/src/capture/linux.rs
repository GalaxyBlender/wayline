use super::{CaptureInfo, Traffic};
use crate::upstream::SharedRuleset;
use anyhow::{Context, Result, bail, ensure};
use identity::Identity;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::BufReader,
    net::{TcpListener, TcpStream, UnixStream},
    sync::Mutex as AsyncMutex,
    task::{JoinHandle, JoinSet},
    time::{interval, timeout},
};
use wayline_linux_abi::{
    DNS_PORT, Destination, RelayPeer,
    control::{self, Hello, Reply, Request},
};
use wayline_policy::Protocol;

mod dns;
mod identity;
mod routing;
mod udp;

const MAX_FLOWS: usize = 256;
const HELPER_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether a connection skips the rules because it stays on this device.
pub fn bypasses_loopback(enabled: bool, address: IpAddr, port: u16) -> bool {
    enabled && port != DNS_PORT && address.to_canonical().is_loopback()
}

pub struct Capture {
    helper: Option<PathBuf>,
    engine: Option<Engine>,
    alias_counter: PathBuf,
}

impl Capture {
    pub fn new(helper: Option<PathBuf>, named_instance: bool, runtime: PathBuf) -> Self {
        let helper = helper.or_else(|| {
            (!named_instance).then(|| {
                // SAFETY: geteuid takes no arguments.
                let uid = unsafe { libc::geteuid() };
                format!("/run/wayline-{uid}/capture.sock").into()
            })
        });
        Self {
            helper,
            engine: None,
            alias_counter: runtime.join("dns-alias-next"),
        }
    }

    pub fn info(&self) -> CaptureInfo {
        CaptureInfo {
            engine: self.engine.as_ref().map_or("stopped", Engine::status),
            helper_present: self.helper.as_ref().is_some_and(|path| path.exists()),
            backend: "linux",
            protocols: &["tcp4", "tcp6", "udp4", "udp6"],
            managed_dns: true,
            native_dns: self
                .engine
                .as_ref()
                .is_some_and(|engine| engine.native_dns && engine.status() == "running"),
        }
    }

    pub async fn start(
        &mut self,
        ruleset: SharedRuleset,
        traffic: Arc<Traffic>,
        bypass_loopback: bool,
    ) -> Result<()> {
        if self
            .engine
            .as_ref()
            .is_some_and(|engine| engine.status() != "disconnected")
        {
            return Ok(());
        }
        self.engine = None;
        let helper = self
            .helper
            .as_deref()
            .context("A named instance requires an explicit capture helper")?;
        let session = Arc::new(Session {
            ruleset,
            traffic,
            dns: dns::Resolver::new(self.alias_counter.clone()),
            enabled: AtomicBool::new(false),
        });
        self.engine = Some(Engine::start(helper, session, bypass_loopback).await?);
        Ok(())
    }

    pub async fn set_bypass_loopback(&mut self, enabled: bool) -> Result<()> {
        if let Some(engine) = &self.engine
            && engine.status() == "running"
        {
            engine.configure(true, enabled).await?;
        }
        Ok(())
    }

    pub async fn pause(&mut self, paused: bool, bypass_loopback: bool) -> Result<()> {
        self.engine
            .as_ref()
            .context("Capture is stopped")?
            .pause(paused, bypass_loopback)
            .await
    }

    pub async fn stop(&mut self) {
        if let Some(engine) = self.engine.take() {
            engine.stop().await;
        }
    }
}

struct Helper(AsyncMutex<Option<BufReader<UnixStream>>>);

impl Helper {
    async fn call(&self, request: Request) -> Result<Reply> {
        let mut guard = self.0.lock().await;
        let stream = guard.as_mut().context("Linux helper disconnected")?;
        let response = timeout(HELPER_TIMEOUT, async {
            control::write(stream.get_mut(), &request).await?;
            control::read(stream)
                .await?
                .context("Linux helper disconnected")
        })
        .await
        .context("Linux helper timed out")
        .and_then(|response| response);
        if response.is_err() {
            guard.take();
        }
        response
    }
}

struct Session {
    ruleset: SharedRuleset,
    traffic: Arc<Traffic>,
    dns: dns::Resolver,
    enabled: AtomicBool,
}

struct Engine {
    helper: Arc<Helper>,
    task: JoinHandle<Result<()>>,
    native_dns: bool,
    session: Arc<Session>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Engine {
    async fn start(
        socket: &std::path::Path,
        session: Arc<Session>,
        bypass_loopback: bool,
    ) -> Result<Self> {
        let tcp4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let tcp6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await?;
        let udp = udp::Listeners::bind().await?;
        let resolver = dns::native::bind(tcp4.local_addr()?.port())?;
        let mut stream = BufReader::new(
            UnixStream::connect(socket)
                .await
                .context("Linux helper unavailable")?,
        );
        ensure!(
            stream.get_ref().peer_cred()?.uid() == 0,
            "Linux helper is not running as root"
        );
        let ready: Reply = timeout(HELPER_TIMEOUT, async {
            control::write(
                stream.get_mut(),
                &Hello {
                    version: control::VERSION,
                    tcp4: tcp4.local_addr()?.port(),
                    tcp6: tcp6.local_addr()?.port(),
                    udp4: udp.ports4,
                    udp6: udp.ports6,
                    resolver_socket: resolver.as_ref().map(|(_, name)| name.clone()),
                },
            )
            .await?;
            control::read(&mut stream)
                .await?
                .context("Linux helper could not attach the eBPF programs")
        })
        .await
        .context("Linux helper handshake timed out")??;
        let Reply::Ready {
            version,
            native_dns,
        } = ready
        else {
            bail!("Incompatible Linux helper protocol");
        };
        ensure!(
            version == control::VERSION,
            "Incompatible Linux helper protocol"
        );
        let resolver = resolver
            .filter(|_| native_dns)
            .map(|(listener, _)| listener);
        let helper = Arc::new(Helper(AsyncMutex::new(Some(stream))));
        let engine = Engine {
            helper: helper.clone(),
            session: session.clone(),
            task: tokio::spawn(async move {
                let result = tokio::try_join!(
                    accept(tcp4, tcp6, &helper, session.clone()),
                    dns::native::serve(resolver, session.clone()),
                    udp.serve(&helper, session),
                )
                .map(|_| ());
                helper.0.lock().await.take();
                if let Err(error) = &result {
                    tracing::warn!(%error, "Linux capture stopped");
                }
                result
            }),
            native_dns,
        };
        engine.pause(false, bypass_loopback).await?;
        Ok(engine)
    }

    async fn pause(&self, paused: bool, bypass_loopback: bool) -> Result<()> {
        // Accept DNS requests as soon as the helper redirects the first socket.
        if !paused {
            self.session.enabled.store(true, Relaxed);
        }
        let result = self.configure(!paused, bypass_loopback).await;
        if result.is_err() || paused {
            self.session.enabled.store(false, Relaxed);
        }
        result
    }

    async fn configure(&self, enabled: bool, bypass_loopback: bool) -> Result<()> {
        ensure!(
            matches!(
                self.helper
                    .call(Request::Configure {
                        enabled,
                        bypass_loopback,
                    })
                    .await?,
                Reply::Configured
            ),
            "Unexpected Linux helper response"
        );
        Ok(())
    }

    fn status(&self) -> &'static str {
        if self.task.is_finished() {
            "disconnected"
        } else if !self.session.enabled.load(Relaxed) {
            "paused"
        } else {
            "running"
        }
    }

    async fn stop(self) {
        let _ = self.pause(true, false).await;
        self.helper.0.lock().await.take();
    }
}

async fn accept(
    tcp4: TcpListener,
    tcp6: TcpListener,
    helper: &Arc<Helper>,
    session: Arc<Session>,
) -> Result<()> {
    let mut flows = JoinSet::new();
    let mut ping = interval(Duration::from_secs(2));
    loop {
        let (client, peer) = tokio::select! {
            biased;
            _ = ping.tick() => {
                ensure!(matches!(helper.call(Request::Ping).await?, Reply::Alive), "Linux helper protocol error");
                continue;
            }
            _ = flows.join_next(), if !flows.is_empty() => continue,
            socket = tcp4.accept() => socket?,
            socket = tcp6.accept() => socket?,
        };
        if flows.len() >= MAX_FLOWS {
            session.traffic.rejected.fetch_add(1, Relaxed);
            continue;
        }
        let helper = helper.clone();
        let session = session.clone();
        flows.spawn(async move {
            if let Err(error) = relay(client, peer, &helper, &session).await {
                session.traffic.rejected.fetch_add(1, Relaxed);
                tracing::debug!(%error, "Could not identify captured connection");
            }
        });
    }
}

async fn relay(
    mut client: TcpStream,
    peer: SocketAddr,
    helper: &Helper,
    session: &Session,
) -> Result<()> {
    let peer = RelayPeer {
        client_port: peer.port(),
        relay_port: client.local_addr()?.port(),
    };
    let Reply::Destination {
        destination: Some(destination),
    } = helper.call(Request::Lookup { peer }).await?
    else {
        bail!("Original destination unavailable");
    };
    if destination.port == DNS_PORT {
        let target = destination_address(&destination)?;
        let identity = Identity::from_socket(&destination);
        loop {
            let Some(packet) =
                timeout(Duration::from_secs(30), dns::read_message(&mut client)).await??
            else {
                return Ok(());
            };
            let response = session
                .dns
                .answer(
                    &session.ruleset,
                    identity.as_ref(),
                    target,
                    Protocol::Tcp,
                    &packet,
                )
                .await?;
            dns::write_message(&mut client, &response).await?;
        }
    }
    let routed = session.route(&destination, Protocol::Tcp).await?;
    super::relay::relay_tcp(client, routed.target, routed.proxy.as_ref(), routed.flow).await;
    Ok(())
}

fn destination_address(destination: &Destination) -> Result<SocketAddr> {
    let address = match i32::from(destination.family) {
        libc::AF_INET => IpAddr::V4(Ipv4Addr::from(destination.address[0].to_ne_bytes())),
        libc::AF_INET6 => {
            let mut bytes = [0; 16];
            for (chunk, word) in bytes
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(destination.address)
            {
                chunk.copy_from_slice(&word.to_ne_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => bail!("Unsupported address family"),
    }
    .to_canonical();
    Ok(SocketAddr::new(address, destination.port))
}
