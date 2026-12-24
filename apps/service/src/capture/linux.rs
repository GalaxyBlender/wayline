//! Capture on Linux, through the privileged helper and its eBPF programs.

use super::{
    Identity,
    routing::{Captured, Session},
    tcp::Connections,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::BufReader,
    net::{TcpListener, TcpStream, UnixStream},
    sync::Mutex as AsyncMutex,
    task::JoinHandle,
    time::{interval, timeout},
};
use wayline_linux_abi::{
    Destination, RelayPeer,
    control::{self, Hello, Reply, Request},
};
use wayline_policy::{Code, Error};

mod resolved;
mod udp;
pub(super) use resolved::resolve_address;

const HELPER_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Backend {
    /// The socket of the privileged helper.
    helper: Option<PathBuf>,
}

impl Backend {
    pub const NAME: &str = "linux";
    pub const MANAGED_DNS: bool = true;

    pub fn new(helper: Option<PathBuf>, named_instance: bool) -> Self {
        let helper = helper.or_else(|| {
            (!named_instance).then(|| {
                // SAFETY: geteuid takes no arguments.
                let uid = unsafe { libc::geteuid() };
                format!("/run/wayline-{uid}/capture.sock").into()
            })
        });
        Self { helper }
    }

    pub fn present(&self) -> bool {
        self.helper.as_ref().is_some_and(|path| path.exists())
    }

    /// The helper comes with the package of the system.
    pub fn bundled(&self) -> bool {
        false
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

pub struct Engine {
    helper: Arc<Helper>,
    task: JoinHandle<()>,
    native_dns: bool,
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Engine {
    pub async fn start(backend: &Backend, session: Arc<Session>) -> Result<Self> {
        let socket = backend.helper.as_deref().context(Error::new(
            Code::CaptureMissing,
            "A named instance requires an explicit capture helper",
        ))?;
        let tcp4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let tcp6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await?;
        let udp = udp::Listeners::bind().await?;
        let resolver = resolved::bind(tcp4.local_addr()?.port())?;
        let mut stream = BufReader::new(
            UnixStream::connect(socket)
                .await
                .context(Error::new(Code::CaptureMissing, "Linux helper unavailable"))?,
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
            Error::new(Code::CaptureOutdated, "Incompatible Linux helper protocol")
        );
        let resolver = resolver
            .filter(|_| native_dns)
            .map(|(listener, _)| listener);
        let helper = Arc::new(Helper(AsyncMutex::new(Some(stream))));
        Ok(Self {
            helper: helper.clone(),
            task: tokio::spawn(async move {
                let result = tokio::try_join!(
                    accept(tcp4, tcp6, &helper, session.clone()),
                    resolved::serve(resolver, session.clone()),
                    udp.serve(&helper, session),
                );
                helper.0.lock().await.take();
                if let Err(error) = result {
                    tracing::warn!(%error, "Linux capture stopped");
                }
            }),
            native_dns,
        })
    }

    pub async fn configure(&self, enabled: bool, bypass_loopback: bool) -> Result<()> {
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

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Whether the kernel lets the helper take lookups through systemd-resolved.
    pub fn native_dns(&self) -> bool {
        self.native_dns
    }

    pub async fn stop(self) {
        let _ = self.configure(false, false).await;
        self.helper.0.lock().await.take();
    }
}

async fn accept(
    tcp4: TcpListener,
    tcp6: TcpListener,
    helper: &Arc<Helper>,
    session: Arc<Session>,
) -> Result<()> {
    let mut connections = Connections::new(session);
    let mut ping = interval(Duration::from_secs(2));
    loop {
        let (client, peer) = tokio::select! {
            biased;
            _ = ping.tick() => {
                ensure!(matches!(helper.call(Request::Ping).await?, Reply::Alive), "Linux helper protocol error");
                continue;
            }
            never = connections.clean() => match never {},
            socket = tcp4.accept() => socket?,
            socket = tcp6.accept() => socket?,
        };
        let helper = helper.clone();
        connections.spawn(|session| async move { relay(client, peer, &helper, &session).await });
    }
}

async fn relay(
    client: TcpStream,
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
    session.relay(client, captured(&destination)?).await
}

fn captured(destination: &Destination) -> Result<Captured> {
    Ok(Captured {
        target: destination_address(destination)?,
        pid: destination.pid,
        identity: identity(destination),
        hostname: None,
    })
}

/// The process that opened the socket, unless its ID has a new owner by now.
fn identity(destination: &Destination) -> Option<Identity> {
    let identity = Identity::read(destination.pid)?;
    // SAFETY: sysconf reads the clock frequency and takes no pointer.
    let frequency = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok()?;
    let started = u128::from(identity.key.started) * 1_000_000_000;
    let observed = u128::from(destination.observed_ns) * u128::from(frequency);
    (started <= observed).then_some(identity)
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
