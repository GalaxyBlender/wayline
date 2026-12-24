use anyhow::{Context, Result, ensure};
use aya::{
    Ebpf,
    maps::{Array, HashMap, MapError},
    programs::{CgroupAttachMode, CgroupSock, CgroupSockAddr, SockOps},
};
use clap::Parser;
use std::{
    fs::{self, File, Permissions},
    io,
    mem::{MaybeUninit, size_of},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::BufReader,
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    time::timeout,
};
use wayline_linux_abi::{
    Capture, DatagramRoute, Destination, RelayPeer,
    control::{self, Hello, Reply, Request},
};

#[derive(Parser)]
#[command(about = "Attach WayLine to one Linux cgroup for one user")]
struct Args {
    #[arg(long)]
    uid: u32,
    #[arg(long)]
    cgroup: PathBuf,
    #[arg(long)]
    socket: PathBuf,
    #[arg(long)]
    object: PathBuf,
}

struct SocketPath(PathBuf);

impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_new(
        std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()),
    )?;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .init();
    let args = Args::parse();
    ensure!(args.uid != 0, "The relay must run as an unprivileged user");
    let cgroup_path = args.cgroup.canonicalize()?;
    let cgroup_root = Path::new("/sys/fs/cgroup");
    ensure!(
        cgroup_path != cgroup_root && cgroup_path.starts_with(cgroup_root),
        "Choose a child cgroup under /sys/fs/cgroup"
    );
    let cgroup = File::open(cgroup_path)?;
    let object = fs::read(&args.object).context("Read the WayLine eBPF object")?;
    let namespace = network_namespace()?;
    let parent = args
        .socket
        .parent()
        .context("Missing socket directory")?
        .metadata()?;
    ensure!(
        parent.is_dir() && parent.uid() == 0 && parent.mode() & 0o022 == 0,
        "Helper socket directory must be owned by root and writable only by root"
    );
    let listener = UnixListener::bind(&args.socket).context("Bind the helper socket")?;
    let _socket_path = SocketPath(args.socket.clone());
    fs::set_permissions(&args.socket, Permissions::from_mode(0o666))?;
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let serve = async {
        loop {
            let (stream, _) = listener.accept().await?;
            let peer = stream.peer_cred()?;
            if peer.uid() != args.uid {
                continue;
            }
            let Some(pid) = peer
                .pid()
                .and_then(|pid| u32::try_from(pid).ok())
                .filter(|pid| *pid != 0)
            else {
                continue;
            };
            if let Err(error) = session(stream, &object, &cgroup, namespace, args.uid, pid).await {
                tracing::warn!(error = %format_args!("{error:#}"), "Capture session ended");
            }
        }
    };
    tokio::select! {
        res = serve => res,
        _ = term.recv() => Ok(()),
        _ = interrupt.recv() => Ok(()),
    }
}

mod resolve;

async fn session(
    stream: UnixStream,
    object: &[u8],
    cgroup: &File,
    namespace: u64,
    uid: u32,
    relay_pid: u32,
) -> Result<()> {
    let mut stream = BufReader::new(stream);
    let hello: Hello = timeout(Duration::from_secs(3), control::read(&mut stream))
        .await??
        .context("Missing helper handshake")?;
    ensure!(
        hello.version == control::VERSION
            && hello.tcp4 >= 1024
            && hello.tcp6 >= 1024
            && hello.tcp4 != hello.tcp6,
        "Invalid handshake or incompatible protocol"
    );
    let mut bpf = load(object, cgroup)?;
    let mut capture = Array::try_from(
        bpf.take_map("CAPTURE_V5")
            .context("Incompatible WayLine eBPF capture map (expected CAPTURE_V5)")?,
    )?;
    let mut resolver = None;
    if let Some(name) = &hello.resolver_socket {
        ensure!(
            name.starts_with("wayline-resolve-") && name.len() <= 107 && name.is_ascii(),
            "Invalid resolver socket"
        );
        let path = [b"\0", name.as_bytes()].concat();
        match resolve::Hook::load(cgroup, namespace, uid, relay_pid, &path) {
            Ok(hook) => resolver = Some(hook),
            Err(error) => tracing::warn!(%error, "Native DNS capture unavailable"),
        }
    }
    let mut peers = HashMap::try_from(bpf.take_map("PEERS").context("Missing peer map")?)?;
    let datagrams: HashMap<_, RelayPeer, DatagramRoute> =
        HashMap::try_from(bpf.take_map("DATAGRAMS").context("Missing datagram map")?)?;
    let mut ports4 = Array::try_from(bpf.take_map("UDP4").context("Missing IPv4 UDP ports")?)?;
    let mut ports6 = Array::try_from(bpf.take_map("UDP6").context("Missing IPv6 UDP ports")?)?;
    let mut unique_ports = std::collections::HashSet::new();
    for (index, (ipv4, ipv6)) in hello.udp4.into_iter().zip(hello.udp6).enumerate() {
        ensure!(
            ipv4 >= 1024 && ipv6 >= 1024 && unique_ports.insert(ipv4) && unique_ports.insert(ipv6),
            "Invalid UDP listener set"
        );
        ports4.set(index as u32, ipv4, 0)?;
        ports6.set(index as u32, ipv6, 0)?;
    }
    control::write(
        stream.get_mut(),
        &Reply::Ready {
            version: control::VERSION,
            native_dns: resolver.is_some(),
        },
    )
    .await?;
    let mut capture_enabled = false;
    while let Some(request) = control::read(&mut stream).await? {
        let reply = match request {
            Request::Ping => Reply::Alive,
            Request::Configure {
                enabled,
                bypass_loopback,
            } => {
                let (tcp4, tcp6) = if enabled {
                    (hello.tcp4, hello.tcp6)
                } else {
                    (0, 0)
                };
                if capture_enabled
                    && !enabled
                    && let Some(hook) = &mut resolver
                {
                    hook.set_enabled(false)?;
                }
                capture.set(
                    0,
                    Capture {
                        namespace,
                        uid,
                        relay_pid,
                        tcp4,
                        tcp6,
                        bypass_loopback: u32::from(bypass_loopback),
                    },
                    0,
                )?;
                if !capture_enabled
                    && enabled
                    && let Some(hook) = &mut resolver
                {
                    hook.set_enabled(true)?;
                }
                capture_enabled = enabled;
                Reply::Configured
            }
            Request::Lookup { peer } => {
                let destination = take_peer(&mut peers, peer)?;
                Reply::Destination { destination }
            }
            Request::Datagram { peer } => Reply::Datagram {
                route: match datagrams.get(&peer, 0) {
                    Ok(route) => Some(route),
                    Err(MapError::KeyNotFound) => None,
                    Err(error) => return Err(error.into()),
                },
            },
        };
        control::write(stream.get_mut(), &reply).await?;
    }
    Ok(())
}

fn take_peer<T: std::borrow::BorrowMut<aya::maps::MapData>>(
    peers: &mut HashMap<T, RelayPeer, Destination>,
    peer: RelayPeer,
) -> Result<Option<Destination>> {
    let destination = match peers.get(&peer, 0) {
        Ok(destination) => destination,
        Err(MapError::KeyNotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    match peers.remove(&peer) {
        Ok(()) => Ok(Some(destination)),
        Err(MapError::KeyNotFound) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn load(object: &[u8], cgroup: &File) -> Result<Ebpf> {
    let mut bpf = Ebpf::load(object).context("Load the WayLine eBPF object")?;
    let ops: &mut SockOps = bpf
        .program_mut("remember_peer")
        .context("Missing sockops hook")?
        .try_into()?;
    ops.load().context("Load the TCP socket hook")?;
    // BPF_LINK_CREATE for cgroups expects zero flags. The fd owns the attachment.
    ops.attach(cgroup, CgroupAttachMode::Single)
        .context("Attach the TCP socket hook")?;
    let release: &mut CgroupSock = bpf
        .program_mut("release_datagram")
        .context("Missing UDP socket release hook")?
        .try_into()?;
    release.load().context("Load the UDP socket release hook")?;
    release
        .attach(cgroup, CgroupAttachMode::Single)
        .context("Attach the UDP socket release hook")?;
    for name in [
        "original_peer4",
        "original_peer6",
        "reply4",
        "reply6",
        "datagram4",
        "datagram6",
        "capture4",
        "capture6",
    ] {
        let hook: &mut CgroupSockAddr = bpf
            .program_mut(name)
            .context("Missing socket-address hook")?
            .try_into()?;
        hook.load().with_context(|| format!("Load {name}"))?;
        hook.attach(cgroup, CgroupAttachMode::Single)
            .with_context(|| format!("Attach {name}"))?;
    }
    Ok(bpf)
}

fn network_namespace() -> io::Result<u64> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let mut cookie = MaybeUninit::<u64>::uninit();
    let mut len = size_of::<u64>() as libc::socklen_t;
    // SAFETY: The socket stays open and `cookie` and `len` provide writable buffers of the specified sizes.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            cookie.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<u64>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid network namespace cookie",
        ));
    }
    // SAFETY: getsockopt succeeded and returned exactly the size of a u64.
    Ok(unsafe { cookie.assume_init() })
}
