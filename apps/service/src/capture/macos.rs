//! Capture on macOS, through the WayLine network extension.

use super::{
    Identity, MAX_FLOWS,
    routing::{Captured, Session},
    tcp::Connections,
    udp::{self, Flows},
};
use anyhow::{Result, anyhow};
use extension::{DATAGRAM_HEADER, Extension, Flow, Origin};
use std::{
    ffi::CString,
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    os::fd::OwnedFd,
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::{Semaphore, mpsc},
    task::{JoinHandle, JoinSet},
};

mod extension;

/// Keep in sync with the `Info.plist` of the extension.
const SERVICE: &str = "group.dev.wayline.app.capture";
/// Where an app carries the extension. Keep in sync with `packaging/desktop.py`.
const BUNDLE: &str = "Contents/Library/SystemExtensions/dev.wayline.app.capture.systemextension";
/// An application may keep many UDP sockets open without using them.
const MAX_UDP_SOCKETS: usize = 1024;
/// How many datagrams may wait for the relays.
const QUEUE: usize = 1024;
/// How many replies may wait for one application.
const REPLIES: usize = 64;

pub struct Backend {
    service: CString,
    bundled: bool,
}

impl Backend {
    pub const NAME: &str = "macos";
    pub const MANAGED_DNS: bool = false;

    /// `service` replaces the Mach service of the extension, for tests.
    pub fn new(service: Option<String>) -> Result<Self> {
        Ok(Self {
            service: extension::service(service.as_deref().unwrap_or(SERVICE))?,
            bundled: std::env::current_exe().is_ok_and(|program| {
                program
                    .ancestors()
                    .any(|directory| directory.join(BUNDLE).exists())
            }),
        })
    }

    pub fn present(&self) -> bool {
        extension::present(&self.service)
    }

    pub fn bundled(&self) -> bool {
        self.bundled
    }
}

/// The extension lets connections pass again when it is dropped.
pub struct Engine {
    extension: Extension,
    task: JoinHandle<()>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Engine {
    pub async fn start(backend: &Backend, session: Arc<Session>) -> Result<Self> {
        let (extension, flows) = Extension::attach(&backend.service).await?;
        Ok(Self {
            extension,
            task: tokio::spawn(serve(flows, session)),
        })
    }

    pub async fn configure(&self, enabled: bool, bypass_loopback: bool) -> Result<()> {
        self.extension.configure(enabled, bypass_loopback).await
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    pub fn native_dns(&self) -> bool {
        false
    }

    pub async fn stop(self) {}
}

async fn serve(mut flows: mpsc::UnboundedReceiver<Flow>, session: Arc<Session>) {
    let mut connections = Connections::new(session.clone());
    let mut sockets = JoinSet::new();
    let mut relays = Flows::new(session.clone(), Arc::new(Semaphore::new(MAX_FLOWS)));
    let (sender, mut events) = mpsc::channel(QUEUE);
    let mut last = 0u64;
    loop {
        let flow = tokio::select! {
            never = relays.clean() => match never {},
            never = connections.clean() => match never {},
            _ = sockets.join_next(), if !sockets.is_empty() => continue,
            Some(event) = events.recv() => {
                match event {
                    Event::Datagram(datagram) => forward(&mut relays, datagram),
                    Event::Closed { socket } => relays.close(|(owner, _)| *owner == socket),
                }
                continue;
            }
            flow = flows.recv() => flow,
        };
        let Some(flow) = flow else {
            tracing::warn!("The network extension stopped");
            return;
        };
        if !flow.udp {
            connections.spawn(|session| async move { relay(flow, &session).await });
        } else if sockets.len() >= MAX_UDP_SOCKETS {
            session.reject();
        } else {
            last += 1;
            let sender = sender.clone();
            let id = last;
            sockets.spawn(async move {
                if let Err(error) = carry_datagrams(flow, id, &sender).await {
                    tracing::debug!(%error, "Could not carry captured datagrams");
                }
                let _ = sender.send(Event::Closed { socket: id }).await;
            });
        }
    }
}

async fn relay(flow: Flow, session: &Session) -> Result<()> {
    let captured = captured(&flow.origin, flow.origin.target);
    session.relay(stream(flow.socket)?, captured).await
}

fn stream(socket: OwnedFd) -> Result<UnixStream> {
    let socket = std::os::unix::net::UnixStream::from(socket);
    socket.set_nonblocking(true)?;
    Ok(UnixStream::from_std(socket)?)
}

enum Event {
    Datagram(Datagram),
    Closed { socket: u64 },
}

struct Datagram {
    source: Arc<Source>,
    target: SocketAddr,
    payload: Vec<u8>,
}

/// The UDP socket of an application.
struct Source {
    id: u64,
    origin: Origin,
    replies: mpsc::Sender<Vec<u8>>,
}

/// Carries the datagrams of one socket until the application closes it.
async fn carry_datagrams(flow: Flow, id: u64, sender: &mpsc::Sender<Event>) -> Result<()> {
    let (reader, mut writer) = stream(flow.socket)?.into_split();
    let (replies, mut waiting) = mpsc::channel::<Vec<u8>>(REPLIES);
    let source = Arc::new(Source {
        id,
        origin: flow.origin,
        replies,
    });
    let read = async {
        let mut reader = BufReader::new(reader);
        loop {
            let mut header = [0; DATAGRAM_HEADER];
            match reader.read_exact(&mut header).await {
                Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(()),
                result => result?,
            };
            let (target, size) = extension::decode_datagram(&header)?;
            let mut payload = vec![0; size];
            reader.read_exact(&mut payload).await?;
            // Dropped if the relays can't keep up, like in any full socket
            // buffer.
            let _ = sender.try_send(Event::Datagram(Datagram {
                source: source.clone(),
                target,
                payload,
            }));
        }
    };
    let write = async {
        while let Some(reply) = waiting.recv().await {
            writer.write_all(&reply).await?;
        }
        Ok(())
    };
    tokio::select! {
        result = read => result,
        result = write => result,
    }
}

fn forward(relays: &mut Flows<(u64, SocketAddr)>, datagram: Datagram) {
    let Datagram {
        source,
        target,
        payload,
    } = datagram;
    relays.send((source.id, target), payload, || {
        let captured = captured(&source.origin, target);
        Ok((captured, ReplyTo { source, target }))
    });
}

struct ReplyTo {
    source: Arc<Source>,
    target: SocketAddr,
}

impl udp::ReplyTo for ReplyTo {
    async fn send(&self, packet: &[u8]) -> Result<()> {
        let datagram = extension::encode_datagram(self.target, packet)?;
        let sent = self.source.replies.send(datagram).await;
        sent.map_err(|_| anyhow!("The application closed its socket"))
    }
}

fn captured(origin: &Origin, target: SocketAddr) -> Captured {
    Captured {
        target: SocketAddr::new(target.ip().to_canonical(), target.port()),
        pid: origin.pid,
        // The ID may have a new owner by now.
        identity: Identity::read(origin.pid)
            .filter(|identity| identity.key.started <= origin.observed),
        hostname: origin
            .hostname
            .as_ref()
            .filter(|name| name.parse::<IpAddr>().is_err())
            .map(|name| name.trim_end_matches('.').to_ascii_lowercase()),
    }
}
