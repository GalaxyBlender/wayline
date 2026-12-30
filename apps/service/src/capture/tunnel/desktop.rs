//! Keep all packet parsing and policy in the user service. Only the
//! fixed-configuration device endpoint on the other end runs elevated.
use super::{Device, Lookup, Session, Worker, run};
use anyhow::{Context, Result, bail};
use std::{
    io,
    path::Path,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
    time::timeout,
};
use tokio_util::sync::PollSender;
use wayline_tun_helper::{self as wire, MTU};

#[cfg(any(windows, target_os = "macos"))]
use super::{Owner, Query};
#[cfg(any(windows, target_os = "macos"))]
use wayline_policy::Protocol;

#[cfg(any(windows, target_os = "macos"))]
struct Socket {
    protocol: Protocol,
    local: std::net::SocketAddr,
    remote: Option<std::net::SocketAddr>,
    pid: u32,
    generation: Option<u64>,
}

#[cfg(any(windows, target_os = "macos"))]
fn matches(queries: &[Query], sockets: &[Socket]) -> Vec<Option<Owner>> {
    queries
        .iter()
        .map(|&(protocol, src, dst)| {
            let mut candidates = sockets.iter().filter(|socket| {
                socket.protocol == protocol
                    && socket.local.port() == src.port()
                    && (socket.local.ip() == src.ip()
                        || (protocol == Protocol::Udp
                            && socket.local.ip().is_unspecified()
                            && socket.local.is_ipv4() == src.is_ipv4()))
                    && socket
                        .remote
                        .map_or(protocol == Protocol::Udp, |peer| peer == dst)
            });
            let socket = candidates.next()?;
            (socket.pid != 0 && candidates.next().is_none()).then_some(Owner::Process {
                pid: socket.pid,
                socket: socket.generation,
            })
        })
        .collect()
}

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
use windows as platform;

#[cfg(target_os = "linux")]
fn socket() -> String {
    // SAFETY: geteuid takes no arguments.
    format!("/run/wayline-tun-{}.sock", unsafe { libc::geteuid() })
}

pub(crate) fn present() -> bool {
    #[cfg(target_os = "linux")]
    return Path::new(&socket()).exists();
    #[cfg(any(windows, target_os = "macos"))]
    return helper().is_ok_and(|path| path.is_file());
}

#[cfg(any(windows, target_os = "macos"))]
fn helper() -> io::Result<std::path::PathBuf> {
    Ok(std::env::current_exe()?.with_file_name(format!(
        "wayline-tun-helper{}",
        std::env::consts::EXE_SUFFIX
    )))
}

#[cfg(target_os = "linux")]
async fn channel(_runtime: &Path) -> Result<tokio::net::UnixStream> {
    use wayline_policy::{Code, Error};
    let stream = tokio::net::UnixStream::connect(socket())
        .await
        .context(Error::new(
            Code::CaptureMissing,
            "Authorize the WayLine TUN socket",
        ))?;
    anyhow::ensure!(
        stream.peer_cred()?.uid() == 0,
        "Unexpected TUN socket owner"
    );
    Ok(stream)
}

#[cfg(any(windows, target_os = "macos"))]
use platform::channel;

fn lookup() -> Lookup {
    Lookup {
        limit: 32,
        recheck_owner: !cfg!(target_os = "linux"),
        #[cfg(target_os = "linux")]
        resolve: Box::new(|queries| super::linux::lookup(Path::new("/proc/net"), queries)),
        #[cfg(any(windows, target_os = "macos"))]
        resolve: Box::new(platform::lookup),
    }
}

pub(crate) async fn start(session: Arc<Session>, runtime: &Path) -> Result<Worker> {
    anyhow::ensure!(
        crate::egress::interface().is_some(),
        "System TUN requires a bound uplink"
    );
    let mut stream = timeout(Duration::from_secs(90), channel(runtime))
        .await
        .context("TUN authorization timed out")??;
    let native_dns = timeout(Duration::from_secs(15), async {
        stream.write_all(wire::HELLO).await?;
        match stream.read_u8().await? {
            1 => Ok(false),
            2 => Ok(true),
            0 => {
                let mut error = String::new();
                (&mut stream).take(4096).read_to_string(&mut error).await?;
                bail!("TUN setup failed: {error}")
            }
            _ => bail!("Invalid TUN handshake"),
        }
    })
    .await
    .context("TUN setup timed out")??;
    let (stop, stopped) = oneshot::channel();
    let (incoming, rx) = mpsc::channel(256);
    let (tx, outgoing) = mpsc::channel(256);
    let device = Packets {
        input: Mutex::new(rx),
        output: Mutex::new(PollSender::new(tx)),
    };
    let mut worker = Worker::start(Box::pin(async move {
        tokio::select! {
            result = run(session, device, MTU, Some(Arc::new(lookup()))) => result,
            result = bridge(stream, incoming, outgoing, stopped) => result,
        }
    }))
    .await?;
    worker.stop = Some(stop);
    worker.native_dns = native_dns;
    Ok(worker)
}

struct Packets {
    input: Mutex<mpsc::Receiver<Vec<u8>>>,
    output: Mutex<PollSender<Vec<u8>>>,
}

impl Device for Packets {
    fn poll_recv(&self, cx: &mut TaskContext<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let packet =
            ready!(self.input.lock().unwrap().poll_recv(cx)).ok_or(io::ErrorKind::BrokenPipe)?;
        buf.get_mut(..packet.len())
            .ok_or(io::ErrorKind::InvalidData)?
            .copy_from_slice(&packet);
        Poll::Ready(Ok(packet.len()))
    }
    fn poll_send(&self, cx: &mut TaskContext<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        let mut tx = self.output.lock().unwrap();
        ready!(tx.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        tx.send_item(packet.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(packet.len()))
    }
}

async fn bridge(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    input: mpsc::Sender<Vec<u8>>,
    mut output: mpsc::Receiver<Vec<u8>>,
    stop: oneshot::Receiver<()>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let read = async {
        let mut packet = [0; MTU];
        loop {
            let n = wire::read(&mut reader, &mut packet).await?;
            if n == 0 {
                return Ok::<_, anyhow::Error>(());
            }
            input
                .send(packet[..n].to_vec())
                .await
                .context("TUN stack stopped")?;
        }
    };
    let write = async {
        tokio::pin!(stop);
        loop {
            let packet = tokio::select! {
                biased;
                _ = &mut stop => break,
                packet = output.recv() => packet.context("TUN stack stopped")?,
            };
            wire::write(&mut writer, &packet).await?;
        }
        wire::write(&mut writer, &[]).await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::pin!(read);
    tokio::select! {
        result = &mut read => result,
        result = write => {
            result?;
            timeout(Duration::from_secs(5), read).await.context("TUN teardown timed out")?
        }
    }
}
