//! Capture on Windows, through the WayLine driver.

use super::{
    Identity, MAX_FLOWS,
    routing::{Captured, Session},
    tcp::Connections,
    udp::{self, Flows},
};
use anyhow::{Context, Result, bail};
use device::{Datagram, Device, Origin, Receiver};
use std::{
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc},
    task::JoinHandle,
    time::sleep,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

mod device;
mod lookups;

/// Installs the driver. An app that can't do so leaves it out.
const HELPER: &str = "wayline-windows-helper.exe";
/// Keeps a lasting error of the listeners from using all of the processor.
const RETRY: Duration = Duration::from_millis(10);

pub struct Backend {
    bundled: bool,
}

impl Default for Backend {
    fn default() -> Self {
        Self {
            bundled: std::env::current_exe()
                .is_ok_and(|program| program.with_file_name(HELPER).exists()),
        }
    }
}

impl Backend {
    pub const NAME: &str = "windows";
    pub const MANAGED_DNS: bool = true;

    pub fn present(&self) -> bool {
        device::present()
    }

    pub fn bundled(&self) -> bool {
        self.bundled
    }
}

/// The driver lets connections pass again when its last handle closes.
pub struct Engine {
    device: Arc<Device>,
    task: JoinHandle<()>,
    _receiver: Receiver,
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Engine {
    pub async fn start(_: &Backend, session: Arc<Session>) -> Result<Self> {
        let tcp4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let tcp6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await?;
        let device = Arc::new(Device::attach(
            tcp4.local_addr()?.port(),
            tcp6.local_addr()?.port(),
        )?);
        let (receiver, datagrams) = Receiver::start(device.clone())?;
        let (catch_up, requests) = mpsc::unbounded_channel();
        let _ = session.lookups.set(catch_up);
        Ok(Self {
            task: tokio::spawn({
                let device = Arc::downgrade(&device);
                async move {
                    let _guard = Disable(device.clone());
                    tokio::select! {
                        never = accept(tcp4, tcp6, session.clone()) => match never {},
                        never = lookups::follow(&session, requests) => match never {},
                        () = relay_datagrams(datagrams, device, session.clone()) => {}
                    }
                    tracing::warn!("The WayLine driver stopped");
                }
            }),
            device,
            _receiver: receiver,
        })
    }

    pub async fn configure(&self, enabled: bool, bypass_loopback: bool) -> Result<()> {
        self.device.configure(enabled, bypass_loopback)
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    pub fn native_dns(&self) -> bool {
        false
    }

    pub async fn stop(self) {}
}

/// Lets new connections pass when nothing takes them any more.
struct Disable(Weak<Device>);

impl Drop for Disable {
    fn drop(&mut self) {
        if let Some(device) = self.0.upgrade() {
            let _ = device.configure(false, false);
        }
    }
}

async fn accept(tcp4: TcpListener, tcp6: TcpListener, session: Arc<Session>) -> Infallible {
    let mut connections = Connections::new(session);
    loop {
        let accepted = tokio::select! {
            never = connections.clean() => match never {},
            socket = tcp4.accept() => socket,
            socket = tcp6.accept() => socket,
        };
        let client = match accepted {
            Ok((client, _)) => client,
            // Windows reports here that an application gave up its connection.
            Err(error) => {
                tracing::debug!(%error, "Could not accept captured connection");
                sleep(RETRY).await;
                continue;
            }
        };
        connections.spawn(|session| async move { relay(client, &session).await });
    }
}

async fn relay(client: TcpStream, session: &Session) -> Result<()> {
    // Only a redirected connection has an origin, so other programs can't use
    // the relay.
    let captured = captured(&device::origin(&client)?)?;
    session.relay(client, captured).await
}

/// Ends with the driver.
async fn relay_datagrams(
    mut datagrams: mpsc::Receiver<Datagram>,
    device: Weak<Device>,
    session: Arc<Session>,
) {
    let mut flows = Flows::new(session, Arc::new(Semaphore::new(MAX_FLOWS)));
    loop {
        let datagram = tokio::select! {
            never = flows.clean() => match never {},
            datagram = datagrams.recv() => datagram,
        };
        let Some(datagram) = datagram else {
            return;
        };
        flows.send(datagram.flow, datagram.payload, || {
            let reply = ReplyTo {
                device: device.clone(),
                flow: datagram.flow,
            };
            Ok((captured(&datagram.origin)?, reply))
        });
    }
}

struct ReplyTo {
    device: Weak<Device>,
    flow: u64,
}

impl udp::ReplyTo for ReplyTo {
    async fn send(&self, packet: &[u8]) -> Result<()> {
        self.device
            .upgrade()
            .context("Capture stopped before the reply")?
            .reply(self.flow, packet)
    }
}

fn captured(origin: &Origin) -> Result<Captured> {
    let address = match origin.family {
        AF_INET => {
            let [a, b, c, d, ..] = origin.address;
            IpAddr::V4(Ipv4Addr::new(a, b, c, d))
        }
        AF_INET6 => IpAddr::V6(Ipv6Addr::from(origin.address)),
        _ => bail!("Unsupported address family"),
    };
    Ok(Captured {
        target: SocketAddr::new(address.to_canonical(), origin.port),
        pid: origin.pid,
        // The ID may have a new owner by now.
        identity: Identity::read(origin.pid)
            .filter(|identity| origin.started == 0 || identity.key.started == origin.started),
        hostname: None,
    })
}
