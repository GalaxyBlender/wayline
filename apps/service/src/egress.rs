//! The system tunnel changes routing for the entire daemon, including work
//! outside a capture session (subscription updates, DNS and probes).
use socket2::{Domain, Socket, Type};
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, RwLock},
};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use wayline_concord::tunnel::{InterfaceInfo, bind_to_interface};

static ACTIVE: RwLock<Option<Uplink>> = RwLock::new(None);

#[cfg(any(target_os = "android", target_os = "ios"))]
static HOST_DNS: RwLock<Vec<SocketAddr>> = RwLock::new(Vec::new());

#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn set_host_dns(servers: &str) {
    *HOST_DNS.write().unwrap() = servers
        .split_ascii_whitespace()
        .filter_map(|s| {
            if let Some((ip, index)) = s.split_once('%') {
                return Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                    ip.parse().ok()?,
                    53,
                    0,
                    index.parse().ok()?,
                )));
            }
            Some(SocketAddr::new(s.parse().ok()?, 53))
        })
        .filter(|s| !virtual_dns(*s) && !s.ip().is_unspecified() && !s.ip().is_loopback())
        .collect();
}

#[derive(Clone)]
pub(crate) struct Uplink {
    interface: InterfaceInfo,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    dns: Vec<SocketAddr>,
}

pub fn interface() -> Option<Arc<str>> {
    ACTIVE
        .read()
        .unwrap()
        .as_ref()
        .map(|link| link.interface.name.clone())
}

pub fn resolver(address: SocketAddr) -> Option<SocketAddr> {
    if !virtual_dns(address) {
        return Some(address);
    }
    let pick = |dns: &[SocketAddr]| {
        dns.iter()
            .find(|s| s.is_ipv4() == address.is_ipv4())
            .or_else(|| dns.first())
            .copied()
    };
    #[cfg(any(target_os = "android", target_os = "ios"))]
    return pick(&HOST_DNS.read().unwrap());
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    return pick(&ACTIVE.read().unwrap().as_ref()?.dns);
}

pub fn virtual_dns(address: SocketAddr) -> bool {
    address.port() == 53
        && (cfg!(any(target_os = "android", target_os = "ios")) || interface().is_some())
        && is_gateway(address)
}

fn is_gateway(address: SocketAddr) -> bool {
    ["10.73.0.2", "fd73::2"]
        .iter()
        .any(|s| s.parse() == Ok(address.ip()))
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod desktop {
    use super::*;
    use anyhow::{Context, Result, ensure};
    use wayline_concord::tunnel::{NativePlatform, Platform, default_interface};

    pub struct Lease;

    impl Drop for Lease {
        fn drop(&mut self) {
            *ACTIVE.write().unwrap() = None;
        }
    }

    impl Uplink {
        pub fn detect() -> Result<Self> {
            let interface = default_interface(&["wayline0".into(), "WayLine".into()])
                .context("No physical default network")?;
            ensure!(
                interface.index != 0 && !interface.name.is_empty(),
                "Invalid default network"
            );
            #[cfg(windows)]
            check_binding(interface.index)?;
            let mut dns = NativePlatform::new()
                .system_dns()
                .context("Cannot read system DNS servers")?;
            #[cfg(target_os = "linux")]
            if dns.iter().any(|server| server.ip().is_loopback())
                && std::path::Path::new("/run/systemd/resolve/io.systemd.Resolve").exists()
            {
                dns = wayline_concord::tunnel::parse_resolv_conf(&std::fs::read_to_string(
                    "/run/systemd/resolve/resolv.conf",
                )?);
            }
            dns.retain(|addr| {
                !is_gateway(*addr) && !addr.ip().is_loopback() && !addr.ip().is_unspecified()
            });
            Ok(Self { interface, dns })
        }

        pub fn name(&self) -> Arc<str> {
            self.interface.name.clone()
        }

        pub fn install(self) -> Result<Lease> {
            ensure!(!self.dns.is_empty(), "No usable upstream DNS server");
            let mut slot = ACTIVE.write().unwrap();
            ensure!(slot.is_none(), "System tunnel already active");
            *slot = Some(self);
            Ok(Lease)
        }

        pub fn refresh(mut self) -> Result<bool> {
            let mut slot = ACTIVE.write().unwrap();
            let changed = slot
                .as_ref()
                .is_none_or(|old| old.interface != self.interface);
            // The OS may now list only this tunnel's resolver. Preserve the
            // pre-tunnel upstream only while the same network is still active.
            if !changed
                && self.dns.is_empty()
                && let Some(old) = slot.as_ref()
            {
                self.dns.clone_from(&old.dns);
            }
            ensure!(
                !self.dns.is_empty(),
                "New network has no usable upstream DNS server"
            );
            *slot = Some(self);
            Ok(changed)
        }
    }

    #[cfg(windows)]
    fn check_binding(index: u32) -> Result<()> {
        use windows_sys::Win32::{
            NetworkManagement::IpHelper::{FreeMibTable, GetIpInterfaceTable, MIB_IPINTERFACE_ROW},
            Networking::WinSock::AF_UNSPEC,
        };
        let mut table = std::ptr::null_mut();
        // SAFETY: the output pointer is writable and the returned table stays
        // alive while inspecting the NumEntries initialized rows.
        let safe = unsafe {
            let code = GetIpInterfaceTable(AF_UNSPEC, &mut table);
            ensure!(
                code == 0 && !table.is_null(),
                "Cannot inspect Windows network interfaces"
            );
            let rows = std::slice::from_raw_parts(
                (&raw const (*table).Table).cast::<MIB_IPINTERFACE_ROW>(),
                (*table).NumEntries as usize,
            );
            let mut matching = rows
                .iter()
                .filter(|row| row.InterfaceIndex == index)
                .peekable();
            let safe = matching.peek().is_some()
                && matching.all(|row| !row.ForwardingEnabled && !row.WeakHostSend);
            FreeMibTable(table.cast());
            safe
        };
        ensure!(
            safe,
            "Uplink forwarding or weak host send prevents safe interface binding"
        );
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) use desktop::Lease;

fn socket(destination: SocketAddr, kind: Type) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(destination), kind, None)?;
    socket.set_nonblocking(true)?;
    if !destination.ip().to_canonical().is_loopback()
        && let Some(link) = ACTIVE.read().unwrap().as_ref()
    {
        let iface = &link.interface;
        bind_to_interface(&socket, &iface.name, iface.index, destination.is_ipv6())?;
    }
    Ok(socket)
}

pub async fn tcp(destination: SocketAddr) -> io::Result<TcpStream> {
    let socket = socket(destination, Type::STREAM)?;
    TcpSocket::from_std_stream(socket.into())
        .connect(destination)
        .await
}

pub async fn udp(destination: SocketAddr) -> io::Result<UdpSocket> {
    let socket = socket(destination, Type::DGRAM)?;
    let local: SocketAddr = if destination.is_ipv4() {
        ([0; 4], 0).into()
    } else {
        ([0; 16], 0).into()
    };
    socket.bind(&local.into())?;
    let socket = UdpSocket::from_std(socket.into())?;
    socket.connect(destination).await?;
    Ok(socket)
}
