use super::{Lookup, Owner, Query};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    fs::{self, File},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    thread,
};
use wayline_concord::tunnel::{Prefix, TunDevice, TunOptions};
use wayline_policy::Protocol;

impl crate::Capture {
    /// Only the short-lived device setup thread enters the application
    /// namespace. Every service socket stays on the original network.
    pub fn linux_namespace(runtime: PathBuf, pid: u32) -> Result<Self> {
        let root = PathBuf::from(format!("/proc/{pid}"));
        let namespace = File::open(root.join("ns/net"))?;
        let inode = namespace.metadata()?.ino();
        ensure!(
            inode != fs::metadata("/proc/self/ns/net")?.ino(),
            "Refusing to capture the service network"
        );
        let resident = move || fs::metadata(root.join("ns/net")).is_ok_and(|m| m.ino() == inode);
        let alive = resident.clone();
        let net = PathBuf::from(format!("/proc/{pid}/net"));
        let owners = Lookup {
            limit: 32,
            recheck_owner: false,
            resolve: Box::new(move |queries| {
                if resident() {
                    let owners = lookup(&net, queries);
                    if resident() {
                        return owners;
                    }
                }
                queries.iter().map(|_| None).collect()
            }),
        };
        Ok(Self::packet_source(
            runtime,
            move || {
                ensure!(alive(), "Application namespace no longer available");
                let handle = tokio::runtime::Handle::current();
                thread::scope(|scope| {
                    scope
                        .spawn(|| open_in_namespace(&namespace, inode, handle))
                        .join()
                        .ok()
                        .context("TUN setup thread failed")?
                })
            },
            1500,
            Some(Arc::new(owners)),
        ))
    }
}

fn open_in_namespace(
    namespace: &File,
    inode: u64,
    handle: tokio::runtime::Handle,
) -> Result<TunDevice> {
    // SAFETY: namespace is pinned by an open file, the flag restricts
    // its type, and this dedicated thread exits after setup.
    if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    ensure!(
        fs::metadata("/proc/thread-self/ns/net")?.ino() == inode,
        "Network namespace mismatch"
    );
    let devices = fs::read_to_string("/proc/thread-self/net/dev")?;
    let mut links = devices.lines().skip(2);
    ensure!(
        links
            .next()
            .is_some_and(|row| row.trim_start().starts_with("lo:"))
            && links.next().is_none(),
        "Expected a loopback-only application namespace"
    );
    let _entered = handle.enter();
    let tun = TunDevice::create(&TunOptions {
        mtu: 1500,
        inet4_address: vec![Prefix::parse("10.73.0.1/30").unwrap()],
        inet6_address: vec![Prefix::parse("fd73::1/126").unwrap()],
        ..TunOptions::default()
    })?;
    // Both routes are tied to the nonpersistent device. A partial setup
    // failure or worker exit removes them by closing it.
    for family in ["-4", "-6"] {
        let status = Command::new("ip")
            .args([family, "route", "add", "default", "dev", tun.name()])
            .status()?;
        ensure!(status.success(), "Could not add {family} application route");
    }
    Ok(tun)
}

// procfs stores IPv6 as four native-endian words, and ports in host order.
fn endpoint(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    let word = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let address = match ip.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(ip)?)),
        32 => {
            let mut bytes = [0; 16];
            for (i, dest) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                dest.copy_from_slice(&word(&ip[i * 8..i * 8 + 8])?);
            }
            IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
        }
        _ => return None,
    };
    Some(SocketAddr::new(
        address,
        u16::from_str_radix(port, 16).ok()?,
    ))
}

/// A numeric port can be rebound by the same process before a UDP relay
/// expires. Keep the kernel socket identity and a way to check late replies.
#[derive(Clone)]
pub struct Socket {
    pub(super) pid: u32,
    pub(super) inode: u64,
    fd: PathBuf,
}

impl Socket {
    pub(super) fn live(&self) -> bool {
        fs::metadata(&self.fd).is_ok_and(|m| m.ino() == self.inode && m.file_type().is_socket())
    }
}

/// Never choose the first owner of a shared UDP port or inherited socket.
pub fn linux_owner(protocol: Protocol, src: SocketAddr, dst: SocketAddr) -> Option<Owner> {
    lookup(Path::new("/proc/net"), &[(protocol, src, dst)]).pop()?
}

fn socket_inode(
    net: &Path,
    tables: &mut HashMap<&'static str, std::io::Result<String>>,
    (protocol, src, dst): Query,
) -> Option<u64> {
    let names = match protocol {
        Protocol::Tcp => ["tcp", "tcp6"],
        Protocol::Udp => ["udp", "udp6"],
        Protocol::Both => return None,
    };
    let mut inode = None;
    for name in names.into_iter().skip(usize::from(src.is_ipv6())) {
        let contents = match tables
            .entry(name)
            .or_insert_with(|| fs::read_to_string(net.join(name)))
        {
            Ok(contents) => contents,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            _ => return None,
        };
        for row in contents.lines().skip(1) {
            let mut fields = row.split_whitespace();
            let local = endpoint(fields.nth(1)?)?;
            if local.port() != src.port()
                || !(local.ip().is_unspecified() || local.ip() == src.ip())
            {
                continue;
            }
            let remote = endpoint(fields.next()?)?;
            if remote != dst
                && !(protocol == Protocol::Udp
                    && remote.port() == 0
                    && remote.ip().is_unspecified())
            {
                continue;
            }
            let socket = fields.nth(6)?.parse::<u64>().ok()?;
            if socket == 0 || inode.replace(socket).is_some() {
                return None;
            }
        }
    }
    inode
}

// One snapshot per burst already queued by the IP stack. Never retain port
// mappings across reads: an application can close and rebind between bursts.
pub(super) fn lookup(net: &Path, queries: &[Query]) -> Vec<Option<Owner>> {
    let mut tables = HashMap::new();
    let links: Vec<_> = queries
        .iter()
        .map(|&q| {
            socket_inode(net, &mut tables, q)
                .map(|inode| (PathBuf::from(format!("socket:[{inode}]")), inode))
        })
        .collect();
    let mut sockets: HashMap<_, _> = links
        .iter()
        .flatten()
        .map(|(link, inode)| (link.as_path(), (*inode, None::<Socket>)))
        .collect();
    if sockets.is_empty() {
        return queries.iter().map(|_| None).collect();
    }
    let Ok(entries) = fs::read_dir("/proc") else {
        return queries.iter().map(|_| None).collect();
    };
    for entry in entries.flatten() {
        let Ok(candidate) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some((inode, socket)) = sockets.get_mut(link.as_path()) else {
                continue;
            };
            if let Some(found) = socket {
                if found.pid != candidate {
                    // Once ambiguous, no later descriptor can make it unique.
                    sockets.remove(link.as_path());
                }
                continue;
            }
            *socket = Some(Socket {
                pid: candidate,
                inode: *inode,
                fd: fd.path(),
            });
        }
    }
    links
        .iter()
        .map(|link| {
            let (link, _) = link.as_ref()?;
            let (_, socket) = sockets.get(link.as_path())?;
            socket.clone().map(Owner::LinuxSocket)
        })
        .collect()
}

#[cfg(test)]
mod tests;
