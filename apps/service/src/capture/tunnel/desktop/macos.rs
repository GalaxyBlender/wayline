use super::{Owner, Protocol, Query, Socket};
use anyhow::{Result, ensure};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    ptr::null_mut,
};
use tokio::net::{UnixListener, UnixStream};

pub(super) async fn channel(runtime: &Path) -> Result<UnixStream> {
    let path = runtime.join("tun.sock");
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    let helper = super::helper()?;
    let socket = path.clone();
    let launch = tokio::task::spawn_blocking(move || {
        // AppleScript's quoted form protects both path arguments from shell interpretation.
        std::process::Command::new("/usr/bin/osascript").args([
            "-e", "on run argv",
            "-e", "do shell script (quoted form of (item 1 of argv) & \" \" & quoted form of (item 2 of argv)) with administrator privileges",
            "-e", "end run",
        ]).arg(helper).arg(socket).status()
    });
    let result = tokio::select! {
        result = listener.accept() => result,
        status = launch => anyhow::bail!("utun authorization ended: {}", status??),
    };
    std::fs::remove_file(path)?;
    let (stream, _) = result?;
    ensure!(stream.peer_cred()?.uid() == 0, "Unexpected utun helper");
    Ok(stream)
}

// proc_pidfdinfo also works on systems that restrict pcblist_n to the
// querying process. Walk once per queued batch and reject shared descriptors.
pub(super) fn lookup(queries: &[Query]) -> Vec<Option<Owner>> {
    let mut sockets = Vec::new();
    // SAFETY: null probes the process count.
    let count = unsafe { libc::proc_listallpids(null_mut(), 0) };
    let mut pids = vec![0i32; count.max(0) as usize + 128];
    // SAFETY: pids is writable for the requested byte count.
    let n = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), (pids.len() * 4) as i32) };
    if n < 0 || n as usize >= pids.len() {
        return queries.iter().map(|_| None).collect();
    }
    let mut fds = Vec::new();
    for &pid in &pids[..n as usize] {
        // SAFETY: null probes the size in bytes of this process's descriptor list.
        let bytes = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, null_mut(), 0) };
        if bytes <= 0 {
            continue;
        }
        let stride = size_of::<libc::proc_fdinfo>();
        fds.resize(
            bytes as usize / stride + 32,
            libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            },
        );
        // SAFETY: all entries are initialized and writable for the specified length.
        let n = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                (fds.len() * stride) as i32,
            )
        };
        if n > 0 && n as usize >= fds.len() * stride {
            return queries.iter().map(|_| None).collect();
        }
        for fd in fds.iter().take(n.max(0) as usize / stride) {
            if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                continue;
            }
            if let Some(socket) = inspect(pid, fd.proc_fd) {
                sockets.push(socket);
            }
        }
    }
    super::matches(queries, &sockets)
}

fn inspect(pid: i32, fd: i32) -> Option<Socket> {
    // Darwin socket_fdinfo: proc_fileinfo (24), socket_info, then
    // soi_proto.pri_in at 264. Accept only the known ABI size.
    let mut info = [0u8; 792];
    // SAFETY: PROC_PIDFDSOCKETINFO writes at most the supplied buffer length.
    let n =
        unsafe { libc::proc_pidfdinfo(pid, fd, 3, info.as_mut_ptr().cast(), info.len() as i32) };
    if n != info.len() as i32 {
        return None;
    }
    let protocol = match u32::from_ne_bytes(info[256..260].try_into().ok()?) {
        2 => Protocol::Tcp,
        1 if i32::from_ne_bytes(info[180..184].try_into().ok()?) == libc::IPPROTO_UDP => {
            Protocol::Udp
        }
        _ => return None,
    };
    let inet = &info[264..];
    let endpoint = |at: usize, port: usize| -> Option<SocketAddr> {
        let ip = if inet[24] & 1 != 0 {
            IpAddr::from(<[u8; 4]>::try_from(&inet[at + 12..at + 16]).ok()?)
        } else if inet[24] & 2 != 0 {
            IpAddr::from(<[u8; 16]>::try_from(&inet[at..at + 16]).ok()?).to_canonical()
        } else {
            return None;
        };
        Some(SocketAddr::new(
            ip,
            u16::from_be_bytes([inet[port], inet[port + 1]]),
        ))
    };
    let remote = endpoint(32, 0)?;
    Some(Socket {
        protocol,
        local: endpoint(48, 4)?,
        remote: (remote.port() != 0).then_some(remote),
        pid: pid as u32,
        generation: Some(u64::from_ne_bytes(inet[8..16].try_into().ok()?)),
    })
}
