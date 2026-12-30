use super::{Owner, Protocol, Query, Socket};
use anyhow::{Context, Result, ensure};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
};
use tokio::net::windows::named_pipe::NamedPipeServer;
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, WAIT_TIMEOUT},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_CONNECTIONS,
        UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    System::{
        Pipes::GetNamedPipeClientProcessId,
        Threading::{GetProcessId, WaitForSingleObject},
    },
    UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
};

pub(super) async fn channel(_: &Path) -> Result<NamedPipeServer> {
    let pid = std::process::id();
    let pipe = crate::local::packet_pipe(&wayline_tun_helper::pipe(pid))?;
    let child = tokio::task::spawn_blocking(move || -> Result<OwnedHandle> {
        let program: Vec<_> = super::helper()?
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let verb: Vec<_> = "runas\0".encode_utf16().collect();
        let args: Vec<_> = format!("{pid}\0").encode_utf16().collect();
        let mut request = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: verb.as_ptr(),
            lpFile: program.as_ptr(),
            lpParameters: args.as_ptr(),
            ..Default::default()
        };
        // SAFETY: all strings are NUL terminated and live through ShellExecuteExW.
        if unsafe { ShellExecuteExW(&mut request) } == 0 {
            return Err(io::Error::last_os_error()).context("Authorize the Wintun helper");
        }
        ensure!(!request.hProcess.is_null(), "Missing Wintun helper handle");
        // SAFETY: SEE_MASK_NOCLOSEPROCESS transfers this process handle to us.
        Ok(unsafe { OwnedHandle::from_raw_handle(request.hProcess.cast()) })
    })
    .await??;
    let exited = async {
        loop {
            // SAFETY: child owns this process handle through the wait.
            if unsafe { WaitForSingleObject(child.as_raw_handle().cast(), 0) } != WAIT_TIMEOUT {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    tokio::select! {
        result = pipe.connect() => result?,
        _ = exited => anyhow::bail!("Wintun helper exited before connecting"),
    }
    let mut client = 0;
    // SAFETY: both owned handles are live; client is a writable PID.
    let verified = unsafe {
        GetNamedPipeClientProcessId(pipe.as_raw_handle().cast(), &mut client) != 0
            && client != 0
            && client == GetProcessId(child.as_raw_handle().cast())
    };
    ensure!(verified, "Unexpected Wintun helper");
    Ok(pipe)
}

pub(super) fn lookup(queries: &[Query]) -> Vec<Option<Owner>> {
    let mut sockets = Vec::new();
    for protocol in [Protocol::Tcp, Protocol::Udp] {
        for v6 in [false, true] {
            if queries
                .iter()
                .any(|(p, src, _)| *p == protocol && src.is_ipv6() == v6)
                && table(protocol, v6, &mut sockets).is_none()
            {
                return queries.iter().map(|_| None).collect();
            }
        }
    }
    super::matches(queries, &sockets)
}

fn table(protocol: Protocol, v6: bool, sockets: &mut Vec<Socket>) -> Option<()> {
    let family = if v6 { AF_INET6 } else { AF_INET } as u32;
    let tcp = protocol == Protocol::Tcp;
    let mut size = 0;
    let mut words = Vec::<u32>::new();
    loop {
        let ptr = if words.is_empty() {
            std::ptr::null_mut()
        } else {
            words.as_mut_ptr().cast()
        };
        // SAFETY: a null buffer probes the required size. Subsequent calls
        // receive at least size bytes aligned for DWORD-based MIB records.
        let status = unsafe {
            if tcp {
                GetExtendedTcpTable(
                    ptr,
                    &mut size,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            } else {
                GetExtendedUdpTable(ptr, &mut size, 0, family, UDP_TABLE_OWNER_PID, 0)
            }
        };
        if status == 0 {
            break;
        }
        if status != ERROR_INSUFFICIENT_BUFFER || size as usize <= words.len() * 4 {
            return None;
        }
        words.resize((size as usize).div_ceil(4), 0);
    }
    // MIB_{TCP,UDP}{,6}ROW_OWNER_PID, all offsets in DWORDs. Address
    // and port bytes are in network order; PID and state are native.
    let (stride, local, remote, port) = match (tcp, v6) {
        (true, false) => (6, 1, 3, 1),
        (true, true) => (14, 0, 6, 5),
        (false, false) => (3, 0, 0, 1),
        (false, true) => (7, 0, 0, 5),
    };
    let count = *words.first()? as usize;
    for row in words.get(1..1 + count * stride)?.chunks_exact(stride) {
        if tcp && row[if v6 { 12 } else { 0 }] != 5 {
            continue;
        }
        let endpoint = |at: usize| {
            let ip = if v6 {
                let mut octets = [0; 16];
                for (out, word) in octets.as_chunks_mut::<4>().0.iter_mut().zip(&row[at..]) {
                    out.copy_from_slice(&word.to_ne_bytes());
                }
                IpAddr::from(octets)
            } else {
                IpAddr::from(row[at].to_ne_bytes())
            };
            SocketAddr::new(ip, u16::from_be(row[at + port] as u16))
        };
        sockets.push(Socket {
            protocol,
            local: endpoint(local),
            remote: tcp.then(|| endpoint(remote)),
            pid: row[stride - 1],
            generation: None,
        });
    }
    Some(())
}
