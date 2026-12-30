//! The VPN extension or service owns the worker thread and socket pairs.
#![cfg(unix)]

use anyhow::{Context, Result, ensure};
use std::{
    ffi::{CStr, c_char},
    io::{self, BufRead, BufReader, Write},
    net::SocketAddr,
    os::fd::{FromRawFd, OwnedFd},
    os::unix::net::{UnixDatagram, UnixStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll, ready},
    time::Duration,
};
use tokio::{io::ReadBuf, net, runtime::Builder};
use wayline_policy::Protocol;
use wayline_service::{
    Capture, Server, refresh_due, serve_host,
    tunnel::{Device, Owner, TunDevice},
};

/// IP packets over a private datagram socket. No access to private Apple
/// tunnel descriptors is needed.
struct PacketFlow(net::UnixDatagram);

impl Device for PacketFlow {
    fn poll_recv(&self, cx: &mut TaskContext<'_>, bytes: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(bytes);
        ready!(self.0.poll_recv(cx, &mut buf))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
    fn poll_send(&self, cx: &mut TaskContext<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        self.0.poll_send(cx, data)
    }
}

struct Owners {
    stream: Mutex<BufReader<UnixStream>>,
    failed: tokio::sync::watch::Sender<bool>,
}

impl Owners {
    fn new(socket: UnixStream, failed: tokio::sync::watch::Sender<bool>) -> Result<Self> {
        let limit = Some(Duration::from_millis(500));
        socket.set_read_timeout(limit)?;
        socket.set_write_timeout(limit)?;
        Ok(Self {
            stream: Mutex::new(BufReader::new(socket)),
            failed,
        })
    }

    fn lookup(&self, protocol: Protocol, source: SocketAddr, target: SocketAddr) -> Option<Owner> {
        let mut channel = self.stream.lock().expect("owner channel");
        // A timeout loses framing. Discard the session before any late
        // response can be interpreted as the owner of another socket.
        if *self.failed.borrow() {
            return None;
        }
        Self::query(&mut channel, protocol, source, target).unwrap_or_else(|_| {
            self.failed.send_replace(true);
            None
        })
    }

    fn query(
        channel: &mut BufReader<UnixStream>,
        protocol: Protocol,
        source: SocketAddr,
        target: SocketAddr,
    ) -> Result<Option<Owner>> {
        let number = match protocol {
            Protocol::Tcp => 6,
            Protocol::Udp => 17,
            Protocol::Both => return Ok(None),
        };
        writeln!(
            channel.get_mut(),
            "{number} {} {} {} {}",
            source.ip(),
            source.port(),
            target.ip(),
            target.port()
        )?;
        let mut line = String::new();
        channel.read_line(&mut line)?;
        ensure!(line.ends_with('\n'), "Owner channel closed");
        if line == "-\n" {
            return Ok(None);
        }
        let (uid, name) = line.trim_end().split_once(' ').context("Invalid owner")?;
        Ok(Some(Owner::Package {
            uid: uid.parse()?,
            name: name.to_owned(),
        }))
    }
}

fn capture(dir: PathBuf, packet: OwnedFd, owners: Option<Owners>) -> Result<Capture> {
    let packet = Mutex::new(Some(packet));
    let take = move || {
        packet
            .lock()
            .unwrap()
            .take()
            .context("VPN device already consumed")
    };
    Ok(match owners {
        Some(owners) => Capture::package_tunnel(
            dir,
            move || Ok(TunDevice::adopt(take()?)?),
            1500,
            move |p, s, d| owners.lookup(p, s, d),
        ),
        None => Capture::device_tunnel(
            dir,
            move || {
                let socket = UnixDatagram::from(take()?);
                socket.set_nonblocking(true)?;
                Ok(PacketFlow(net::UnixDatagram::from_std(socket)?))
            },
            1500,
        ),
    })
}

async fn run(dir: &Path, packet: OwnedFd, control: OwnedFd, owners: Option<OwnedFd>) -> Result<()> {
    ensure!(
        dir.is_absolute() && dir.is_dir(),
        "Expected a private VPN directory"
    );
    let socket = UnixStream::from(control);
    socket.set_nonblocking(true)?;
    let mut socket = net::UnixStream::from_std(socket)?;
    let (failed, mut failure) = tokio::sync::watch::channel(false);
    let owners = owners
        .map(|fd| Owners::new(fd.into(), failed.clone()))
        .transpose()?;
    let capture = capture(dir.to_owned(), packet, owners)?;
    let mut server = Server::new(dir.join("config.json"), capture)?;
    server.start().await?;
    let shared = Arc::new(tokio::sync::Mutex::new(server));
    let refresh = tokio::spawn(refresh_due(shared.clone()));
    let result = tokio::select! {
        result = serve_host(&mut socket, shared.clone()) => result,
        _ = failure.changed() => Err(anyhow::anyhow!("Owner channel failed")),
    };
    refresh.abort();
    shared.lock().await.stop().await?;
    result
}

/// # Safety
/// `servers` points to a NUL-terminated list of numeric DNS addresses for this call.
#[cfg(any(target_os = "android", target_os = "ios"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wayline_set_dns(servers: *const c_char) {
    // SAFETY: the caller retains the terminated string through this call.
    let addresses = unsafe { CStr::from_ptr(servers) };
    wayline_service::set_host_dns(addresses.to_str().unwrap_or_default());
}

/// Runs on a dedicated host thread until the private control stream closes.
///
/// # Safety
/// `path` points to a NUL-terminated UTF-8 directory for this call. `packet`
/// and `control` are distinct owned FDs. `owners` is another owned stream FD
/// for Android, or -1 for Apple's packet flow. Ownership transfers on entry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wayline_run(
    path: *const c_char,
    packet: i32,
    control: i32,
    owners: i32,
) -> i32 {
    let result = (|| -> Result<()> {
        // SAFETY: the host transfers these unique descriptors exactly once.
        let (packet, control) =
            unsafe { (OwnedFd::from_raw_fd(packet), OwnedFd::from_raw_fd(control)) };
        // SAFETY: a nonnegative argument denotes the third owned stream.
        let owners = (owners >= 0).then(|| unsafe { OwnedFd::from_raw_fd(owners) });
        // SAFETY: path stays readable and terminated for this call.
        let dir = Path::new(unsafe { CStr::from_ptr(path) }.to_str()?);
        Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(run(dir, packet, control, owners))
    })();
    if result.is_ok() { 0 } else { -1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::CString, fs, os::fd::IntoRawFd, thread};

    #[test]
    fn extension_owns_the_runtime_until_the_control_socket_closes() {
        let dir = std::env::temp_dir().join(format!("wayline-host-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = CString::new(dir.to_str().unwrap()).unwrap();
        let (app, control) = UnixStream::pair().unwrap();
        let (flow, packet) = UnixDatagram::pair().unwrap();
        app.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let worker = thread::spawn(move || {
            // SAFETY: both owned FDs are transferred and path lives through the call.
            unsafe {
                wayline_run(
                    path.as_ptr(),
                    packet.into_raw_fd(),
                    control.into_raw_fd(),
                    -1,
                )
            }
        });
        let mut app = BufReader::new(app);
        for op in ["summary", "snapshot"] {
            writeln!(app.get_mut(), "{{\"v\":1,\"op\":\"{op}\"}}").unwrap();
            let mut response = String::new();
            app.read_line(&mut response).unwrap();
            assert!(response.contains("\"engine\":\"running\""), "{response}");
            assert!(response.contains("\"capture_backend\":\"tun\""));
            assert!(response.contains("\"app_rules\":false"));
        }
        for request in [
            "{",
            r#"{"v":1,"op":"unknown"}"#,
            r#"{"v":1,"op":"stop"}"#,
            r#"{"v":1,"op":"apply","revision":0,"change":{"type":"rule","rule":{"id":"app","name":"App","process":"org.example.mail","ports":"*","target":"*","enabled":true,"protocol":"both","action":"block"}}}"#,
        ] {
            writeln!(app.get_mut(), "{request}").unwrap();
            let mut response = String::new();
            app.read_line(&mut response).unwrap();
            assert!(response.contains("\"ok\":false"), "{response}");
        }
        // A zero-question DNS packet is answered locally with FORMERR. This
        // exercises both directions of packetFlow without any external socket.
        let mut query = [
            0x45u8, 0, 0, 40, 0, 1, 0, 0, 64, 17, 0, 0, 10, 73, 0, 1, 192, 0, 2, 53, 0xca, 0xfe, 0,
            53, 0, 20, 0, 0, 0x12, 0x34, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let sum: u32 = query[..20]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&word| u32::from(u16::from_be_bytes(word)))
            .sum();
        query[10..12].copy_from_slice(&(!((sum & 65535) + (sum >> 16)) as u16).to_be_bytes());
        flow.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        flow.send(&query).unwrap();
        let mut reply = [0; 1500];
        assert_eq!(flow.recv(&mut reply).unwrap(), 40);
        assert_eq!(&reply[12..16], &query[16..20]);
        assert_eq!(&reply[16..20], &query[12..16]);
        assert_eq!(&reply[28..30], &[0x12, 0x34]);
        assert_eq!(reply[31] & 15, 1);
        drop(app);
        assert_eq!(worker.join().unwrap(), 0);
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn shared_uid_does_not_inherit_a_previous_package() {
        let (mut app, service) = UnixStream::pair().unwrap();
        let (failed, failure) = tokio::sync::watch::channel(false);
        let owners = Owners::new(service, failed).unwrap();
        let worker = thread::spawn(move || {
            let mut reader = BufReader::new(app.try_clone().unwrap());
            for answer in ["10123 org.example.reader", "-", "10124 org.example.work"] {
                let mut query = String::new();
                reader.read_line(&mut query).unwrap();
                assert_eq!(query, "17 ::1 5000 2001:db8::1 443\n");
                writeln!(app, "{answer}").unwrap();
            }
        });
        let lookup = || {
            owners.lookup(
                Protocol::Udp,
                "[::1]:5000".parse().unwrap(),
                "[2001:db8::1]:443".parse().unwrap(),
            )
        };
        assert!(matches!(lookup(), Some(Owner::Package { uid: 10123, .. })));
        assert!(lookup().is_none());
        assert!(matches!(lookup(), Some(Owner::Package { uid: 10124, .. })));
        worker.join().unwrap();
        assert!(!*failure.borrow());
        assert!(lookup().is_none());
        assert!(*failure.borrow());
    }
}
