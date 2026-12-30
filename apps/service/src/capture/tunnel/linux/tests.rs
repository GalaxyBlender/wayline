mod namespace;

use crate::{Server, local, outbound::parse_one};
use std::{fs, process::Command, thread, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use wayline_policy::{Config, Core, Protocol, Rule};

#[test]
fn udp_port_with_multiple_matching_sockets_is_ambiguous() {
    let src = "127.0.0.1:1234".parse().unwrap();
    let dst = "127.0.0.1:53".parse().unwrap();
    let mut tables = std::collections::HashMap::from([
        (
            "udp",
            Ok("header\n0: 00000000:04D2 00000000:0000 07 0 0 0 0 0 123\n".to_owned()),
        ),
        ("udp6", Ok("header\n".to_owned())),
    ]);
    let query = |tables: &mut _| {
        super::socket_inode(
            std::path::Path::new("/unused"),
            tables,
            (Protocol::Udp, src, dst),
        )
    };
    assert_eq!(query(&mut tables), Some(123));
    tables.get_mut("udp6").unwrap().as_mut().unwrap().push_str(
        "1: 00000000000000000000000000000000:04D2 00000000000000000000000000000000:0000 07 0 0 0 0 0 456\n",
    );
    assert_eq!(query(&mut tables), None);
}

#[test]
fn inherited_socket_has_no_unique_owner() -> anyhow::Result<()> {
    use std::{os::fd::OwnedFd, process::Stdio};
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let src = socket.local_addr()?;
    let dst = "127.0.0.1:53".parse()?;
    let owner = || super::linux_owner(Protocol::Udp, src, dst);
    let original = owner().unwrap();
    assert!(original.live());
    let mut child = Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(OwnedFd::from(socket.try_clone()?))
        .spawn()?;
    let shared = owner();
    assert!(child.wait()?.success());
    assert!(shared.is_none());
    assert_eq!(owner().unwrap().socket_id(), original.socket_id());
    drop(socket);
    let rebound = std::net::UdpSocket::bind(src)?;
    assert!(!original.live());
    assert_ne!(owner().unwrap().socket_id(), original.socket_id());
    drop(rebound);
    Ok(())
}

#[test]
#[ignore = "measures local procfs lookup cost without starting a tunnel"]
fn owner_burst() -> anyhow::Result<()> {
    let sockets = (0..8)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0"))
        .collect::<std::io::Result<Vec<_>>>()?;
    let queries: Vec<_> = sockets
        .iter()
        .cycle()
        .take(32)
        .map(|s| {
            (
                Protocol::Udp,
                s.local_addr().unwrap(),
                "127.0.0.1:53".parse().unwrap(),
            )
        })
        .collect();
    for _ in 0..3 {
        let start = std::time::Instant::now();
        let owners = super::lookup(std::path::Path::new("/proc/net"), &queries);
        assert_eq!(owners.len(), queries.len());
        assert!(owners.iter().all(|o| o.as_ref().is_some_and(|o| o.live())));
        for (owner, socket) in owners.iter().zip(sockets.iter().cycle()) {
            use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
            let inode = fs::metadata(format!("/proc/self/fd/{}", socket.as_raw_fd()))?.ino();
            assert_eq!(owner.as_ref().unwrap().socket_id(), Some(inode));
        }
        eprintln!("32 packets, 8 sockets: {:?}", start.elapsed());
    }
    Ok(())
}

fn namespaces() -> String {
    ["user", "mnt", "net"]
        .map(|name| {
            fs::read_link(format!("/proc/self/ns/{name}"))
                .unwrap()
                .display()
                .to_string()
        })
        .join(" ")
}

/// One trial of tests/tun_compare.py. Never select a desktop backend here.
#[tokio::test]
#[ignore = "started by tests/tun_compare.py inside disposable namespaces"]
async fn comparison_service() -> anyhow::Result<()> {
    let Ok(pid) = std::env::var("WAYLINE_TEST_APP_PID") else {
        return Ok(());
    };
    let instance = local::Instance::new(Some("bench"))?;
    let runtime = local::runtime(instance)?;
    let capture = namespace::capture(runtime.clone(), pid.parse()?)?;
    let mut listener = local::Listener::bind(instance)?;
    let server = Server::new(runtime.join("config.json"), capture)?;
    let server = std::sync::Arc::new(tokio::sync::Mutex::new(server));
    let (closed, mut eof) = tokio::sync::oneshot::channel();
    thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
        let _ = closed.send(());
    });
    eprintln!("comparison service ready");
    loop {
        tokio::select! {
            _ = &mut eof => return server.lock().await.stop().await,
            stream = listener.accept() => crate::serve(stream?, server.clone()).await?,
        }
    }
}

// Always spawn a fresh child. The child refuses to touch a link if even one
// namespace is shared, or if it sees anything besides an empty loopback.
#[test]
#[ignore = "requires unprivileged user namespaces and /dev/net/tun"]
fn isolated_tun() {
    let Ok(parent) = std::env::var("WAYLINE_PARENT_NAMESPACES") else {
        let status = Command::new("unshare")
            .args(["-Urnm", "--fork"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "capture::tunnel::linux::tests::isolated_tun",
                "--nocapture",
            ])
            .env("WAYLINE_PARENT_NAMESPACES", namespaces())
            .status()
            .unwrap();
        assert!(status.success());
        return;
    };
    let current = namespaces();
    assert_eq!(parent.split_whitespace().count(), 3);
    for (before, after) in parent.split_whitespace().zip(current.split_whitespace()) {
        assert_ne!(before, after);
    }
    let interfaces = fs::read_to_string("/proc/net/dev").unwrap();
    assert_eq!(interfaces.lines().skip(2).count(), 1);
    assert!(
        interfaces
            .lines()
            .nth(2)
            .unwrap()
            .trim_start()
            .starts_with("lo:")
    );
    eprintln!("Isolated child: {current}; parent: {parent}");
    assert!(
        Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap()
            .success()
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            for core in [Core::SingBox, Core::Concord] {
                timeout(Duration::from_secs(12), round_trip(core))
                    .await
                    .unwrap()
                    .unwrap();
            }
        });
}

async fn round_trip(core: Core) -> anyhow::Result<()> {
    let temp = std::env::temp_dir().join(format!("wayline-tun-{}-{core:?}", std::process::id()));
    fs::create_dir(&temp)?;
    let proxy = TcpListener::bind("127.0.0.1:0").await?;
    let datagrams = UdpSocket::bind("127.0.0.1:0").await?;
    let mut config = Config {
        default_core: Some(core),
        ..Config::default()
    };
    let profile = &mut config.profiles[0];
    let mut node = parse_one(&format!("socks5://{}", proxy.local_addr()?))?;
    node.id = "test".into();
    profile.proxies.push(node);
    profile.default_action = "block".into();
    profile.rules.push(Rule {
        name: "Only this application".into(),
        id: "app".into(),
        enabled: true,
        process: std::env::current_exe()?.display().to_string(),
        protocol: Protocol::Both,
        target: "192.0.2.2".into(),
        ports: "8080".into(),
        action: "test".into(),
    });
    assert!(namespace::capture(temp.clone(), std::process::id()).is_err());
    let (ready, resident) = tokio::sync::oneshot::channel();
    let (go, start) = std::sync::mpsc::channel();
    let (done, result) = tokio::sync::oneshot::channel();
    let (stop, stopped) = std::sync::mpsc::channel();
    let application = thread::spawn(move || {
        // SAFETY: these calls take no pointers and affect only this test thread.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        assert_ne!(
            fs::read_link("/proc/thread-self/ns/net").unwrap(),
            fs::read_link("/proc/self/ns/net").unwrap()
        );
        // SAFETY: gettid takes no arguments and returns the current thread ID.
        ready.send(unsafe { libc::gettid() } as u32).unwrap();
        start.recv().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        done.send(rt.block_on(client())).unwrap();
        stopped.recv().unwrap();
        assert_eq!(
            fs::read_to_string("/proc/thread-self/net/dev")
                .unwrap()
                .lines()
                .skip(2)
                .count(),
            1
        );
    });
    let capture = namespace::capture(temp.clone(), resident.await?)?;
    let mut server = Server::new(temp.join("config.json"), capture)?;
    server.commit(config).await?;
    server.start().await?;
    assert_eq!(server.summary()?["capture_backend"], "tun");
    assert!(server.pause(true).await.is_err());
    assert_eq!(server.summary()?["engine"], "running");
    go.send(())?;
    async fn client() -> anyhow::Result<()> {
        let mut tcp = TcpStream::connect("192.0.2.2:8080").await?;
        tcp.write_all(b"ping").await?;
        let mut packet = [0; 4];
        tcp.read_exact(&mut packet).await?;
        assert_eq!(&packet, b"pong");
        let udp = UdpSocket::bind("0.0.0.0:0").await?;
        udp.send_to(b"echo", "192.0.2.2:8080").await?;
        let (n, peer) = udp.recv_from(&mut packet).await?;
        assert_eq!(peer.to_string(), "192.0.2.2:8080");
        assert_eq!(&packet[..n], b"echo");
        // A new socket can have the same process, address and port. It must
        // not inherit a still-live association from the previous revision.
        let local = udp.local_addr()?;
        drop(udp);
        let rebound = UdpSocket::bind(local).await?;
        rebound.send_to(b"next", peer).await?;
        let (n, from) = rebound.recv_from(&mut packet).await?;
        assert_eq!(from, peer);
        assert_eq!(&packet[..n], b"next");
        // A zero-question DNS message gets a local FORMERR, so this also
        // checks the IPv6 route and reply path without an upstream resolver.
        let dns = UdpSocket::bind("[::]:0").await?;
        let resolver = "[2001:db8::53]:53";
        dns.send_to(&[0x12, 0x34, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0], resolver)
            .await?;
        let mut message = [0; 512];
        let (n, from) = dns.recv_from(&mut message).await?;
        assert_eq!(from.to_string(), resolver);
        assert_eq!(n, 12);
        assert_eq!(&message[..2], &[0x12, 0x34]);
        assert_eq!(message[3] & 15, 1);
        Ok::<_, anyhow::Error>(())
    }
    let peer = async {
        let mut first_association = None;
        for command in [1, 3, 3] {
            let (mut stream, _) = proxy.accept().await?;
            let mut greeting = [0; 2];
            stream.read_exact(&mut greeting).await?;
            stream
                .read_exact(&mut vec![0; greeting[1] as usize])
                .await?;
            stream.write_all(&[5, 0]).await?;
            let mut request = [0; 10];
            stream.read_exact(&mut request).await?;
            assert_eq!(request[1], command);
            let [hi, lo] = datagrams.local_addr()?.port().to_be_bytes();
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
                .await?;
            if command == 1 {
                assert_eq!(&request[4..], &[192, 0, 2, 2, 31, 144]);
                let mut data = [0; 4];
                stream.read_exact(&mut data).await?;
                assert_eq!(&data, b"ping");
                // Swap the actual dialer while this TCP stream is still open.
                // Its reply must arrive on the original connection. The next
                // UDP association must use the new revision.
                let mut next = server.store.config.clone();
                next.default_core = Some(match core {
                    Core::SingBox => Core::Concord,
                    Core::Concord => Core::SingBox,
                });
                server.commit(next).await?;
                let active = server.traffic.active();
                assert_eq!(active[0].selection.unwrap().core, core);
                assert_eq!(active[0].decision.revision, 1);
                stream.write_all(b"pong").await?;
            } else if first_association.is_none() {
                let mut data = [0; 64];
                let (n, from) = datagrams.recv_from(&mut data).await?;
                assert_eq!(&data[..n], b"\0\0\0\x01\xc0\0\x02\x02\x1f\x90echo");
                first_association = Some((stream, from));
                let udp = server
                    .traffic
                    .active()
                    .into_iter()
                    .find(|row| row.protocol == Protocol::Udp)
                    .unwrap();
                assert_ne!(udp.selection.unwrap().core, core);
                assert_eq!(udp.decision.revision, 2);
                let mut next = server.store.config.clone();
                next.default_core = Some(core);
                server.commit(next).await?;
                datagrams.send_to(&data[..n], from).await?;
            } else {
                let mut data = [0; 64];
                let (n, from) = datagrams.recv_from(&mut data).await?;
                assert_eq!(&data[..n], b"\0\0\0\x01\xc0\0\x02\x02\x1f\x90next");
                let (_, old) = first_association.as_ref().unwrap();
                assert_ne!(*old, from);
                // Deliver an old response after the local port was rebound.
                // The closed socket's relay must exit without forwarding it.
                datagrams
                    .send_to(b"\0\0\0\x01\xc0\0\x02\x02\x1f\x90late", old)
                    .await?;
                while server
                    .traffic
                    .active()
                    .iter()
                    .any(|row| row.protocol == Protocol::Udp && row.decision.revision == 2)
                {
                    tokio::task::yield_now().await;
                }
                datagrams.send_to(&data[..n], from).await?;
                let _ = stream.read_u8().await;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        result = result => result??,
        result = peer => { result?; anyhow::bail!("Proxy stopped early") },
    }
    let udp = server
        .traffic
        .active()
        .into_iter()
        .find(|row| row.protocol == Protocol::Udp && row.decision.revision == 3)
        .unwrap();
    assert_eq!(udp.selection.unwrap().core, core);
    server.stop().await?;
    stop.send(())?;
    application.join().unwrap();
    assert_eq!(server.summary()?["engine"], "stopped");
    fs::remove_dir_all(temp)?;
    eprintln!(
        "{core:?}: TCP survived core change, UDP rebind used a fresh association, IPv6 DNS passed; device removed"
    );
    Ok(())
}
