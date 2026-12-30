use super::{
    Traffic,
    routing::{Captured, select_route},
    tcp::{exchange, relay_tcp},
};
use crate::{outbound::parse_one, upstream::Ruleset};
use std::{
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{
        AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
        DuplexStream, ReadBuf, copy_bidirectional, duplex,
    },
    net::{TcpListener, TcpStream},
    time::timeout,
};
use wayline_policy::{Config, DnsEvidence, Flow, Protocol, Rule};

fn probe(target: SocketAddr) -> Captured {
    Captured {
        target,
        pid: 0,
        identity: None,
        hostname: None,
    }
}

#[test]
fn aliases_are_private_to_the_android_user_and_package_uid() -> anyhow::Result<()> {
    let counter = std::env::temp_dir().join(format!("wayline-alias-test-{}", std::process::id()));
    let resolver = super::dns::Resolver::new(counter.clone());
    let package = |uid, name: &str| super::Identity::package(uid, name.into()).unwrap();
    let personal = package(10123, "org.example.browser");
    let work = package(1010123, "org.example.browser");
    let other = package(10124, "org.example.mail");
    for ipv6 in [false, true] {
        let allocate = |owner| {
            resolver.allocate(
                owner,
                "internal.example",
                ipv6,
                super::dns::Origin::Wire {
                    server: "192.0.2.1:53".parse().unwrap(),
                    protocol: Protocol::Udp,
                    packet: vec![],
                },
            )
        };
        let addr = allocate(&personal)?;
        assert_eq!(addr, allocate(&personal)?);
        assert_ne!(addr, allocate(&work)?);
        assert_eq!(
            resolver.alias(Some(&personal), addr).unwrap().0,
            "internal.example"
        );
        for identity in [None, Some(&work), Some(&other)] {
            assert!(resolver.alias(identity, addr).is_none());
        }
    }
    std::fs::remove_file(counter)?;
    Ok(())
}

#[test]
fn uncertain_socket_ownership_only_stops_ambiguous_routes() {
    let mut config = Config::default();
    let profile = &mut config.profiles[0];
    profile.rules.push(Rule {
        id: "private".into(),
        name: "Private".into(),
        enabled: true,
        process: "org.example.work".into(),
        target: "*.example".into(),
        ports: "443".into(),
        protocol: Protocol::Tcp,
        action: "block".into(),
    });
    let policy = wayline_policy::Policy::compile(profile, &[], 1).unwrap();
    let mut facts = Flow {
        process: "",
        executable: None,
        address: None,
        hostname: Some("api.example"),
        dns: DnsEvidence::Provided,
        port: 443,
        protocol: Protocol::Tcp,
    };
    assert!(policy.requires_identity(&facts, &policy.decide(&facts)));
    facts.port = 80;
    assert!(!policy.requires_identity(&facts, &policy.decide(&facts)));
    facts.port = 443;
    facts.process = "org.example.work";
    assert!(matches!(
        policy.decide(&facts).route,
        wayline_policy::Route::Block
    ));
    facts.process = "org.example.reader";
    assert!(matches!(
        policy.decide(&facts).route,
        wayline_policy::Route::Direct
    ));
    facts.process = "";
    profile.rules[0].action = "direct".into();
    let policy = wayline_policy::Policy::compile(profile, &[], 2).unwrap();
    assert!(!policy.requires_identity(&facts, &policy.decide(&facts)));

    profile.rules[0].target = "192.0.2.0/24".into();
    profile.rules[0].action = "block".into();
    let policy = wayline_policy::Policy::compile(profile, &[], 3).unwrap();
    assert!(policy.requires_identity(&facts, &policy.decide(&facts)));
    facts.address = Some("198.51.100.1".parse().unwrap());
    assert!(!policy.requires_identity(&facts, &policy.decide(&facts)));
    facts.address = Some("192.0.2.1".parse().unwrap());
    assert!(policy.requires_identity(&facts, &policy.decide(&facts)));
}

#[tokio::test]
async fn missing_owner_does_not_disclose_a_remote_dns_name() -> anyhow::Result<()> {
    let mut config = Config::default();
    let mut proxy = parse_one("socks5h://127.0.0.1:1080")?;
    proxy.id = "private".into();
    let profile = &mut config.profiles[0];
    profile.proxies.push(proxy);
    profile.rules.push(Rule {
        id: "work".into(),
        name: "Work".into(),
        enabled: true,
        process: "org.example.work".into(),
        protocol: Protocol::Both,
        target: "*.example".into(),
        ports: "*".into(),
        action: "private".into(),
    });
    let rules = std::sync::RwLock::new(std::sync::Arc::new(Ruleset::open(&config, None)?));
    let wire = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let resolver = super::dns::Resolver::new(std::path::PathBuf::new());
    let response = timeout(
        Duration::from_secs(1),
        resolver.answer(
            &rules,
            &probe(wire.local_addr()?),
            Protocol::Udp,
            b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x03api\x07example\0\0\x01\0\x01",
        ),
    )
    .await??;
    assert_eq!(&response[..2], &[0x12, 0x34]);
    assert_eq!(response[3] & 15, 2); // SERVFAIL
    assert!(
        timeout(Duration::from_millis(50), wire.recv_from(&mut [0; 512]))
            .await
            .is_err()
    );
    let profile = &mut config.profiles[0];
    let mut direct = profile.rules[0].clone();
    direct.id = "public".into();
    direct.process = "*".into();
    direct.action = "direct".into();
    profile.rules.insert(0, direct);
    let policy = wayline_policy::Policy::compile(profile, &[], 2)?;
    assert!(!policy.unknown_owner_needs_remote_dns("api.example"));
    profile.rules[0].ports = "80".into();
    let policy = wayline_policy::Policy::compile(profile, &[], 3)?;
    assert!(policy.unknown_owner_needs_remote_dns("api.example"));
    Ok(())
}

#[tokio::test]
async fn xhttp_carries_vless_over_http2() -> anyhow::Result<()> {
    for mode in ["stream-one", "stream-up", "packet-up"] {
        xhttp_round_trip(mode).await?;
    }
    Ok(())
}

async fn xhttp_round_trip(mode: &str) -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut proxy = parse_one(&format!(
        "vless://00000000-0000-0000-0000-000000000001@{}?type=xhttp&host=edge.example&path=%2Fway%2F&mode={mode}",
        listener.local_addr()?
    ))?;
    proxy.id = "edge".into();
    let mut config = Config::default();
    config.profiles[0].proxies.push(proxy);
    let rules = Ruleset::open(&config, None)?;
    let node = rules.proxy("edge").unwrap();
    assert_eq!(
        node.selection().unwrap().core,
        wayline_policy::Core::Concord
    );
    let client = async {
        let mut stream =
            crate::upstream::connect("127.0.0.1:8080".parse()?, None, Some(&node)).await?;
        stream.write_all(b"ping").await?;
        stream.flush().await?;
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"pong");
        Ok::<_, anyhow::Error>(())
    };
    // A minimal independent peer: check the HTTP request and the complete
    // VLESS header before returning the version, empty addons and payload.
    let peer = async {
        let mut conn = h2::server::handshake(listener.accept().await?.0).await?;
        let (requests, mut incoming) = tokio::sync::mpsc::channel(4);
        let drive = async {
            while let Some(stream) = conn.accept().await {
                requests.send(stream?).await.unwrap();
            }
            anyhow::bail!("XHTTP connection ended before the reply")
        };
        let exchange = async {
            let mut download = None;
            let mut path = "/way/".to_owned();
            if mode != "stream-one" {
                let (get, response) = incoming.recv().await.unwrap();
                assert_eq!(get.method(), "GET");
                assert_eq!(get.uri().host(), Some("edge.example"));
                path = get.uri().path().to_owned();
                let session = path.strip_prefix("/way/").unwrap();
                assert!(!session.is_empty() && !session.contains('/'));
                download = Some(response);
            }
            let mut received = Vec::new();
            let mut sequence = 0;
            while received.len() < 30 {
                let (post, mut response) = incoming.recv().await.unwrap();
                assert_eq!(post.method(), "POST");
                assert_eq!(post.uri().host(), Some("edge.example"));
                let expected = if mode == "packet-up" {
                    format!("{path}/{sequence}")
                } else {
                    path.clone()
                };
                assert_eq!(post.uri().path(), expected);
                let mut body = post.into_body();
                while let Some(chunk) = body.data().await {
                    received.extend_from_slice(&chunk?);
                    if mode != "packet-up" && received.len() >= 30 {
                        break;
                    }
                }
                if mode == "stream-one" {
                    download = Some(response);
                } else {
                    response.send_response(hyper::Response::new(()), true)?;
                }
                if mode != "packet-up" {
                    break;
                }
                sequence += 1;
            }
            assert_eq!(&received[..16], &[0; 16]);
            assert_eq!(&received[16..], b"\x01\0\x01\x1f\x90\x01\x7f\0\0\x01ping");
            let mut send = download
                .unwrap()
                .send_response(hyper::Response::new(()), false)?;
            send.send_data(hyper::body::Bytes::from_static(b"\0\0pong"), true)?;
            std::future::pending::<anyhow::Result<()>>().await
        };
        tokio::select! {
            result = drive => result,
            result = exchange => result,
        }
    };
    tokio::select! {
        result = client => result,
        result = peer => result,
        _ = tokio::time::sleep(Duration::from_secs(5)) => anyhow::bail!("XHTTP {mode} timed out"),
    }
}

#[tokio::test]
async fn tcp_routes_use_only_the_selected_upstream() -> anyhow::Result<()> {
    for fixture in [
        RouteFixture::Direct,
        RouteFixture::Socks,
        RouteFixture::Http,
        RouteFixture::Outbound,
        RouteFixture::Block,
        RouteFixture::Reject,
    ] {
        timeout(Duration::from_secs(5), exercise(fixture, None)).await??;
        timeout(
            Duration::from_secs(5),
            exercise(fixture, Some(wayline_policy::Core::Concord)),
        )
        .await??;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum RouteFixture {
    Direct,
    Socks,
    Http,
    /// VLESS without encryption.
    Outbound,
    Block,
    Reject,
}

async fn exercise(
    fixture: RouteFixture,
    default_core: Option<wayline_policy::Core>,
) -> anyhow::Result<()> {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = target.local_addr()?;
    let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut config = Config {
        default_core,
        revision: 42,
        ..Config::default()
    };
    let profile = &mut config.profiles[0];
    let action = match fixture {
        RouteFixture::Direct => "direct",
        RouteFixture::Block => "block",
        _ => {
            let address = proxy.local_addr()?;
            let mut upstream = parse_one(&match fixture {
                RouteFixture::Socks => format!("socks5://{address}"),
                RouteFixture::Outbound => {
                    format!("vless://00000000-0000-0000-0000-000000000001@{address}")
                }
                _ => format!("http://{address}"),
            })?;
            upstream.id = "proxy".into();
            upstream.name = "Loopback proxy".into();
            profile.proxies.push(upstream);
            "proxy"
        }
    };
    profile.rules.push(Rule {
        id: "fixture".into(),
        name: "Fixture".into(),
        enabled: true,
        process: "probe".into(),
        target: Ipv4Addr::LOCALHOST.to_string(),
        ports: address.port().to_string(),
        protocol: Protocol::Tcp,
        action: action.into(),
    });
    let ruleset = Ruleset::open(&config, None)?;
    let (decision, upstream) = select_route(
        &ruleset,
        &Flow {
            process: "probe",
            executable: None,
            address: Some(address.ip()),
            hostname: None,
            dns: DnsEvidence::Unknown,
            port: address.port(),
            protocol: Protocol::Tcp,
        },
    )?;
    assert_eq!(decision.rule_id.as_deref(), Some("fixture"));
    let traffic = Traffic::default();
    let selection = upstream.as_ref().and_then(|node| node.selection());
    let flow = traffic.begin(&probe(address), decision, selection, Protocol::Tcp);
    assert_eq!(
        traffic
            .active()
            .first()
            .and_then(|row| row.selection)
            .map(|s| s.core),
        upstream
            .as_ref()
            .map(|_| default_core.unwrap_or(wayline_policy::Core::SingBox)),
    );
    let (mut client, captured) = duplex(1024);
    let succeeds = !matches!(fixture, RouteFixture::Block | RouteFixture::Reject);
    tokio::try_join!(
        async {
            if succeeds {
                client.write_all(b"probe").await?;
                client.shutdown().await?;
            }
            let mut response = Vec::new();
            client.read_to_end(&mut response).await?;
            assert_eq!(response, if succeeds { &b"target"[..] } else { &[] });
            Ok::<_, anyhow::Error>(())
        },
        async {
            relay_tcp(captured, Ok((address, None)), upstream.as_ref(), flow).await;
            Ok(())
        },
        async {
            if succeeds {
                let (mut request, _) = target.accept().await?;
                let mut payload = Vec::new();
                request.read_to_end(&mut payload).await?;
                assert_eq!(payload, b"probe");
                request.write_all(b"target").await?;
                request.shutdown().await?;
            }
            Ok(())
        },
        async {
            if upstream.is_some() {
                let (request, _) = proxy.accept().await?;
                serve_proxy(fixture, request, address).await?;
            }
            Ok(())
        },
    )?;
    if !succeeds {
        assert!(
            timeout(Duration::from_millis(50), target.accept())
                .await
                .is_err()
        );
    }
    if upstream.is_none() {
        assert!(
            timeout(Duration::from_millis(50), proxy.accept())
                .await
                .is_err()
        );
    }
    let records = traffic.connections();
    assert_eq!(records.len(), 1);
    assert!(
        !records[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("private-response")
    );
    assert_eq!(records[0].decision.revision, 42);
    assert_eq!(
        records[0].status,
        match fixture {
            RouteFixture::Block => "blocked",
            RouteFixture::Reject => "failed",
            _ => "closed",
        }
    );
    assert_eq!(
        traffic.summary()["proxy_bytes"],
        if succeeds && upstream.is_some() {
            11
        } else {
            0
        },
    );
    Ok(())
}

/// A proxied stream of a protocol that can't signal the end of a request.
struct NoHalfClose(DuplexStream);

impl AsyncRead for NoHalfClose {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buffer)
    }
}

impl AsyncWrite for NoHalfClose {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Err(std::io::ErrorKind::Unsupported.into()))
    }
}

#[tokio::test(start_paused = true)]
async fn responses_arrive_when_the_request_end_cannot_be_signaled() -> anyhow::Result<()> {
    for target_closes in [true, false] {
        let traffic = Traffic::default();
        let ruleset = Ruleset::open(&Config::default(), None)?;
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let (decision, _) = select_route(
            &ruleset,
            &Flow {
                process: "probe",
                executable: None,
                address: Some(address.ip()),
                hostname: None,
                dns: DnsEvidence::Unknown,
                port: address.port(),
                protocol: Protocol::Tcp,
            },
        )?;
        let flow = traffic.begin(&probe(address), decision, None, Protocol::Tcp);
        let (mut client, captured) = duplex(1024);
        let (upstream, mut target) = duplex(1024);
        tokio::try_join!(
            async {
                client.write_all(b"probe").await?;
                client.shutdown().await?;
                let mut response = String::new();
                client.read_to_string(&mut response).await?;
                assert_eq!(response, "slow target");
                Ok::<_, anyhow::Error>(())
            },
            async {
                exchange(captured, NoHalfClose(upstream), true, flow).await;
                Ok(())
            },
            async {
                let mut request = [0; 5];
                target.read_exact(&mut request).await?;
                assert_eq!(&request, b"probe");
                for part in [&b"slow "[..], b"target"] {
                    tokio::time::sleep(Duration::from_secs(20)).await;
                    target.write_all(part).await?;
                }
                if target_closes {
                    target.shutdown().await?;
                } else {
                    // The relay gives up on a silent target.
                    assert_eq!(target.read(&mut request).await?, 0);
                }
                Ok(())
            },
        )?;
        assert_eq!(traffic.connections()[0].status, "closed");
    }
    Ok(())
}

async fn serve_proxy(
    fixture: RouteFixture,
    stream: TcpStream,
    target: SocketAddr,
) -> anyhow::Result<()> {
    let mut stream = BufReader::new(stream);
    if matches!(fixture, RouteFixture::Socks) {
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await?;
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).await?;
        let mut request = [0; 10];
        stream.read_exact(&mut request).await?;
        assert_eq!(&request[..8], &[5, 1, 0, 1, 127, 0, 0, 1]);
        assert_eq!(request[8..], target.port().to_be_bytes());
        stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    } else if matches!(fixture, RouteFixture::Outbound) {
        // Version, UUID, no addons, TCP, port, IPv4 address.
        let mut request = [0; 26];
        stream.read_exact(&mut request).await?;
        assert_eq!(request[16..19], [1, 0, 1]);
        assert_eq!(request[19..21], target.port().to_be_bytes());
        assert_eq!(request[21..], [1, 127, 0, 0, 1]);
        stream.write_all(&[0, 0]).await?;
    } else {
        let mut line = String::new();
        stream.read_line(&mut line).await?;
        assert_eq!(line, format!("CONNECT {target} HTTP/1.1\r\n"));
        loop {
            line.clear();
            assert_ne!(stream.read_line(&mut line).await?, 0);
            if line == "\r\n" {
                break;
            }
        }
        if matches!(fixture, RouteFixture::Reject) {
            stream
                .write_all(b"HTTP/1.1 502 private-response\r\n\r\n")
                .await?;
            return Ok(());
        }
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
    }
    let mut upstream = TcpStream::connect(target).await?;
    copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}
