use super::{
    Traffic,
    routing::select_route,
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
        timeout(Duration::from_secs(5), exercise(fixture)).await??;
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

async fn exercise(fixture: RouteFixture) -> anyhow::Result<()> {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = target.local_addr()?;
    let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut config = Config {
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
    let flow = traffic.begin("probe".into(), None, 0, address, decision, Protocol::Tcp);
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
        let flow = traffic.begin("probe".into(), None, 0, address, decision, Protocol::Tcp);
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
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                .await?;
            return Ok(());
        }
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
    }
    let mut upstream = TcpStream::connect(target).await?;
    copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}
