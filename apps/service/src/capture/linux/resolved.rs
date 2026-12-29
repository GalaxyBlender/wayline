//! Lookups that applications make through systemd-resolved.

use crate::capture::{
    Identity, MAX_FLOWS,
    dns::{Origin, Resolver, allows_delegation, wants_alias},
    routing::Session,
};
use anyhow::{Context, Result, ensure};
use hickory_proto::rr::Name;
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::linux::net::SocketAddrExt,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    task::JoinSet,
    time::timeout,
};
use wayline_linux_abi::control::RESOLVED_SOCKET;

const MAX_FRAME: u64 = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);
const HOSTNAME: &str = "io.systemd.Resolve.ResolveHostname";
const IPV4: i64 = libc::AF_INET as i64;
const IPV6: i64 = libc::AF_INET6 as i64;

pub fn bind(port: u16) -> Result<Option<(UnixListener, String)>> {
    if !std::path::Path::new(RESOLVED_SOCKET).exists() {
        return Ok(None);
    }
    let name = format!("wayline-resolve-{}-{port}", std::process::id());
    let address = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
    let listener = std::os::unix::net::UnixListener::bind_addr(&address)?;
    listener.set_nonblocking(true)?;
    Ok(Some((UnixListener::from_std(listener)?, name)))
}

pub async fn serve(listener: Option<UnixListener>, session: Arc<Session>) -> Result<()> {
    let Some(listener) = listener else {
        return Ok(());
    };
    let mut clients = JoinSet::new();
    loop {
        let client = tokio::select! {
            _ = clients.join_next(), if !clients.is_empty() => continue,
            connection = listener.accept() => connection?.0,
        };
        if clients.len() >= MAX_FLOWS {
            continue;
        }
        let session = session.clone();
        clients.spawn(async move {
            if let Err(error) = relay(client, &session).await {
                tracing::debug!(%error, "Resolver request failed");
            }
        });
    }
}

async fn relay(client: UnixStream, session: &Session) -> Result<()> {
    let peer = client.peer_cred()?;
    // SAFETY: geteuid takes no arguments.
    let uid = unsafe { libc::geteuid() };
    ensure!(
        peer.uid() == uid,
        "Resolver relay peer belongs to another user"
    );
    let identity = peer
        .pid()
        .and_then(|pid| u32::try_from(pid).ok())
        .and_then(Identity::read);
    let mut client = BufReader::new(client);
    let mut upstream = None;
    while let Some(packet) = read_frame(&mut client).await? {
        let request: Value = serde_json::from_slice(&packet)?;
        let hostname = if request["method"].as_str() == Some(HOSTNAME) {
            request["parameters"]["name"]
                .as_str()
                .and_then(|name| Name::from_utf8(name).ok())
                .map(|name| name.to_ascii().trim_end_matches('.').to_ascii_lowercase())
        } else {
            None
        };
        let oneway = request["oneway"].as_bool() == Some(true);
        if session.enabled.load(Relaxed)
            && identity.is_none()
            && let Some(host) = hostname.as_deref()
            && host.parse::<IpAddr>().is_err()
        {
            let rules = crate::upstream::current(&session.ruleset);
            if allows_delegation(rules.policy.dns(), host)
                && rules.policy.unknown_owner_needs_remote_dns(host)
            {
                if !oneway {
                    write_frame(
                        client.get_mut(),
                        br#"{"error":"io.systemd.Resolve.NoNameServers","parameters":{}}"#,
                    )
                    .await?;
                }
                continue;
            }
        }
        if session.enabled.load(Relaxed)
            && !oneway
            && request["more"].as_bool() != Some(true)
            && let (Some(identity), Some(hostname)) = (&identity, hostname.as_deref())
            && hostname.parse::<IpAddr>().is_err()
            && wants_alias(&session.ruleset, identity, hostname)
        {
            let response = match synthesize(&session.dns, identity, hostname, &request) {
                Ok(response) => response,
                Err(error) => {
                    tracing::debug!(%error, "Could not allocate resolver address");
                    json!({"error": "io.systemd.Resolve.NoNameServers", "parameters": {}})
                }
            };
            write_frame(client.get_mut(), &serde_json::to_vec(&response)?).await?;
            continue;
        }

        let upstream = match &mut upstream {
            Some(stream) => stream,
            slot => slot.insert(BufReader::new(UnixStream::connect(RESOLVED_SOCKET).await?)),
        };
        write_frame(upstream.get_mut(), &packet).await?;
        if oneway {
            continue;
        }
        loop {
            let response = read_frame(upstream)
                .await?
                .context("System resolver closed the stream")?;
            let parsed: Value = serde_json::from_slice(&response)?;
            if let (Some(identity), Some(hostname)) = (&identity, hostname.as_deref()) {
                session
                    .dns
                    .remember_native(identity.key, hostname, addresses(&parsed));
            }
            write_frame(client.get_mut(), &response).await?;
            if parsed["continues"].as_bool() != Some(true) {
                break;
            }
        }
    }
    Ok(())
}

fn synthesize(
    dns: &Resolver,
    identity: &Identity,
    hostname: &str,
    request: &Value,
) -> Result<Value> {
    let family = request["parameters"]["family"].as_i64().unwrap_or_default();
    ensure!(
        matches!(family, 0 | IPV4 | IPV6),
        "Unsupported address family"
    );
    let ifindex = request["parameters"]["ifindex"]
        .as_u64()
        .unwrap_or_default()
        .try_into()?;
    let flags = request["parameters"]["flags"].as_u64().unwrap_or_default();
    let mut addresses = Vec::new();
    for requested in [IPV4, IPV6] {
        if family != 0 && family != requested {
            continue;
        }
        let mut local = request.clone();
        local["parameters"]["family"] = json!(requested);
        let origin = Origin::Native {
            ifindex,
            flags,
            packet: serde_json::to_vec(&local)?,
        };
        let address = dns.allocate(identity, hostname, requested == IPV6, origin)?;
        let octets = match address {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        addresses.push(json!({"family": requested, "address": octets}));
    }
    Ok(json!({"parameters": {"addresses": addresses, "name": hostname, "flags": 0}}))
}

fn addresses(response: &Value) -> impl Iterator<Item = IpAddr> {
    response["parameters"]["addresses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let octets = entry["address"]
                .as_array()?
                .iter()
                .map(|value| u8::try_from(value.as_u64()?).ok())
                .collect::<Option<Vec<_>>>()?;
            match entry["family"].as_i64()? {
                IPV4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(octets).ok()?).into()),
                IPV6 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(octets).ok()?).into()),
                _ => None,
            }
        })
}

pub async fn resolve_address(request: &[u8]) -> Result<IpAddr> {
    timeout(TIMEOUT, async {
        let mut upstream = BufReader::new(UnixStream::connect(RESOLVED_SOCKET).await?);
        write_frame(upstream.get_mut(), request).await?;
        let bytes = read_frame(&mut upstream)
            .await?
            .context("System resolver closed the stream")?;
        let response: Value = serde_json::from_slice(&bytes)?;
        addresses(&response).next().with_context(|| {
            format!(
                "System resolver returned no address: {}",
                response["error"].as_str().unwrap_or("no data")
            )
        })
    })
    .await
    .context("System resolver timed out")?
}

async fn read_frame(stream: &mut BufReader<UnixStream>) -> Result<Option<Vec<u8>>> {
    let mut packet = Vec::new();
    let mut reader = stream.take(MAX_FRAME);
    if timeout(TIMEOUT, reader.read_until(0, &mut packet)).await?? == 0 {
        return Ok(None);
    }
    ensure!(packet.pop() == Some(0), "Invalid resolver frame");
    Ok(Some(packet))
}

async fn write_frame(stream: &mut UnixStream, packet: &[u8]) -> Result<()> {
    timeout(TIMEOUT, async {
        stream.write_all(packet).await?;
        stream.write_all(&[0]).await
    })
    .await?
    .context("Write resolver frame")
}
