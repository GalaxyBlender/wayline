//! DNS transport used both by captured lookups and by the service itself.
use anyhow::{Context, Result, ensure};
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use wayline_policy::Protocol;

/// A service-side download or probe must never dial a synthetic address
/// returned to an application by the system VPN resolver.
pub async fn lookup(host: &str, port: u16) -> Result<std::vec::IntoIter<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)].into_iter());
    }
    if crate::egress::interface().is_none() || host.eq_ignore_ascii_case("localhost") {
        return Ok(tokio::net::lookup_host((host, port))
            .await?
            .collect::<Vec<_>>()
            .into_iter());
    }
    let resolver =
        crate::egress::resolver(([10, 73, 0, 2], 53).into()).context("No uplink DNS server")?;
    let lookup = async |ty| -> Result<Vec<SocketAddr>> {
        let mut query = Message::query();
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(Name::from_ascii(host)?, ty));
        let bytes = query.to_vec()?;
        let mut reply = Message::from_vec(&system(resolver, Protocol::Udp, &bytes, &query).await?)?;
        if reply.metadata.truncation {
            reply = Message::from_vec(&system(resolver, Protocol::Tcp, &bytes, &query).await?)?;
        }
        Ok(addresses(&query, &reply)
            .map(|(ip, _)| SocketAddr::new(ip, port))
            .collect())
    };
    let (v4, v6) = tokio::join!(lookup(RecordType::A), lookup(RecordType::AAAA));
    let results = match (v4, v6) {
        (Ok(mut v4), Ok(v6)) => {
            v4.extend(v6);
            v4
        }
        (Ok(addrs), Err(_)) | (Err(_), Ok(addrs)) if !addrs.is_empty() => addrs,
        (Err(a), Err(aaaa)) => {
            return Err(a.context(format!("Uplink AAAA lookup also failed: {aaaa:#}")));
        }
        (Err(error), _) | (_, Err(error)) => return Err(error),
    };
    ensure!(!results.is_empty(), "No uplink DNS answer");
    Ok(results.into_iter())
}

pub fn addresses(query: &Message, reply: &Message) -> impl Iterator<Item = (IpAddr, u32)> {
    let mut results = Vec::new();
    if reply.metadata.truncation
        || reply.metadata.response_code != ResponseCode::NoError
        || query.queries.len() != 1
    {
        return results.into_iter();
    }
    let question = &query.queries[0];
    let mut name = question.name().clone();
    let mut ttl = 600;
    for _ in 0..8 {
        let Some(alias) = reply
            .answers
            .iter()
            .find(|record| record.name == name && matches!(record.data, RData::CNAME(_)))
        else {
            break;
        };
        if let RData::CNAME(cname) = &alias.data {
            ttl = ttl.min(alias.ttl);
            name = cname.0.clone();
        }
    }
    for record in &reply.answers {
        if record.name != name
            || record.dns_class != DNSClass::IN
            || record.record_type() != question.query_type()
        {
            continue;
        }
        let address = match record.data {
            RData::A(ip) => IpAddr::V4(ip.0),
            RData::AAAA(ip) => IpAddr::V6(ip.0),
            _ => continue,
        };
        results.push((address.to_canonical(), ttl.min(record.ttl)));
    }
    results.into_iter()
}

pub async fn system(
    resolver: SocketAddr,
    protocol: Protocol,
    bytes: &[u8],
    query: &Message,
) -> Result<Vec<u8>> {
    let resolver = crate::egress::resolver(resolver).context("No physical DNS server")?;
    let packet = timeout(Duration::from_secs(3), async {
        if protocol == Protocol::Tcp {
            let mut upstream = crate::egress::tcp(resolver).await?;
            write_message(&mut upstream, bytes).await?;
            return read_message(&mut upstream)
                .await?
                .context("DNS resolver closed the stream");
        }
        let socket = crate::egress::udp(resolver).await?;
        socket.send(bytes).await?;
        let mut reply = vec![0; 65535];
        let len = socket.recv(&mut reply).await?;
        reply.truncate(len);
        Ok::<_, anyhow::Error>(reply)
    })
    .await
    .context("System DNS timed out")??;
    validate_response(query, &packet)?;
    Ok(packet)
}

pub fn validate_response(query: &Message, bytes: &[u8]) -> Result<()> {
    let reply = Message::from_vec(bytes)?;
    ensure!(
        reply.metadata.message_type == MessageType::Response
            && reply.metadata.id == query.metadata.id
            && reply.queries == query.queries,
        "DNS reply does not match the query"
    );
    Ok(())
}

pub async fn read_message(reader: &mut (impl AsyncRead + Unpin)) -> Result<Option<Vec<u8>>> {
    let mut length = [0; 2];
    if reader.read(&mut length[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut length[1..]).await?;
    let mut packet = vec![0; usize::from(u16::from_be_bytes(length))];
    reader.read_exact(&mut packet).await?;
    Ok(Some(packet))
}

pub async fn write_message(writer: &mut (impl AsyncWrite + Unpin), packet: &[u8]) -> Result<()> {
    writer.write_u16(u16::try_from(packet.len())?).await?;
    writer.write_all(packet).await?;
    Ok(())
}
