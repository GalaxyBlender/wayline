//! Answers the DNS queries of captured applications and remembers the results.

use super::{Identity, Process, routing::Captured};
use anyhow::{Context, Result, ensure};
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{
        DNSClass, RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use std::{
    collections::HashMap,
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use wayline_policy::{DnsEvidence, DnsMode, DnsSettings, Protocol};

use crate::{
    https,
    upstream::{Resolve, Ruleset, Upstream, current},
};

pub const DNS_PORT: u16 = 53;
const TTL: u32 = 60;
const LIMIT: usize = 8192;
const FIRST_ALIAS: u32 = 1;
const LAST_ALIAS: u32 = 131_070;
const RESERVATION: u32 = 64;
const ULA: [u16; 4] = [0xfd6a, 0xf04b, 0x7a28, 0x5759];

struct Candidate {
    name: String,
    source: DnsEvidence,
    expires: Instant,
}

struct Cache {
    names: HashMap<(Process, IpAddr), Vec<Candidate>>,
    aliases: HashMap<IpAddr, Alias>,
    allocated: HashMap<AliasKey, IpAddr>,
    next: u32,
    reserved_through: u32,
    counter: PathBuf,
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct AliasKey {
    instance: Process,
    hostname: String,
    ipv6: bool,
    scope: ResolverScope,
}

#[derive(Clone, Eq, Hash, PartialEq)]
enum ResolverScope {
    Wire {
        server: SocketAddr,
        tcp: bool,
    },
    #[cfg(target_os = "linux")]
    Native {
        ifindex: u32,
        flags: u64,
    },
}

#[derive(Clone)]
pub enum Origin {
    Wire {
        server: SocketAddr,
        protocol: Protocol,
        packet: Vec<u8>,
    },
    /// A request to systemd-resolved.
    #[cfg(target_os = "linux")]
    Native {
        ifindex: u32,
        flags: u64,
        packet: Vec<u8>,
    },
}

impl Origin {
    fn scope(&self) -> ResolverScope {
        match self {
            Self::Wire {
                server, protocol, ..
            } => ResolverScope::Wire {
                server: *server,
                tcp: *protocol == Protocol::Tcp,
            },
            #[cfg(target_os = "linux")]
            Self::Native { ifindex, flags, .. } => ResolverScope::Native {
                ifindex: *ifindex,
                flags: *flags,
            },
        }
    }

    fn packet(&self) -> &[u8] {
        match self {
            Self::Wire { packet, .. } => packet,
            #[cfg(target_os = "linux")]
            Self::Native { packet, .. } => packet,
        }
    }

    pub async fn resolve(&self, ruleset: &RwLock<Arc<Ruleset>>) -> Result<(IpAddr, DnsEvidence)> {
        match self {
            Self::Wire {
                server,
                protocol,
                packet,
            } => {
                let query = Message::from_vec(packet)?;
                let (mut response, source) =
                    lookup(ruleset, *server, *protocol, packet, &query).await?;
                if matches!(source, DnsEvidence::System)
                    && *protocol == Protocol::Udp
                    && Message::from_vec(&response)?.metadata.truncation
                {
                    response = system(*server, Protocol::Tcp, packet, &query).await?;
                }
                addresses(&query, &Message::from_vec(&response)?)
                    .next()
                    .map(|(ip, _)| (ip, source))
                    .context("DNS resolver returned no address")
            }
            #[cfg(target_os = "linux")]
            Self::Native { packet, .. } => super::linux::resolve_address(packet)
                .await
                .map(|ip| (ip, DnsEvidence::System)),
        }
    }
}

struct Alias {
    key: AliasKey,
    origin: Arc<Origin>,
    expires: Instant,
}

pub struct Resolver(Mutex<Cache>);

impl Resolver {
    pub fn new(counter: PathBuf) -> Self {
        Self(Mutex::new(Cache {
            names: HashMap::new(),
            aliases: HashMap::new(),
            allocated: HashMap::new(),
            next: 0,
            reserved_through: 0,
            counter,
        }))
    }

    pub fn alias(
        &self,
        identity: Option<&Identity>,
        address: IpAddr,
    ) -> Option<(String, Arc<Origin>)> {
        let instance = identity?.instance();
        let cache = self.0.lock().expect("DNS cache");
        let alias = cache.aliases.get(&address)?;
        (alias.expires > Instant::now() && alias.key.instance == instance)
            .then(|| (alias.key.hostname.clone(), alias.origin.clone()))
    }

    /// Keeps the answer that a process got from the system's own resolver.
    #[cfg(any(target_os = "linux", windows))]
    pub fn remember_native(
        &self,
        process: Process,
        hostname: &str,
        addresses: impl Iterator<Item = IpAddr>,
    ) {
        let mut cache = self.0.lock().expect("DNS cache");
        cache.make_room();
        for address in addresses {
            cache.remember(process, address, hostname, DnsEvidence::System, TTL);
        }
    }

    pub fn evidence(
        &self,
        process: Option<Process>,
        address: IpAddr,
    ) -> (Option<String>, DnsEvidence) {
        let mut cache = self.0.lock().expect("DNS cache");
        let Some(names) = process.and_then(|process| cache.names.get_mut(&(process, address)))
        else {
            return (None, DnsEvidence::Unknown);
        };
        names.retain(|item| item.expires > Instant::now());
        match names.as_slice() {
            [] => (None, DnsEvidence::Unknown),
            [only] => (Some(only.name.clone()), only.source),
            _ => (None, DnsEvidence::Ambiguous),
        }
    }

    pub async fn answer(
        &self,
        ruleset: &RwLock<Arc<Ruleset>>,
        captured: &Captured,
        protocol: Protocol,
        bytes: &[u8],
    ) -> Result<Vec<u8>> {
        let resolver = captured.target;
        let identity = captured.identity.as_ref();
        let query = Message::from_vec(bytes)?;
        ensure!(
            query.metadata.message_type == MessageType::Query
                && query.metadata.op_code == OpCode::Query,
            "Invalid DNS query"
        );
        let [question] = query.queries.as_slice() else {
            return Ok(
                Message::error_msg(query.metadata.id, OpCode::Query, ResponseCode::FormErr)
                    .to_vec()?,
            );
        };
        let hostname = question
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if identity.is_none() {
            let rules = current(ruleset);
            if !matches!(rules.policy.dns().mode, DnsMode::ProxyQuery)
                && allows_delegation(rules.policy.dns(), &hostname)
                && rules.policy.unknown_owner_needs_remote_dns(&hostname)
            {
                return Ok(Message::error_msg(
                    query.metadata.id,
                    OpCode::Query,
                    ResponseCode::ServFail,
                )
                .to_vec()?);
            }
        }
        if question.query_class() == DNSClass::IN
            && let Some(identity) = identity
            && wants_alias(ruleset, identity, &hostname)
        {
            let mut reply = Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
            reply.metadata.recursion_desired = query.metadata.recursion_desired;
            reply.metadata.recursion_available = true;
            reply.queries.push(question.clone());
            let v6 = question.query_type() == RecordType::AAAA;
            if v6 || question.query_type() == RecordType::A {
                let origin = Origin::Wire {
                    server: resolver,
                    protocol,
                    packet: bytes.to_vec(),
                };
                match self.allocate(identity, &hostname, v6, origin) {
                    Ok(IpAddr::V4(ip)) => {
                        reply.add_answer(Record::from_rdata(
                            question.name().clone(),
                            TTL,
                            RData::A(A(ip)),
                        ));
                    }
                    Ok(IpAddr::V6(ip)) => {
                        reply.add_answer(Record::from_rdata(
                            question.name().clone(),
                            TTL,
                            RData::AAAA(AAAA(ip)),
                        ));
                    }
                    Err(_) => reply.metadata.response_code = ResponseCode::ServFail,
                };
            } else if !matches!(question.query_type(), RecordType::HTTPS | RecordType::SVCB) {
                reply.metadata.response_code = ResponseCode::ServFail;
            }
            return Ok(reply.to_vec()?);
        }
        let response = lookup(ruleset, resolver, protocol, bytes, &query).await;
        let Ok((packet, source)) = response else {
            let mut reply =
                Message::error_msg(query.metadata.id, OpCode::Query, ResponseCode::ServFail);
            reply.queries.push(question.clone());
            return Ok(reply.to_vec()?);
        };
        if let Some(identity) = identity {
            self.record(
                identity.key,
                &query,
                &hostname,
                &Message::from_vec(&packet)?,
                source,
            );
        }
        Ok(packet)
    }

    pub fn allocate(
        &self,
        identity: &Identity,
        hostname: &str,
        ipv6: bool,
        origin: Origin,
    ) -> Result<IpAddr> {
        ensure!(
            origin.packet().len() <= 4096,
            "DNS alias request is too large"
        );
        let key = AliasKey {
            instance: identity.instance(),
            hostname: hostname.to_owned(),
            ipv6,
            scope: origin.scope(),
        };
        let mut cache = self.0.lock().expect("DNS cache");
        let now = Instant::now();
        if let Some(address) = cache.allocated.get(&key).copied()
            && let Some(alias) = cache.aliases.get_mut(&address)
        {
            if alias.expires > now {
                alias.expires = now + Duration::from_secs(TTL.into());
                alias.origin = Arc::new(origin);
                return Ok(address);
            }
            cache.aliases.remove(&address);
            cache.allocated.remove(&key);
        }
        if cache.aliases.len() >= LIMIT {
            cache.aliases.retain(|_, alias| alias.expires > now);
            let Cache {
                aliases, allocated, ..
            } = &mut *cache;
            allocated.retain(|_, address| aliases.contains_key(address));
        }
        ensure!(cache.aliases.len() < LIMIT, "DNS alias cache is full");
        let address = cache.reserve_address(ipv6)?;
        cache.aliases.insert(
            address,
            Alias {
                key: key.clone(),
                origin: Arc::new(origin),
                expires: now + Duration::from_secs(TTL.into()),
            },
        );
        cache.allocated.insert(key, address);
        Ok(address)
    }

    fn record(
        &self,
        process: Process,
        query: &Message,
        hostname: &str,
        reply: &Message,
        source: DnsEvidence,
    ) {
        let mut cache = self.0.lock().expect("DNS cache");
        cache.make_room();
        for (address, ttl) in addresses(query, reply) {
            cache.remember(process, address, hostname, source, ttl);
        }
    }
}

fn addresses(query: &Message, reply: &Message) -> impl Iterator<Item = (IpAddr, u32)> {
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

impl Cache {
    fn reserve_address(&mut self, ipv6: bool) -> Result<IpAddr> {
        if self.next == 0 {
            self.next = match fs::read_to_string(&self.counter) {
                Ok(counter) => {
                    let next = counter.trim().parse()?;
                    ensure!(
                        (FIRST_ALIAS..=LAST_ALIAS + 1).contains(&next),
                        "Invalid DNS alias counter"
                    );
                    next
                }
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    return Err(error.into());
                }
                _ => FIRST_ALIAS,
            };
        }
        // At most LIMIT leases are retained. After wrapping, skip every
        // outstanding lease before assigning a new address.
        loop {
            if self.next > LAST_ALIAS {
                self.next = FIRST_ALIAS;
                self.reserved_through = 0;
            }
            if self.next > self.reserved_through {
                let next_block = (self.next + RESERVATION).min(LAST_ALIAS + 1);
                // The daemon lock serializes writers. Advance the cursor on
                // disk before allocating so a restart skips the current block.
                let pending = self.counter.with_extension("pending");
                fs::write(&pending, next_block.to_string())?;
                fs::rename(pending, &self.counter)?;
                self.reserved_through = next_block - 1;
            }
            let value = self.next;
            self.next += 1;
            let address = if ipv6 {
                IpAddr::V6(Ipv6Addr::new(
                    ULA[0],
                    ULA[1],
                    ULA[2],
                    ULA[3],
                    0,
                    0,
                    (value >> 16) as u16,
                    value as u16,
                ))
            } else {
                IpAddr::V4(Ipv4Addr::from(0xc612_0000 + value))
            };
            if !self.aliases.contains_key(&address) {
                return Ok(address);
            }
        }
    }

    fn remember(
        &mut self,
        process: Process,
        address: IpAddr,
        name: &str,
        source: DnsEvidence,
        ttl: u32,
    ) {
        let address = address.to_canonical();
        if !is_placeholder(address)
            && (self.names.len() < LIMIT || self.names.contains_key(&(process, address)))
        {
            self.put(process, address, name, source, ttl);
        }
    }
    fn make_room(&mut self) {
        if self.names.len() >= LIMIT {
            let now = Instant::now();
            self.names.retain(|_, entries| {
                entries.retain(|entry| entry.expires > now);
                !entries.is_empty()
            });
        }
    }

    fn put(
        &mut self,
        process: Process,
        address: IpAddr,
        name: &str,
        source: DnsEvidence,
        ttl: u32,
    ) {
        if ttl == 0 {
            return;
        }
        let names = self.names.entry((process, address)).or_default();
        let now = Instant::now();
        names.retain(|entry| entry.expires > now);
        let expires = now + Duration::from_secs(ttl.into());
        if let Some(item) = names.iter_mut().find(|item| item.name == name) {
            item.expires = expires;
            item.source = source;
        } else if names.len() < 8 {
            names.push(Candidate {
                name: name.into(),
                source,
                expires,
            });
        } else {
            // Saturation still yields ambiguity until the newest candidate expires.
            names[7] = Candidate {
                name: name.into(),
                source,
                expires,
            };
            for item in &mut names[..7] {
                item.expires = item.expires.max(expires);
            }
        }
    }
}

pub fn is_placeholder(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            octets[0] == 198 && (18..=19).contains(&octets[1])
        }
        IpAddr::V6(ip) => ip.segments()[..4] == ULA,
    }
}

pub fn wants_alias(ruleset: &RwLock<Arc<Ruleset>>, identity: &Identity, host: &str) -> bool {
    let policy = &current(ruleset).policy;
    allows_delegation(policy.dns(), host)
        && policy.needs_hostname(identity.application(), identity.executable.as_deref(), host)
}

pub fn allows_delegation(settings: &DnsSettings, host: &str) -> bool {
    if host.len() > 253
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return false;
    }
    let matches = |suffix: &str| {
        host == suffix
            || host
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    };
    let listed = |entries: &[String]| {
        entries
            .iter()
            .any(|entry| matches(&entry.to_ascii_lowercase()))
    };
    host.contains('.')
        && ![
            "local",
            "localhost",
            "home.arpa",
            "in-addr.arpa",
            "ip6.arpa",
        ]
        .into_iter()
        .any(matches)
        && !listed(&settings.exclude)
        && (settings.include.is_empty() || listed(&settings.include))
}

async fn lookup(
    ruleset: &RwLock<Arc<Ruleset>>,
    resolver: SocketAddr,
    protocol: Protocol,
    bytes: &[u8],
    query: &Message,
) -> Result<(Vec<u8>, DnsEvidence)> {
    let (mode, url, upstream) = {
        let ruleset = current(ruleset);
        let settings = ruleset.policy.dns();
        let host = query.queries[0].name().to_ascii().to_ascii_lowercase();
        let mode = if allows_delegation(settings, host.trim_end_matches('.')) {
            settings.mode
        } else {
            DnsMode::System
        };
        (
            mode,
            ruleset.dns_url.clone(),
            ruleset.proxy(&settings.proxy),
        )
    };
    if !matches!(mode, DnsMode::ProxyQuery) {
        let response = system(resolver, protocol, bytes, query).await;
        if matches!(mode, DnsMode::System)
            || response.as_ref().is_ok_and(|packet| {
                Message::from_vec(packet).is_ok_and(|message| {
                    matches!(
                        message.metadata.response_code,
                        ResponseCode::NoError | ResponseCode::NXDomain
                    )
                })
            })
        {
            return response.map(|packet| (packet, DnsEvidence::System));
        }
    }
    doh(&url, upstream.as_ref(), bytes, query)
        .await
        .map(|packet| (packet, DnsEvidence::ProxyQuery))
}

async fn system(
    resolver: SocketAddr,
    protocol: Protocol,
    bytes: &[u8],
    query: &Message,
) -> Result<Vec<u8>> {
    let packet = timeout(Duration::from_secs(3), async {
        if protocol == Protocol::Tcp {
            let mut upstream = TcpStream::connect(resolver).await?;
            write_message(&mut upstream, bytes).await?;
            return read_message(&mut upstream)
                .await?
                .context("DNS resolver closed the stream");
        }
        let bind = if resolver.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(resolver).await?;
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

async fn doh(
    url: &str,
    upstream: Option<&Upstream>,
    bytes: &[u8],
    query: &Message,
) -> Result<Vec<u8>> {
    let upstream = upstream.context("DNS proxy unavailable")?;
    let request = hyper::Request::post("/")
        .header("Accept", "application/dns-message")
        .header("Content-Type", "application/dns-message")
        .body(bytes.to_vec().into())?;
    let (status, packet) = https::fetch(
        &url.parse()?,
        request,
        https::Options {
            upstream: Some(upstream),
            resolve: Resolve::ByProxy,
            timeout: Duration::from_secs(5),
            limit: 65535,
        },
    )
    .await?;
    ensure!(status.is_success(), "DNS endpoint returned HTTP {status}");
    validate_response(query, &packet)?;
    Ok(packet)
}

fn validate_response(query: &Message, bytes: &[u8]) -> Result<()> {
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
