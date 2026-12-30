//! Connections to destinations, directly or through a proxy.
//!
//! Each configuration revision binds one dialer per node. Never retry a
//! failed proxy connection through another core or through direct.

use anyhow::{Context, Result};
pub use libbox::Address;
use libbox::{Dialer, DialerConfig};
use serde_json::json;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};
use wayline_concord as concord;
use wayline_policy::{Config, Core, Policy, Proxy, ProxyRef};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(serde::Serialize, Clone, Copy)]
pub struct Selection {
    pub core: Core,
    pub reason: &'static str,
}

#[derive(Debug, serde::Serialize)]
pub struct CoreConflict {
    tag: String,
    core: Core,
    field: &'static str,
}

#[derive(Debug)]
pub struct CoreConflicts(pub Vec<CoreConflict>);

impl std::fmt::Display for CoreConflicts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Incompatible outbound settings")?;
        for issue in &self.0 {
            write!(f, "; {}: {:?} ({})", issue.tag, issue.core, issue.field)?;
        }
        Ok(())
    }
}

impl std::error::Error for CoreConflicts {}

fn xhttp(proxy: &Proxy) -> bool {
    proxy
        .options
        .as_ref()
        .and_then(|o| o.get("transport"))
        .is_some_and(|t| t["type"] == "xhttp")
}

pub fn selection(proxy: &Proxy, default: Option<Core>) -> Selection {
    let (core, reason) = match (proxy.core, default) {
        (Some(core), _) => (core, "node"),
        (_, Some(core)) => (core, "global"),
        _ if xhttp(proxy) => (Core::Concord, "xhttp"),
        _ => (Core::SingBox, "baseline"),
    };
    Selection { core, reason }
}

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// One configuration revision: its rules and the proxies they select.
///
/// They are replaced together, so a connection never pairs a decision with
/// another revision's proxy. Connections keep the dialer they started with
/// until they end.
pub struct Ruleset {
    pub policy: Policy,
    pub dns_url: String,
    profile: String,
    proxies: HashMap<String, Upstream>,
    dialer: Option<(String, Dialer)>,
    interface: Option<Arc<str>>,
}

pub type SharedRuleset = Arc<RwLock<Arc<Ruleset>>>;

pub fn current(shared: &RwLock<Arc<Ruleset>>) -> Arc<Ruleset> {
    shared.read().expect("ruleset lock").clone()
}

impl Ruleset {
    /// Compiles the active profile and starts its proxies. `previous` lends
    /// its dialer when no proxy changed, which keeps multiplexed sessions.
    pub fn open(config: &Config, previous: Option<&Ruleset>) -> Result<Self> {
        Self::open_on(config, previous, crate::egress::interface())
    }

    pub fn open_on(
        config: &Config,
        previous: Option<&Ruleset>,
        interface: Option<Arc<str>>,
    ) -> Result<Self> {
        let previous = previous.filter(|rules| rules.interface == interface);
        let active = config.current()?;
        let policy = Policy::compile(active, &config.sources, config.revision)?;
        let mut proxies: HashMap<_, _> = active
            .proxies
            .iter()
            .map(|proxy| (tag(&active.id, &proxy.id), Arc::new(proxy.clone())))
            .collect();
        // Lists and subscriptions may download through a proxy of an inactive profile.
        for reference in config
            .remotes()
            .filter_map(|remote| remote.settings.download_proxy.as_ref())
        {
            if let Some(proxy) = config.proxy(reference) {
                let ProxyRef { profile, proxy: id } = reference;
                proxies
                    .entry(tag(profile, id))
                    .or_insert_with(|| Arc::new(proxy.clone()));
            }
        }
        let mut outbounds = Vec::new();
        let mut concord = HashMap::new();
        let mut incompatible = Vec::new();
        for (tag, proxy) in &proxies {
            let Some(options) = &proxy.options else {
                continue;
            };
            let core = selection(proxy, config.default_core).core;
            let conflict = |field| CoreConflict {
                tag: tag.clone(),
                core,
                field,
            };
            match core {
                Core::SingBox => {
                    if xhttp(proxy) {
                        incompatible.push(conflict("transport.type"));
                        continue;
                    }
                    let mut options = options.clone();
                    if let Some(name) = &interface {
                        options.insert("bind_interface".into(), name.to_string().into());
                    }
                    options.insert("tag".into(), tag.clone().into());
                    outbounds.push(options);
                }
                Core::Concord => {
                    let existing = previous
                        .and_then(|old| old.proxies.get(tag))
                        .filter(|p| crate::node::same(p.proxy(), proxy));
                    let node =
                        if let Some(Engine::Concord(node)) = existing.and_then(|p| p.engine()) {
                            node.clone()
                        } else {
                            let prepared =
                                crate::node::concord_options(proxy, tag).and_then(|options| {
                                    concord::Dialer::open_on(
                                        &options,
                                        interface.clone(),
                                        |host| async move {
                                            crate::dns_wire::lookup(&host, 0)
                                                .await
                                                .map(|addresses| {
                                                    addresses.map(|addr| addr.ip()).collect()
                                                })
                                                .map_err(std::io::Error::other)
                                        },
                                    )
                                    .map_err(|_| "options")
                                });
                            match prepared {
                                Ok(node) => Arc::new(node),
                                Err(field) => {
                                    incompatible.push(conflict(field));
                                    continue;
                                }
                            }
                        };
                    concord.insert(tag.clone(), node);
                }
            }
        }
        if !incompatible.is_empty() {
            incompatible.sort_unstable_by(|a, b| a.tag.cmp(&b.tag));
            return Err(CoreConflicts(incompatible).into());
        }
        outbounds.sort_by(|a, b| a["tag"].as_str().cmp(&b["tag"].as_str()));
        let dialer = if outbounds.is_empty() {
            None
        } else {
            let settings = json!({ "outbounds": outbounds }).to_string();
            Some(match previous.and_then(|ruleset| ruleset.dialer.as_ref()) {
                Some(existing) if existing.0 == settings => (settings, existing.1.clone()),
                _ => {
                    let dialer = Dialer::open(&DialerConfig::from_json(settings.clone()))
                        .map_err(|_| anyhow::anyhow!("Invalid proxy or credentials"))?;
                    (settings, dialer)
                }
            })
        };
        let proxies = proxies
            .into_iter()
            .map(|(tag, proxy)| {
                let binding = proxy.options.as_ref().map(|_| {
                    let selected = selection(&proxy, config.default_core);
                    let engine = match selected.core {
                        Core::Concord => {
                            Engine::Concord(concord.remove(&tag).expect("prepared Concord node"))
                        }
                        Core::SingBox => Engine::SingBox(
                            dialer.as_ref().expect("prepared sing-box dialer").1.clone(),
                        ),
                    };
                    (selected, engine)
                });
                (
                    tag.clone(),
                    Upstream {
                        interface: interface.clone(),
                        proxy,
                        binding,
                        tag,
                    },
                )
            })
            .collect();
        Ok(Self {
            interface,
            policy,
            dns_url: active.dns.url.clone(),
            profile: active.id.clone(),
            proxies,
            dialer,
        })
    }

    /// A proxy of the active profile.
    pub fn proxy(&self, id: &str) -> Option<Upstream> {
        self.upstream(&self.profile, id)
    }

    pub fn is_system_resolved_server(&self, host: &str) -> bool {
        self.proxies.values().any(|node| {
            matches!(node.engine(), Some(Engine::SingBox(_)))
                && node
                    .proxy
                    .host
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(host)
        })
    }

    pub fn upstream(&self, profile: &str, id: &str) -> Option<Upstream> {
        self.proxies.get(&tag(profile, id)).cloned()
    }
}

/// IDs can't contain a slash, so the tag is unique across profiles.
fn tag(profile: &str, proxy: &str) -> String {
    format!("{profile}/{proxy}")
}

/// A proxy selected for a connection.
#[derive(Clone)]
pub struct Upstream {
    interface: Option<Arc<str>>,
    proxy: Arc<Proxy>,
    tag: String,
    // Profile exports omit credentials. Such nodes have no active core.
    binding: Option<(Selection, Engine)>,
}

#[derive(Clone)]
enum Engine {
    SingBox(Dialer),
    Concord(Arc<concord::Dialer>),
}

fn destination(target: &Address) -> concord::Address {
    match target {
        Address::Ip(addr) => concord::Address::Socket(*addr),
        Address::Domain(name, port) => concord::Address::new(name, *port),
    }
}

pub enum UdpSession {
    SingBox(libbox::UdpSession),
    Concord(concord::Datagrams),
}

impl UdpSession {
    pub async fn send(&self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::SingBox(s) => {
                s.send(bytes).await?;
            }
            Self::Concord(s) => s.send(bytes).await?,
        }
        Ok(())
    }
    pub async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Address)> {
        match self {
            Self::SingBox(s) => Ok(s.recv_from(buffer).await?),
            Self::Concord(s) => {
                let (len, source) = s.recv_from(buffer).await?;
                Ok((
                    len,
                    match source {
                        concord::Address::Socket(addr) => Address::Ip(addr),
                        concord::Address::Domain(name, port) => {
                            Address::domain(name.to_string(), port)
                        }
                    },
                ))
            }
        }
    }
}

impl Upstream {
    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    pub fn selection(&self) -> Option<Selection> {
        self.binding.as_ref().map(|(selected, _)| *selected)
    }

    fn engine(&self) -> Option<&Engine> {
        self.binding.as_ref().map(|(_, engine)| engine)
    }

    fn dialer(&self) -> Result<&Engine> {
        anyhow::ensure!(
            self.interface == crate::egress::interface(),
            "Outbound network changed"
        );
        self.engine()
            .context("Proxy credentials are missing. Edit the proxy to add them")
    }

    async fn connect(&self, target: &Address) -> Result<Box<dyn Stream>> {
        match self.dialer()? {
            Engine::Concord(node) => {
                let stream = timeout(CONNECT_TIMEOUT, node.connect(&destination(target)))
                    .await?
                    .map_err(|_| anyhow::anyhow!("Proxy connection failed"))?;
                Ok(Box::new(stream))
            }
            Engine::SingBox(dialer) => {
                let stream = dialer
                    .connect_tcp(&self.tag, target, Some(CONNECT_TIMEOUT))
                    .await
                    .map_err(|_| anyhow::anyhow!("Proxy connection failed"))?;
                Ok(Box::new(stream))
            }
        }
    }

    pub async fn open_udp(&self, target: &Address) -> Result<UdpSession> {
        match self.dialer()? {
            Engine::Concord(node) => Ok(UdpSession::Concord(
                timeout(CONNECT_TIMEOUT, node.associate(destination(target)))
                    .await?
                    .map_err(|_| anyhow::anyhow!("Proxy connection failed"))?,
            )),
            Engine::SingBox(dialer) => dialer
                .open_udp(&self.tag, target, Some(CONNECT_TIMEOUT))
                .await
                .map(UdpSession::SingBox)
                .map_err(|_| anyhow::anyhow!("Proxy connection failed")),
        }
    }
}

/// Connects to `destination`, or to `hostname` at its port when the proxy
/// should resolve the name.
pub async fn connect(
    destination: SocketAddr,
    hostname: Option<&str>,
    upstream: Option<&Upstream>,
) -> Result<Box<dyn Stream>> {
    let Some(upstream) = upstream else {
        let stream = timeout(CONNECT_TIMEOUT, crate::egress::tcp(destination))
            .await
            .context("Connection setup timed out")??;
        return Ok(Box::new(stream));
    };
    upstream.connect(&target(destination, hostname)).await
}

pub fn target(destination: SocketAddr, hostname: Option<&str>) -> Address {
    match hostname {
        Some(hostname) => Address::domain(hostname, destination.port()),
        None => destination.into(),
    }
}

/// Where a hostname is resolved for a proxied connection of the service.
#[derive(Clone, Copy, PartialEq)]
pub enum Resolve {
    /// As configured: a proxy without remote resolution gets an IP address.
    AsConfigured,
    /// Always by the proxy, for DNS queries that must not leak locally.
    ByProxy,
}

/// Connects to a host given by name or IP address.
pub async fn connect_host(
    host: &str,
    port: u16,
    upstream: Option<&Upstream>,
    resolve: Resolve,
) -> Result<Box<dyn Stream>> {
    if let Ok(ip) = host.parse() {
        return connect(SocketAddr::new(ip, port), None, upstream).await;
    }
    let Some(upstream) = upstream else {
        let stream = timeout(CONNECT_TIMEOUT, async {
            let mut last = std::io::Error::other("No destination address");
            for addr in crate::dns_wire::lookup(host, port).await? {
                match crate::egress::tcp(addr).await {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last = error,
                }
            }
            Err(anyhow::Error::from(last))
        })
        .await
        .context("Connection setup timed out")??;
        return Ok(Box::new(stream));
    };
    let proxy = upstream.proxy();
    if resolve == Resolve::ByProxy || proxy.remote_dns {
        return upstream.connect(&Address::domain(host, port)).await;
    }
    let address = timeout(Duration::from_secs(5), crate::dns_wire::lookup(host, port))
        .await
        .context("Name lookup timed out")??
        .next()
        .context("Could not resolve the destination")?;
    upstream.connect(&address.into()).await
}
