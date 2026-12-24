//! Connections to destinations, directly or through a proxy.
//!
//! Every proxied connection of the service goes through the sing-box dialer
//! held here. It opens no listener and never falls back to a direct
//! connection.

use anyhow::{Context, Result, bail};
use libbox::{Address, Dialer, DialerConfig};
use serde_json::json;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};
use wayline_policy::{Config, Policy, Proxy, ProxyRef};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// One configuration revision: its rules and the proxies they select.
///
/// They are replaced together, so a connection never pairs a decision with
/// another revision's proxy. Connections keep the dialer they started with
/// until they end.
pub struct Ruleset {
    pub policy: Policy,
    profile: String,
    proxies: HashMap<String, Arc<Proxy>>,
    dialer: Option<(String, Dialer)>,
}

pub type SharedRuleset = Arc<RwLock<Arc<Ruleset>>>;

pub fn current(shared: &RwLock<Arc<Ruleset>>) -> Arc<Ruleset> {
    shared.read().expect("ruleset lock").clone()
}

impl Ruleset {
    /// Compiles the active profile and starts its proxies. `previous` lends
    /// its dialer when no proxy changed, which keeps multiplexed sessions.
    pub fn open(config: &Config, previous: Option<&Ruleset>) -> Result<Self> {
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
        let mut outbounds: Vec<_> = proxies
            .iter()
            .filter_map(|(tag, proxy)| {
                let mut options = proxy.options.clone()?;
                options.insert("tag".into(), tag.clone().into());
                Some(options)
            })
            .collect();
        outbounds.sort_by(|a, b| a["tag"].as_str().cmp(&b["tag"].as_str()));
        let dialer = if outbounds.is_empty() {
            None
        } else {
            let settings = json!({ "outbounds": outbounds }).to_string();
            Some(match previous.and_then(|ruleset| ruleset.dialer.clone()) {
                Some(existing) if existing.0 == settings => existing,
                _ => {
                    let dialer = Dialer::open(&DialerConfig::from_json(settings.clone()))
                        .context("Invalid proxy or credentials")?;
                    (settings, dialer)
                }
            })
        };
        Ok(Self {
            policy,
            profile: active.id.clone(),
            proxies,
            dialer,
        })
    }

    /// A proxy of the active profile.
    pub fn proxy(&self, id: &str) -> Option<Upstream> {
        self.upstream(&self.profile, id)
    }

    pub fn upstream(&self, profile: &str, id: &str) -> Option<Upstream> {
        let tag = tag(profile, id);
        Some(Upstream {
            proxy: self.proxies.get(&tag)?.clone(),
            dialer: self.dialer.as_ref().map(|(_, dialer)| dialer.clone()),
            tag,
        })
    }
}

/// IDs can't contain a slash, so the tag is unique across profiles.
fn tag(profile: &str, proxy: &str) -> String {
    format!("{profile}/{proxy}")
}

/// A proxy selected for a connection.
#[derive(Clone)]
pub struct Upstream {
    proxy: Arc<Proxy>,
    tag: String,
    dialer: Option<Dialer>,
}

impl Upstream {
    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    fn dialer(&self) -> Result<&Dialer> {
        if self.proxy.options.is_none() {
            bail!("Proxy credentials are missing. Edit the proxy to add them");
        }
        self.dialer.as_ref().context("Proxy unavailable")
    }

    async fn connect(&self, target: &Address) -> Result<Box<dyn Stream>> {
        let stream = self
            .dialer()?
            .connect_tcp(&self.tag, target, Some(CONNECT_TIMEOUT))
            .await
            .context("Proxy connection failed")?;
        Ok(Box::new(stream))
    }

    #[cfg(target_os = "linux")]
    pub async fn open_udp(&self, target: &Address) -> Result<libbox::UdpSession> {
        self.dialer()?
            .open_udp(&self.tag, target, Some(CONNECT_TIMEOUT))
            .await
            .context("Proxy connection failed")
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
        let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(destination))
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
        let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
            .await
            .context("Connection setup timed out")??;
        return Ok(Box::new(stream));
    };
    let proxy = upstream.proxy();
    if resolve == Resolve::ByProxy || proxy.remote_dns {
        return upstream.connect(&Address::domain(host, port)).await;
    }
    let address = timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .context("Name lookup timed out")??
    .next()
    .context("Could not resolve the destination")?;
    upstream.connect(&address.into()).await
}
