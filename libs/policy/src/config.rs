//! The saved configuration and the limits it has to keep.

use crate::{Code, Error, Policy, lists};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Core {
    SingBox,
    Concord,
}

/// A proxy. The policy only reads what it can carry.
#[derive(Serialize, Deserialize, Clone)]
pub struct Proxy {
    /// User override, never supplied by a subscription.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core: Option<Core>,
    pub id: String,
    pub name: String,
    /// The sing-box outbound type, such as "socks" or "vless".
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub udp: bool,
    /// Whether the proxy looks up domains. Applications then get a temporary
    /// address, so that the proxy can receive the hostname.
    pub remote_dns: bool,
    /// The outbound object, which holds credentials. Exported profiles leave
    /// it out, and the proxy can't connect until it is set again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<serde_json::Map<String, serde_json::Value>>,
}

/// A proxy of any profile.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct ProxyRef {
    pub profile: String,
    pub proxy: String,
}

/// Where downloaded content comes from and how often it is updated.
#[derive(Serialize, Deserialize, Clone)]
pub struct Remote {
    pub url: String,
    /// When it was last downloaded, in Unix seconds. 0 before the first time.
    #[serde(default)]
    pub updated: u64,
    #[serde(flatten)]
    pub settings: UpdateSettings,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct UpdateSettings {
    /// 0 updates only on request.
    pub refresh_minutes: u32,
    /// The proxy to download through instead of directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_proxy: Option<ProxyRef>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Both,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub process: String,
    pub target: String,
    pub ports: String,
    pub protocol: Protocol,
    /// "direct", "block", or the stable proxy ID.
    pub action: String,
}

/// A list of destinations. Lists that no rule uses are removed.
#[derive(Serialize, Deserialize, Clone)]
pub struct Source {
    pub id: String,
    pub name: String,
    pub list: lists::List,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<Remote>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct ProfileSubscription {
    #[serde(flatten)]
    pub remote: Remote,
    /// The IDs of the proxies it provides.
    pub proxies: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub proxies: Vec<Proxy>,
    pub rules: Vec<Rule>,
    #[serde(default = "direct")]
    pub default_action: String,
    #[serde(default)]
    pub dns: DnsSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription: Option<ProfileSubscription>,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    #[default]
    System,
    Auto,
    ProxyQuery,
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct DnsSettings {
    pub mode: DnsMode,
    #[serde(default)]
    pub proxy: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

fn direct() -> String {
    "direct".into()
}

fn bypass_loopback_by_default() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    /// None follows the desktop platform default. Mobile VPN hosts own this choice.
    #[serde(default)]
    pub tun: Option<bool>,
    /// None selects a compatible implementation per node.
    #[serde(default)]
    pub default_core: Option<Core>,
    pub revision: u64,
    pub active: String,
    pub profiles: Vec<Profile>,
    pub sources: Vec<Source>,
    pub language: String,
    pub theme: String,
    #[serde(default = "bypass_loopback_by_default")]
    pub bypass_loopback: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            tun: None,
            default_core: None,
            revision: 0,
            active: "main".into(),
            profiles: vec![Profile {
                id: "main".into(),
                name: "Default".into(),
                rules: vec![],
                proxies: vec![],
                default_action: direct(),
                dns: DnsSettings::default(),
                subscription: None,
            }],
            sources: vec![],
            language: "system".into(),
            theme: "system".into(),
            bypass_loopback: bypass_loopback_by_default(),
        }
    }
}

fn check_ids<'a>(items: impl Iterator<Item = (&'a String, &'a String)>) -> Result<(), Error> {
    let mut ids = HashSet::new();
    for (id, name) in items {
        if id.is_empty()
            || id.len() > 64
            || matches!(id.as_str(), "block" | "direct")
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !ids.insert(id)
        {
            return Err(Error::new(Code::ActionFailed, "Invalid or duplicate ID"));
        }
        if name.trim().is_empty() || name.len() > 63 || name.contains(char::is_control) {
            return Err(Error::new(Code::InvalidName, "Invalid name"));
        }
    }
    Ok(())
}

impl Config {
    pub fn current(&self) -> Result<&Profile, Error> {
        self.profiles
            .iter()
            .find(|p| p.id == self.active)
            .ok_or(Error::new(Code::ActionFailed, "Unknown profile"))
    }

    pub fn proxy(&self, reference: &ProxyRef) -> Option<&Proxy> {
        self.profiles
            .iter()
            .find(|profile| profile.id == reference.profile)?
            .proxies
            .iter()
            .find(|proxy| proxy.id == reference.proxy)
    }

    /// Everything that is downloaded: lists and subscriptions.
    pub fn remotes(&self) -> impl Iterator<Item = &Remote> {
        let subscriptions = self
            .profiles
            .iter()
            .filter_map(|profile| Some(&profile.subscription.as_ref()?.remote));
        self.sources
            .iter()
            .filter_map(|source| source.remote.as_ref())
            .chain(subscriptions)
    }

    pub fn validate(&self) -> Result<(), Error> {
        self.current()?;
        if self.profiles.len() > 32 || self.sources.len() > 32 {
            return Err(Error::new(Code::ActionFailed, "Too many profiles or lists"));
        }
        if !matches!(self.theme.as_str(), "system" | "dark" | "light" | "omarchy")
            || !matches!(self.language.as_str(), "system" | "en" | "zh-CN" | "zh-TW")
        {
            return Err(Error::new(Code::ActionFailed, "Unsupported preferences"));
        }
        check_ids(self.profiles.iter().map(|p| (&p.id, &p.name)))?;
        check_ids(self.sources.iter().map(|s| (&s.id, &s.name)))?;
        for remote in self.remotes() {
            if !remote.url.starts_with("https://")
                || remote.url.len() > 8192
                || remote.settings.refresh_minutes > 43_200
            {
                return Err(Error::new(Code::MalformedLink, "Invalid update settings"));
            }
            if let Some(reference) = &remote.settings.download_proxy
                && self.proxy(reference).is_none_or(|p| p.options.is_none())
            {
                return Err(Error::new(
                    Code::DownloadProxyUnavailable,
                    "Download proxy unavailable",
                ));
            }
        }
        for profile in &self.profiles {
            if profile.proxies.len() > 128 || profile.rules.len() > 512 {
                return Err(Error::new(Code::ProfileFull, "Too many proxies or rules"));
            }
            check_ids(profile.proxies.iter().map(|p| (&p.id, &p.name)))?;
            check_ids(profile.rules.iter().map(|p| (&p.id, &p.name)))?;
            if let Some(subscription) = &profile.subscription {
                let mut owned = HashSet::new();
                if subscription.proxies.is_empty()
                    || !subscription.proxies.iter().all(|id| {
                        owned.insert(id) && profile.proxies.iter().any(|proxy| &proxy.id == id)
                    })
                {
                    return Err(Error::new(
                        Code::ActionFailed,
                        "Invalid profile subscription settings",
                    ));
                }
            }
            if matches!(profile.dns.mode, DnsMode::Auto | DnsMode::ProxyQuery)
                && (!profile
                    .proxies
                    .iter()
                    .any(|proxy| proxy.id == profile.dns.proxy)
                    || !profile.dns.url.starts_with("https://")
                    || profile.dns.url.len() > 2048)
            {
                return Err(Error::new(
                    Code::InvalidDns,
                    "Choose a proxy and an HTTPS DNS endpoint",
                ));
            }
            if profile.dns.include.len() + profile.dns.exclude.len() > 256
                || profile
                    .dns
                    .include
                    .iter()
                    .chain(&profile.dns.exclude)
                    .any(|entry| !lists::domain(entry))
            {
                return Err(Error::new(Code::InvalidDns, "Invalid DNS scope domains"));
            }
            validate_action(profile, &profile.default_action, Protocol::Both)?;
            for p in &profile.proxies {
                if p.port == 0
                    || p.host.is_empty()
                    || p.host.len() > 253
                    || !p
                        .host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-_:".contains(&b))
                {
                    return Err(Error::new(
                        Code::InvalidProxy,
                        "Invalid proxy or credentials",
                    ));
                }
            }
            for rule in &profile.rules {
                if [&rule.process, &rule.target, &rule.ports]
                    .iter()
                    .any(|v| v.len() > 512 || v.trim().is_empty() || v.contains(char::is_control))
                {
                    return Err(Error::new(
                        Code::ActionFailed,
                        "Match fields must be 1–512 bytes. Use * to match any value",
                    ));
                }
                validate_action(profile, &rule.action, rule.protocol)?;
            }
            Policy::compile(profile, &self.sources, self.revision)?;
        }
        Ok(())
    }
}

fn validate_action(profile: &Profile, action: &str, protocol: Protocol) -> Result<(), Error> {
    if !matches!(action, "direct" | "block") {
        let proxy = profile
            .proxies
            .iter()
            .find(|proxy| proxy.id == action)
            .ok_or(Error::new(
                Code::ProxyInUse,
                "Proxy is missing or still used by a rule",
            ))?;
        if !proxy.udp && protocol != Protocol::Tcp {
            return Err(Error::new(Code::ProxyTcpOnly, "This proxy requires TCP"));
        }
    }
    Ok(())
}
