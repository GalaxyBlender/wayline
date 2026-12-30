use crate::{Code, DnsSettings, Error, Profile, Protocol, Source, application::normalize};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    ops::RangeInclusive,
};

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsEvidence {
    Unknown,
    Provided,
    System,
    ProxyQuery,
    Remote,
    Ambiguous,
}

pub struct Flow<'a> {
    pub process: &'a str,
    pub executable: Option<&'a str>,
    pub address: Option<IpAddr>,
    pub hostname: Option<&'a str>,
    pub dns: DnsEvidence,
    pub port: u16,
    pub protocol: Protocol,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Route {
    Direct,
    Block,
    Proxy { id: String, name: String },
}

#[derive(Clone, Serialize)]
pub struct Decision {
    pub profile_id: String,
    pub revision: u64,
    pub rule_id: Option<String>,
    pub rule_name: Option<String>,
    pub route: Route,
    pub dns: DnsEvidence,
    pub hostname: Option<String>,
    /// An earlier IP rule could change this decision after local resolution.
    #[serde(skip)]
    pub needs_address: bool,
}

pub struct Policy {
    profile_id: String,
    revision: u64,
    rules: Vec<Rule>,
    default: Route,
    sets: HashMap<String, TargetSet>,
    remote_dns: HashSet<String>,
    dns: DnsSettings,
}

struct Rule {
    id: String,
    name: String,
    protocol: Protocol,
    processes: Vec<String>,
    targets: Vec<Target>,
    ports: Vec<RangeInclusive<u16>>,
    route: Route,
}

enum Target {
    Any,
    Network(Network),
    Host(String),
    Set(String),
}

struct Network {
    address: IpAddr,
    bits: u8,
}

#[derive(Default)]
struct TargetSet {
    domains: HashSet<String>,
    exceptions: HashSet<String>,
    networks: Vec<Network>,
}

impl Policy {
    pub fn compile(profile: &Profile, sources: &[Source], revision: u64) -> Result<Self, Error> {
        let references = profile
            .rules
            .iter()
            .flat_map(|rule| tokens(&rule.target))
            .filter_map(|target| target.strip_prefix('@'))
            .collect::<HashSet<_>>();
        let sets = sources
            .iter()
            .filter(|source| references.contains(source.id.as_str()))
            .map(|source| Ok((source.id.clone(), TargetSet::compile(source)?)))
            .collect::<Result<HashMap<_, _>, _>>()?;
        let remote_dns = profile
            .proxies
            .iter()
            .filter(|proxy| proxy.remote_dns)
            .map(|proxy| proxy.id.clone())
            .collect();
        let route = |action: &str| match action {
            "direct" => Ok(Route::Direct),
            "block" => Ok(Route::Block),
            id => profile
                .proxies
                .iter()
                .find(|proxy| proxy.id == id)
                .map(|proxy| Route::Proxy {
                    id: proxy.id.clone(),
                    name: proxy.name.clone(),
                })
                .ok_or(Error::new(Code::ActionFailed, "Unknown proxy")),
        };
        let mut rules = Vec::new();
        for rule in &profile.rules {
            let processes = tokens(&rule.process)
                .map(|pattern| normalize(pattern).into_owned())
                .collect::<Vec<_>>();
            let mut targets = Vec::new();
            for target in tokens(&rule.target) {
                targets.push(if target == "*" {
                    Target::Any
                } else if let Some(id) = target.strip_prefix('@') {
                    if !sets.contains_key(id) {
                        return Err(Error::new(
                            Code::ActionFailed,
                            "List is missing or still used by a rule",
                        ));
                    }
                    if rule.enabled
                        && sources
                            .iter()
                            .any(|source| source.id == id && source.list.report.accepted == 0)
                    {
                        return Err(Error::new(
                            Code::ListPending,
                            "Download the list before enabling the rule",
                        ));
                    }
                    Target::Set(id.to_owned())
                } else if target.contains('/') || target.parse::<IpAddr>().is_ok() {
                    Target::Network(Network::parse(target)?)
                } else {
                    let host = target.trim_end_matches('.');
                    if host.is_empty()
                        || !host
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b".-_*?".contains(&byte))
                    {
                        return Err(Error::new(Code::InvalidTarget, "Invalid domain pattern"));
                    }
                    Target::Host(host.to_ascii_lowercase())
                });
            }
            let ports = tokens(&rule.ports)
                .map(port_range)
                .collect::<Result<Vec<_>, _>>()?;
            if processes.is_empty() || targets.is_empty() || ports.is_empty() {
                return Err(Error::new(Code::ActionFailed, "Use * to match any value"));
            }
            if rule.enabled {
                rules.push(Rule {
                    id: rule.id.clone(),
                    name: rule.name.clone(),
                    protocol: rule.protocol,
                    processes,
                    targets,
                    ports,
                    route: route(&rule.action)?,
                });
            }
        }
        Ok(Self {
            profile_id: profile.id.clone(),
            revision,
            rules,
            default: route(&profile.default_action)?,
            sets,
            remote_dns,
            dns: DnsSettings {
                url: String::new(),
                ..profile.dns.clone()
            },
        })
    }

    pub fn dns(&self) -> &DnsSettings {
        &self.dns
    }

    fn delegates_dns(&self, route: &Route) -> bool {
        let Route::Proxy { id, .. } = route else {
            return false;
        };
        self.remote_dns.contains(id)
    }

    /// Without an owner, a system lookup could disclose a name that an
    /// application was required to resolve at its proxy.
    pub fn unknown_owner_needs_remote_dns(&self, host: &str) -> bool {
        self.needs_hostname("", None, host)
    }

    /// The system resolver has no calling app. Preserve a name only when
    /// some rule can distinguish it from a connection to the same IP.
    pub fn matches_hostname(&self, host: &str) -> bool {
        self.rules.iter().any(|rule| {
            rule.targets.iter().any(|target| {
                matches!(target, Target::Host(_) | Target::Set(_))
                    && self.matches_target(target, Some(host), None)
            })
        })
    }

    /// A lookup has no destination port or transport yet. Check whether a named
    /// rule can select a proxy that looks up domains for any possible connection, honoring earlier rules.
    pub fn needs_hostname(&self, process: &str, executable: Option<&str>, host: &str) -> bool {
        let process = normalize(process);
        let executable = normalize(executable.unwrap_or_default());
        [Protocol::Tcp, Protocol::Udp].into_iter().any(|protocol| {
            let mut remaining = vec![(1, u16::MAX)];
            for rule in &self.rules {
                // An uncertain app match can require a remote lookup, but
                // cannot shadow later rules for all possible owners.
                let possible = self.delegates_dns(&rule.route)
                    && (rule.protocol == Protocol::Both || rule.protocol == protocol)
                    && rule.missing_identity(&process, &executable);
                if !(possible || rule.matches_app(&process, &executable, protocol))
                    || !rule
                        .targets
                        .iter()
                        .any(|target| self.matches_target(target, Some(host), None))
                {
                    continue;
                }
                for range in &rule.ports {
                    let (from, to) = (*range.start(), *range.end());
                    if self.delegates_dns(&rule.route) {
                        if remaining
                            .iter()
                            .any(|&(first, last)| first <= to && from <= last)
                        {
                            return true;
                        }
                    } else {
                        remaining = remaining
                            .into_iter()
                            .flat_map(|(first, last)| {
                                let before = (first < from).then(|| (first, last.min(from - 1)));
                                let after = (last > to).then(|| (first.max(to + 1), last));
                                [before, after].into_iter().flatten()
                            })
                            .collect();
                        if remaining.is_empty() {
                            return false;
                        }
                    }
                }
            }
            self.delegates_dns(&self.default)
        })
    }

    fn matches_target(
        &self,
        target: &Target,
        hostname: Option<&str>,
        address: Option<IpAddr>,
    ) -> bool {
        match target {
            Target::Any => true,
            Target::Network(net) => address.is_some_and(|ip| net.contains(ip)),
            Target::Host(pattern) => hostname.is_some_and(|host| glob(pattern, host)),
            Target::Set(id) => self.sets[id].contains(hostname, address),
        }
    }

    fn uses_address(&self, target: &Target) -> bool {
        match target {
            Target::Network(_) => true,
            Target::Set(id) => !self.sets[id].networks.is_empty(),
            _ => false,
        }
    }

    pub fn decide(&self, flow: &Flow<'_>) -> Decision {
        let process = normalize(flow.process);
        let executable = normalize(flow.executable.unwrap_or_default());
        let hostname = flow
            .hostname
            .map(|host| host.trim_end_matches('.').to_ascii_lowercase());
        let mut needs_address = false;
        let rule = self.rules.iter().find(|rule| {
            if !rule.matches_app(&process, &executable, flow.protocol)
                || !rule.ports.iter().any(|range| range.contains(&flow.port))
            {
                return false;
            }
            if rule
                .targets
                .iter()
                .any(|target| self.matches_target(target, hostname.as_deref(), flow.address))
            {
                return true;
            }
            if flow.address.is_none() && !needs_address {
                needs_address = rule.targets.iter().any(|target| self.uses_address(target));
            }
            false
        });
        Decision {
            profile_id: self.profile_id.clone(),
            revision: self.revision,
            rule_id: rule.map(|rule| rule.id.clone()),
            rule_name: rule.map(|rule| rule.name.clone()),
            route: rule.map_or(&self.default, |rule| &rule.route).clone(),
            dns: flow.dns,
            hostname,
            needs_address,
        }
    }

    /// A missing socket owner must not let traffic skip a more restrictive
    /// rule. Stop at the first certain match, respecting profile order.
    pub fn requires_identity(&self, flow: &Flow<'_>, decision: &Decision) -> bool {
        if !flow.process.is_empty() && flow.executable.is_some() {
            return false;
        }
        let host = decision.hostname.as_deref();
        self.rules
            .iter()
            .take_while(|r| Some(&r.id) != decision.rule_id.as_ref())
            .any(|rule| {
                rule.route != decision.route
                    && (rule.protocol == Protocol::Both || rule.protocol == flow.protocol)
                    && rule.missing_identity(flow.process, flow.executable.unwrap_or_default())
                    && rule.ports.iter().any(|range| range.contains(&flow.port))
                    && rule.targets.iter().any(|target| {
                        self.matches_target(target, host, flow.address)
                            || (flow.address.is_none() && self.uses_address(target))
                    })
            })
    }
}

impl Rule {
    fn missing_identity(&self, process: &str, executable: &str) -> bool {
        self.processes.iter().any(|pattern| {
            if pattern.contains('/') {
                executable.is_empty()
            } else {
                process.is_empty()
            }
        })
    }

    fn matches_app(&self, process: &str, executable: &str, protocol: Protocol) -> bool {
        if self.protocol != Protocol::Both && self.protocol != protocol {
            return false;
        }
        self.processes.iter().any(|pattern| {
            let subject = if pattern.contains('/') {
                executable
            } else {
                process
            };
            pattern == "*" || !subject.is_empty() && glob(pattern, subject)
        })
    }
}

fn tokens(input: &str) -> impl Iterator<Item = &str> {
    input
        .split([',', ';'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
}

fn port_range(input: &str) -> Result<RangeInclusive<u16>, Error> {
    if input == "*" {
        return Ok(1..=u16::MAX);
    }
    let invalid = Error::new(Code::InvalidPorts, "Invalid port or port range");
    let (start, end) = input.split_once('-').unwrap_or((input, input));
    let (Ok(start), Ok(end)) = (start.parse::<u16>(), end.parse::<u16>()) else {
        return Err(invalid);
    };
    if start == 0 || start > end {
        return Err(invalid);
    }
    Ok(start..=end)
}

fn glob(pattern: &str, subject: &str) -> bool {
    let mut pattern = pattern.chars();
    let mut subject = subject.chars();
    let mut retry = None;
    loop {
        let before = subject.clone();
        let next = subject.next();
        match (pattern.next(), next) {
            (Some('*'), _) => {
                retry = Some((pattern.clone(), before.clone()));
                subject = before;
            }
            (Some('?'), Some(_)) => {}
            (Some(a), Some(b)) if a == b => {}
            (None, None) => return true,
            (_, None) => return false,
            _ => match &mut retry {
                Some((rest, after_star)) if !after_star.as_str().is_empty() => {
                    after_star.next();
                    pattern = rest.clone();
                    subject = after_star.clone();
                }
                _ => return false,
            },
        }
    }
}

impl Network {
    fn parse(input: &str) -> Result<Self, Error> {
        let (address, bits) = input
            .split_once('/')
            .map_or((input, None), |(ip, bits)| (ip, Some(bits)));
        let address = address
            .parse::<IpAddr>()
            .map_err(|_| Error::new(Code::InvalidTarget, "Invalid IP address"))?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let bits = bits
            .map(str::parse::<u8>)
            .transpose()
            .map_err(|_| Error::new(Code::InvalidTarget, "Invalid CIDR length"))?
            .unwrap_or(width);
        if bits > width {
            return Err(Error::new(Code::InvalidTarget, "Invalid CIDR length"));
        }
        Ok(Self { address, bits })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.address, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                self.bits == 0
                    || (u32::from(net) ^ u32::from(ip)).leading_zeros() >= self.bits.into()
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                self.bits == 0
                    || (u128::from(net) ^ u128::from(ip)).leading_zeros() >= self.bits.into()
            }
            _ => false,
        }
    }
}

impl TargetSet {
    fn compile(source: &Source) -> Result<Self, Error> {
        let mut set = Self::default();
        if source.list.report.unresolved_exceptions != 0 {
            return Ok(set);
        }
        for entry in &source.list.entries {
            if matches!(source.list.format, crate::lists::Format::Cidr) {
                set.networks.push(Network::parse(entry)?);
            } else if let Some(exception) = entry.strip_prefix('!') {
                set.exceptions.insert(exception.to_owned());
            } else {
                set.domains.insert(entry.clone());
            }
        }
        Ok(set)
    }

    fn contains(&self, host: Option<&str>, address: Option<IpAddr>) -> bool {
        address.is_some_and(|ip| self.networks.iter().any(|network| network.contains(ip)))
            || host
                .is_some_and(|host| covers(&self.domains, host) && !covers(&self.exceptions, host))
    }
}

fn covers(domains: &HashSet<String>, mut hostname: &str) -> bool {
    if domains.contains(hostname) {
        return true;
    }
    while let Some((_, suffix)) = hostname.split_once('.') {
        if domains.contains(suffix) || domains.contains(&format!("*.{suffix}")) {
            return true;
        }
        hostname = suffix;
    }
    false
}
