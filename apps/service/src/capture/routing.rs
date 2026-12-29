//! Decides the route of captured connections. The same on every platform.

use super::{Active, Identity, Traffic, dns};
use crate::upstream::{Ruleset, SharedRuleset, Upstream, current};
use anyhow::{Context, Result, anyhow};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot},
    time::timeout,
};
use wayline_policy::{Decision, DnsEvidence, Flow, Protocol, Route};

/// How long a connection may wait for the report of an earlier lookup.
const LOOKUP_REPORT: Duration = Duration::from_millis(250);

/// A connection, or the datagrams between two addresses, as the application
/// opened it.
pub(super) struct Captured {
    pub target: SocketAddr,
    pub pid: u32,
    pub identity: Option<Identity>,
    /// The name that the application asked the system to connect to, where the
    /// platform reports it.
    pub hostname: Option<String>,
}

/// Asks a platform that reports lookups after the fact to catch up. It answers,
/// or drops the request, once `Session::dns` knows every lookup so far.
pub(super) type CatchUp = mpsc::UnboundedSender<oneshot::Sender<()>>;

/// What the connections of one capture session share.
pub(super) struct Session {
    pub ruleset: SharedRuleset,
    pub traffic: Arc<Traffic>,
    pub dns: dns::Resolver,
    pub enabled: AtomicBool,
    pub lookups: OnceLock<CatchUp>,
}

pub(super) struct Routed<'a> {
    pub proxy: Option<Upstream>,
    pub flow: Active<'a>,
    pub target: Result<(SocketAddr, Option<String>)>,
}

/// Decides the route of a connection and finds the proxy it selects.
pub(super) fn select_route(
    ruleset: &Ruleset,
    facts: &Flow<'_>,
) -> Result<(Decision, Option<Upstream>)> {
    let decision = ruleset.policy.decide(facts);
    let upstream = match &decision.route {
        Route::Proxy { id, .. } => Some(ruleset.proxy(id).context("Selected proxy disappeared")?),
        _ => None,
    };
    Ok((decision, upstream))
}

impl Session {
    /// `aliases` is where the resolver remembers which temporary addresses it
    /// has used.
    pub fn new(ruleset: SharedRuleset, traffic: Arc<Traffic>, aliases: PathBuf) -> Self {
        Self {
            ruleset,
            traffic,
            dns: dns::Resolver::new(aliases),
            enabled: AtomicBool::new(false),
            lookups: OnceLock::new(),
        }
    }

    async fn catch_up(&self) {
        let (done, finished) = oneshot::channel();
        if let Some(lookups) = self.lookups.get()
            && lookups.send(done).is_ok()
        {
            let _ = timeout(LOOKUP_REPORT, finished).await;
        }
    }

    /// Counts a connection that could not be handled at all.
    pub fn reject(&self) {
        self.traffic.rejected.fetch_add(1, Relaxed);
    }

    pub async fn route(&self, captured: &Captured, protocol: Protocol) -> Result<Routed<'_>> {
        let target = captured.target;
        let identity = captured.identity.as_ref();
        let synthetic = dns::is_placeholder(target.ip());
        let (hostname, evidence, origin) = if synthetic {
            match self.dns.alias(identity, target.ip()) {
                Some((name, origin)) => (Some(name), DnsEvidence::Remote, Some(origin)),
                None => (None, DnsEvidence::Unknown, None),
            }
        } else if let Some(name) = &captured.hostname {
            (Some(name.clone()), DnsEvidence::Provided, None)
        } else {
            self.catch_up().await;
            let (name, evidence) = self.dns.evidence(identity.map(|id| id.key), target.ip());
            (name, evidence, None)
        };
        // A DNS cache hit alone cannot turn an IP-only request into a different
        // destination. Names for the proxy come from the application itself.
        let requested = matches!(evidence, DnsEvidence::Remote | DnsEvidence::Provided);
        let executable = identity.and_then(|id| id.executable.as_deref());
        let process = identity.map_or("", Identity::application);
        let mut facts = Flow {
            process,
            executable,
            address: (!synthetic).then_some(target.ip()),
            hostname: hostname.as_deref(),
            dns: evidence,
            port: target.port(),
            protocol,
        };
        let mut origin = origin;
        let mut resolved = false;
        let mut address = target;
        loop {
            let (decision, proxy, send_name, needs_identity) = {
                let ruleset = current(&self.ruleset);
                let (decision, proxy) = select_route(&ruleset, &facts)?;
                let send_name = proxy
                    .as_ref()
                    .map(Upstream::proxy)
                    .is_some_and(|proxy| proxy.remote_dns && requested && !resolved)
                    && hostname
                        .as_ref()
                        .is_some_and(|name| dns::allows_delegation(ruleset.policy.dns(), name));
                let needs_identity = ruleset.policy.requires_identity(&facts, &decision);
                (decision, proxy, send_name, needs_identity)
            };
            let target_result = if needs_identity {
                Err(anyhow!(
                    "Application identity unavailable for a matching rule"
                ))
            } else if synthetic && hostname.is_none() {
                Err(anyhow!("Expired or unknown DNS alias"))
            } else if send_name && decision.needs_address {
                Err(anyhow!(
                    "An earlier IP rule requires local resolution; the proxy cannot receive the name"
                ))
            } else if send_name {
                Ok((address, hostname.clone()))
            } else if let Some(origin) = origin.take()
                && (decision.needs_address || !matches!(decision.route, Route::Block))
            {
                // The DNS lookup didn't know the port or protocol. Evaluate
                // the full rule order again with the address for this connection.
                match origin.resolve(&self.ruleset).await {
                    Ok((ip, source)) if !dns::is_placeholder(ip) => {
                        address.set_ip(ip);
                        facts.address = Some(ip);
                        facts.dns = source;
                        resolved = true;
                        continue;
                    }
                    Ok(_) => Err(anyhow!("System resolver returned a reserved DNS alias")),
                    Err(error) => Err(error),
                }
            } else {
                Ok((address, None))
            };
            let flow = self.traffic.begin(
                captured,
                decision,
                proxy.as_ref().and_then(Upstream::selection),
                protocol,
            );
            return Ok(Routed {
                proxy,
                flow,
                target: target_result,
            });
        }
    }
}
