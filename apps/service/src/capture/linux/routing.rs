use super::{Identity, Session, destination_address, dns};
use crate::{
    capture::{Active, relay::select_route},
    upstream::{Upstream, current},
};
use anyhow::{Result, anyhow};
use std::net::SocketAddr;
use wayline_linux_abi::Destination;
use wayline_policy::{DnsEvidence, Flow, Protocol, Route};

pub(super) struct Routed<'a> {
    pub proxy: Option<Upstream>,
    pub flow: Active<'a>,
    pub target: Result<(SocketAddr, Option<String>)>,
}

impl Session {
    pub(super) async fn route(
        &self,
        destination: &Destination,
        protocol: Protocol,
    ) -> Result<Routed<'_>> {
        let target = destination_address(destination)?;
        let identity = Identity::from_socket(destination);
        let synthetic = dns::is_placeholder(target.ip());
        let (hostname, evidence, origin) = if synthetic {
            match self.dns.alias(identity.as_ref(), target.ip()) {
                Some((name, origin)) => (Some(name), DnsEvidence::Remote, Some(origin)),
                None => (None, DnsEvidence::Unknown, None),
            }
        } else {
            let (name, evidence) = self
                .dns
                .evidence(identity.as_ref().map(|id| id.key), target.ip());
            (name, evidence, None)
        };
        let executable = identity.as_ref().and_then(|id| id.executable.as_deref());
        let process = identity.as_ref().map_or("", Identity::application);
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
        let mut address = target;
        loop {
            let (decision, proxy, send_name) = {
                let ruleset = current(&self.ruleset);
                let (decision, proxy) = select_route(&ruleset, &facts)?;
                // A DNS cache hit alone cannot turn an IP-only request into a
                // different destination. Names for the proxy come from aliases.
                let send_name = proxy
                    .as_ref()
                    .map(Upstream::proxy)
                    .is_some_and(|proxy| proxy.remote_dns && origin.is_some())
                    && hostname
                        .as_ref()
                        .is_some_and(|name| dns::allows_delegation(ruleset.policy.dns(), name));
                (decision, proxy, send_name)
            };
            let target_result = if synthetic && hostname.is_none() {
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
                        continue;
                    }
                    Ok(_) => Err(anyhow!("System resolver returned a reserved DNS alias")),
                    Err(error) => Err(error),
                }
            } else {
                Ok((address, None))
            };
            let flow = self.traffic.begin(
                process.to_owned(),
                executable.map(str::to_owned),
                destination.pid,
                target,
                decision,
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
