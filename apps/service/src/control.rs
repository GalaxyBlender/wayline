//! The control protocol: requests from the desktop app, the bar widget and
//! `wayline-ctl`, and the replies to them.

use crate::{VERSION, local::write_private_file};
use crate::{
    capture::bypasses_loopback,
    downloads::Target,
    outbound, probe,
    server::SharedServer,
    store::{Change, ProfileBundle, active},
    subscriptions,
    updates::{self, ListDraft},
    upstream::current,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashMap, net::IpAddr, path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, BufReader},
    time::timeout,
};
use wayline_policy::{
    Code, DnsEvidence, Error, Flow, Policy, Protocol, ProxyRef, Remote, Rule, application,
};

#[derive(Deserialize)]
struct Envelope {
    v: u16,
    #[serde(flatten)]
    request: Request,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Snapshot,
    DesktopSnapshot,
    History,
    Summary,
    Start,
    Stop,
    Pause,
    Resume,
    Clear,
    ExportProfileFile {
        id: String,
        path: PathBuf,
    },
    ImportProfile {
        revision: u64,
        id: String,
        bundle: ProfileBundle,
    },
    Apply {
        revision: u64,
        change: Change,
    },
    Explain {
        process: String,
        host: String,
        port: u16,
        protocol: Protocol,
    },
    ExplainDraft {
        revision: u64,
        rule: Rule,
        before: Option<String>,
        #[serde(default)]
        at_end: bool,
        list: Option<ListDraft>,
        process: String,
        host: String,
        port: u16,
        protocol: Protocol,
    },
    SaveRule {
        revision: u64,
        rule: Rule,
        before: Option<String>,
        #[serde(default)]
        at_end: bool,
        list: Option<ListDraft>,
        #[serde(default)]
        defer_download: bool,
    },
    PreviewProfile {
        url: String,
        download_proxy: Option<ProxyRef>,
    },
    SubscribeProfile {
        revision: u64,
        id: String,
        name: String,
        remote: Remote,
        ticket: u64,
    },
    RefreshProfile {
        revision: u64,
        id: String,
        ticket: Option<u64>,
        #[serde(default)]
        replacements: HashMap<String, String>,
    },
    ValidateProxyAddress {
        address: String,
    },
    /// Returns what a client needs to edit a proxy, without its credentials.
    ProxyOptions {
        id: String,
    },
    /// Adds every proxy in pasted links or a subscription body.
    ImportProxies {
        revision: u64,
        content: String,
    },
    Test {
        id: String,
        target: Option<String>,
    },
    RefreshList {
        revision: u64,
        id: String,
    },
    ListDetails {
        id: String,
    },
}

pub async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    server: SharedServer,
) -> Result<()> {
    let mut stream = BufReader::new(stream);
    let result = async {
        let envelope: Envelope =
            timeout(Duration::from_secs(3), crate::read(&mut stream)).await??;
        dispatch(&server, envelope).await
    }
    .await;
    let reply = reply(result);
    timeout(
        Duration::from_secs(3),
        crate::write(stream.get_mut(), &reply),
    )
    .await??;
    Ok(())
}

async fn dispatch(server: &SharedServer, envelope: Envelope) -> Result<Value> {
    ensure!(
        envelope.v == VERSION,
        "Unsupported control protocol version"
    );
    handle(server, envelope.request).await
}

fn reply(result: Result<Value>) -> Value {
    match result {
        Ok(data) => json!({ "v": VERSION, "ok": true, "data": data }),
        Err(error) => {
            if let Some(conflicts) = error.downcast_ref::<crate::upstream::CoreConflicts>() {
                return json!({
                    "v": VERSION, "ok": false, "error": error.to_string(),
                    "code": Code::UnsupportedProxy, "conflicts": conflicts.0,
                });
            }
            json!({
                "v": VERSION, "ok": false, "error": format!("{error:#}"), "code": error_code(&error),
            })
        }
    }
}

/// A private, persistent stream owned by the VPN host. The host controls
/// device lifetime by closing the stream; the UI can reconnect to the host.
pub async fn serve_host(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    server: SharedServer,
) -> Result<()> {
    let mut exit = server.lock().await.tunnel_exit()?;
    tokio::select! {
        _ = exit.changed() => Err(anyhow::anyhow!("VPN device stopped")),
        result = host_requests(stream, server) => result,
    }
}

async fn host_requests(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    server: SharedServer,
) -> Result<()> {
    use tokio::io::AsyncBufReadExt;
    let mut stream = BufReader::new(stream);
    while !stream.fill_buf().await?.is_empty() {
        let bytes = crate::read_frame(&mut stream).await?;
        let Ok(envelope) = serde_json::from_slice::<Envelope>(&bytes) else {
            // A complete frame can be rejected without losing stream alignment.
            let error = reply(Err(anyhow::anyhow!("Invalid control message")));
            crate::write(stream.get_mut(), &error).await?;
            continue;
        };
        let result = match envelope.request {
            Request::Start
            | Request::Stop
            | Request::Pause
            | Request::Resume
            | Request::ExportProfileFile { .. } => {
                Err(anyhow::anyhow!("Operation managed by the VPN host"))
            }
            _ => dispatch(&server, envelope).await,
        };
        crate::write(stream.get_mut(), &reply(result)).await?;
    }
    Ok(())
}

fn error_code(error: &anyhow::Error) -> Code {
    error
        .downcast_ref::<Error>()
        .map_or(Code::ActionFailed, |error| error.code)
}

async fn handle(shared: &SharedServer, request: Request) -> Result<Value> {
    match request {
        Request::Summary => shared.lock().await.summary(),
        Request::Snapshot => {
            let server = shared.lock().await;
            Ok(json!({
                "summary": server.summary()?,
                "config": server.view()?,
                "connections": server.traffic.connections(),
            }))
        }
        Request::DesktopSnapshot => {
            let server = shared.lock().await;
            Ok(json!({
                "summary": server.summary()?,
                "config": server.view()?,
                "connections": server.traffic.active(),
            }))
        }
        Request::History => Ok(serde_json::to_value(shared.lock().await.traffic.history())?),
        Request::Clear => {
            shared.lock().await.traffic.clear();
            Ok(Value::Null)
        }
        Request::Start => {
            let mut server = shared.lock().await;
            server.start().await?;
            server.summary()
        }
        Request::Stop => {
            let mut server = shared.lock().await;
            server.stop().await?;
            server.summary()
        }
        Request::Pause | Request::Resume => {
            let mut server = shared.lock().await;
            server.pause(matches!(request, Request::Pause)).await?;
            server.summary()
        }
        Request::Apply { revision, change } => {
            let mut server = shared.lock().await;
            server.store.require_revision(revision)?;
            let next = server.store.changed(change)?;
            server.commit(next).await
        }
        Request::ExportProfileFile { id, path } => {
            let bundle = shared.lock().await.store.export_profile(&id)?;
            let failed = || Error::new(Code::ExportFailed, "Could not create profile file");
            ensure!(path.is_absolute(), failed());
            write_private_file(&path, &serde_json::to_vec_pretty(&bundle)?).context(failed())?;
            Ok(Value::Null)
        }
        Request::ImportProfile {
            revision,
            id,
            bundle,
        } => {
            let mut server = shared.lock().await;
            server.store.require_revision(revision)?;
            let next = server.store.import_profile(bundle, id)?;
            server.commit(next).await
        }
        Request::PreviewProfile {
            url,
            download_proxy,
        } => updates::preview(shared, url, download_proxy.as_ref()).await,
        Request::SubscribeProfile {
            revision,
            id,
            name,
            remote,
            ticket,
        } => {
            let mut server = shared.lock().await;
            server.store.require_revision(revision)?;
            updates::subscribe(&mut server, id, name, remote, ticket).await
        }
        Request::RefreshProfile {
            revision,
            id,
            ticket: Some(ticket),
            replacements,
        } => {
            let mut server = shared.lock().await;
            server.store.require_revision(revision)?;
            updates::replace(&mut server, id, ticket, &replacements).await
        }
        Request::RefreshProfile { revision, id, .. } => {
            updates::refresh(shared, revision, Target::Profile(id)).await
        }
        Request::RefreshList { revision, id } => {
            updates::refresh(shared, revision, Target::List(id)).await
        }
        Request::ListDetails { id } => {
            let server = shared.lock().await;
            let sources = &server.store.config.sources;
            let source = sources
                .iter()
                .find(|source| source.id == id)
                .context("Unknown list")?;
            let host = source
                .remote
                .as_ref()
                .and_then(|remote| url::Url::parse(&remote.url).ok())
                .and_then(|url| url.host_str().map(str::to_owned));
            Ok(json!({
                "host": host,
                "entries": source.list.entries.iter().take(40).collect::<Vec<_>>(),
                "total": source.list.entries.len(),
            }))
        }
        Request::ValidateProxyAddress { address } => {
            let proxy = outbound::parse_one(&address)?;
            Ok(json!({
                "name": proxy.name,
                "remote_dns": proxy.remote_dns,
                "options": proxy.options,
            }))
        }
        Request::ProxyOptions { id } => {
            let server = shared.lock().await;
            let proxies = &server.store.config.current()?.proxies;
            let proxy = proxies
                .iter()
                .find(|proxy| proxy.id == id)
                .context("Unknown proxy")?;
            Ok(outbound::describe(proxy))
        }
        Request::ImportProxies { revision, content } => {
            let (proxies, skipped) = outbound::parse(&content)?;
            let mut server = shared.lock().await;
            server.store.require_revision(revision)?;
            let mut next = server.store.config.clone();
            let added = subscriptions::import(active(&mut next)?, proxies);
            let mut result = if added > 0 {
                server.commit(next).await?
            } else {
                server.view()?
            };
            result["imported"] = json!({ "added": added, "skipped": skipped });
            Ok(result)
        }
        Request::SaveRule {
            revision,
            rule,
            before,
            at_end,
            list,
            defer_download,
        } => {
            ensure!(
                !defer_download || !rule.enabled,
                "Enable the rule after downloading its list"
            );
            shared.lock().await.store.require_revision(revision)?;
            let list = updates::prepare_list(shared, list, defer_download).await?;
            let mut server = shared.lock().await;
            server.store.require_revision(revision)?;
            let next = server
                .store
                .with_rule(rule, before.as_deref(), at_end, list)?;
            server.commit(next).await
        }
        Request::ExplainDraft {
            revision,
            rule,
            before,
            at_end,
            list,
            process,
            host,
            port,
            protocol,
        } => {
            shared.lock().await.store.require_revision(revision)?;
            let list = updates::prepare_list(shared, list, false).await?;
            let server = shared.lock().await;
            server.store.require_revision(revision)?;
            let config = server
                .store
                .with_rule(rule, before.as_deref(), at_end, list)?;
            config.validate()?;
            let policy = Policy::compile(config.current()?, &config.sources, config.revision)?;
            explain(
                &policy,
                &config,
                server.is_tunnel(),
                &process,
                &host,
                port,
                protocol,
            )
        }
        Request::Explain {
            process,
            host,
            port,
            protocol,
        } => {
            let server = shared.lock().await;
            explain(
                &current(&server.ruleset).policy,
                &server.store.config,
                server.is_tunnel(),
                &process,
                &host,
                port,
                protocol,
            )
        }
        Request::Test { id, target } => {
            let upstream = current(&shared.lock().await.ruleset)
                .proxy(&id)
                .context("Unknown proxy")?;
            let target = target.as_deref().unwrap_or("example.com:443");
            let latency = probe::latency(&upstream, target).await?;
            Ok(json!({ "latency_ms": latency.as_millis() }))
        }
    }
}

fn explain(
    policy: &Policy,
    config: &wayline_policy::Config,
    tunnel: bool,
    process: &str,
    host: &str,
    port: u16,
    protocol: Protocol,
) -> Result<Value> {
    ensure!(
        port != 0 && !host.is_empty() && host.len() <= 253,
        "Enter a destination and port"
    );
    let address = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    let (name, executable) = application(process);
    let facts = Flow {
        process: name,
        executable,
        address,
        hostname: address.is_none().then_some(host),
        dns: if address.is_some() {
            DnsEvidence::Unknown
        } else {
            DnsEvidence::Provided
        },
        port,
        protocol,
    };
    let decision = policy.decide(&facts);
    let mut result = serde_json::to_value(&decision)?;
    if policy.requires_identity(&facts, &decision) {
        result["requires_identity"] = true.into();
    }
    if let wayline_policy::Route::Proxy { id, .. } = &decision.route
        && let Some(proxy) = config
            .current()?
            .proxies
            .iter()
            .find(|p| &p.id == id && p.options.is_some())
    {
        result["selection"] = json!(crate::upstream::selection(proxy, config.default_core));
    }
    if decision.needs_address {
        result["requires_ip"] = true.into();
    }
    if address.is_some_and(|ip| {
        if tunnel {
            ip.is_loopback()
        } else {
            bypasses_loopback(config.bypass_loopback, ip, port)
        }
    }) {
        result["bypassed_loopback"] = true.into();
    }
    Ok(result)
}
