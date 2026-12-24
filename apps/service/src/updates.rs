//! Adds and updates the lists and subscriptions that come from links, on
//! request and on a schedule.

use crate::{
    downloads::{Pending, Preview, Target, address, download, now},
    outbound,
    server::{Server, SharedServer},
    subscriptions,
    upstream::{Upstream, current},
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use wayline_policy::{Code, Error, ProxyRef, Remote, Source, lists};

fn upstream(server: &Server, proxy: Option<&ProxyRef>) -> Result<Option<Upstream>> {
    proxy
        .map(|ProxyRef { profile, proxy }| {
            current(&server.ruleset)
                .upstream(profile, proxy)
                .context(Error::new(
                    Code::DownloadProxyUnavailable,
                    "Download proxy unavailable",
                ))
        })
        .transpose()
}

/// Downloads a subscription for the user to check before adding it.
pub async fn preview(
    server: &SharedServer,
    url: String,
    proxy: Option<&ProxyRef>,
) -> Result<Value> {
    let upstream = upstream(&*server.lock().await, proxy)?;
    let (proxies, skipped) = outbound::parse(&download(&url, upstream.as_ref()).await?)?;
    let downloads = &mut server.lock().await.downloads;
    let (ticket, count) = (downloads.ticket(), proxies.len());
    downloads.preview = Some(Preview {
        ticket,
        url,
        proxies,
        expires: Instant::now() + Duration::from_secs(600),
    });
    Ok(json!({ "count": count, "skipped": skipped, "ticket": ticket }))
}

/// Adds a profile with the proxies of a preview.
pub async fn subscribe(
    server: &mut Server,
    id: String,
    name: String,
    mut remote: Remote,
    ticket: u64,
) -> Result<Value> {
    let preview = server
        .downloads
        .preview
        .as_ref()
        .filter(|preview| {
            preview.ticket == ticket
                && preview.url == remote.url
                && preview.expires > Instant::now()
        })
        .context(Error::new(
            Code::SubscriptionPreviewExpired,
            "Check the subscription again before adding it",
        ))?;
    remote.updated = now();
    let mut next = server.store.config.clone();
    subscriptions::add(&mut next, id, name, remote, preview.proxies.clone())?;
    let result = server.commit(next).await?;
    server.downloads.preview = None;
    Ok(result)
}

/// Finishes an update that had to wait for replacements.
pub async fn replace(
    server: &mut Server,
    id: String,
    ticket: u64,
    replacements: &HashMap<String, String>,
) -> Result<Value> {
    let pending = server
        .downloads
        .pending
        .get(&id)
        .filter(|pending| pending.ticket == ticket)
        .context(Error::new(
            Code::Conflict,
            "Configuration changed. Download the update again",
        ))?;
    let mut next = server.store.config.clone();
    let proxies = pending.proxies.clone();
    ensure!(
        subscriptions::update(&mut next, &id, proxies, replacements, now())?.is_none(),
        "Choose an available replacement for each proxy"
    );
    let result = server.commit(next).await?;
    server.downloads.record(Target::Profile(id), false);
    Ok(result)
}

/// Downloads a list or subscription again. The previous content stays in use
/// when this fails.
pub async fn refresh(server: &SharedServer, revision: u64, target: Target) -> Result<Value> {
    let (remote, upstream) = {
        let mut server = server.lock().await;
        server.store.require_revision(revision)?;
        let remote = target
            .remote(&server.store.config)
            .context("No link to update from")?
            .clone();
        let failed = server.downloads.failed(&target);
        server.downloads.record(target.clone(), failed);
        let upstream = upstream(&server, remote.settings.download_proxy.as_ref());
        (remote, upstream)
    };
    let content = match upstream {
        Ok(upstream) => download(&remote.url, upstream.as_ref()).await,
        Err(error) => Err(error),
    };
    let mut server = server.lock().await;
    server.store.require_revision(revision)?;
    let result = match content {
        Ok(content) => apply_update(&mut server, &target, &content).await,
        Err(error) => Err(error),
    };
    let waiting = result
        .as_ref()
        .is_ok_and(|result| result.get("conflicts").is_some());
    server.downloads.record(target, waiting || result.is_err());
    result
}

async fn apply_update(server: &mut Server, target: &Target, content: &str) -> Result<Value> {
    let mut next = server.store.config.clone();
    match target {
        Target::List(id) => {
            let source = next
                .sources
                .iter_mut()
                .find(|source| &source.id == id)
                .context("Unknown list")?;
            source.list = usable_list(source.list.format, content)?;
            if let Some(remote) = &mut source.remote {
                remote.updated = now();
            }
        }
        Target::Profile(id) => {
            let (proxies, _) = outbound::parse(content)?;
            let conflicts =
                subscriptions::update(&mut next, id, proxies.clone(), &HashMap::new(), now())?;
            if let Some(conflicts) = conflicts {
                let ticket = server.downloads.ticket();
                server
                    .downloads
                    .pending
                    .insert(id.clone(), Pending { ticket, proxies });
                let revision = server.store.config.revision;
                return Ok(
                    json!({ "ticket": ticket, "revision": revision, "conflicts": conflicts }),
                );
            }
        }
    }
    server.commit(next).await
}

fn usable_list(format: lists::Format, content: &str) -> Result<lists::List> {
    let list = lists::parse(format, content)?;
    ensure!(
        list.report.accepted > 0 && list.report.unresolved_exceptions == 0,
        Error::new(
            Code::ListInvalid,
            "List has no usable entries or contains unresolved exceptions"
        )
    );
    Ok(list)
}

/// A new list that comes with a rule: a link, or its content.
#[derive(Deserialize)]
pub struct ListDraft {
    id: String,
    name: String,
    format: lists::Format,
    #[serde(default)]
    text: String,
    remote: Option<Remote>,
}

/// Prepares a list for a rule. `defer` leaves the download for later.
pub async fn prepare_list(
    server: &SharedServer,
    draft: Option<ListDraft>,
    defer: bool,
) -> Result<Option<Source>> {
    let Some(mut draft) = draft else {
        return Ok(None);
    };
    let list = match &mut draft.remote {
        None => usable_list(draft.format, &draft.text)?,
        Some(remote) if defer => {
            address(&remote.url)?;
            remote.updated = 0;
            lists::List {
                format: draft.format,
                entries: Vec::new(),
                report: lists::Report::default(),
            }
        }
        Some(remote) => {
            let proxy = remote.settings.download_proxy.as_ref();
            let upstream = upstream(&*server.lock().await, proxy)?;
            let content = download(&remote.url, upstream.as_ref()).await?;
            remote.updated = now();
            usable_list(draft.format, &content)?
        }
    };
    Ok(Some(Source {
        id: draft.id,
        name: draft.name,
        list,
        remote: draft.remote,
    }))
}

pub async fn refresh_due(server: SharedServer) {
    let mut ticks = tokio::time::interval(Duration::from_secs(30));
    loop {
        ticks.tick().await;
        let (revision, due) = {
            let server = server.lock().await;
            let config = &server.store.config;
            let profiles = config
                .profiles
                .iter()
                .map(|profile| Target::Profile(profile.id.clone()));
            let lists = config
                .sources
                .iter()
                .map(|source| Target::List(source.id.clone()));
            let due = profiles.chain(lists).find(|target| {
                target
                    .remote(config)
                    .is_some_and(|remote| server.downloads.due(target, remote))
            });
            (config.revision, due)
        };
        if let Some(target) = due {
            let _ = refresh(&server, revision, target).await;
        }
    }
}
