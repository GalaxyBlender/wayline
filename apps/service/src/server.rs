//! The service's state: the saved configuration, the rules and proxies in
//! effect, and capture. They change together through [`Server::commit`].

use crate::{
    capture::{Capture, Traffic},
    downloads::Downloads,
    store::{Store, uses_list},
    upstream::{Ruleset, SharedRuleset, current},
};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
};
use tokio::sync::Mutex;
use wayline_policy::{Code, Config, Error};

pub type SharedServer = Arc<Mutex<Server>>;

pub struct Server {
    pub store: Store,
    pub ruleset: SharedRuleset,
    pub downloads: Downloads,
    pub traffic: Arc<Traffic>,
    session: String,
    capture: Capture,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    tunnel: Option<(crate::egress::Lease, Arc<Ruleset>)>,
}

impl Server {
    pub fn new(config: PathBuf, mut capture: Capture) -> Result<Self> {
        let store = Store::open(config)?;
        capture.choose(store.config.tun);
        store.config.validate()?;
        validate_apps(&capture, &store.config)?;
        let ruleset = Ruleset::open(&store.config, None)?;
        Ok(Self {
            session: format!(
                "{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()
            ),
            store,
            ruleset: Arc::new(RwLock::new(Arc::new(ruleset))),
            capture,
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            tunnel: None,
            traffic: Arc::default(),
            downloads: Downloads::default(),
        })
    }

    pub async fn start(&mut self) -> Result<()> {
        validate_routing(&self.store.config)?;
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if self.capture.system_tun() {
            if self.capture.info().engine == "running" {
                return Ok(());
            }
            self.stop().await?;
            let link = crate::egress::Uplink::detect()
                .map_err(|e| capture_failed(e, "Cannot select TUN uplink"))?;
            let bound = Ruleset::open_on(&self.store.config, None, Some(link.name()))?;
            let lease = link
                .install()
                .map_err(|e| capture_failed(e, "Cannot prepare TUN network"))?;
            let previous = std::mem::replace(&mut *self.ruleset.write().unwrap(), Arc::new(bound));
            self.tunnel = Some((lease, previous));
        }
        let result = self
            .capture
            .start(
                self.ruleset.clone(),
                self.traffic.clone(),
                self.store.config.bypass_loopback,
            )
            .await
            .map_err(|error| capture_failed(error, "Could not start capture"));
        if result.is_err() {
            self.stop().await?;
        }
        result
    }

    pub async fn stop(&mut self) -> Result<()> {
        let result = self.capture.stop().await;
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if let Some((_lease, normal)) = self.tunnel.take() {
            *self.ruleset.write().unwrap() = normal;
        }
        result.map_err(|e| capture_failed(e, "Could not confirm capture cleanup"))
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub async fn update_network(&mut self) {
        if self.tunnel.is_none() {
            return;
        }
        if self.capture.info().engine == "disconnected" {
            if let Some((_lease, normal)) = self.tunnel.take() {
                *self.ruleset.write().unwrap() = normal;
            }
            return;
        }
        let update = || -> Result<()> {
            let link = crate::egress::Uplink::detect()?;
            if link.refresh()? {
                let next = Ruleset::open(&self.store.config, None)?;
                *self.ruleset.write().unwrap() = Arc::new(next);
            }
            Ok(())
        };
        if let Err(error) = update() {
            tracing::warn!(%error, "Stopping TUN: no safe uplink");
            if let Err(error) = self.stop().await {
                tracing::warn!(%error, "TUN cleanup failed");
            }
        }
    }

    pub(crate) fn tunnel_exit(&self) -> Result<tokio::sync::watch::Receiver<()>> {
        self.capture
            .tunnel_exit()
            .context("No active packet tunnel")
    }

    pub async fn pause(&mut self, paused: bool) -> Result<()> {
        self.capture
            .pause(paused, self.store.config.bypass_loopback)
            .await
            .map_err(|error| capture_failed(error, "Could not change capture"))
    }

    /// Validates and saves a configuration, then puts it into effect.
    pub async fn commit(&mut self, mut next: Config) -> Result<Value> {
        // A list belongs to the rules that use it.
        let rules: Vec<_> = next
            .profiles
            .iter()
            .flat_map(|profile| &profile.rules)
            .collect();
        next.sources
            .retain(|source| rules.iter().any(|rule| uses_list(rule, &source.id)));
        next.revision = self
            .store
            .config
            .revision
            .checked_add(1)
            .context("Revision limit reached")?;
        next.validate()?;
        if next.tun != self.store.config.tun {
            if self.capture.selectable() && self.capture.info().engine == "disconnected" {
                // A dead backend cannot be paused or resumed. Finish cleanup
                // before preparing any dialers for the next backend.
                self.stop().await?;
            }
            anyhow::ensure!(
                self.capture.selectable() && self.capture.info().engine == "stopped",
                "Stop capture before changing the desktop backend"
            );
        }
        validate_apps(&self.capture, &next)?;
        if matches!(self.capture.info().engine, "running" | "paused") {
            validate_routing(&next)?;
        }
        let ruleset = Ruleset::open(&next, Some(&current(&self.ruleset)))?;
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        let normal = self
            .tunnel
            .as_ref()
            .map(|(_, previous)| Ruleset::open_on(&next, Some(previous), None))
            .transpose()?;
        // A failed save must not allow any connection to bypass the current rules.
        self.store.persist(&next)?;
        let mut apply_error = None;
        if next.bypass_loopback != self.store.config.bypass_loopback
            && let Err(error) = self.capture.set_bypass_loopback(next.bypass_loopback).await
        {
            match self.store.persist(&self.store.config) {
                Ok(()) => return Err(error.context("Could not update loopback bypass")),
                Err(rollback) => {
                    self.stop().await?;
                    apply_error = Some(error.context(format!(
                        "Could not restore the previous settings ({rollback:#}); capture stopped"
                    )));
                }
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if let (Some((_, previous)), Some(normal)) = (&mut self.tunnel, normal) {
            *previous = Arc::new(normal);
        }
        self.capture.choose(next.tun);
        *self.ruleset.write().expect("ruleset lock") = Arc::new(ruleset);
        self.store.config = next;
        self.downloads.configuration_changed();
        if let Some(error) = apply_error {
            return Err(error);
        }
        self.view()
    }

    /// The configuration as clients see it.
    pub fn view(&self) -> Result<Value> {
        self.store.view(&self.downloads)
    }

    pub(crate) fn is_tunnel(&self) -> bool {
        self.capture.info().backend == "tun"
    }

    pub fn summary(&self) -> Result<Value> {
        let config = &self.store.config;
        let current = config.current()?;
        let profiles = config
            .profiles
            .iter()
            .map(|item| json!({ "id": item.id, "name": item.name }))
            .collect::<Vec<_>>();
        let capture = self.capture.info();
        Ok(json!({
            "engine": capture.engine,
            "helper_present": capture.helper_present,
            "helper_bundled": capture.helper_bundled,
            "capture_backend": capture.backend,
            "capture_selectable": self.capture.selectable(),
            "app_rules": self.capture.app_rules,
            "managed_dns": capture.managed_dns,
            "native_dns": capture.native_dns,
            "pid": std::process::id(),
            "session": self.session,
            "revision": config.revision,
            "profiles": profiles,
            "profile": { "id": current.id, "name": current.name },
            "traffic": self.traffic.summary(),
        }))
    }
}

// A stripped export must be editable while capture is stopped. Never let
// an enabled route or resolver start using such a node until it is complete.
fn validate_routing(config: &Config) -> Result<()> {
    let profile = config.current()?;
    for proxy in profile.proxies.iter().filter(|p| p.options.is_none()) {
        if profile.default_action == proxy.id
            || profile
                .rules
                .iter()
                .any(|r| r.enabled && r.action == proxy.id)
            || (!matches!(profile.dns.mode, wayline_policy::DnsMode::System)
                && profile.dns.proxy == proxy.id)
        {
            return Err(Error::new(
                Code::InvalidProxy,
                "Restore the missing proxy credentials before starting capture",
            )
            .into());
        }
    }
    Ok(())
}

fn validate_apps(capture: &Capture, config: &Config) -> Result<()> {
    if !capture.app_rules
        && config
            .current()?
            .rules
            .iter()
            .any(|r| r.enabled && r.process.trim() != "*")
    {
        return Err(Error::new(Code::ActionFailed, "This VPN cannot identify applications").into());
    }
    Ok(())
}

/// Keeps the code of an error that has one.
fn capture_failed(error: anyhow::Error, message: &'static str) -> anyhow::Error {
    let code = error
        .downcast_ref::<Error>()
        .map_or(Code::CaptureFailed, |error| error.code);
    error.context(Error::new(code, message))
}
