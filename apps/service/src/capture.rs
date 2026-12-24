//! Transparent capture of application connections, and the record of them.
//!
//! Each platform has a `Backend`, which knows the part of WayLine that has more
//! rights, and an `Engine`, which uses it while capture runs. The engine
//! reports what an application opened as [`routing::Captured`]. Everything
//! else is shared.

mod active;
mod dns;
mod process;
mod routing;
mod tcp;
mod traffic;
mod udp;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

#[cfg(test)]
mod tests;

pub use platform::Backend;
pub use traffic::Traffic;

use crate::upstream::SharedRuleset;
use active::Active;
use anyhow::{Context, Result};
use platform::Engine;
use process::{Identity, Process};
use routing::Session;
use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, atomic::Ordering::Relaxed},
};

/// How many connections, and how many UDP flows, may be open at once.
const MAX_FLOWS: usize = 256;

pub struct Capture {
    backend: Backend,
    running: Option<Running>,
    /// Remembers across sessions which temporary addresses have been used.
    aliases: PathBuf,
}

struct Running {
    engine: Engine,
    session: Arc<Session>,
}

pub struct CaptureInfo {
    pub engine: &'static str,
    /// Whether the part of WayLine that needs more rights is running.
    pub helper_present: bool,
    /// Whether the app around this service can install that part.
    pub helper_bundled: bool,
    pub backend: &'static str,
    /// Whether the DNS settings have any effect.
    pub managed_dns: bool,
    /// Whether they also apply to lookups through the system's resolver.
    pub native_dns: bool,
}

impl Capture {
    /// Keeps its own state in the directory `runtime`.
    pub fn new(backend: Backend, runtime: PathBuf) -> Self {
        Self {
            backend,
            running: None,
            aliases: runtime.join("dns-alias-next"),
        }
    }

    pub fn info(&self) -> CaptureInfo {
        let running = self.running.as_ref();
        let engine = running.map_or("stopped", Running::status);
        CaptureInfo {
            engine,
            helper_present: self.backend.present(),
            helper_bundled: self.backend.bundled(),
            backend: Backend::NAME,
            managed_dns: Backend::MANAGED_DNS,
            native_dns: engine == "running"
                && running.is_some_and(|running| running.engine.native_dns()),
        }
    }

    /// Does nothing if capture runs or is paused.
    pub async fn start(
        &mut self,
        ruleset: SharedRuleset,
        traffic: Arc<Traffic>,
        bypass_loopback: bool,
    ) -> Result<()> {
        if self
            .running
            .as_ref()
            .is_some_and(|running| running.status() != "disconnected")
        {
            return Ok(());
        }
        self.running = None;
        let session = Arc::new(Session::new(ruleset, traffic, self.aliases.clone()));
        let running = Running {
            engine: Engine::start(&self.backend, session.clone()).await?,
            session,
        };
        running.pause(false, bypass_loopback).await?;
        self.running = Some(running);
        Ok(())
    }

    pub async fn set_bypass_loopback(&mut self, enabled: bool) -> Result<()> {
        match &self.running {
            Some(running) if running.status() == "running" => {
                running.engine.configure(true, enabled).await
            }
            _ => Ok(()),
        }
    }

    pub async fn pause(&mut self, paused: bool, bypass_loopback: bool) -> Result<()> {
        self.running
            .as_ref()
            .context("Capture is stopped")?
            .pause(paused, bypass_loopback)
            .await
    }

    pub async fn stop(&mut self) {
        if let Some(running) = self.running.take() {
            running.session.enabled.store(false, Relaxed);
            running.engine.stop().await;
        }
    }
}

impl Running {
    async fn pause(&self, paused: bool, bypass_loopback: bool) -> Result<()> {
        // Requests can arrive as soon as the engine captures the first socket.
        if !paused {
            self.session.enabled.store(true, Relaxed);
        }
        let result = self.engine.configure(!paused, bypass_loopback).await;
        if result.is_err() || paused {
            self.session.enabled.store(false, Relaxed);
        }
        result
    }

    fn status(&self) -> &'static str {
        if self.engine.is_finished() {
            "disconnected"
        } else if !self.session.enabled.load(Relaxed) {
            "paused"
        } else {
            "running"
        }
    }
}

/// Whether a connection skips the rules because it stays on this device.
pub fn bypasses_loopback(enabled: bool, address: IpAddr, port: u16) -> bool {
    enabled && port != dns::DNS_PORT && address.to_canonical().is_loopback()
}
