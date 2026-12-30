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
pub mod tunnel;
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

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use platform::Backend;
pub use traffic::Traffic;

use crate::upstream::SharedRuleset;
use active::Active;
use anyhow::{Context, Result};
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
    source: Source,
    pub(crate) app_rules: bool,
    running: Option<Running>,
    /// Remembers across sessions which temporary addresses have been used.
    aliases: PathBuf,
}

enum Source {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Desktop {
        native: Backend,
        tun: bool,
        fixed: Option<bool>,
    },
    Tunnel(tunnel::Start),
}

enum Engine {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Native(platform::Engine),
    Tunnel(tunnel::Worker),
}

impl Engine {
    async fn configure(&self, enabled: bool, _bypass: bool) -> Result<()> {
        match self {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Self::Native(engine) => engine.configure(enabled, _bypass).await,
            Self::Tunnel(_) => {
                anyhow::ensure!(enabled, "Stop the host VPN to pause packet capture");
                Ok(())
            }
        }
    }

    fn is_finished(&self) -> bool {
        match self {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Self::Native(engine) => engine.is_finished(),
            Self::Tunnel(worker) => worker.task.is_finished(),
        }
    }

    fn native_dns(&self) -> bool {
        match self {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Self::Native(engine) => engine.native_dns(),
            Self::Tunnel(worker) => worker.native_dns,
        }
    }

    async fn stop(self) -> Result<()> {
        match self {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Self::Native(engine) => engine.stop().await,
            Self::Tunnel(mut worker) => {
                if let Some(stop) = worker.stop {
                    let _ = stop.send(());
                    if let Ok(result) =
                        tokio::time::timeout(std::time::Duration::from_secs(6), &mut worker.task)
                            .await
                    {
                        return result
                            .context("TUN worker failed")?
                            .context("TUN cleanup was not confirmed");
                    }
                    worker.task.abort();
                    let _ = worker.task.await;
                    anyhow::bail!("TUN helper did not acknowledge stop");
                }
                worker.task.abort();
                let _ = worker.task.await;
            }
        }
        Ok(())
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        if let Some(Running {
            engine: Engine::Tunnel(worker),
            ..
        }) = &self.running
        {
            worker.task.abort();
        }
    }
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
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub fn force_mode(mut self, mode: Option<bool>) -> Self {
        if let Source::Desktop { fixed, .. } = &mut self.source {
            *fixed = mode;
        }
        self
    }

    pub(crate) fn selectable(&self) -> bool {
        match self.source {
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            Source::Desktop { fixed, .. } => fixed.is_none(),
            Source::Tunnel(_) => false,
        }
    }

    pub(crate) fn choose(&mut self, _mode: Option<bool>) {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if let Source::Desktop { tun, fixed, .. } = &mut self.source {
            *tun = fixed.or(_mode).unwrap_or(!cfg!(target_os = "linux"));
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) fn system_tun(&self) -> bool {
        matches!(self.source, Source::Desktop { tun: true, .. })
    }

    /// Keeps its own state in the directory `runtime`.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn new(backend: Backend, runtime: PathBuf) -> Self {
        Self {
            source: Source::Desktop {
                native: backend,
                tun: !cfg!(target_os = "linux"),
                fixed: None,
            },
            app_rules: true,
            running: None,
            aliases: runtime.join("dns-alias-next"),
        }
    }

    pub fn info(&self) -> CaptureInfo {
        let running = self.running.as_ref();
        let engine = running.map_or("stopped", Running::status);
        let (helper_present, helper_bundled, backend, managed_dns) = match &self.source {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Source::Desktop { tun: true, .. } => (tunnel::desktop::present(), false, "tun", true),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Source::Desktop { native, .. } => (
                native.present(),
                native.bundled(),
                Backend::NAME,
                Backend::MANAGED_DNS,
            ),
            Source::Tunnel(_) => (true, false, "tun", true),
        };
        CaptureInfo {
            engine,
            helper_present,
            helper_bundled,
            backend,
            managed_dns,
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
            engine: match &self.source {
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                Source::Desktop { tun: true, .. } => Engine::Tunnel(
                    tunnel::desktop::start(session.clone(), self.aliases.parent().unwrap()).await?,
                ),
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                Source::Desktop { native, .. } => {
                    Engine::Native(platform::Engine::start(native, session.clone()).await?)
                }
                Source::Tunnel(start) => {
                    Engine::Tunnel(tunnel::Worker::start(start(session.clone())?).await?)
                }
            },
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

    pub async fn stop(&mut self) -> Result<()> {
        if let Some(running) = self.running.take() {
            running.session.enabled.store(false, Relaxed);
            running.engine.stop().await?;
        }
        Ok(())
    }
}

impl Running {
    async fn pause(&self, paused: bool, bypass_loopback: bool) -> Result<()> {
        let previous = self.session.enabled.load(Relaxed);
        // Requests can arrive as soon as the engine captures the first socket.
        if !paused {
            self.session.enabled.store(true, Relaxed);
        }
        let result = self.engine.configure(!paused, bypass_loopback).await;
        if result.is_err() {
            self.session.enabled.store(previous, Relaxed);
        } else if paused {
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
