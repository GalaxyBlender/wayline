//! Stands in for capture on platforms without it.

use super::{CaptureInfo, Traffic};
use crate::upstream::SharedRuleset;
use anyhow::Result;
use std::{net::IpAddr, sync::Arc};

pub fn bypasses_loopback(_enabled: bool, _address: IpAddr, _port: u16) -> bool {
    false
}

pub struct Capture;

impl Capture {
    pub fn info(&self) -> CaptureInfo {
        CaptureInfo {
            engine: "stopped",
            helper_present: false,
            backend: "unsupported",
            protocols: &[],
            managed_dns: false,
            native_dns: false,
        }
    }

    pub async fn start(
        &mut self,
        _ruleset: SharedRuleset,
        _traffic: Arc<Traffic>,
        _bypass_loopback: bool,
    ) -> Result<()> {
        anyhow::bail!(
            "Transparent capture is not available on {}",
            std::env::consts::OS
        );
    }

    pub async fn set_bypass_loopback(&mut self, _enabled: bool) -> Result<()> {
        Ok(())
    }

    pub async fn pause(&mut self, _paused: bool, _bypass_loopback: bool) -> Result<()> {
        anyhow::bail!("Capture is stopped");
    }

    pub async fn stop(&mut self) {}
}
