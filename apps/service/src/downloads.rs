//! Downloads from links, and the record of when each one was updated.

use crate::{
    https,
    upstream::{Resolve, Upstream},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use url::Url;
use wayline_policy::{Code, Config, Error, Proxy, Remote};

/// Something with content from a link.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Target {
    List(String),
    Profile(String),
}

impl Target {
    pub fn remote<'a>(&self, config: &'a Config) -> Option<&'a Remote> {
        match self {
            Self::List(id) => {
                let source = config.sources.iter().find(|source| &source.id == id)?;
                source.remote.as_ref()
            }
            Self::Profile(id) => {
                let profile = config.profiles.iter().find(|profile| &profile.id == id)?;
                Some(&profile.subscription.as_ref()?.remote)
            }
        }
    }
}

/// Downloads that wait for the user, and the outcome of past updates.
#[derive(Default)]
pub struct Downloads {
    attempts: HashMap<Target, Attempt>,
    /// Updates that need a replacement for a proxy, by profile.
    pub pending: HashMap<String, Pending>,
    pub preview: Option<Preview>,
    next_ticket: u64,
}

struct Attempt {
    at: u64,
    failed: bool,
}

pub struct Pending {
    pub ticket: u64,
    pub proxies: Vec<Proxy>,
}

pub struct Preview {
    pub ticket: u64,
    pub url: String,
    pub proxies: Vec<Proxy>,
    pub expires: Instant,
}

impl Downloads {
    pub fn failed(&self, target: &Target) -> bool {
        self.attempts
            .get(target)
            .is_some_and(|attempt| attempt.failed)
    }

    /// Pending updates were compared with a configuration that is now gone.
    pub fn configuration_changed(&mut self) {
        self.pending.clear();
    }

    pub fn ticket(&mut self) -> u64 {
        self.next_ticket += 1;
        self.next_ticket
    }

    pub fn record(&mut self, target: Target, failed: bool) {
        self.attempts.insert(target, Attempt { at: now(), failed });
    }

    pub fn due(&self, target: &Target, remote: &Remote) -> bool {
        let attempted = self.attempts.get(target).map_or(0, |attempt| attempt.at);
        let minutes = u64::from(remote.settings.refresh_minutes);
        minutes > 0 && now().saturating_sub(remote.updated.max(attempted)) >= minutes * 60
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Checks a link that content can be downloaded from.
pub fn address(input: &str) -> Result<Url> {
    Url::parse(input)
        .ok()
        .filter(|url| {
            input.len() <= 8192
                && url.scheme() == "https"
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
        })
        .context(Error::new(
            Code::MalformedLink,
            "Enter an HTTPS link without credentials or a fragment",
        ))
}

pub async fn download(url: &str, upstream: Option<&Upstream>) -> Result<String> {
    let result = https::fetch(
        &address(url)?,
        hyper::Request::get("/")
            .header("User-Agent", concat!("WayLine/", env!("CARGO_PKG_VERSION")))
            .body(Default::default())?,
        https::Options {
            upstream,
            resolve: Resolve::AsConfigured,
            timeout: Duration::from_secs(15),
            limit: 2_000_000,
        },
    )
    .await;
    let (status, bytes) = match result {
        Err(https::Error::TooLarge) => {
            anyhow::bail!(Error::new(
                Code::ContentTooLarge,
                "Download exceeds the size limit"
            ))
        }
        result => result.context(Error::new(Code::DownloadFailed, "Download failed"))?,
    };
    ensure!(
        status.is_success(),
        Error::new(
            Code::DownloadFailed,
            format!("Server returned HTTP {}", status.as_u16())
        )
    );
    String::from_utf8(bytes).context(Error::new(
        Code::UnsupportedContent,
        "Download is not UTF-8 text",
    ))
}
