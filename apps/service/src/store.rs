use crate::local::write_private_file;
use crate::{
    downloads::{Downloads, Target},
    outbound, subscriptions,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{fs, path::PathBuf};
use wayline_policy::{
    Code, Config, Core, DnsSettings, Error, Profile, Proxy, Remote, Rule, Source, UpdateSettings,
};

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Change {
    CaptureMode {
        tun: bool,
    },
    DefaultCore {
        core: Option<Core>,
    },
    ProxyCore {
        id: String,
        core: Option<Core>,
    },
    Proxy {
        id: String,
        name: String,
        remote_dns: bool,
        /// The sing-box outbound object.
        options: Map<String, Value>,
        /// The proxy the client edited, when it saves a copy.
        edited_from: Option<String>,
        /// JSON pointers of the withheld options to take over from it.
        #[serde(default)]
        keep: Vec<String>,
    },
    RemoveProxy {
        id: String,
    },
    Rule {
        rule: Rule,
    },
    RemoveRule {
        id: String,
    },
    Switch {
        id: String,
    },
    Profile {
        id: String,
        name: String,
        /// For a subscribed profile.
        settings: Option<UpdateSettings>,
    },
    CopyProfile {
        id: String,
        from: String,
        name: String,
    },
    List {
        id: String,
        settings: UpdateSettings,
    },
    PlaceRule {
        id: String,
        before: Option<String>,
    },
    RemoveProfile {
        id: String,
    },
    DefaultAction {
        action: String,
    },
    Preferences {
        language: String,
        theme: String,
    },
    BypassLoopback {
        enabled: bool,
    },
    Dns {
        settings: DnsSettings,
        #[serde(default)]
        keep_url: bool,
    },
}

pub struct Store {
    pub config: Config,
    file: PathBuf,
}

// Custom paths and queries can contain access tokens. Only a plain
// resolver endpoint may be sent to clients or included in an export.
fn private_endpoint(url: &str) -> bool {
    !url.is_empty()
        && !url::Url::parse(url).is_ok_and(|u| {
            u.scheme() == "https"
                && u.username().is_empty()
                && u.password().is_none()
                && u.path() == "/dns-query"
                && u.query().is_none()
                && u.fragment().is_none()
        })
}

const FORMAT_VERSION: u16 = 3;
const BUNDLE_VERSION: u16 = 2;

#[derive(Deserialize, Serialize)]
struct StoredConfig<C> {
    format_version: u16,
    #[serde(flatten)]
    config: C,
}

#[derive(Deserialize, Serialize)]
pub struct ProfileBundle {
    pub version: u16,
    pub profile: Profile,
    pub sources: Vec<Source>,
}

impl Store {
    pub fn open(file: PathBuf) -> Result<Self> {
        let config = match fs::read(&file) {
            Ok(bytes) => {
                let stored: StoredConfig<Map<String, Value>> =
                    serde_json::from_slice(&bytes).context("Invalid WayLine configuration")?;
                ensure!(
                    stored.format_version == FORMAT_VERSION,
                    "Unsupported WayLine configuration version {}",
                    stored.format_version
                );
                serde_json::from_value(stored.config.into())
                    .context("Invalid WayLine configuration")?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Config::default(),
            Err(error) => return Err(error).context("Read WayLine configuration"),
        };
        Ok(Self { config, file })
    }

    pub fn require_revision(&self, revision: u64) -> Result<()> {
        ensure!(
            revision == self.config.revision,
            Error::new(
                Code::Conflict,
                "Configuration changed. Reload and try again"
            )
        );
        Ok(())
    }

    pub fn export_profile(&self, id: &str) -> Result<ProfileBundle> {
        let mut profile = self
            .config
            .profiles
            .iter()
            .find(|profile| profile.id == id)
            .cloned()
            .context("Unknown profile")?;
        profile.subscription = None;
        if private_endpoint(&profile.dns.url) {
            ensure!(
                matches!(profile.dns.mode, wayline_policy::DnsMode::System),
                Error::new(
                    Code::InvalidDns,
                    "Choose a public DNS endpoint before exporting this profile"
                )
            );
            profile.dns.url.clear();
        }
        for proxy in &mut profile.proxies {
            proxy.options = None;
        }
        let references = profile
            .rules
            .iter()
            .flat_map(|rule| rule.target.split([',', ';']))
            .filter_map(|part| part.trim().strip_prefix('@'))
            .collect::<std::collections::HashSet<_>>();
        let sources = self
            .config
            .sources
            .iter()
            .filter(|source| references.contains(source.id.as_str()))
            .cloned()
            .map(|mut source| {
                source.remote = None;
                source
            })
            .collect();
        Ok(ProfileBundle {
            version: BUNDLE_VERSION,
            profile,
            sources,
        })
    }

    pub fn import_profile(&self, bundle: ProfileBundle, id: String) -> Result<Config> {
        ensure!(
            bundle.version == BUNDLE_VERSION,
            "Unsupported profile bundle version"
        );
        let mut next = self.config.clone();
        let mut profile = bundle.profile;
        profile.id = id;
        profile.subscription = None;
        for proxy in &mut profile.proxies {
            if let Some(options) = &proxy.options {
                *proxy = Proxy {
                    core: proxy.core,
                    id: std::mem::take(&mut proxy.id),
                    name: std::mem::take(&mut proxy.name),
                    remote_dns: proxy.remote_dns,
                    ..outbound::from_options(options)?
                };
            }
        }
        for mut source in bundle.sources {
            if let Some(existing) = next.sources.iter().find(|item| item.id == source.id) {
                ensure!(
                    existing.list.entries == source.list.entries
                        && existing.list.format == source.list.format
                        && existing.list.report.unresolved_exceptions
                            == source.list.report.unresolved_exceptions,
                    "Imported list ID conflicts with an existing list"
                );
            } else {
                source.remote = None;
                next.sources.push(source);
            }
        }
        next.active.clone_from(&profile.id);
        next.profiles.push(profile);
        Ok(next)
    }

    pub fn changed(&self, change: Change) -> Result<Config> {
        let mut next = self.config.clone();
        match change {
            Change::CaptureMode { tun } => next.tun = Some(tun),
            Change::DefaultCore { core } => next.default_core = core,
            Change::ProxyCore { id, core } => {
                let proxy = active(&mut next)?
                    .proxies
                    .iter_mut()
                    .find(|p| p.id == id)
                    .context("Unknown proxy")?;
                proxy.core = core;
            }
            Change::Proxy {
                id,
                name,
                remote_dns,
                mut options,
                edited_from,
                keep,
            } => {
                let profile = own_proxy(&mut next, &id)?;
                if !keep.is_empty() {
                    let source = edited_from.as_ref().unwrap_or(&id);
                    let source = profile
                        .proxies
                        .iter()
                        .find(|proxy| &proxy.id == source)
                        .context("Unknown proxy")?;
                    options = outbound::restore(options, source, &keep)?;
                }
                let proxy = Proxy {
                    core: profile
                        .proxies
                        .iter()
                        .find(|p| p.id == id)
                        .and_then(|p| p.core),
                    id,
                    name,
                    remote_dns,
                    ..outbound::from_options(&options)?
                };
                match profile.proxies.iter_mut().find(|item| item.id == proxy.id) {
                    Some(existing) => *existing = proxy,
                    None => profile.proxies.push(proxy),
                }
            }
            Change::RemoveProxy { id } => {
                own_proxy(&mut next, &id)?
                    .proxies
                    .retain(|proxy| proxy.id != id);
            }
            Change::Rule { rule } => {
                let rules = &mut active(&mut next)?.rules;
                if let Some(existing) = rules.iter_mut().find(|item| item.id == rule.id) {
                    *existing = rule;
                } else {
                    rules.push(rule);
                }
            }
            Change::PlaceRule { id, before } => {
                let rules = &mut active(&mut next)?.rules;
                let index = rules
                    .iter()
                    .position(|rule| rule.id == id)
                    .context("Unknown rule")?;
                if before.as_deref() != Some(&id) {
                    let rule = rules.remove(index);
                    let at = rule_position(rules, before.as_deref())?;
                    rules.insert(at, rule);
                }
            }
            Change::RemoveRule { id } => active(&mut next)?.rules.retain(|rule| rule.id != id),
            Change::Switch { id } => next.active = id,
            Change::Profile { id, name, settings } => {
                if let Some(profile) = next.profiles.iter_mut().find(|profile| profile.id == id) {
                    profile.name = name;
                    if let Some(settings) = settings {
                        profile
                            .subscription
                            .as_mut()
                            .context("Not a subscribed profile")?
                            .remote
                            .settings = settings;
                    }
                } else {
                    next.profiles.push(Profile {
                        id,
                        name,
                        proxies: vec![],
                        rules: vec![],
                        default_action: "direct".into(),
                        dns: DnsSettings::default(),
                        subscription: None,
                    });
                }
            }
            Change::CopyProfile { id, from, name } => {
                let mut profile = next
                    .profiles
                    .iter()
                    .find(|item| item.id == from)
                    .cloned()
                    .context("Unknown profile")?;
                profile.id = id;
                profile.name = name;
                profile.subscription = None;
                next.profiles.push(profile);
            }
            Change::List { id, settings } => {
                next.sources
                    .iter_mut()
                    .find(|item| item.id == id)
                    .and_then(|source| source.remote.as_mut())
                    .context("Not an online list")?
                    .settings = settings;
            }
            Change::RemoveProfile { id } => {
                ensure!(
                    next.active != id,
                    "Select another profile before deleting this one"
                );
                next.profiles.retain(|profile| profile.id != id);
            }
            Change::DefaultAction { action } => active(&mut next)?.default_action = action,
            Change::Preferences { language, theme } => {
                next.language = language;
                next.theme = theme;
            }
            Change::BypassLoopback { enabled } => next.bypass_loopback = enabled,
            Change::Dns {
                mut settings,
                keep_url,
            } => {
                let dns = &mut active(&mut next)?.dns;
                if keep_url {
                    ensure!(
                        settings.url.is_empty() && private_endpoint(&dns.url),
                        "No withheld DNS URL"
                    );
                    settings.url.clone_from(&dns.url);
                }
                *dns = settings;
            }
        }
        Ok(next)
    }

    /// Adds or replaces a rule, together with a new list it uses.
    pub fn with_rule(
        &self,
        rule: Rule,
        before: Option<&str>,
        at_end: bool,
        list: Option<Source>,
    ) -> Result<Config> {
        let mut next = self.config.clone();
        if let Some(list) = list {
            ensure!(
                !next.sources.iter().any(|item| item.id == list.id),
                "List already exists"
            );
            ensure!(uses_list(&rule, &list.id), "Rule does not use its list");
            next.sources.push(list);
        }
        let rules = &mut active(&mut next)?.rules;
        if let Some(existing) = rules.iter_mut().find(|existing| existing.id == rule.id) {
            *existing = rule;
        } else {
            let index = if before.is_some() || at_end {
                rule_position(rules, before)?
            } else {
                0
            };
            rules.insert(index, rule);
        }
        Ok(next)
    }

    pub fn persist(&self, config: &Config) -> Result<()> {
        let parent = self
            .file
            .parent()
            .context("Missing configuration directory")?;
        fs::create_dir_all(parent)?;
        let mut bytes = serde_json::to_vec_pretty(&StoredConfig {
            format_version: FORMAT_VERSION,
            config,
        })?;
        bytes.push(b'\n');
        write_private_file(&self.file, &bytes)
    }

    /// The configuration as clients see it, without credentials and links.
    pub fn view(&self, downloads: &Downloads) -> Result<Value> {
        let config = &self.config;
        let profile = config.current()?;
        let remote = |target: Target, remote: Option<&Remote>| {
            remote.map(|remote| {
                json!({
                    "updated": remote.updated,
                    "refresh_minutes": remote.settings.refresh_minutes,
                    "download_proxy": remote.settings.download_proxy,
                    "failed": downloads.failed(&target),
                })
            })
        };
        let proxies = profile.proxies.iter().map(|proxy| json!({
            "core": proxy.core,
            "selection": proxy.options.as_ref().map(|_| crate::upstream::selection(proxy, config.default_core)),
            "id": proxy.id, "name": proxy.name, "protocol": proxy.protocol,
            "host": proxy.host, "port": proxy.port,
            "udp": proxy.udp, "remote_dns": proxy.remote_dns, "traits": outbound::traits(proxy),
            "incomplete": proxy.options.is_none(),
            "subscribed": subscribed(profile, &proxy.id),
            "usage": subscriptions::usage(config, profile, &proxy.id),
        })).collect::<Vec<_>>();
        let sources = config
            .sources
            .iter()
            .map(|source| {
                json!({
                    "id": source.id, "name": source.name, "format": source.list.format, "report": source.list.report,
                    "remote": remote(Target::List(source.id.clone()), source.remote.as_ref()),
                })
            })
            .collect::<Vec<_>>();
        let profiles = config
            .profiles
            .iter()
            .map(|item| {
                let subscription = item.subscription.as_ref().map(|source| &source.remote);
                json!({
                    "id": item.id, "name": item.name,
                    "subscription": remote(Target::Profile(item.id.clone()), subscription),
                })
            })
            .collect::<Vec<_>>();
        let mut dns = json!(profile.dns);
        if private_endpoint(&profile.dns.url) {
            dns["url"] = "".into();
            dns["url_withheld"] = true.into();
        }
        Ok(json!({
            "revision": config.revision,
            "profile": { "id": profile.id, "name": profile.name, "proxies": proxies,
                "rules": profile.rules, "default_action": profile.default_action, "dns": dns },
            "profiles": profiles, "sources": sources, "language": config.language, "theme": config.theme,
            "bypass_loopback": config.bypass_loopback,
            "tun": config.tun,
            "default_core": config.default_core,
        }))
    }
}

pub fn uses_list(rule: &Rule, id: &str) -> bool {
    rule.target
        .split([',', ';'])
        .any(|part| part.trim().strip_prefix('@') == Some(id))
}

fn rule_position(rules: &[Rule], before: Option<&str>) -> Result<usize> {
    before.map_or(Ok(rules.len()), |id| {
        rules
            .iter()
            .position(|rule| rule.id == id)
            .context("Unknown rule position")
    })
}

fn subscribed(profile: &Profile, proxy: &str) -> bool {
    profile
        .subscription
        .as_ref()
        .is_some_and(|source| source.proxies.iter().any(|id| id == proxy))
}

/// The active profile, when the proxy isn't the subscription's to change.
fn own_proxy<'a>(config: &'a mut Config, id: &str) -> Result<&'a mut Profile> {
    let profile = active(config)?;
    ensure!(
        !subscribed(profile, id),
        "Subscribed proxies can only be changed by updating the subscription"
    );
    Ok(profile)
}

pub fn active(config: &mut Config) -> Result<&mut Profile> {
    config
        .profiles
        .iter_mut()
        .find(|profile| profile.id == config.active)
        .context("Unknown profile")
}
