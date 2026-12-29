//! Profiles whose proxies come from a subscription link.

use crate::node::same;
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use wayline_policy::{
    Config, DnsMode, DnsSettings, Profile, ProfileSubscription, Protocol, Proxy, ProxyRef, Remote,
};

/// Assigns the IDs of known proxies to the incoming ones they correspond to.
///
/// Providers rename nodes, rotate credentials and move servers, so proxies
/// are matched from the strongest evidence to the weakest. Every known proxy
/// is used once.
fn match_ids(known: &[&Proxy], incoming: &mut [Proxy]) {
    type Matches = fn(&Proxy, &Proxy) -> bool;
    fn user(proxy: &Proxy) -> Option<&str> {
        proxy.options.as_ref()?.get("username")?.as_str()
    }
    fn server(proxy: &Proxy) -> (&str, u16) {
        (&proxy.host, proxy.port)
    }
    let passes: [Matches; 5] = [
        same,
        |a, b| server(a) == server(b) && user(a).is_some() && user(a) == user(b),
        |a, b| server(a) == server(b) && a.name == b.name,
        |a, b| a.name == b.name,
        |a, b| server(a) == server(b),
    ];
    let mut claimed = HashSet::new();
    for matches in passes {
        for proxy in incoming.iter_mut().filter(|proxy| proxy.id.is_empty()) {
            if let Some(old) = known.iter().find(|old| {
                !claimed.contains(&old.id) && old.protocol == proxy.protocol && matches(old, proxy)
            }) {
                claimed.insert(&old.id);
                proxy.id.clone_from(&old.id);
                proxy.core = old.core;
            }
        }
    }
}

/// Adds pasted proxies to a profile and returns how many were new.
pub fn import(profile: &mut Profile, proxies: Vec<Proxy>) -> usize {
    let before = profile.proxies.len();
    let mut ids = (1..).map(|index| format!("link-{index}"));
    for mut proxy in proxies {
        if profile.proxies.iter().any(|known| same(known, &proxy)) {
            continue;
        }
        proxy.id = ids
            .find(|id| !profile.proxies.iter().any(|item| &item.id == id))
            .expect("unbounded IDs");
        profile.proxies.push(proxy);
    }
    profile.proxies.len() - before
}

pub fn add(
    config: &mut Config,
    id: String,
    name: String,
    remote: Remote,
    mut proxies: Vec<Proxy>,
) -> Result<()> {
    ensure!(
        !config.profiles.iter().any(|profile| profile.id == id),
        "Profile already exists"
    );
    for (index, proxy) in proxies.iter_mut().enumerate() {
        proxy.id = format!("sub-{}", index + 1);
    }
    let subscription = ProfileSubscription {
        remote,
        proxies: ids(&proxies),
    };
    config.profiles.push(Profile {
        id,
        name,
        proxies,
        rules: vec![],
        default_action: "direct".into(),
        dns: DnsSettings::default(),
        subscription: Some(subscription),
    });
    Ok(())
}

fn ids(proxies: &[Proxy]) -> Vec<String> {
    proxies.iter().map(|proxy| proxy.id.clone()).collect()
}

/// Something that depends on a proxy.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Usage<'a> {
    Rule {
        name: &'a str,
        #[serde(skip)]
        udp: bool,
    },
    DefaultRoute,
    Dns,
    List {
        name: &'a str,
    },
    Subscription {
        name: &'a str,
    },
}

pub fn usage<'a>(config: &'a Config, profile: &'a Profile, proxy: &str) -> Vec<Usage<'a>> {
    let downloads = |remote: Option<&Remote>| {
        remote
            .and_then(|remote| remote.settings.download_proxy.as_ref())
            .is_some_and(|reference| reference.profile == profile.id && reference.proxy == proxy)
    };
    let rules = profile
        .rules
        .iter()
        .filter(|rule| rule.action == proxy)
        .map(|rule| Usage::Rule {
            name: &rule.name,
            udp: rule.protocol != Protocol::Tcp,
        });
    let default = (profile.default_action == proxy).then_some(Usage::DefaultRoute);
    let dns = (profile.dns.proxy == proxy && !matches!(profile.dns.mode, DnsMode::System))
        .then_some(Usage::Dns);
    let lists = config
        .sources
        .iter()
        .filter(|source| downloads(source.remote.as_ref()))
        .map(|source| Usage::List { name: &source.name });
    let subscriptions = config
        .profiles
        .iter()
        .filter(|item| downloads(item.subscription.as_ref().map(|source| &source.remote)))
        .map(|item| Usage::Subscription { name: &item.name });
    rules
        .chain(default)
        .chain(dns)
        .chain(lists)
        .chain(subscriptions)
        .collect()
}

/// Replaces the proxies of a subscribed profile. Returns the used ones that
/// are gone when `replacements` names no suitable proxy for them.
pub fn update(
    config: &mut Config,
    id: &str,
    mut proxies: Vec<Proxy>,
    replacements: &HashMap<String, String>,
    now: u64,
) -> Result<Option<Vec<serde_json::Value>>> {
    let profile = config
        .profiles
        .iter()
        .find(|profile| profile.id == id)
        .context("Unknown profile")?;
    let owned = &profile
        .subscription
        .as_ref()
        .context("Not a subscribed profile")?
        .proxies;
    let (known, local): (Vec<_>, Vec<_>) = profile
        .proxies
        .iter()
        .partition(|proxy| owned.contains(&proxy.id));
    match_ids(&known, &mut proxies);
    let mut used: HashSet<_> = profile
        .proxies
        .iter()
        .map(|proxy| proxy.id.clone())
        .collect();
    let mut new_ids = (1..).map(|index| format!("sub-{index}"));
    for incoming in proxies.iter_mut().filter(|proxy| proxy.id.is_empty()) {
        incoming.id = new_ids
            .find(|id| used.insert(id.clone()))
            .expect("unbounded IDs");
    }
    let mut conflicts = Vec::new();
    let mut replaced = HashMap::new();
    for old in known {
        if proxies.iter().any(|proxy| proxy.id == old.id) {
            continue;
        }
        let usage = usage(config, profile, &old.id);
        if usage.is_empty() {
            continue;
        }
        let requires_udp = usage
            .iter()
            .any(|usage| matches!(usage, Usage::Rule { udp: true, .. } | Usage::DefaultRoute));
        let requires_proxy = usage.iter().any(|usage| {
            matches!(
                usage,
                Usage::Dns | Usage::List { .. } | Usage::Subscription { .. }
            )
        });
        let options: Vec<_> = local
            .iter()
            .copied()
            .chain(&proxies)
            .filter(|proxy| !requires_udp || proxy.udp)
            .collect();
        let replacement = replacements.get(&old.id).filter(|replacement| {
            options.iter().any(|proxy| &proxy.id == *replacement)
                || !requires_proxy && matches!(replacement.as_str(), "direct" | "block")
        });
        if let Some(replacement) = replacement {
            replaced.insert(old.id.clone(), replacement.clone());
            continue;
        }
        conflicts.push(serde_json::json!({
            "id": old.id, "name": old.name, "usage": usage, "allow_route": !requires_proxy,
            "choices": options.iter().map(|proxy| serde_json::json!({
                "id": proxy.id, "name": proxy.name, "host": proxy.host, "port": proxy.port,
            })).collect::<Vec<_>>(),
        }));
    }
    if !conflicts.is_empty() {
        return Ok(Some(conflicts));
    }
    let replace = |value: &mut String| {
        if let Some(replacement) = replaced.get(value) {
            value.clone_from(replacement);
        }
    };
    for profile in &mut config.profiles {
        if profile.id == id {
            for rule in &mut profile.rules {
                replace(&mut rule.action);
            }
            replace(&mut profile.default_action);
            replace(&mut profile.dns.proxy);
            if let Some(subscription) = &mut profile.subscription {
                let owned = std::mem::replace(&mut subscription.proxies, ids(&proxies));
                subscription.remote.updated = now;
                profile.proxies.retain(|proxy| !owned.contains(&proxy.id));
                profile.proxies.append(&mut proxies);
            }
        }
    }
    let references = config
        .sources
        .iter_mut()
        .filter_map(|source| source.remote.as_mut())
        .chain(
            config
                .profiles
                .iter_mut()
                .filter_map(|profile| Some(&mut profile.subscription.as_mut()?.remote)),
        )
        .filter_map(|remote| remote.settings.download_proxy.as_mut());
    for ProxyRef { profile, proxy } in references {
        if profile == id {
            replace(proxy);
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::{parse, parse_one};
    use wayline_policy::UpdateSettings;

    fn subscribed(content: &str) -> Config {
        let mut config = Config::default();
        let (proxies, _) = parse(content).unwrap();
        add(
            &mut config,
            "feed".into(),
            "Feed".into(),
            Remote {
                url: "https://example.test/feed".into(),
                updated: 0,
                settings: UpdateSettings {
                    refresh_minutes: 60,
                    download_proxy: Some(ProxyRef {
                        profile: "feed".into(),
                        proxy: "sub-1".into(),
                    }),
                },
            },
            proxies,
        )
        .unwrap();
        config
    }

    #[test]
    fn subscription_update_keeps_ids_and_requires_explicit_replacement() {
        let mut next = subscribed("socks5://one:1080#One\nsocks5h://two:1080#Two");
        let profile = &mut next.profiles[1];
        profile.default_action = "sub-1".into();
        profile.proxies[1].core = Some(wayline_policy::Core::Concord);
        let mut local = parse_one("socks5://local:1080").unwrap();
        local.id = "local".into();
        profile.proxies.push(local);
        let (proxies, _) = parse("http://three:1080\nsocks5h://two:1080#Renamed").unwrap();
        let conflict = update(&mut next, "feed", proxies.clone(), &HashMap::new(), 9)
            .unwrap()
            .unwrap();
        assert_eq!(conflict[0]["id"], "sub-1");
        assert_eq!(conflict[0]["usage"][0]["kind"], "default_route");
        assert_eq!(conflict[0]["usage"][1]["kind"], "subscription");
        assert_eq!(conflict[0]["choices"].as_array().unwrap().len(), 2);
        assert_eq!(next.profiles[1].proxies[0].host, "one");
        let replacements = HashMap::from([("sub-1".into(), "local".into())]);
        assert!(
            update(&mut next, "feed", proxies, &replacements, 9)
                .unwrap()
                .is_none()
        );
        assert_eq!(next.active, "main");
        assert_eq!(next.profiles[1].default_action, "local");
        let remote = &next.profiles[1].subscription.as_ref().unwrap().remote;
        assert_eq!(remote.updated, 9);
        let download_proxy = remote.settings.download_proxy.as_ref().unwrap();
        assert_eq!(download_proxy.proxy, "local");
        assert_eq!(next.profiles[1].proxies[2].id, "sub-2");
        assert_eq!(next.profiles[1].proxies[2].name, "Renamed");
        assert_eq!(
            next.profiles[1].proxies[2].core,
            Some(wayline_policy::Core::Concord)
        );
        next.validate().unwrap();
    }

    #[test]
    fn ids_follow_renames_rotated_credentials_and_moved_servers() {
        let mut next = subscribed(
            "trojan://a@cdn.example:443?sni=a.example#A\ntrojan://b@cdn.example:443?sni=b.example#B\n\
             trojan://c@c.example:443#C\ntrojan://d@d.example:443#D\n\
             socks5://u:1@plain.example:1080#P\nsocks5://v:1@plain.example:1080#Q",
        );
        let (proxies, _) = parse(
            "trojan://d@moved.example:443#D\ntrojan://new@c.example:443#C2\n\
             trojan://rotated@cdn.example:443?sni=b.example#B\ntrojan://a@cdn.example:443?sni=a.example#A2\n\
             trojan://e@e.example:443#E\nsocks5://v:2@plain.example:1080#P\nsocks5://u:2@plain.example:1080#Q",
        )
        .unwrap();
        assert!(
            update(&mut next, "feed", proxies, &HashMap::new(), 9)
                .unwrap()
                .is_none()
        );
        let ids: Vec<_> = next.profiles[1]
            .proxies
            .iter()
            .map(|proxy| (proxy.name.as_str(), proxy.id.as_str()))
            .collect();
        assert_eq!(
            ids,
            [
                ("D", "sub-4"),
                ("C2", "sub-3"),
                ("B", "sub-2"),
                ("A2", "sub-1"),
                ("E", "sub-7"),
                ("P", "sub-6"),
                ("Q", "sub-5")
            ]
        );
        next.validate().unwrap();
    }
}
