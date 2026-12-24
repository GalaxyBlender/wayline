//! Proxies as sing-box outbound objects: read from links, files and clients,
//! and the parts of them a client may see while editing.

use anyhow::{Result, bail, ensure};
use libbox::{Import, ImportedProxy, SkipReason, parse_proxies};
use serde::Serialize;
use serde_json::{Map, Value, json};
use wayline_policy::{Code, Error, Proxy};

/// Proxies a profile can hold.
const MAX_PROXIES: usize = 128;
/// Longest name in bytes that the configuration accepts.
const MAX_NAME: usize = 63;

#[derive(Default, Serialize)]
pub struct Skipped {
    pub unsupported: usize,
    pub malformed: usize,
    pub duplicate: usize,
}

/// Reads share links or a subscription body into proxies without IDs.
pub fn parse(input: &str) -> Result<(Vec<Proxy>, Skipped)> {
    let import = parse_proxies(input).map_err(|_| {
        Error::new(
            Code::UnsupportedContent,
            "Unsupported proxy subscription format",
        )
    })?;
    let mut skipped = Skipped::default();
    for entry in &import.skipped {
        match entry.reason {
            SkipReason::Unsupported => skipped.unsupported += 1,
            SkipReason::Malformed => skipped.malformed += 1,
            SkipReason::Duplicate => skipped.duplicate += 1,
        }
    }
    let mut proxies: Vec<Proxy> = Vec::new();
    for imported in import.proxies {
        match convert(imported) {
            None => skipped.malformed += 1,
            Some(proxy) if proxies.iter().any(|known| same(known, &proxy)) => {
                skipped.duplicate += 1;
            }
            Some(proxy) => proxies.push(proxy),
        }
    }
    ensure!(
        !proxies.is_empty(),
        Error::new(
            Code::UnsupportedContent,
            "Subscription has no supported proxies"
        )
    );
    ensure!(
        proxies.len() <= MAX_PROXIES,
        Error::new(Code::ProfileFull, "Subscription has too many proxies")
    );
    Ok((proxies, skipped))
}

/// Reads text that describes exactly one proxy.
pub fn parse_one(input: &str) -> Result<Proxy> {
    let invalid = || Error::new(Code::InvalidProxy, "Invalid proxy address");
    let Import {
        proxies, skipped, ..
    } = parse_proxies(input).map_err(|_| invalid())?;
    if proxies.is_empty()
        && let Some(entry) = skipped
            .iter()
            .find(|entry| entry.reason == SkipReason::Unsupported)
    {
        bail!(Error::new(
            Code::UnsupportedProxy,
            format!("Unsupported proxy option: {}", entry.detail)
        ));
    }
    let mut proxies = proxies.into_iter();
    let (Some(imported), None) = (proxies.next(), proxies.next()) else {
        bail!(invalid());
    };
    Ok(convert(imported).ok_or_else(invalid)?)
}

/// Validates an outbound object from outside the service and reads the
/// address and capabilities from it.
pub fn from_options(options: &Map<String, Value>) -> Result<Proxy> {
    parse_one(&serde_json::to_string(options)?)
}

fn convert(imported: ImportedProxy) -> Option<Proxy> {
    // SOCKS5 sends the length of each in one byte.
    let fits = |key| {
        imported
            .outbound
            .get(key)
            .and_then(Value::as_str)
            .is_none_or(|value| value.len() <= 255)
    };
    if imported.kind == "socks" && !(fits("username") && fits("password")) {
        return None;
    }
    Some(Proxy {
        id: String::new(),
        name: truncate(&imported.name),
        host: imported.server.trim_end_matches('.').to_ascii_lowercase(),
        port: imported.server_port,
        udp: imported.supports_udp(),
        remote_dns: imported.remote_dns,
        protocol: imported.kind,
        options: Some(imported.outbound),
    })
}

fn truncate(name: &str) -> String {
    let mut end = name.len().min(MAX_NAME);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].trim().to_owned()
}

/// Whether two proxies connect in the same way.
pub fn same(a: &Proxy, b: &Proxy) -> bool {
    a.options == b.options && a.remote_dns == b.remote_dns
}

/// The transport and encryption of a proxy, and the protocol version of those
/// that have several.
pub fn traits(proxy: &Proxy) -> Value {
    let none = Map::new();
    let options = proxy.options.as_ref().unwrap_or(&none);
    let enabled = |value: Option<&Value>| value.is_some_and(|value| value["enabled"] == true);
    let tls = options.get("tls");
    json!({
        "version": options.get("version").map(|version| version.as_str().map_or_else(|| version.to_string(), str::to_owned)),
        "transport": options.get("transport").map(|transport| &transport["type"]),
        "security": if !enabled(tls) {
            None
        } else if enabled(tls.and_then(|tls| tls.get("reality"))) {
            Some("reality")
        } else {
            Some("tls")
        },
    })
}

/// Fields that hold no credentials. Any other field is withheld by default,
/// including those WayLine doesn't know.
const VISIBLE: &[&str] = &[
    "/type",
    "/server",
    "/server_port",
    "/server_ports",
    "/version",
    "/username",
    "/user",
    "/method",
    "/plugin",
    "/plugin_opts",
    "/udp_over_tcp",
    "/udp_over_tcp/enabled",
    "/security",
    "/alter_id",
    "/flow",
    "/up_mbps",
    "/down_mbps",
    "/obfs/type",
    "/congestion_control",
    "/udp_relay_mode",
    "/zero_rtt_handshake",
    "/host_key",
    "/transport/type",
    "/transport/path",
    "/transport/host",
    "/transport/headers/Host",
    "/transport/service_name",
    "/tls/enabled",
    "/tls/server_name",
    "/tls/insecure",
    "/tls/alpn",
    "/tls/utls/enabled",
    "/tls/utls/fingerprint",
    "/tls/reality/enabled",
    "/tls/reality/public_key",
    "/tls/reality/short_id",
];

/// What a client needs to edit a proxy: the visible options and the JSON
/// pointers of the withheld ones.
pub fn describe(proxy: &Proxy) -> Value {
    let Some(options) = &proxy.options else {
        return json!({
            "options": { "type": proxy.protocol, "server": proxy.host, "server_port": proxy.port },
            "withheld": [],
        });
    };
    let mut visible = Value::Object(Map::new());
    let mut withheld = Vec::new();
    visit(options, "", &mut |pointer, value| {
        if VISIBLE.contains(&pointer) {
            insert(&mut visible, pointer, value.clone());
        } else {
            withheld.push(pointer.to_owned());
        }
    });
    json!({ "options": visible, "withheld": withheld })
}

/// Copies the withheld options in `keep` from the proxy a client edited.
pub fn restore(
    options: Map<String, Value>,
    source: &Proxy,
    keep: &[String],
) -> Result<Map<String, Value>> {
    let invalid = || Error::new(Code::InvalidProxy, "Invalid proxy or credentials");
    let source = Value::Object(source.options.clone().ok_or_else(invalid)?);
    let mut merged = Value::Object(options);
    for pointer in keep {
        let value = source.pointer(pointer).ok_or_else(invalid)?;
        insert(&mut merged, pointer, value.clone());
    }
    match merged {
        Value::Object(merged) => Ok(merged),
        _ => bail!(invalid()),
    }
}

/// Calls `leaf` for every value that isn't an object. Lists count as one.
fn visit(object: &Map<String, Value>, parent: &str, leaf: &mut impl FnMut(&str, &Value)) {
    for (key, value) in object {
        let pointer = format!("{parent}/{}", key.replace('~', "~0").replace('/', "~1"));
        match value {
            Value::Object(object) => visit(object, &pointer, leaf),
            value => leaf(&pointer, value),
        }
    }
}

/// Sets the value at a pointer, creating the objects around it.
fn insert(root: &mut Value, pointer: &str, value: Value) {
    let mut current = root;
    for key in pointer.split('/').skip(1) {
        if !current.is_object() {
            *current = Value::Object(Map::new());
        }
        current = &mut current[key.replace("~1", "/").replace("~0", "~")];
    }
    *current = value;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subscriptions::import;
    use wayline_policy::Config;

    const UUID: &str = "5f6b6b0e-3a0e-4f0c-9c57-0d1f0d7a1b2c";

    #[test]
    fn every_link_becomes_an_outbound() {
        let input = format!(
            "# Fixture\nsocks5://user:p%40ss@[::1]:1080#Local\nsocks5h://user:p%40ss@[::1]:1080#Remote\n\
             http://localhost:3128\nvless://{UUID}@vl.example:443?security=tls&type=ws&path=/x#Node\n\
             trojan://pw@tr.example:443#{}\nhttps://user:pw@pr.example\nvless://{UUID}@h:1?type=xhttp\nssr://old\nvless://broken\n",
            "%E9%A6%99".repeat(30)
        );
        let (proxies, skipped) = parse(&input).unwrap();
        assert_eq!((skipped.unsupported, skipped.malformed), (2, 1));
        assert_eq!(proxies.len(), 6);
        assert_eq!(proxies[0].protocol, "socks");
        assert_eq!(proxies[0].options.as_ref().unwrap()["password"], "p@ss");
        assert_eq!(proxies[0].host, "::1");
        assert!(!proxies[0].remote_dns && proxies[1].remote_dns);
        assert!(proxies[2].protocol == "http" && !proxies[2].udp);
        let node = &proxies[3];
        assert_eq!((node.name.as_str(), node.port), ("Node", 443));
        assert!(node.protocol == "vless" && node.udp && node.remote_dns);
        assert_eq!(node.options.as_ref().unwrap()["uuid"], UUID);
        assert_eq!(
            traits(node),
            json!({ "version": null, "transport": "ws", "security": "tls" })
        );
        assert_eq!(proxies[4].name, "香".repeat(21));
        assert_eq!(traits(&proxies[5])["security"], "tls");

        let mut config = Config::default();
        assert_eq!(import(&mut config.profiles[0], proxies.clone()), 6);
        assert_eq!(import(&mut config.profiles[0], proxies), 0);
        config.validate().unwrap();
    }

    #[test]
    fn single_addresses_report_what_is_unsupported() {
        assert!(parse_one("socks5://one:1\nsocks5://two:1").is_err());
        assert!(parse_one("https://example.test/feed").is_err());
        let error = parse_one(&format!("vless://{UUID}@h:1?type=xhttp"))
            .err()
            .unwrap();
        assert_eq!(
            error.to_string(),
            "Unsupported proxy option: XHTTP transport"
        );
    }

    #[test]
    fn options_from_clients_are_validated_again() {
        let mut options = parse_one("trojan://pw@tr.example:443#Node")
            .unwrap()
            .options
            .unwrap();
        assert_eq!(from_options(&options).unwrap().protocol, "trojan");
        options["tls"]["certificate_path"] = "/etc/passwd".into();
        assert!(from_options(&options).is_err());
    }
}
