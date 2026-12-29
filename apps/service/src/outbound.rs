//! Proxies as sing-box outbound objects: read from links, files and clients,
//! and the parts of them a client may see while editing.

use crate::node::{concord_options, same};

use anyhow::{Result, bail, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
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
    // libbox has already checked the subscription's size, format and encoding.
    // Recover only links it identified as unsupported XHTTP.
    let mut remaining = import
        .skipped
        .iter()
        .filter(|s| s.reason == SkipReason::Unsupported && s.detail == "XHTTP transport")
        .count();
    if remaining > 0
        && let Some(links) = share_links(input)
    {
        for line in links.lines().map(str::trim) {
            if remaining == 0 {
                break;
            }
            if let Some(Ok(proxy)) = xhttp_link(line) {
                remaining -= 1;
                skipped.unsupported -= 1;
                if proxies.iter().any(|known| same(known, &proxy)) {
                    skipped.duplicate += 1;
                } else {
                    proxies.push(proxy);
                }
            }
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

fn share_links(input: &str) -> Option<String> {
    let text = input.trim_start_matches('\u{feff}').trim();
    let decoded;
    let links = if text.contains("://") {
        text
    } else {
        let compact = text.split_whitespace().collect::<String>();
        let encoded = compact.trim_end_matches('=');
        let bytes = STANDARD_NO_PAD
            .decode(encoded)
            .or_else(|_| URL_SAFE_NO_PAD.decode(encoded))
            .ok()?;
        decoded = String::from_utf8(bytes).ok()?;
        decoded.trim_start_matches('\u{feff}').trim()
    };
    // A malformed sibling line or a comment does not invalidate a link.
    // Recovery still requires an XHTTP rejection from the primary importer.
    Some(links.to_owned())
}

/// Reads text that describes exactly one proxy.
pub fn parse_one(input: &str) -> Result<Proxy> {
    if let Some(result) = xhttp_link(input.trim()) {
        return result;
    }
    parse_standard(input)
}

fn parse_standard(input: &str) -> Result<Proxy> {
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
    if options
        .get("transport")
        .is_some_and(|t| t["type"] == "xhttp")
    {
        let mut base = options.clone();
        let transport = base.remove("transport").unwrap();
        return with_xhttp(parse_standard(&serde_json::to_string(&base)?)?, transport);
    }
    parse_standard(&serde_json::to_string(options)?)
}

fn with_xhttp(mut proxy: Proxy, transport: Value) -> Result<Proxy> {
    proxy
        .options
        .as_mut()
        .unwrap()
        .insert("transport".into(), transport);
    concord_options(&proxy, "validate").map_err(|field| {
        Error::new(
            Code::UnsupportedProxy,
            format!("Unsupported XHTTP field: {field}"),
        )
    })?;
    Ok(proxy)
}

fn xhttp_link(input: &str) -> Option<Result<Proxy>> {
    if !input
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("vless://"))
        || input.contains(['\n', '\r'])
    {
        return None;
    }
    let mut link = url::Url::parse(input).ok()?;
    if !link
        .query_pairs()
        .any(|(k, v)| k == "type" && matches!(v.as_ref(), "xhttp" | "splithttp"))
    {
        return None;
    }
    let mut transport = json!({"type":"xhttp"});
    let mut base = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (key, value) in link.query_pairs() {
        if !seen.insert(key.to_string()) {
            return Some(Err(Error::new(
                Code::InvalidProxy,
                "Duplicate XHTTP parameter",
            )
            .into()));
        }
        match key.as_ref() {
            "type" => {}
            "path" | "host" | "mode" => transport[key.as_ref()] = value.into_owned().into(),
            "security" | "sni" | "alpn" | "encryption" | "allowInsecure" => {
                base.push((key.into_owned(), value.into_owned()))
            }
            _ => {
                return Some(Err(Error::new(
                    Code::UnsupportedProxy,
                    "Unsupported XHTTP parameter",
                )
                .into()));
            }
        }
    }
    link.query_pairs_mut().clear().extend_pairs(base);
    Some(parse_standard(link.as_str()).and_then(|proxy| with_xhttp(proxy, transport)))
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
        core: None,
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
    "/transport/mode",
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
    fn encoded_subscriptions_keep_xhttp_and_count_rejections_once() {
        let link = format!("vless://{UUID}@h:443?type=xhttp&path=%2Fproxy&mode=packet-up#X");
        let body = format!("socks5://localhost:1080\n// Group\n{link}\n{link}\nssr://old");
        for content in [
            body.clone(),
            base64::engine::general_purpose::STANDARD.encode(&body),
            URL_SAFE_NO_PAD.encode(&body),
        ] {
            let (nodes, skipped) = parse(&content).unwrap();
            assert_eq!(nodes.len(), 2);
            assert_eq!((skipped.unsupported, skipped.duplicate), (1, 1));
            assert_eq!(
                nodes[1].options.as_ref().unwrap()["transport"]["path"],
                "/proxy"
            );
        }
    }

    #[test]
    fn concord_preserves_single_protocol_alpn_from_links() {
        for (link, protocol) in [
            (format!("tuic://{UUID}:pw@h:443?sni=localhost"), "h3"),
            (
                format!("vless://{UUID}@h:443?security=tls&type=xhttp&alpn=h2"),
                "h2",
            ),
        ] {
            let node = parse_one(&link).unwrap();
            assert_eq!(
                concord_options(&node, "test").unwrap()["alpn"],
                json!([protocol])
            );
        }
    }

    #[test]
    fn concord_rejects_lossy_conversions() {
        for (link, field) in [
            ("http://user:@h:8080".to_owned(), "authentication"),
            (
                format!("vless://{UUID}@h:443?packetEncoding=none"),
                "packet_encoding",
            ),
        ] {
            let node = parse_one(&link).unwrap();
            assert_eq!(concord_options(&node, "test").unwrap_err(), field);
        }
        let link = format!("VLESS://{UUID}@h:443?security=tls&type=xhttp&alpn=h3,http/1.1");
        assert_eq!(
            parse_one(&link).err().unwrap().to_string(),
            "Unsupported XHTTP field: tls.alpn"
        );
    }

    #[test]
    fn every_link_becomes_an_outbound() {
        let input = format!(
            "# Fixture\nsocks5://user:p%40ss@[::1]:1080#Local\nsocks5h://user:p%40ss@[::1]:1080#Remote\n\
             http://localhost:3128\nvless://{UUID}@vl.example:443?security=tls&type=ws&path=/x#Node\n\
             trojan://pw@tr.example:443#{}\nhttps://user:pw@pr.example\nvless://{UUID}@h:1?type=xhttp\nssr://old\nvless://broken\n",
            "%E9%A6%99".repeat(30)
        );
        let (proxies, skipped) = parse(&input).unwrap();
        assert_eq!((skipped.unsupported, skipped.malformed), (1, 1));
        assert_eq!(proxies.len(), 7);
        assert_eq!(traits(&proxies[6])["transport"], "xhttp");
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
        assert_eq!(import(&mut config.profiles[0], proxies.clone()), 7);
        assert_eq!(import(&mut config.profiles[0], proxies), 0);
        config.validate().unwrap();
    }

    #[test]
    fn single_addresses_report_what_is_unsupported() {
        assert!(parse_one("socks5://one:1\nsocks5://two:1").is_err());
        assert!(parse_one("https://example.test/feed").is_err());
        let error = parse_one(&format!("vless://{UUID}@h:1?type=xhttp&extra=unknown"))
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "Unsupported XHTTP parameter");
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
