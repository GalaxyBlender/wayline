//! Explicit translation across the two wire formats. Unknown fields fail
//! closed, including fields nested inside TLS and transport settings.

use serde::Deserialize;
use serde_json::{Map, Value, json};
use wayline_policy::Proxy;

/// Node names and core preferences do not affect provider identity.
pub fn same(a: &Proxy, b: &Proxy) -> bool {
    a.options == b.options && a.remote_dns == b.remote_dns
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tls {
    enabled: bool,
    server_name: Option<String>,
    insecure: Option<bool>,
    alpn: Option<Alpn>,
}

// libbox serializes a single protocol as a string and multiple as an array.
#[derive(Deserialize)]
#[serde(untagged)]
enum Alpn {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Transport {
    Ws {
        path: Option<String>,
        headers: Option<Map<String, Value>>,
    },
    Grpc {
        service_name: Option<String>,
    },
    Xhttp {
        path: Option<String>,
        host: Option<String>,
        mode: Option<String>,
    },
}

/// Only static field names may cross the control boundary on failure. In
/// particular, serde errors can quote a credential or an arbitrary map key.
pub fn concord_options(proxy: &Proxy, tag: &str) -> Result<Map<String, Value>, &'static str> {
    let input = proxy.options.as_ref().expect("complete proxy");
    let kind = proxy.protocol.as_str();
    let ty = match kind {
        "socks" => "socks5",
        "shadowsocks" => "ss",
        "http" | "vless" | "trojan" | "hysteria2" | "tuic" => kind,
        _ => return Err("type"),
    };
    let mut output = json!({
        "name": tag, "type": ty, "server": proxy.host, "port": proxy.port, "udp": proxy.udp,
    });
    let implicit_tls = matches!(kind, "trojan" | "hysteria2" | "tuic");
    if kind == "http" {
        let present = |key| {
            input
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        };
        if present("username") != present("password") {
            return Err("authentication");
        }
    }
    if implicit_tls && !input.get("tls").is_some_and(|v| v["enabled"] == true) {
        return Err("tls.enabled");
    }
    for (key, value) in input {
        let name = match (kind, key.as_str()) {
            (_, "server" | "server_port" | "type" | "tag") => continue,
            ("socks", "version") if value == "5" => continue,
            ("socks", "version") => return Err("version"),
            ("socks" | "http", "username") => "username",
            ("socks" | "http" | "trojan" | "shadowsocks" | "hysteria2" | "tuic", "password") => {
                "password"
            }
            ("shadowsocks", "method") => "cipher",
            ("vless" | "tuic", "uuid") => "uuid",
            ("vless", "flow") => "flow",
            // An explicit empty string selects plain UDP in sing-box and
            // XUDP in Concord. The omitted field defaults to XUDP in both.
            ("vless", "packet_encoding") if value == "xudp" || value == "packetaddr" => {
                "packet-encoding"
            }
            ("vless", "packet_encoding") => return Err("packet_encoding"),
            ("tuic", "congestion_control") => "congestion-controller",
            ("tuic", "udp_relay_mode") => "udp-relay-mode",
            ("hysteria2", "up_mbps" | "down_mbps") => {
                let field = if key == "up_mbps" { "up" } else { "down" };
                output[field] = format!("{} Mbps", value.as_u64().ok_or(field)?).into();
                continue;
            }
            ("http" | "vless" | "trojan" | "hysteria2" | "tuic", "tls") => {
                if value.get("reality").is_some() {
                    return Err("tls.reality");
                }
                if value.get("utls").is_some() {
                    return Err("tls.utls");
                }
                let tls: Tls = serde_json::from_value(value.clone()).map_err(|_| "tls")?;
                if !tls.enabled {
                    return Err("tls.enabled");
                }
                if !implicit_tls {
                    output["tls"] = true.into();
                }
                if let Some(name) = tls.server_name {
                    output[if kind == "vless" { "servername" } else { "sni" }] = name.into();
                }
                if let Some(insecure) = tls.insecure {
                    output["skip-cert-verify"] = insecure.into();
                }
                if let Some(alpn) = tls.alpn {
                    let alpn = match alpn {
                        Alpn::One(wire) => vec![wire],
                        Alpn::Many(list) => list,
                    };
                    if kind == "http"
                        || (input.get("transport").is_some_and(|v| v["type"] == "xhttp")
                            && !matches!(alpn.as_slice(), [wire] if matches!(wire.as_str(), "h2" | "h3" | "http/1.1")))
                    {
                        return Err("tls.alpn");
                    }
                    output["alpn"] = alpn.into();
                }
                continue;
            }
            ("vless" | "trojan", "transport") => {
                let transport = serde_json::from_value(value.clone()).map_err(|_| "transport")?;
                let (network, mut settings) = match transport {
                    Transport::Ws { path, headers } => {
                        if headers
                            .as_ref()
                            .is_some_and(|h| !h.values().all(Value::is_string))
                        {
                            return Err("transport.headers");
                        }
                        ("ws", json!({"path":path, "headers":headers}))
                    }
                    Transport::Grpc { service_name } => {
                        ("grpc", json!({"grpc-service-name":service_name}))
                    }
                    Transport::Xhttp { path, host, mode } => {
                        if kind != "vless" {
                            return Err("transport.type");
                        }
                        if !matches!(
                            mode.as_deref(),
                            None | Some("auto" | "packet-up" | "stream-up" | "stream-one")
                        ) {
                            return Err("transport.mode");
                        }
                        ("xhttp", json!({"path":path, "host":host, "mode":mode}))
                    }
                };
                settings
                    .as_object_mut()
                    .unwrap()
                    .retain(|_, v| !v.is_null());
                output["network"] = network.into();
                output[format!("{network}-opts")] = settings;
                continue;
            }
            (_, "tls") => return Err("tls"),
            (_, "transport") => return Err("transport"),
            (_, "multiplex") => return Err("multiplex"),
            (_, "plugin" | "plugin_opts") => return Err("plugin"),
            (_, "udp_over_tcp") => return Err("udp_over_tcp"),
            _ => return Err("options"),
        };
        if !value.is_string() {
            return Err(name);
        }
        output[name] = value.clone();
    }
    Ok(std::mem::take(output.as_object_mut().unwrap()))
}
