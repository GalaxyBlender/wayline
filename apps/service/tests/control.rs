use serde_json::{Value, json};
use std::{
    env, fs,
    io::Write,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU8, Ordering},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[test]
fn mixed_cores_survive_restart_and_incompatible_changes_are_atomic() {
    let scratch = Scratch::new();
    let mut service = scratch.service();
    scratch.ready(&mut service);
    let input = "socks4a://one.example:1080#Legacy\nsocks5h://two.example:1080#Modern\nvless://5f6b6b0e-3a0e-4f0c-9c57-0d1f0d7a1b2c@three.example:443?security=tls&type=xhttp&path=%2Frelay&mode=packet-up#XHTTP";
    let reply = scratch
        .request(json!({"v":1, "op":"import_proxies", "revision":0, "content":input}))
        .unwrap();
    assert_eq!(reply["data"]["imported"]["added"], 3, "{reply}");
    let proxies = &reply["data"]["profile"]["proxies"];
    assert_eq!(proxies[0]["selection"]["core"], "sing_box");
    assert_eq!(
        proxies[2]["selection"],
        json!({"core":"concord","reason":"xhttp"})
    );
    let apply = |revision: u64, change: Value| {
        scratch
            .request(json!({"v":1,"op":"apply","revision":revision,"change":change}))
            .unwrap()
    };
    for core in ["concord", "sing_box"] {
        let rejected = apply(1, json!({"type":"default_core","core":core}));
        assert_eq!(rejected["code"], "unsupported_proxy", "{rejected}");
        let (index, field) = if core == "concord" {
            (0, "version")
        } else {
            (2, "transport.type")
        };
        let message = rejected["error"].as_str().unwrap();
        assert_eq!(rejected["conflicts"][0]["core"], core);
        assert_eq!(rejected["conflicts"][0]["field"], field);
        assert!(
            message.contains(proxies[index]["id"].as_str().unwrap()),
            "{message}"
        );
        assert!(message.contains(field), "{message}");
        assert!(!rejected.to_string().contains("5f6b6b0e"));
    }
    let pinned = apply(
        1,
        json!({"type":"proxy_core","id":proxies[0]["id"],"core":"sing_box"}),
    );
    assert_eq!(pinned["data"]["revision"], 2);
    let changed = apply(2, json!({"type":"default_core","core":"concord"}));
    assert_eq!(changed["data"]["revision"], 3, "{changed}");
    drop(service);
    let mut service = scratch.service();
    let snapshot = scratch.ready(&mut service);
    let nodes = &snapshot["config"]["profile"]["proxies"];
    assert_eq!(
        nodes[0]["selection"],
        json!({"core":"sing_box","reason":"node"})
    );
    assert_eq!(
        nodes[1]["selection"],
        json!({"core":"concord","reason":"global"})
    );
    assert_eq!(nodes[2]["traits"]["transport"], "xhttp");
}

#[test]
fn named_instance_previews_application_rules_and_persists_revisions() {
    let scratch = Scratch::new();
    let mut service = scratch.service();
    assert_eq!(scratch.ready(&mut service)["config"]["revision"], 0);

    let start = scratch.request(json!({ "v": 1, "op": "start" })).unwrap();
    assert_eq!(start["code"], "capture_missing", "{start}");
    assert_eq!(
        scratch.request(json!({ "v": 1, "op": "summary" })).unwrap()["data"]["engine"],
        "stopped"
    );

    let (pattern, selected, other) = if cfg!(windows) {
        (
            r"C:\Apps\Probe.EXE",
            "c:/apps/probe.exe",
            r"C:\Other\Probe.EXE",
        )
    } else {
        ("/apps/Probe", "/apps/Probe", "/other/Probe")
    };
    let rule = json!({
        "id": "probe", "name": "Test application", "enabled": true,
        "process": pattern, "target": "127.0.0.1", "ports": "12345",
        "protocol": "tcp", "action": "block",
    });
    let apply = scratch
        .request(json!({ "v": 1, "op": "apply", "revision": 0,
        "change": { "type": "rule", "rule": rule }}))
        .unwrap();
    assert_eq!(apply["data"]["revision"], 1, "{apply}");
    let stale = scratch
        .request(json!({ "v": 1, "op": "apply", "revision": 0,
        "change": { "type": "preferences", "language": "en", "theme": "system" }}))
        .unwrap();
    assert_eq!(stale["code"], "conflict", "{stale}");
    let apply = scratch
        .request(json!({ "v": 1, "op": "apply", "revision": 1,
        "change": { "type": "preferences", "language": "en", "theme": "system" }}))
        .unwrap();
    assert_eq!(apply["data"]["revision"], 2, "{apply}");

    drop(service);
    let mut service = scratch.service();
    assert_eq!(scratch.ready(&mut service)["config"]["revision"], 2);
    let uncertain = scratch
        .request(json!({"v":1,"op":"explain","process":"",
        "host":"127.0.0.1","port":12345,"protocol":"tcp"}))
        .unwrap();
    assert_eq!(uncertain["data"]["requires_identity"], true);
    for (process, action) in [(selected, "block"), (other, "direct")] {
        let preview = scratch
            .request(json!({ "v": 1, "op": "explain", "process": process,
            "host": "127.0.0.1", "port": 12345, "protocol": "tcp" }))
            .unwrap();
        assert_eq!(preview["data"]["route"]["action"], action, "{preview}");
        assert_eq!(preview["data"]["revision"], 2, "{preview}");
        #[cfg(target_os = "linux")]
        assert_eq!(preview["data"]["bypassed_loopback"], true, "{preview}");
    }
}

#[test]
fn desktop_rule_preview_and_save_preserve_existing_configuration() {
    let scratch = Scratch::new();
    let existing = json!({
        "format_version": 3,
        "revision": 8, "active": "work", "language": "en", "theme": "system",
        "profiles": [
            { "id": "main", "name": "Default", "proxies": [], "rules": [] },
            { "id": "work", "name": "Work", "proxies": [
                { "id": "local", "name": "Local", "protocol": "socks", "host": "127.0.0.1", "port": 1080,
                  "udp": true, "remote_dns": true, "options": {
                    "type": "socks", "server": "127.0.0.1", "server_port": 1080, "version": "5",
                    "username": "proxy-user", "password": "fixture-password"
                  } }
              ], "rules": [
                { "id": "work-rule", "name": "Work sites", "enabled": true, "process": "*",
                  "target": "@existing", "ports": "*", "protocol": "both", "action": "local" },
                { "id": "fallback", "name": "Default route rule", "enabled": true, "process": "*",
                  "target": "*", "ports": "*", "protocol": "both", "action": "direct" }
               ], "dns": { "mode": "system" }
            },
        ],
        "sources": [
            { "id": "existing", "name": "Existing list",
              "remote": { "url": "https://example.test/list?token=fixture-token", "updated": 200, "refresh_minutes": 0 },
              "list": { "format": "domains", "entries": ["existing.test"], "report": {
                "accepted": 1, "exceptions": 0, "skipped": 0, "unsupported_exceptions": 0, "unresolved_exceptions": 0
              } } },
        ],
    });
    let path = scratch.directory.join("config.json");
    fs::write(&path, serde_json::to_vec(&existing).unwrap()).unwrap();
    let mut service = scratch.service();
    scratch.ready(&mut service);
    let call = |op: &str, mut fields: Value| {
        fields["op"] = op.into();
        fields["v"] = 1.into();
        scratch.request(fields).unwrap()
    };
    let snapshot = call("desktop_snapshot", json!({}));
    assert_eq!(snapshot["data"]["config"]["bypass_loopback"], true);
    assert_eq!(
        snapshot["data"]["config"]["profile"]["dns"]["mode"],
        "system"
    );
    let source = &snapshot["data"]["config"]["sources"][0];
    assert_eq!(source["remote"]["updated"], 200);
    assert_eq!(source["remote"]["failed"], false);
    let proxy = &snapshot["data"]["config"]["profile"]["proxies"][0];
    assert_eq!(
        proxy["usage"],
        json!([{ "kind": "rule", "name": "Work sites" }])
    );
    assert!(
        snapshot["data"]["connections"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(!snapshot.to_string().contains("fixture-password"));
    assert!(!snapshot.to_string().contains("fixture-token"));

    let mut draft = json!({
        "revision": 8, "before": "fallback", "rule": {
            "id": "draft", "name": "Selected sites", "enabled": true, "process": "*",
            "target": "@newlist", "ports": "*", "protocol": "tcp", "action": "block",
        },
        "list": {
            "id": "newlist", "name": "New list", "format": "autoproxy",
            "text": "[AutoProxy 0.2.9]\n||test.example\n@@||except.test.example",
        },
        "process": "browser", "host": "test.example", "port": 443, "protocol": "tcp",
    });
    assert_eq!(
        call("explain_draft", draft.clone())["data"]["rule_id"],
        "draft"
    );
    draft["host"] = "except.test.example".into();
    assert_eq!(
        call("explain_draft", draft.clone())["data"]["rule_id"],
        "fallback"
    );
    #[cfg(target_os = "linux")]
    {
        let mut loopback_draft = draft.clone();
        loopback_draft["host"] = "::ffff:127.0.0.2".into();
        let preview = call("explain_draft", loopback_draft);
        assert_eq!(preview["data"]["bypassed_loopback"], true, "{preview}");
    }
    let active = call("desktop_snapshot", json!({}));
    assert_eq!(active["data"]["config"]["revision"], 8);
    assert_eq!(
        active["data"]["config"]["sources"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let mut invalid = draft.clone();
    invalid["list"]["text"] = "||test.example\n@@unknown-format".into();
    assert_eq!(call("save_rule", invalid)["ok"], false);
    let result = call("save_rule", draft.clone());
    let rules = result["data"]["profile"]["rules"].as_array().unwrap();
    assert_eq!(
        rules
            .iter()
            .map(|rule| rule["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["work-rule", "draft", "fallback"]
    );
    assert_eq!(call("save_rule", draft)["ok"], false);
    drop(service);

    let mut service = scratch.service();
    assert_eq!(scratch.ready(&mut service)["config"]["revision"], 9);
    let restored: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(restored["format_version"], existing["format_version"]);
    assert_eq!(
        restored["profiles"][1]["proxies"],
        existing["profiles"][1]["proxies"]
    );
    assert_eq!(restored["sources"][0], existing["sources"][0]);
    let bundle = export(&call, &scratch, "work");
    assert!(bundle["profile"].get("bypass_loopback").is_none());
    assert!(
        !bundle.to_string().contains("fixture-password")
            && !bundle.to_string().contains("fixture-token")
    );
    let removed = call(
        "apply",
        json!({ "revision": 9, "change": { "type": "remove_rule", "id": "draft" } }),
    );
    assert_eq!(removed["data"]["sources"].as_array().unwrap().len(), 1);
    let disabled = call(
        "apply",
        json!({ "revision": 10, "change": { "type": "bypass_loopback", "enabled": false } }),
    );
    assert_eq!(disabled["data"]["bypass_loopback"], false, "{disabled}");
    let switched = call(
        "apply",
        json!({ "revision": 11, "change": { "type": "switch", "id": "main" } }),
    );
    assert_eq!(switched["data"]["bypass_loopback"], false, "{switched}");
    drop(service);

    let mut service = scratch.service();
    let restored = scratch.ready(&mut service);
    assert_eq!(restored["config"]["profile"]["id"], "main");
    assert_eq!(restored["config"]["bypass_loopback"], false);
}

#[test]
fn linked_proxies_keep_their_credentials_private_and_survive_edits() {
    const UUID: &str = "5f6b6b0e-3a0e-4f0c-9c57-0d1f0d7a1b2c";
    let scratch = Scratch::new();
    let mut service = scratch.service();
    scratch.ready(&mut service);
    let call = |op: &str, mut fields: Value| {
        fields["op"] = op.into();
        fields["v"] = 1.into();
        scratch.request(fields).unwrap()
    };
    let saved = || -> Value {
        serde_json::from_slice(&fs::read(scratch.directory.join("config.json")).unwrap()).unwrap()
    };

    let content = format!(
        "vless://{UUID}@node.example:443?security=tls#Node\nhttps://user:fixture-password@web.example#Web\nssr://old"
    );
    let imported = call(
        "import_proxies",
        json!({ "revision": 0, "content": content }),
    );
    assert_eq!(imported["data"]["imported"]["added"], 2, "{imported}");
    assert_eq!(imported["data"]["imported"]["skipped"]["unsupported"], 1);
    assert!(!imported.to_string().contains(UUID));
    assert!(!imported.to_string().contains("fixture-password"));
    let proxies = &imported["data"]["profile"]["proxies"];
    let node = json!({
        "id": "link-1", "name": "Node", "protocol": "vless", "host": "node.example", "port": 443,
        "udp": true, "remote_dns": true, "incomplete": false, "subscribed": false, "usage": [],
        "core": null, "selection": {"core":"sing_box", "reason":"baseline"},
        "traits": { "version": null, "transport": null, "security": "tls" },
    });
    assert_eq!(proxies[0], node);
    assert_eq!(proxies[1]["protocol"], "http");
    assert_eq!(proxies[1]["udp"], false);
    let again = call(
        "import_proxies",
        json!({ "revision": 1, "content": content }),
    );
    assert_eq!(again["data"]["imported"]["added"], 0, "{again}");
    assert_eq!(again["data"]["revision"], 1);

    // Only a proxy that carries UDP can take a rule for both protocols.
    for (revision, proxy, accepted) in [(1, "link-2", false), (1, "link-1", true)] {
        let rule = call(
            "apply",
            json!({ "revision": revision, "change": { "type": "rule", "rule": {
                "id": "route", "name": "Route", "enabled": true, "process": "*",
                "target": "*", "ports": "*", "protocol": "both", "action": proxy,
            } } }),
        );
        assert_eq!(rule["ok"], accepted, "{rule}");
        if !accepted {
            assert_eq!(rule["code"], "proxy_tcp_only");
        }
    }

    // A client edits the visible options and names the ones to keep.
    let details = call("proxy_options", json!({ "id": "link-1" }))["data"].clone();
    assert_eq!(
        details,
        json!({
            "options": {
                "type": "vless", "server": "node.example", "server_port": 443,
                "tls": { "enabled": true },
            },
            "withheld": ["/uuid"],
        })
    );
    let save = |revision: u64, id: &str, options: &Value, keep: Value| {
        call(
            "apply",
            json!({ "revision": revision, "change": { "type": "proxy", "keep": keep, "edited_from": "link-1",
                "id": id, "name": "Renamed", "remote_dns": false, "options": options,
            } }),
        )
    };
    let mut options = details["options"].clone();
    options["server"] = "moved.example".into();
    options["transport"] = json!({ "type": "ws", "path": "/ws" });
    for (revision, id, index) in [(2, "link-1", 0), (3, "copy", 2)] {
        let edited = save(revision, id, &options, json!(["/uuid"]));
        assert_eq!(edited["ok"], true, "{edited}");
        assert!(!edited.to_string().contains(UUID));
        let shown = &edited["data"]["profile"]["proxies"][index];
        assert_eq!(shown["traits"]["transport"], "ws");
        assert_eq!(shown["traits"]["security"], "tls");
        let stored = saved()["profiles"][0]["proxies"][index].clone();
        assert_eq!(stored["name"], "Renamed");
        assert_eq!(stored["host"], "moved.example");
        assert_eq!(stored["port"], 443);
        assert_eq!(stored["remote_dns"], false);
        assert_eq!(stored["options"]["uuid"], UUID);
    }
    let unknown = save(4, "copy", &options, json!(["/password"]));
    assert_eq!(unknown["code"], "invalid_proxy", "{unknown}");
    let socks = save(
        4,
        "copy",
        &json!({ "type": "socks", "server": "127.0.0.1", "server_port": 1080, "username": "user", "password": "fixture-password" }),
        json!([]),
    );
    assert_eq!(socks["data"]["profile"]["proxies"][2]["protocol"], "socks");
    let details = call("proxy_options", json!({ "id": "copy" }))["data"].clone();
    assert_eq!(details["options"]["username"], "user");
    assert_eq!(details["withheld"], json!(["/password"]));

    let rejected = call(
        "validate_proxy_address",
        json!({ "address": format!("vless://{UUID}@node.example:443?type=xhttp&extra=unsupported") }),
    );
    assert_eq!(rejected["code"], "unsupported_proxy", "{rejected}");

    let bundle = export(&call, &scratch, "main");
    assert!(!bundle.to_string().contains(UUID));
    assert!(!bundle.to_string().contains("fixture-password"));
    let restored = call(
        "import_profile",
        json!({ "revision": 5, "id": "restored", "bundle": bundle }),
    );
    assert_eq!(restored["ok"], true, "{restored}");
    let switched = call(
        "apply",
        json!({ "revision": 6, "change": { "type": "switch", "id": "restored" } }),
    );
    let proxy = &switched["data"]["profile"]["proxies"][0];
    assert_eq!(proxy["incomplete"], true, "{switched}");
    let applied = call(
        "apply",
        json!({"revision":7, "change":{
            "type":"dns","settings":{"mode":"proxy_query","proxy":"link-1",
            "url":"https://dns.example/dns-query?token=private-token"}
        }}),
    );
    assert_eq!(
        applied["data"]["profile"]["dns"]["url_withheld"], true,
        "{applied}"
    );
    assert!(!applied.to_string().contains("private-token"));
    let denied = call(
        "export_profile_file",
        json!({"id":"restored","path":scratch.directory.join("private.json")}),
    );
    assert_eq!(denied["code"], "invalid_dns", "{denied}");
    assert_eq!(call("start", json!({}))["code"], "invalid_proxy");
    let failed = call("test", json!({ "id": "link-1", "target": "127.0.0.1:1" }));
    assert_eq!(failed["ok"], false);
    assert!(
        failed["error"]
            .as_str()
            .unwrap()
            .contains("credentials are missing"),
        "{failed}"
    );
}

fn export(call: &impl Fn(&str, Value) -> Value, scratch: &Scratch, id: &str) -> Value {
    let path = env::current_dir()
        .unwrap()
        .join(&scratch.directory)
        .join("exported.json");
    let exported = call("export_profile_file", json!({ "id": id, "path": path }));
    assert_eq!(exported["ok"], true, "{exported}");
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn an_attached_service_stops_when_its_input_closes() {
    let scratch = Scratch::new();
    let mut service = Service(
        scratch
            .command(env!("CARGO_BIN_EXE_waylined"), "waylined")
            .args(["--config", "config.json", "--attached"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    scratch.ready(&mut service);
    drop(service.0.stdin.take());
    let ended = (0..100).any(|_| {
        thread::sleep(Duration::from_millis(50));
        service.0.try_wait().unwrap().is_some()
    });
    assert!(ended, "The service kept running");
}

struct Scratch {
    name: String,
    directory: PathBuf,
}

impl Scratch {
    fn new() -> Self {
        // Tests start together, and some clocks give them the same time.
        static COUNT: AtomicU8 = AtomicU8::new(0);
        let count = COUNT.fetch_add(1, Ordering::Relaxed);
        let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let name = format!("t{:016x}{count:02x}", time.as_nanos() as u64);
        let directory = env::temp_dir().join(format!("wayline-{name}"));
        fs::create_dir(&directory).unwrap();
        Self { name, directory }
    }

    fn command(&self, executable: &str, name: &str) -> Command {
        let path = match env::var_os("WAYLINE_TEST_BIN_DIR") {
            Some(directory) => {
                PathBuf::from(directory).join(format!("{name}{}", env::consts::EXE_SUFFIX))
            }
            None => PathBuf::from(executable),
        };
        let mut command = Command::new(path);
        command
            .current_dir(&self.directory)
            .args(["--instance", &self.name]);
        #[cfg(target_os = "linux")]
        command.env("XDG_RUNTIME_DIR", &self.directory);
        command
    }

    fn service(&self) -> Service {
        Service(
            self.command(env!("CARGO_BIN_EXE_waylined"), "waylined")
                .args(["--config", "config.json", "--capture", "native"])
                .spawn()
                .unwrap(),
        )
    }

    fn request(&self, value: Value) -> anyhow::Result<Value> {
        let mut cli = self
            .command(env!("CARGO_BIN_EXE_wayline-ctl"), "wayline-ctl")
            .arg("request")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        cli.stdin
            .take()
            .unwrap()
            .write_all(value.to_string().as_bytes())?;
        let result = cli.wait_with_output()?;
        serde_json::from_slice(&result.stdout).map_err(|error| {
            anyhow::anyhow!("{error}: {}", String::from_utf8_lossy(&result.stderr))
        })
    }

    fn ready(&self, service: &mut Service) -> Value {
        let mut last_error = None;
        for _ in 0..50 {
            assert!(service.0.try_wait().unwrap().is_none(), "service exited");
            match self.request(json!({ "v": 1, "op": "snapshot" })) {
                Ok(reply) => {
                    assert_eq!(reply["ok"], true, "{reply}");
                    return reply["data"].clone();
                }
                Err(error) => last_error = Some(error),
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("service did not become ready: {last_error:?}");
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
        #[cfg(target_os = "macos")]
        {
            // SAFETY: geteuid takes no arguments and returns the effective UID.
            let uid = unsafe { libc::geteuid() };
            let directory = PathBuf::from(format!("/tmp/wayline-{}-{uid}", self.name));
            let _ = fs::remove_file(directory.join("control.sock"));
            let _ = fs::remove_file(directory.join("daemon.lock"));
            let _ = fs::remove_dir(directory);
        }
    }
}

struct Service(Child);

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
