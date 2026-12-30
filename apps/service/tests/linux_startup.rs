#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::UnixListener,
    },
    path::PathBuf,
    process::Command,
    thread,
    time::{Duration, Instant},
};

/// Run the installed client's commands against private sockets and stand-ins
/// for the two system managers. No test can change the host's login settings.
struct Session(PathBuf);

impl Session {
    fn new(name: &str) -> Self {
        let dir = env::temp_dir().join(format!("wl-{}-{name}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::create_dir(dir.join("wayline")).unwrap();
        fs::set_permissions(dir.join("wayline"), fs::Permissions::from_mode(0o700)).unwrap();
        for (program, script) in [
            (
                "systemctl",
                r#"echo "$@" >> calls
if [ "$1" = --user ]; then shift; fi
case "$1" in
  is-enabled) if [ -f "$2" ]; then echo enabled; else echo disabled; exit 1; fi ;;
  start) touch "started-$2" ;;
  enable|disable)
    op=$1; shift
    if [ "$1" = --now ]; then shift; fi
    for unit do
      if [ "$op" = enable ]; then touch "$unit"; else rm -f "$unit"; fi
    done ;;
  *) exit 2 ;;
esac"#,
            ),
            (
                "pkexec",
                r#"echo "authorize $@" >> calls
test "$1" = /usr/bin/systemctl || exit 2
if [ -f cancel ]; then exit 126; fi
shift
exec ./systemctl "$@""#,
            ),
        ] {
            let path = dir.join(program);
            fs::write(&path, format!("#!/bin/sh\nset -e\n{script}\n")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(dir)
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_wayline-ctl"));
        cmd.current_dir(&self.0)
            .env("XDG_RUNTIME_DIR", &self.0)
            .env("XDG_CONFIG_HOME", &self.0)
            .env("PATH", format!("{}:/usr/bin:/bin", self.0.display()));
        cmd
    }

    fn run(&self, args: &[&str]) -> Value {
        let output = self.command().args(args).output().unwrap();
        let reply: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{args:?}: {}", String::from_utf8_lossy(&output.stderr)));
        assert_eq!(output.status.success(), reply["ok"], "{reply}");
        reply
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.0.join("calls")).unwrap_or_default()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn login_changes_are_persistent_and_leave_live_routing_alone() {
    let session = Session::new("login");
    let mode = |args: &[&str]| session.run(args)["data"].clone();
    assert_eq!(mode(&["autostart"]), "off");
    assert_eq!(mode(&["autostart", "services"]), "services");
    assert_eq!(mode(&["autostart", "routing"]), "routing");
    assert_eq!(mode(&["autostart"]), "routing");
    assert_eq!(mode(&["autostart", "services"]), "services");
    assert_eq!(session.calls().matches("authorize ").count(), 1);
    fs::write(session.0.join("cancel"), "").unwrap();
    assert_eq!(session.run(&["autostart", "off"])["code"], "cancelled");
    assert_eq!(mode(&["autostart"]), "services");
    fs::remove_file(session.0.join("cancel")).unwrap();
    assert_eq!(mode(&["autostart", "off"]), "off");
    assert!(!session.calls().contains("disable --now"));
    assert!(!session.calls().contains("stop "));
}

#[test]
fn offline_login_uses_the_saved_backend_and_can_always_be_disabled() {
    let session = Session::new("tun-login");
    let config = session.0.join("wayline/config.json");
    fs::write(&config, r#"{"tun":true}"#).unwrap();
    assert_eq!(session.run(&["autostart", "services"])["data"], "services");
    let uid = fs::metadata(&session.0).unwrap().uid();
    let unit = session.0.join(format!("wayline-tun@{uid}.socket"));
    assert!(unit.is_file());
    fs::write(config, "{").unwrap();
    assert_eq!(session.run(&["autostart", "off"])["data"], "off");
    assert!(!unit.exists());
}

#[test]
fn a_partial_install_can_be_repaired_or_disabled() {
    let session = Session::new("partial");
    fs::write(session.0.join("waylined.service"), "").unwrap();
    assert_eq!(session.run(&["autostart"])["data"], "partial");
    fs::write(session.0.join("cancel"), "").unwrap();
    assert_eq!(session.run(&["autostart", "routing"])["code"], "cancelled");
    assert!(session.0.join("waylined.service").exists());
    assert!(!session.0.join("wayline-routing.service").exists());
    assert_eq!(session.run(&["autostart", "off"])["data"], "off");
}

#[test]
fn routing_at_login_waits_without_requesting_authorization() {
    let session = Session::new("routing");
    let socket = UnixListener::bind(session.0.join("wayline/control.sock")).unwrap();
    let server = thread::spawn(move || {
        for reply in [
            json!({"v":1,"ok":false,"code":"capture_missing"}),
            json!({"v":1,"ok":true,"data":{"engine":"running"}}),
        ] {
            let (mut stream, _) = socket.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["op"], "start");
            writeln!(stream, "{reply}").unwrap();
        }
    });
    assert_eq!(
        session.run(&["start", "--at-login"])["data"]["engine"],
        "running"
    );
    server.join().unwrap();
    assert!(session.calls().is_empty());
}

#[test]
fn opening_then_starting_waits_for_both_services_without_enabling_them() {
    let session = Session::new("open");
    let dir = session.0.clone();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !dir.join("started-waylined.service").exists() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        let socket = UnixListener::bind(dir.join("wayline/control.sock")).unwrap();
        for (op, response) in [
            ("desktop_snapshot", json!({"ok":true})),
            ("start", json!({"ok":false,"code":"capture_missing"})),
            (
                "summary",
                json!({"ok":true,"data":{"capture_backend":"linux"}}),
            ),
            ("start", json!({"ok":false,"code":"capture_missing"})),
            ("start", json!({"ok":true,"data":{"engine":"running"}})),
        ] {
            let (mut stream, _) = socket.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["op"], op);
            let mut reply = response;
            reply["v"] = 1.into();
            writeln!(stream, "{reply}").unwrap();
        }
    });
    assert_eq!(session.run(&["open"])["ok"], true);
    assert!(!session.calls().contains("authorize"));
    assert_eq!(session.run(&["start"])["data"]["engine"], "running");
    server.join().unwrap();
    let calls = session.calls();
    assert_eq!(calls.matches("authorize ").count(), 1);
    assert!(calls.contains("--user start waylined.service"));
    let uid = fs::metadata(&session.0).unwrap().uid();
    assert!(calls.contains(&format!("start wayline-capture@{uid}.service")));
    assert!(!calls.contains("enable"));
}

#[test]
fn passive_queries_and_named_instances_do_not_activate_the_installed_services() {
    let session = Session::new("passive");
    for args in [
        &["summary"][..],
        &["--instance", "other", "start"],
        &["--instance", "other", "autostart", "routing"],
    ] {
        assert!(
            !session
                .command()
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    assert!(session.calls().is_empty());
}
