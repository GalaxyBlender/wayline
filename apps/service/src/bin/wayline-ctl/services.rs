//! Linux desktop activation. Only explicit actions can ask for authorization.
use crate::{reply, send};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{io, process::Command, time::Duration};
use tokio::time::{Instant, sleep};
use wayline_service::{VERSION, local::Instance};

const SERVICE: &str = "waylined.service";
const ROUTING: &str = "wayline-routing.service";

fn capture(tun: bool) -> String {
    // SAFETY: geteuid takes no arguments and returns the effective UID.
    let uid = unsafe { libc::geteuid() };
    if tun {
        format!("wayline-tun@{uid}.socket")
    } else {
        format!("wayline-capture@{uid}.service")
    }
}

async fn uses_tun(instance: Instance<'_>) -> Result<bool> {
    let reply = send(instance, &json!({"v": VERSION, "op": "summary"})).await?;
    let backend = reply["data"]["capture_backend"]
        .as_str()
        .context("Missing capture backend")?;
    match backend {
        "tun" => Ok(true),
        "linux" => Ok(false),
        _ => bail!("Unknown Linux capture backend: {backend}"),
    }
}

fn offline(error: &anyhow::Error) -> bool {
    error.downcast_ref::<io::Error>().is_some_and(|e| {
        matches!(
            e.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
        )
    })
}

async fn login_backend(instance: Instance<'_>) -> Result<bool> {
    match uses_tun(instance).await {
        Err(error) if offline(&error) => {
            // At login the unit runs without a command-line override.
            let path = wayline_service::local::config_path(instance)?;
            let bytes = match std::fs::read(path) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(e.into()),
            };
            #[derive(serde::Deserialize)]
            struct Settings {
                tun: Option<bool>,
            }
            Ok(serde_json::from_slice::<Settings>(&bytes)?
                .tun
                .unwrap_or(false))
        }
        result => result,
    }
}

#[derive(Debug, thiserror::Error)]
#[error("Authorization cancelled")]
struct Cancelled;

fn failure(error: anyhow::Error, code: &str) -> Result<()> {
    let code = if error.is::<Cancelled>() {
        "cancelled"
    } else {
        code
    };
    reply(&json!({"v": VERSION, "ok": false, "code": code, "error": format!("{error:#}")}))
}

fn user(action: &str, unit: &str) -> Result<()> {
    let status = Command::new("systemctl")
        .args(["--user", action, unit])
        .stdout(io::stderr())
        .status()?;
    ensure!(status.success(), "Could not {action} {unit}");
    Ok(())
}

fn privileged(args: &[&str], tun: bool) -> Result<()> {
    let status = Command::new("pkexec")
        .arg("/usr/bin/systemctl")
        .args(args)
        .arg(capture(tun))
        .stdout(io::stderr())
        .status()
        .context("Run pkexec")?;
    match status.code() {
        Some(0) => Ok(()),
        Some(126) => Err(Cancelled.into()),
        _ => bail!("Could not {} the WayLine capture service", args[0]),
    }
}

/// Start a missing service once, then wait for its socket. At login the two
/// managers start independently; neither one should prompt for a password.
pub async fn activate(instance: Instance<'_>, op: &str, at_login: bool) -> Result<()> {
    let request = json!({"v": VERSION, "op": op});
    let mut started_user = at_login;
    let mut started_capture = at_login;
    let mut deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match send(instance, &request).await {
            Err(error) if offline(&error) => {
                if !started_user {
                    user("start", SERVICE)?;
                    started_user = true;
                    deadline = Instant::now() + Duration::from_secs(5);
                } else if Instant::now() >= deadline {
                    return Err(error);
                }
            }
            Ok(response) if op == "start" && response["code"] == "capture_missing" => {
                if !started_capture {
                    if let Err(error) = privileged(&["start"], uses_tun(instance).await?) {
                        return failure(error, "capture_missing");
                    }
                    started_capture = true;
                    deadline = Instant::now() + Duration::from_secs(5);
                } else if Instant::now() >= deadline {
                    return reply(&response);
                }
            }
            result => return reply(&result?),
        }
        sleep(Duration::from_millis(100)).await;
    }
}

#[derive(Clone, Copy, clap::ValueEnum, PartialEq, Eq)]
pub enum Mode {
    Off,
    Services,
    Routing,
}

fn enabled(unit: &str, per_user: bool) -> Result<bool> {
    let mut command = Command::new("systemctl");
    if per_user {
        command.arg("--user");
    }
    let result = command.args(["is-enabled", unit]).output()?;
    match String::from_utf8(result.stdout)?.trim() {
        "enabled" => Ok(true),
        "disabled" | "enabled-runtime" => Ok(false),
        state => bail!("Cannot determine login setting for {unit}: {state}"),
    }
}

#[derive(PartialEq, Eq)]
struct Login {
    tun: bool,
    service: bool,
    capture: bool,
    other_capture: bool,
    routing: bool,
}

impl Login {
    fn read(tun: bool) -> Result<Self> {
        Ok(Self {
            tun,
            service: enabled(SERVICE, true)?,
            capture: enabled(&capture(tun), false)?,
            other_capture: enabled(&capture(!tun), false)?,
            routing: enabled(ROUTING, true)?,
        })
    }

    fn name(&self) -> &'static str {
        if self.other_capture {
            return "partial";
        }
        match (self.service, self.capture, self.routing) {
            (false, false, false) => "off",
            (true, true, false) => "services",
            (true, true, true) => "routing",
            _ => "partial",
        }
    }

    fn change(&self, mode: Mode) -> Result<Self> {
        let next = Self {
            tun: self.tun,
            service: mode != Mode::Off,
            capture: mode != Mode::Off,
            other_capture: false,
            routing: mode == Mode::Routing,
        };
        // Never stop a running session. If switching authorization takes two
        // prompts, retain the old authorization until the new one succeeds.
        let mut undo = Vec::new();
        let change = (|| {
            for (unit, before, after) in [
                (SERVICE, self.service, next.service),
                (ROUTING, self.routing, next.routing),
            ] {
                if before != after {
                    user(if after { "enable" } else { "disable" }, unit)?;
                    undo.push((unit, before));
                }
            }
            if self.capture != next.capture {
                if next.capture {
                    privileged(&["enable", "--now"], self.tun)?;
                } else {
                    privileged(&["disable"], self.tun)?;
                }
            }
            if self.other_capture {
                privileged(&["disable"], !self.tun)?;
            }
            Ok::<_, anyhow::Error>(())
        })();
        if let Err(error) = change {
            for (unit, before) in undo.into_iter().rev() {
                user(if before { "enable" } else { "disable" }, unit)?;
            }
            let actual = Self::read(self.tun)?;
            if actual != *self {
                bail!(
                    "Login settings partially changed ({}): {error:#}",
                    actual.name()
                );
            }
            return Err(error);
        }
        let actual = Self::read(self.tun)?;
        ensure!(actual == next, "Login settings did not take effect");
        Ok(actual)
    }
}

pub async fn autostart(instance: Instance<'_>, mode: Option<Mode>) -> Result<()> {
    // Disabling both units must work even with a broken config or no daemon.
    let backend = if mode == Some(Mode::Off) {
        Ok(false)
    } else {
        login_backend(instance).await
    };
    let result = backend.and_then(Login::read).and_then(|login| match mode {
        Some(mode) => login.change(mode),
        None => Ok(login),
    });
    match result {
        Ok(login) => reply(&json!({"v": VERSION, "ok": true, "data": login.name()})),
        Err(error) => failure(error, "autostart_failed"),
    }
}
