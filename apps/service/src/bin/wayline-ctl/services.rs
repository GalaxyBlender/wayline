//! Linux desktop activation. Only explicit actions can ask for authorization.
use crate::{reply, send};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{io, process::Command, time::Duration};
use tokio::time::{Instant, sleep};
use wayline_service::{VERSION, local::Instance};

const SERVICE: &str = "waylined.service";
const ROUTING: &str = "wayline-routing.service";

fn capture() -> String {
    // SAFETY: geteuid takes no arguments and returns the effective UID.
    let uid = unsafe { libc::geteuid() };
    format!("wayline-capture@{uid}.service")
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

fn privileged(args: &[&str]) -> Result<()> {
    let status = Command::new("pkexec")
        .arg("/usr/bin/systemctl")
        .args(args)
        .arg(capture())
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
            Err(error)
                if error.downcast_ref::<io::Error>().is_some_and(|e| {
                    matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    )
                }) =>
            {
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
                    if let Err(error) = privileged(&["start"]) {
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
    service: bool,
    capture: bool,
    routing: bool,
}

impl Login {
    fn read() -> Result<Self> {
        Ok(Self {
            service: enabled(SERVICE, true)?,
            capture: enabled(&capture(), false)?,
            routing: enabled(ROUTING, true)?,
        })
    }

    fn name(&self) -> &'static str {
        match (self.service, self.capture, self.routing) {
            (false, false, false) => "off",
            (true, true, false) => "services",
            (true, true, true) => "routing",
            _ => "partial",
        }
    }

    fn change(&self, mode: Mode) -> Result<Self> {
        let next = Self {
            service: mode != Mode::Off,
            capture: mode != Mode::Off,
            routing: mode == Mode::Routing,
        };
        // Change the user units first so cancelling the privileged action can
        // be undone without another prompt. Never stop a running session.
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
                    privileged(&["enable", "--now"])?;
                } else {
                    privileged(&["disable"])?;
                }
            }
            Ok::<_, anyhow::Error>(())
        })();
        if let Err(error) = change {
            for (unit, before) in undo.into_iter().rev() {
                user(if before { "enable" } else { "disable" }, unit)?;
            }
            return Err(error);
        }
        let actual = Self::read()?;
        ensure!(actual == next, "Login settings did not take effect");
        Ok(actual)
    }
}

pub fn autostart(mode: Option<Mode>) -> Result<()> {
    let result = Login::read().and_then(|login| match mode {
        Some(mode) => login.change(mode),
        None => Ok(login),
    });
    match result {
        Ok(login) => reply(&json!({"v": VERSION, "ok": true, "data": login.name()})),
        Err(error) => failure(error, "autostart_failed"),
    }
}
