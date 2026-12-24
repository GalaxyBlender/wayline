//! Updates the installed package from the latest GitHub release.
//!
//! The desktop app can't replace files that belong to the system, so it runs
//! this instead. Both read the same signed manifest, which names the package
//! and its digest.

use crate::send;
use anyhow::{Context, Result, bail, ensure};
use nsh_updater::{Available, Config, Download, platform};
use serde_json::{Value, json};
use std::{
    env,
    ffi::OsStr,
    fs,
    io::{Read, stderr},
    os::unix::{
        ffi::OsStrExt,
        process::{CommandExt, parent_id},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use tokio::time::sleep;
use wayline_service::{VERSION, local::Instance};

/// The app's own update settings: its version, the source and the public key.
const CONFIG: &str = "/usr/lib/wayline/nsh/assets/nsh-updater.json";

/// Runs as root. The new helper has to run before the new service starts.
const INSTALL: &str = r#"pacman -U --noconfirm "$1" && systemctl try-restart "$2""#;

/// Starts the app when the process `$0` is gone.
const REOPEN: &str = "while kill -0 $0 2>/dev/null; do sleep 0.1; done; exec /usr/bin/wayline";

/// Installs a newer version and returns it, or `None` when there is none.
pub async fn run(instance: Instance<'_>, reopen: bool) -> Result<Option<String>> {
    let version = update(instance).await?;
    if reopen {
        reopen_parent()?;
    }
    Ok(version)
}

async fn update(instance: Instance<'_>) -> Result<Option<String>> {
    let config = fs::read(CONFIG).context("WayLine isn't installed as a package")?;
    let config = Config::parse(&config)?;
    let manifest = fetch(&config.manifest_url())?;
    let signature = config.signature_url().map(|url| fetch(&url)).transpose()?;
    let Some(update) = config.check(&manifest, signature.as_deref(), &platform())? else {
        return Ok(None);
    };

    let package = Package::new()?;
    download(&update, &package.0)?;
    let engine = engine(instance).await;
    install(&package.0)?;
    let restarted = Command::new("systemctl")
        .args(["--user", "try-restart", "waylined.service"])
        .status()?;
    ensure!(restarted.success(), "Could not restart the WayLine service");
    restore(instance, engine.as_deref()).await?;
    Ok(Some(update.version))
}

/// The app can't restart itself: its program file is gone after the update.
fn reopen_parent() -> Result<()> {
    let app = parent_id();
    // The app keeps most of its environment from the programs it runs.
    let environment = fs::read(format!("/proc/{app}/environ"))?;
    let variables = environment.split(|byte| *byte == 0).filter_map(|entry| {
        let at = entry.iter().position(|byte| *byte == b'=')?;
        Some((
            OsStr::from_bytes(&entry[..at]),
            OsStr::from_bytes(&entry[at + 1..]),
        ))
    });
    Command::new("/bin/sh")
        .args(["-c", REOPEN, &app.to_string()])
        .env_clear()
        .envs(variables)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // The app ends this command's process group when it quits.
        .process_group(0)
        .spawn()?;
    Ok(())
}

/// The downloaded package, removed when done.
struct Package(PathBuf);

impl Package {
    fn new() -> Result<Self> {
        let runtime = env::var_os("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is not set")?;
        let name = format!("wayline-update-{}.tar.gz", std::process::id());
        Ok(Self(PathBuf::from(runtime).join(name)))
    }
}

impl Drop for Package {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn curl(url: &str) -> Command {
    let mut command = Command::new("curl");
    command
        .args(["--fail", "--silent", "--show-error", "--location"])
        .args([
            "--proto",
            "=https",
            "--connect-timeout",
            "20",
            "--retry",
            "3",
        ])
        .args(["--url", url]);
    command
}

fn fetch(url: &str) -> Result<Vec<u8>> {
    let output = curl(url)
        .stderr(Stdio::inherit())
        .output()
        .context("Run curl")?;
    ensure!(output.status.success(), "Could not download {url}");
    Ok(output.stdout)
}

/// Saves the package and checks it against the manifest.
fn download(update: &Available, path: &Path) -> Result<()> {
    let digest = update
        .sha256
        .as_deref()
        .context("The release has no package for this system")?;
    let status = curl(&update.url)
        .arg("--output")
        .arg(path)
        .status()
        .context("Run curl")?;
    ensure!(status.success(), "Could not download {}", update.url);
    let mut check = Download::new(digest, update.size);
    let mut file = fs::File::open(path)?;
    let mut buffer = vec![0; 1 << 16];
    loop {
        match file.read(&mut buffer)? {
            0 => break,
            length => check.update(&buffer[..length])?,
        };
    }
    Ok(check.finish()?)
}

fn install(package: &Path) -> Result<()> {
    // SAFETY: geteuid takes no arguments and returns the effective UID.
    let uid = unsafe { libc::geteuid() };
    let status = Command::new("pkexec")
        .args(["/bin/sh", "-c", INSTALL, "sh"])
        .arg(package)
        .arg(format!("wayline-capture@{uid}.service"))
        // Standard output carries the reply.
        .stdout(stderr())
        .status()
        .context("Run pkexec")?;
    match status.code() {
        Some(0) => Ok(()),
        // The user closed the dialog, or may not install packages.
        Some(126) => Err(Cancelled.into()),
        _ => bail!("Could not install the package"),
    }
}

#[derive(Debug, thiserror::Error)]
#[error("The installation was not authorized")]
pub struct Cancelled;

async fn engine(instance: Instance<'_>) -> Option<String> {
    let reply = control(instance, "summary").await.ok()?;
    Some(reply["data"]["engine"].as_str()?.to_owned())
}

/// Waits for the restarted services and brings routing back to what it was.
async fn restore(instance: Instance<'_>, engine: Option<&str>) -> Result<()> {
    let op = match engine {
        Some("running" | "paused") => "start",
        Some(_) => "summary",
        // The service wasn't running before.
        None => return Ok(()),
    };
    for attempt in 0.. {
        match control(instance, op).await {
            Ok(reply) if reply["ok"] == true => break,
            result if attempt == 50 => {
                bail!("WayLine was updated, but did not start again: {result:?}")
            }
            _ => sleep(Duration::from_millis(200)).await,
        }
    }
    if engine == Some("paused") {
        let reply = control(instance, "pause").await?;
        ensure!(reply["ok"] == true, "Could not pause routing: {reply}");
    }
    Ok(())
}

async fn control(instance: Instance<'_>, op: &str) -> Result<Value> {
    send(instance, &json!({ "v": VERSION, "op": op })).await
}
