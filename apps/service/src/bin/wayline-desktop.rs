#![cfg_attr(windows, windows_subsystem = "windows")]

use anyhow::{Context, Result, ensure};
use std::{
    env,
    io::ErrorKind,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use wayline_service::local::{self, Instance};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let executable = env::current_exe()?;
    let directory = executable
        .parent()
        .context("Missing desktop bundle directory")?;
    let desktop = bundled_executable(directory, "WayLine-ui")?;
    bundled_executable(directory, "waylinectl")?;
    let daemon = bundled_executable(directory, "waylined")?;

    let name = match env::var("WAYLINE_INSTANCE") {
        Ok(name) if !name.is_empty() => Some(name),
        Ok(_) | Err(env::VarError::NotPresent) => None,
        Err(error) => return Err(error).context("Read desktop instance name"),
    };
    let instance = Instance::new(name.as_deref())?;
    let path = env::var_os("PATH").unwrap_or_default();
    let path =
        env::join_paths(std::iter::once(directory.to_owned()).chain(env::split_paths(&path)))
            .context("Set desktop executable search path")?;

    let mut desktop = Command::new(desktop);
    desktop.args(env::args_os().skip(1)).env("PATH", path);
    let started = if service_running(instance).await? {
        None
    } else {
        Some(start_daemon(&daemon, name.as_deref())?)
    };
    let result = open_desktop(desktop);
    if result.is_err()
        && let Some(mut daemon) = started
    {
        let _ = daemon.kill();
        let _ = daemon.wait();
    }
    result.context("Open WayLine")
}

async fn service_running(instance: Instance<'_>) -> Result<bool> {
    match tokio::time::timeout(Duration::from_secs(2), local::connect(instance))
        .await
        .context("WayLine control endpoint timed out")?
    {
        Ok(_) => Ok(true),
        Err(error)
            if error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused
                )
            }) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

fn bundled_executable(directory: &Path, name: &str) -> Result<PathBuf> {
    let executable = directory.join(format!("{name}{}", env::consts::EXE_SUFFIX));
    ensure!(
        executable.is_file(),
        "Bundle is missing {}",
        executable.display()
    );
    Ok(executable)
}

fn start_daemon(executable: &Path, name: Option<&str>) -> Result<Child> {
    let mut command = Command::new(executable);
    if let Some(name) = name {
        command.args(["--instance", name]);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command.spawn().context("Start the bundled WayLine service")
}

#[cfg(unix)]
fn open_desktop(mut desktop: Command) -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;
    Err(desktop.exec())
}

#[cfg(windows)]
fn open_desktop(mut desktop: Command) -> std::io::Result<()> {
    desktop.spawn().map(|_| ())
}
