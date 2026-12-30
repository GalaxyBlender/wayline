#[cfg(not(any(target_os = "android", target_os = "ios")))]
use anyhow::ensure;
use anyhow::{Context, Result};
use std::{fs, io::Write, path::Path};

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
#[path = "local/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "local/windows.rs"]
mod platform;

#[cfg(windows)]
pub(crate) use platform::packet_pipe;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use platform::{Listener, config_path, connect, runtime, shutdown};
#[cfg(windows)]
pub use platform::{create_private_file, owner};

#[cfg(unix)]
pub fn create_private_file(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Clone, Copy)]
pub struct Instance<'a>(Option<&'a str>);

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl<'a> Instance<'a> {
    pub fn new(name: Option<&'a str>) -> Result<Self> {
        if let Some(name) = name {
            ensure!(
                !name.is_empty()
                    && name.len() <= 20
                    && name.bytes().all(|byte| byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'-'),
                "Instance name must have 1–20 lowercase ASCII letters, digits or hyphens"
            );
        }
        Ok(Self(name))
    }

    fn directory(self) -> String {
        match self.0 {
            Some(name) => format!("wayline-{name}"),
            None => "wayline".into(),
        }
    }
}

/// Replaces a file that only the current user can read. The previous one
/// stays in place when this fails.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut name = path.file_name().context("Missing file name")?.to_owned();
    name.push(format!(".{}.tmp", std::process::id()));
    let temporary = path.with_file_name(name);
    let mut file = create_private_file(&temporary).context("Create temporary file")?;
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    Ok(result?)
}
