use super::Instance;
use anyhow::{Context, Result, ensure};
use std::{
    env,
    fs::{self, File},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
use tokio::{
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
};

pub struct Listener {
    listener: UnixListener,
    socket: PathBuf,
    uid: u32,
    _lock: File,
}

impl Listener {
    pub fn bind(instance: Instance<'_>) -> Result<Self> {
        let uid = user_id();
        ensure!(uid != 0, "Run waylined as the desktop user");
        let runtime = runtime(instance)?;
        private_dir(&runtime, uid)?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(runtime.join("daemon.lock"))?;
        // SAFETY: The file descriptor stays open for the lifetime of the listener.
        let acquired = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        ensure!(
            acquired == 0,
            "Could not lock the user service: {}",
            io::Error::last_os_error()
        );
        let socket = runtime.join("control.sock");
        match fs::remove_file(&socket) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(Self {
            listener: UnixListener::bind(&socket)?,
            socket,
            uid,
            _lock: lock,
        })
    }

    pub async fn accept(&mut self) -> Result<UnixStream> {
        loop {
            let (stream, _) = self.listener.accept().await?;
            if stream.peer_cred().is_ok_and(|peer| peer.uid() == self.uid) {
                return Ok(stream);
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
    }
}

pub async fn connect(instance: Instance<'_>) -> Result<UnixStream> {
    let stream = UnixStream::connect(runtime(instance)?.join("control.sock"))
        .await
        .context("WayLine service unavailable")?;
    ensure!(
        stream.peer_cred()?.uid() == user_id(),
        "Unexpected service owner"
    );
    Ok(stream)
}

pub fn runtime(instance: Instance<'_>) -> Result<PathBuf> {
    #[cfg(target_os = "linux")]
    let path = PathBuf::from(env::var_os("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is not set")?)
        .join(instance.directory());
    // Keep the socket path short and consistent across GUI and SSH sessions.
    #[cfg(target_os = "macos")]
    let path = PathBuf::from("/tmp").join(format!("{}-{}", instance.directory(), user_id()));
    Ok(path)
}

pub fn config_path(instance: Instance<'_>) -> Result<PathBuf> {
    #[cfg(target_os = "linux")]
    let root = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .context("Neither XDG_CONFIG_HOME nor HOME is set")?;
    #[cfg(target_os = "macos")]
    let root = PathBuf::from(env::var_os("HOME").context("HOME is not set")?)
        .join("Library/Application Support");
    let directory = root.join(instance.directory());
    private_dir(&directory, user_id())?;
    Ok(directory.join("config.json"))
}

pub fn create_private_file(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
}

pub async fn shutdown() -> io::Result<()> {
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    tokio::select! {
        _ = term.recv() => {}
        _ = interrupt.recv() => {}
    }
    Ok(())
}

fn user_id() -> u32 {
    // SAFETY: geteuid takes no arguments and returns the effective UID.
    unsafe { libc::geteuid() }
}

fn private_dir(path: &Path, uid: u32) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o077 == 0,
        "{} must be a private directory owned by the desktop user",
        path.display()
    );
    Ok(())
}
