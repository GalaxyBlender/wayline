use anyhow::{Result, ensure};
use std::{io, os::fd::FromRawFd, path::Path, process::Command};
use tokio::net::{UnixListener, UnixStream};
use wayline_tun_helper::{DNS, MTU, ROUTES};

pub async fn channel() -> Result<UnixStream> {
    ensure!(
        std::env::var("LISTEN_PID")? == std::process::id().to_string()
            && std::env::var("LISTEN_FDS")? == "1",
        "Expected a systemd socket"
    );
    // SAFETY: systemd passes ownership of the single listening socket at fd 3.
    let socket = unsafe { std::os::unix::net::UnixListener::from_raw_fd(3) };
    socket.set_nonblocking(true)?;
    let (stream, _) = UnixListener::from_std(socket)?.accept().await?;
    ensure!(
        stream.peer_cred()?.uid() == std::env::args().nth(1).unwrap_or_default().parse::<u32>()?,
        "Wrong desktop user"
    );
    Ok(stream)
}

pub struct Interface(tun_rs::AsyncDevice, bool);

fn command(program: &str, args: &[&str]) -> Result<()> {
    let result = Command::new(program).args(args).output()?;
    ensure!(
        result.status.success(),
        "{program}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

impl Interface {
    pub async fn open() -> Result<Self> {
        const NAME: &str = "wayline0";
        ensure!(
            !Path::new("/sys/class/net/wayline0").exists(),
            "wayline0 already exists"
        );
        // No virtio headers on the packet channel. Every route and resolved
        // registration belongs to this non-persistent link, including on SIGKILL.
        let device = tun_rs::DeviceBuilder::new()
            .name(NAME)
            .mtu(MTU as u16)
            .ipv4("10.73.0.1", 30, None)
            .ipv6("fd73::1", 126)
            .build_async()?;
        for prefix in ROUTES {
            let family = if prefix.contains(':') { "-6" } else { "-4" };
            command(
                "/usr/bin/ip",
                &[family, "route", "add", prefix, "dev", NAME],
            )?;
        }
        let resolved = Path::new("/run/systemd/resolve/io.systemd.Resolve").exists();
        if resolved {
            command("/usr/bin/resolvectl", &["dns", NAME, DNS[0], DNS[1]])?;
            command("/usr/bin/resolvectl", &["domain", NAME, "~."])?;
        }
        Ok(Self(device, resolved))
    }
    pub fn native_dns(&self) -> bool {
        self.1
    }
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf).await
    }
    pub async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.0.send(buf).await
    }
    pub async fn close(self) -> Result<()> {
        drop(self);
        Ok(())
    }
}
