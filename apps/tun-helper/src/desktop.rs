use anyhow::{Context, Result, ensure};
use concord_tun::{
    Device, Prefix, TunDevice, TunOptions,
    route::{self, IfaceInfo, ManagerBackend, Os, RouteSession, Step},
};
use std::{future::poll_fn, io};
use wayline_tun_helper::{MTU, ROUTES};

#[cfg(windows)]
pub async fn channel() -> Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use std::os::windows::io::AsRawHandle;
    use tokio::net::windows::named_pipe::ClientOptions;
    use windows_sys::Win32::{
        Storage::FileSystem::SECURITY_IDENTIFICATION, System::Pipes::GetNamedPipeServerProcessId,
    };
    let pid = std::env::args()
        .nth(1)
        .context("Expected service PID")?
        .parse::<u32>()?;
    let pipe = ClientOptions::new()
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(wayline_tun_helper::pipe(pid))?;
    let mut server = 0;
    // SAFETY: the pipe is live and server points to writable storage.
    let ok = unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle().cast(), &mut server) };
    ensure!(ok != 0 && server == pid, "Unexpected packet server");
    Ok(pipe)
}

#[cfg(target_os = "macos")]
pub async fn channel() -> Result<tokio::net::UnixStream> {
    let socket = std::env::args_os()
        .nth(1)
        .context("Expected packet socket")?;
    Ok(tokio::net::UnixStream::connect(socket).await?)
}

pub struct Interface {
    routes: RouteSession<ManagerBackend>,
    device: TunDevice,
}

impl Interface {
    pub fn native_dns(&self) -> bool {
        true
    }
    pub async fn open() -> Result<Self> {
        let options = TunOptions {
            device: cfg!(windows).then(|| "WayLine".into()),
            mtu: MTU as u32,
            inet4_address: vec![Prefix::parse("10.73.0.1/30").unwrap()],
            inet6_address: vec![Prefix::parse("fd73::1/126").unwrap()],
            auto_route: true,
            route_address: ROUTES.map(|s| Prefix::parse(s).unwrap()).to_vec(),
            ..Default::default()
        };
        let device = TunDevice::create(&options)?;
        let iface = IfaceInfo {
            name: device.name().to_owned(),
            index: device.index().context("Missing TUN interface index")?,
        };
        let mut plan = route::plan_desktop(Os::current(), &options, &iface);
        // Keep the physical adapters unchanged. The daemon checks that the
        // selected Windows uplink honors bound sockets before requesting routes.
        #[cfg(windows)]
        plan.steps.retain(|step| matches!(step, Step::Route(_)));
        #[cfg(target_os = "macos")]
        {
            // The upstream route manager replaces existing prefixes on Darwin.
            // Use add-only here so another VPN's route can never be deleted.
            for prefix in ROUTES {
                let family = if prefix.contains(':') {
                    "-inet6"
                } else {
                    "-inet"
                };
                let result = std::process::Command::new("/sbin/route")
                    .args([
                        "-n",
                        "add",
                        family,
                        "-net",
                        prefix,
                        "-interface",
                        &iface.name,
                    ])
                    .output()?;
                ensure!(
                    result.status.success(),
                    "Cannot add {prefix}: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
            }
            plan.steps.retain(|step| matches!(step, Step::Dns { .. }));
        }
        let mut routes = RouteSession::new(ManagerBackend::default(), plan);
        let setup = routes
            .install(None)
            .await
            .map_err(anyhow::Error::from)
            .and_then(|notes| {
                ensure!(notes.is_empty(), "TUN setup: {}", notes.join("; "));
                Ok(())
            });
        if let Err(error) = setup {
            let errors = routes.teardown(None).await;
            if !errors.is_empty() {
                return Err(error.context(format!("TUN rollback failed: {errors:?}")));
            }
            return Err(error);
        }
        Ok(Self { routes, device })
    }
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        poll_fn(|cx| self.device.poll_recv(cx, buf)).await
    }
    pub async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        poll_fn(|cx| self.device.poll_send(cx, buf)).await
    }
    pub async fn close(self) -> Result<()> {
        let errors = self.routes.teardown(None).await;
        drop(self.device);
        ensure!(
            errors.is_empty(),
            "Failed to remove TUN settings: {errors:?}"
        );
        Ok(())
    }
}
