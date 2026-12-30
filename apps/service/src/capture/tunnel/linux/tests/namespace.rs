//! Only the test binary can put a TUN in a second network namespace.
use crate::{Capture, capture::tunnel::Lookup};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::PathBuf,
    process::Command,
    sync::Arc,
    thread,
};
use wayline_concord::tunnel::{Prefix, TunDevice, TunOptions};

const MTU: usize = 1500;

pub(super) fn capture(runtime: PathBuf, pid: u32) -> Result<Capture> {
    let root = PathBuf::from(format!("/proc/{pid}"));
    let namespace = File::open(root.join("ns/net"))?;
    let inode = namespace.metadata()?.ino();
    ensure!(
        inode != fs::metadata("/proc/self/ns/net")?.ino(),
        "Refusing to capture the service network"
    );
    let net = root.join("net");
    let resident = move || fs::metadata(root.join("ns/net")).is_ok_and(|m| m.ino() == inode);
    let alive = resident.clone();
    let owners = Lookup {
        limit: 32,
        recheck_owner: false,
        resolve: Box::new(move |queries| {
            if resident() {
                let owners = super::super::lookup(&net, queries);
                if resident() {
                    return owners;
                }
            }
            queries.iter().map(|_| None).collect()
        }),
    };
    Ok(Capture::packet_source(
        runtime,
        move || {
            ensure!(alive(), "Application namespace no longer available");
            let handle = tokio::runtime::Handle::current();
            thread::scope(|scope| {
                scope
                    .spawn(|| open_in_namespace(&namespace, inode, handle))
                    .join()
                    .ok()
                    .context("TUN setup thread failed")?
            })
        },
        MTU,
        Some(Arc::new(owners)),
    ))
}

fn open_in_namespace(
    namespace: &File,
    inode: u64,
    handle: tokio::runtime::Handle,
) -> Result<TunDevice> {
    // SAFETY: namespace is pinned by an open file, the flag restricts
    // its type, and this dedicated thread exits after setup.
    if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    ensure!(
        fs::metadata("/proc/thread-self/ns/net")?.ino() == inode,
        "Network namespace mismatch"
    );
    let devices = fs::read_to_string("/proc/thread-self/net/dev")?;
    let mut links = devices.lines().skip(2);
    ensure!(
        links
            .next()
            .is_some_and(|row| row.trim_start().starts_with("lo:"))
            && links.next().is_none(),
        "Expected a loopback-only application namespace"
    );
    let _entered = handle.enter();
    let tun = TunDevice::create(&TunOptions {
        mtu: MTU as u32,
        inet4_address: vec![Prefix::parse("10.73.0.1/30").unwrap()],
        inet6_address: vec![Prefix::parse("fd73::1/126").unwrap()],
        ..TunOptions::default()
    })?;
    // Closing the nonpersistent device also removes its routes.
    for family in ["-4", "-6"] {
        let status = Command::new("ip")
            .args([family, "route", "add", "default", "dev", tun.name()])
            .status()?;
        ensure!(status.success(), "Could not add {family} application route");
    }
    Ok(tun)
}
