//! Tells each user's WayLine which names the user's applications looked up.
//!
//! Most applications leave lookups to the Windows resolver, so their queries
//! don't come from the application itself. Windows traces who asked, but only
//! for services and administrators. This service forwards those traces.
//!
//! It also installs itself and the driver.

#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod setup;
#[cfg(windows)]
mod trace;

/// Exits with the Windows error that stood in the way, or 0.
#[cfg(windows)]
fn main() {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    let result = match arguments[..] {
        [] => service::start(),
        ["install"] => setup::install(),
        ["install", "--elevated"] => setup::install_elevated(),
        ["uninstall"] => setup::uninstall(),
        ["uninstall", "--elevated"] => setup::uninstall_elevated(),
        _ => Err(anyhow::anyhow!(
            "Usage: wayline-windows-helper [install | uninstall]"
        )),
    };
    if let Err(error) = result {
        eprintln!("{error:#}");
        std::process::exit(windows_error(&error).unwrap_or(1) as i32);
    }
}

#[cfg(windows)]
fn windows_error(error: &anyhow::Error) -> Option<u32> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>()?.raw_os_error())
        .map(|code| code as u32)
}

#[cfg(not(windows))]
fn main() {
    eprintln!("This helper only runs on Windows");
    std::process::exit(1);
}
