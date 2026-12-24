//! Transparent capture of application connections, and the record of them.
//!
//! Each platform provides a `Capture` with the same methods. The relay is also
//! built for tests on platforms without capture.

mod traffic;
pub use traffic::Traffic;

#[cfg(any(target_os = "linux", test))]
mod active;
#[cfg(any(target_os = "linux", test))]
mod relay;
#[cfg(any(target_os = "linux", test))]
use active::Active;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{Capture, bypasses_loopback};

#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
pub use unsupported::{Capture, bypasses_loopback};

#[cfg(test)]
mod tests;

pub struct CaptureInfo {
    pub engine: &'static str,
    pub helper_present: bool,
    pub backend: &'static str,
    pub protocols: &'static [&'static str],
    pub managed_dns: bool,
    pub native_dns: bool,
}
