//! What the app itself has to ask the system for.

#[cfg(target_os = "macos")]
mod macos;

use nsh_core::prelude::*;

/// The network extension that captures connections on macOS.
#[module]
pub struct NetworkExtension;

#[module]
impl NetworkExtension {
    /// Turns the extension on, or updates it to the one in this app. Resolves
    /// with what stands in the way, or with null once the extension runs.
    /// `approval` hears that the user has to allow the extension first.
    pub async fn enable(approval: Callback<()>) -> Option<Obstacle> {
        #[cfg(target_os = "macos")]
        return macos::enable(approval).await.err();
        #[cfg(not(target_os = "macos"))]
        {
            drop(approval);
            Some(Obstacle::Failed)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, PropEnum)]
pub enum Obstacle {
    /// macOS only accepts extensions of apps in the Applications folder.
    Location,
    /// The user or an administrator refused.
    Denied,
    Restart,
    /// The extension needs macOS 15.
    System,
    Failed,
}

#[native_module("wayline-native")]
fn native(registry: &mut Registry) {
    registry.module::<NetworkExtension>();
}
