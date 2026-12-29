//! Routing rules that don't depend on the platform.
//!
//! [`Config`] is what WayLine saves. [`Policy`] compiles one of its profiles
//! and decides the route of each connection from the facts in a [`Flow`].
//! [`lists`] reads the destination lists that rules refer to.

mod application;
mod config;
mod error;
pub mod lists;
mod matcher;

pub use application::application;
pub use config::{
    Config, Core, DnsMode, DnsSettings, Profile, ProfileSubscription, Protocol, Proxy, ProxyRef,
    Remote, Rule, Source, UpdateSettings,
};
pub use error::{Code, Error};
pub use matcher::{Decision, DnsEvidence, Flow, Policy, Route};
