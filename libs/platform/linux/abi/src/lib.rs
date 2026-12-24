#![no_std]

#[cfg(feature = "userspace")]
extern crate std;

#[cfg(feature = "userspace")]
pub mod control;

pub const DNS_PORT: u16 = 53;

/// Zeroed relay ports disable redirection. Ports are stored in host byte order.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Capture {
    pub namespace: u64,
    pub uid: u32,
    pub relay_pid: u32,
    pub tcp4: u16,
    pub tcp6: u16,
    pub bypass_loopback: u32,
}

/// The IP words are in network byte order, as returned by the socket hook.
#[repr(C)]
#[derive(Clone, Copy)]
#[cfg_attr(feature = "userspace", derive(serde::Serialize, serde::Deserialize))]
pub struct Destination {
    pub address: [u32; 4],
    pub observed_ns: u64,
    pub pid: u32,
    pub family: u16,
    pub port: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
#[cfg_attr(feature = "userspace", derive(serde::Serialize, serde::Deserialize))]
pub struct RelayPeer {
    pub client_port: u16,
    pub relay_port: u16,
}

pub const UDP_SLOTS: usize = 32;

#[repr(C)]
#[derive(Clone, Copy)]
#[cfg_attr(feature = "userspace", derive(serde::Serialize, serde::Deserialize))]
pub struct DatagramRoute {
    pub destination: Destination,
    pub cookie: u64,
}

// SAFETY: These repr(C) structs contain only integers and arrays of integers.
// The field order and 32-bit bypass flag leave no implicit padding.
#[cfg(feature = "aya")]
unsafe impl aya::Pod for Capture {}
// SAFETY: All bytes are initialized integer fields, with no implicit padding.
#[cfg(feature = "aya")]
unsafe impl aya::Pod for Destination {}
// SAFETY: Two u16 fields with no padding or invalid bit patterns.
#[cfg(feature = "aya")]
unsafe impl aya::Pod for RelayPeer {}
// SAFETY: Destination and u64 are initialized integer fields, with no padding.
#[cfg(feature = "aya")]
unsafe impl aya::Pod for DatagramRoute {}
