//! What the capture service and the Windows helper tell each other over a named
//! pipe, as one JSON value per line.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const VERSION: u16 = 1;
pub const PIPE: &str = r"\\.\pipe\dev.wayline.helper";
/// The access that the helper grants to users: to read and write, but not to
/// create another instance of the pipe.
pub const PIPE_ACCESS: u32 = 0x0012_019b;
/// `LocalService`, the account that the helper runs as.
pub const HELPER_SID: &str = "S-1-5-19";

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Hello {
        version: u16,
    },
    /// Asks for a `Settled` after every lookup that has finished by now.
    Settle {
        id: u64,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Reply {
    Ready { version: u16 },
    Lookup(Lookup),
    Settled { id: u64 },
}

/// The answer that a process of the user got from the Windows resolver.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Lookup {
    pub pid: u32,
    /// In the units of `FILETIME`, like the start of a process.
    pub finished: u64,
    pub hostname: String,
    pub addresses: Vec<IpAddr>,
}
