use super::{Identity, Process};
use std::fs;

pub fn read(pid: u32) -> Option<Identity> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (name, fields) = stat.rsplit_once(") ")?;
    let name = name.split_once(" (")?.1.to_owned();
    let mut fields = fields.split_whitespace();
    let parent = fields.nth(1)?.parse().ok()?;
    let started = fields.nth(17)?.parse().ok()?;
    let executable = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|path| path.into_os_string().into_string().ok());
    Some(Identity {
        key: Process { pid, started },
        executable,
        name,
        parent,
    })
}
