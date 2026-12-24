use std::fs;
use wayline_linux_abi::Destination;
use wayline_policy::application;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) struct Process {
    pid: u32,
    started: u64,
}

pub(super) struct Identity {
    pub key: Process,
    pub executable: Option<String>,
    comm: String,
    parent: u32,
}

impl Identity {
    pub fn from_socket(destination: &Destination) -> Option<Self> {
        let identity = Self::read(destination.pid)?;
        // SAFETY: sysconf reads the clock frequency and takes no pointer.
        let frequency = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok()?;
        let started = u128::from(identity.key.started) * 1_000_000_000;
        let observed = u128::from(destination.observed_ns) * u128::from(frequency);
        (started <= observed).then_some(identity)
    }

    pub fn read(pid: u32) -> Option<Self> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (name, fields) = stat.rsplit_once(") ")?;
        let comm = name.split_once(" (")?.1.to_owned();
        let mut fields = fields.split_whitespace();
        let parent = fields.nth(1)?.parse().ok()?;
        let started = fields.nth(17)?.parse().ok()?;
        let executable = fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .and_then(|path| path.into_os_string().into_string().ok());
        Some(Self {
            key: Process { pid, started },
            executable,
            comm,
            parent,
        })
    }

    pub fn application(&self) -> &str {
        self.executable
            .as_deref()
            .map_or(&self.comm, |path| application(path).0)
    }

    /// Browser workers can share a lookup through their common application
    /// ancestor. An unreadable executable limits sharing to the process itself.
    pub fn instance(&self) -> Process {
        let Some(executable) = &self.executable else {
            return self.key;
        };
        let mut root = self.key;
        let mut parent = self.parent;
        while parent > 1 && parent != root.pid {
            let Some(ancestor) = Self::read(parent) else {
                break;
            };
            if ancestor.executable.as_ref() != Some(executable)
                || ancestor.key.started > root.started
            {
                break;
            }
            root = ancestor.key;
            parent = ancestor.parent;
        }
        root
    }
}
