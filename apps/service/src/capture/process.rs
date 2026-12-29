//! The application behind a connection.

use wayline_policy::application;

#[cfg(target_os = "linux")]
#[path = "process/linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "process/macos.rs"]
mod platform;
#[cfg(windows)]
#[path = "process/windows.rs"]
mod platform;

/// One run of a program. A reused process ID has another start time.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Process {
    pub pid: u32,
    /// In the units of the platform. Only comparisons are meaningful.
    pub started: u64,
}

pub struct Identity {
    pub key: Process,
    pub executable: Option<String>,
    /// The short name of the process, for when its executable can't be read.
    name: String,
    parent: u32,
}

impl Identity {
    pub fn device() -> Self {
        Self {
            key: Process {
                pid: 0,
                started: u64::MAX,
            },
            executable: None,
            name: String::new(),
            parent: 0,
        }
    }

    pub fn package(uid: u32, name: String) -> Option<Self> {
        if name.is_empty() || name.contains(['/', '\\']) {
            return None;
        }
        Some(Self {
            key: Process {
                pid: 0,
                started: u64::from(uid),
            },
            executable: None,
            name,
            parent: 0,
        })
    }

    pub fn read(pid: u32) -> Option<Self> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let _ = pid;
            None
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        platform::read(pid)
    }

    pub fn application(&self) -> &str {
        self.executable
            .as_deref()
            .map_or(&self.name, |path| application(path).0)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_is_identified_by_its_executable() {
        let pid = std::process::id();
        let identity = Identity::read(pid).unwrap();
        let executable = std::env::current_exe().unwrap();
        assert_eq!(identity.key.pid, pid);
        assert_eq!(
            identity.executable.as_deref().map(std::path::Path::new),
            Some(executable.as_path())
        );
        assert_eq!(
            Some(identity.application()),
            executable.file_name().and_then(|name| name.to_str())
        );
        // The test runner is another program, so nothing is shared with it.
        assert_eq!(identity.instance(), identity.key);
        assert_eq!(Identity::read(pid).unwrap().key, identity.key);
    }
}
