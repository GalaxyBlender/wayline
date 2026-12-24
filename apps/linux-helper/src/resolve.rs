use anyhow::{Context, Result};
use std::{
    ffi::{c_int, c_void},
    fs::File,
    io,
    os::fd::AsRawFd,
    ptr::{self, NonNull},
};

const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/resolve.bpf.o"));

#[repr(C)]
struct Settings {
    namespace_cookie: u64,
    uid: u32,
    relay_pid: u32,
    length: u32,
    path: [u8; 108],
}

// The kernel copies the entire map value from this buffer.
const _: () = {
    assert!(size_of::<Settings>() == 128);
    assert!(std::mem::offset_of!(Settings, path) == 20);
};

#[link(name = "bpf")]
unsafe extern "C" {
    fn bpf_object__open_mem(data: *const u8, len: usize, options: *const c_void) -> *mut c_void;
    fn bpf_object__load(object: *mut c_void) -> c_int;
    fn bpf_object__close(object: *mut c_void);
    fn bpf_object__next_program(object: *const c_void, previous: *mut c_void) -> *mut c_void;
    fn bpf_object__find_map_by_name(
        object: *const c_void,
        name: *const libc::c_char,
    ) -> *mut c_void;
    fn bpf_map__fd(map: *const c_void) -> c_int;
    fn bpf_program__attach_cgroup(program: *const c_void, fd: c_int) -> *mut c_void;
    fn bpf_link__destroy(link: *mut c_void) -> c_int;
    fn bpf_map_update_elem(fd: c_int, key: *const u32, value: *const Settings, flags: u64)
    -> c_int;
}

struct Object(NonNull<c_void>);

impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: The object pointer is owned by this wrapper.
        unsafe { bpf_object__close(self.0.as_ptr()) };
    }
}

pub struct Hook {
    link: NonNull<c_void>,
    map: c_int,
    settings: Settings,
    _object: Object,
}

impl Hook {
    pub fn load(
        cgroup: &File,
        namespace_cookie: u64,
        uid: u32,
        relay_pid: u32,
        path: &[u8],
    ) -> Result<Self> {
        let mut settings = Settings {
            namespace_cookie,
            uid,
            relay_pid,
            length: path.len().try_into()?,
            path: [0; 108],
        };
        settings.path[..path.len()].copy_from_slice(path);
        // SAFETY: OBJECT is a live ELF buffer and null selects default options.
        let object = unsafe { bpf_object__open_mem(OBJECT.as_ptr(), OBJECT.len(), ptr::null()) };
        let object = Object(NonNull::new(object).ok_or_else(io::Error::last_os_error)?);
        // SAFETY: The object remains owned and live throughout load and attachment.
        check(unsafe { bpf_object__load(object.0.as_ptr()) })
            .context("Load Unix resolver program")?;
        // SAFETY: The loaded object owns the program and map; the name is NUL-terminated.
        let (program, map) = unsafe {
            (
                bpf_object__next_program(object.0.as_ptr(), ptr::null_mut()),
                bpf_object__find_map_by_name(object.0.as_ptr(), c"resolver_settings".as_ptr()),
            )
        };
        let program = NonNull::new(program).context("Missing Unix resolver program")?;
        let map = NonNull::new(map).context("Missing Unix resolver settings")?;
        // SAFETY: The map is live and the cgroup fd is borrowed for the duration of attach.
        let (map, link) = unsafe {
            (
                bpf_map__fd(map.as_ptr()),
                bpf_program__attach_cgroup(program.as_ptr(), cgroup.as_raw_fd()),
            )
        };
        Ok(Self {
            link: NonNull::new(link).ok_or_else(io::Error::last_os_error)?,
            map,
            settings,
            _object: object,
        })
    }

    pub fn set_enabled(&mut self, enabled: bool) -> Result<()> {
        let length = self.settings.length;
        if !enabled {
            self.settings.length = 0;
        }
        // SAFETY: The loaded object owns the fd; key and value match the map layout.
        let result = unsafe { bpf_map_update_elem(self.map, &0, &self.settings, 0) };
        self.settings.length = length;
        check(result).context("Set Unix resolver capture state")
    }
}

impl Drop for Hook {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns the link and drops it before closing its object.
        unsafe { bpf_link__destroy(self.link.as_ptr()) };
    }
}

fn check(result: c_int) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::from_raw_os_error(-result))
    } else {
        Ok(())
    }
}
