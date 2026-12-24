use super::{Identity, Process};
use std::{ffi::c_void, mem};

pub fn read(pid: u32) -> Option<Identity> {
    let information = information(pid)?;
    let name = information
        .pbi_name
        .iter()
        .map(|&unit| unit as u8)
        .take_while(|&byte| byte != 0)
        .collect::<Vec<_>>();
    Some(Identity {
        key: Process {
            pid,
            // Microseconds since 1970
            started: information.pbi_start_tvsec * 1_000_000 + information.pbi_start_tvusec,
        },
        executable: executable(pid),
        name: String::from_utf8_lossy(&name).into_owned(),
        parent: information.pbi_ppid,
    })
}

fn information(pid: u32) -> Option<libc::proc_bsdinfo> {
    // SAFETY: Zeros are valid for this struct of numbers.
    let mut information = unsafe { mem::zeroed::<libc::proc_bsdinfo>() };
    let size = size_of_val(&information) as i32;
    // SAFETY: information is writable for its size.
    let length = unsafe {
        libc::proc_pidinfo(
            i32::try_from(pid).ok()?,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut information).cast::<c_void>(),
            size,
        )
    };
    (length == size).then_some(information)
}

fn executable(pid: u32) -> Option<String> {
    let mut path = vec![0; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: path is writable for its length.
    let length = unsafe {
        libc::proc_pidpath(
            i32::try_from(pid).ok()?,
            path.as_mut_ptr().cast::<c_void>(),
            path.len() as u32,
        )
    };
    path.truncate(usize::try_from(length).ok().filter(|&length| length > 0)?);
    String::from_utf8(path).ok()
}
