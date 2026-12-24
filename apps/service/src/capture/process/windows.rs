use super::{Identity, Process};
use std::{
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
};
use windows_sys::{
    Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation},
    Win32::{
        Foundation::FILETIME,
        System::Threading::{
            GetProcessTimes, OpenProcess, PROCESS_BASIC_INFORMATION, PROCESS_NAME_WIN32,
            PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        },
    },
};

/// Longer than any path that Windows starts a program from.
const PATH_MAX: usize = 32768;

pub fn read(pid: u32) -> Option<Identity> {
    // SAFETY: The call takes no pointers.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: OpenProcess returned an owned handle.
    let process = unsafe { OwnedHandle::from_raw_handle(handle.cast()) };
    Some(Identity {
        key: Process {
            pid,
            started: started(&process)?,
        },
        executable: executable(&process),
        name: String::new(),
        parent: parent(&process).unwrap_or(0),
    })
}

fn started(process: &OwnedHandle) -> Option<u64> {
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: The handle is live and every output is writable.
    let ok = unsafe {
        GetProcessTimes(
            process.as_raw_handle().cast(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    };
    (ok != 0).then_some(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
}

fn executable(process: &OwnedHandle) -> Option<String> {
    let mut path = vec![0; PATH_MAX];
    let mut length = PATH_MAX as u32;
    // SAFETY: The handle is live and path is writable for length code units.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle().cast(),
            PROCESS_NAME_WIN32,
            path.as_mut_ptr(),
            &mut length,
        )
    };
    if ok == 0 {
        return None;
    }
    String::from_utf16(&path[..length as usize]).ok()
}

fn parent(process: &OwnedHandle) -> Option<u32> {
    let mut information = PROCESS_BASIC_INFORMATION::default();
    // SAFETY: The handle is live and information has the size and layout of
    // the requested class.
    let status = unsafe {
        NtQueryInformationProcess(
            process.as_raw_handle().cast(),
            ProcessBasicInformation,
            (&raw mut information).cast(),
            size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            null_mut(),
        )
    };
    (status >= 0).then_some(information.InheritedFromUniqueProcessId as u32)
}
