//! Installs the driver and this helper for all users of the computer.
//!
//! The app runs this program from its own directory, as the user. Windows then
//! asks the user to let it run again as an administrator. Other programs of the
//! user can change files there, so it installs nothing but what it contains.

use anyhow::{Context, Result, ensure};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs, io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_service::{
    Error,
    service::{
        ServiceAccess, ServiceDependency, ServiceErrorControl, ServiceInfo, ServiceStartType,
        ServiceState, ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SUCCESS_REBOOT_REQUIRED},
    Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW},
    System::{
        Com::CoTaskMemFree,
        Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
    },
    UI::{
        Shell::{
            FOLDERID_ProgramFiles, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            SHGetKnownFolderPath, ShellExecuteExW,
        },
        WindowsAndMessaging::SW_HIDE,
    },
};

use crate::service::NAME as HELPER;
/// Keep in sync with the name of the device in `apps/service/src/capture/windows/device.rs`.
const DRIVER: &str = "WayLine";
/// Empty in a build that can't capture.
const DRIVER_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/wayline.sys"));
const DRIVER_FILE: &str = "wayline.sys";
const HELPER_FILE: &str = "wayline-windows-helper.exe";

const STOP: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_millis(100);

/// Does nothing if the versions that the app carries already run.
pub fn install() -> Result<()> {
    if is_current().unwrap_or(false) {
        return Ok(());
    }
    run_as_administrator("install --elevated")
}

pub fn uninstall() -> Result<()> {
    run_as_administrator("uninstall --elevated")
}

pub fn install_elevated() -> Result<()> {
    ensure!(!DRIVER_IMAGE.is_empty(), "This build contains no driver");
    let helper_image = fs::read(env::current_exe()?).context("Read this program")?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    // The driver may still be in use, and then its users need the helper.
    stop(&manager, DRIVER)?;
    stop(&manager, HELPER)?;
    let target = target()?;
    fs::create_dir_all(&target).context("Create the directory of the driver")?;
    for (name, image) in [(DRIVER_FILE, DRIVER_IMAGE), (HELPER_FILE, &helper_image)] {
        // The helper reports its end a moment before its file is free.
        retry(|| fs::write(target.join(name), image)).with_context(|| format!("Write {name}"))?;
    }
    let driver = ServiceInfo {
        name: DRIVER.into(),
        display_name: "WayLine driver".into(),
        service_type: ServiceType::KERNEL_DRIVER,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: target.join(DRIVER_FILE),
        launch_arguments: Vec::new(),
        // The Windows Filtering Platform
        dependencies: vec![ServiceDependency::Service("BFE".into())],
        account_name: None,
        account_password: None,
    };
    let helper = ServiceInfo {
        name: HELPER.into(),
        display_name: "WayLine helper".into(),
        service_type: ServiceType::OWN_PROCESS,
        executable_path: target.join(HELPER_FILE),
        dependencies: Vec::new(),
        account_name: Some(r"NT AUTHORITY\LocalService".into()),
        ..driver.clone()
    };
    for info in [driver, helper] {
        let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START;
        let service = match manager.open_service(&info.name, access) {
            Ok(service) => {
                service.change_config(&info)?;
                service
            }
            Err(error) if is_missing(&error) => manager.create_service(&info, access)?,
            Err(error) => return Err(error.into()),
        };
        service
            .start::<&str>(&[])
            .with_context(|| format!("Start the {}", info.display_name.display()))?;
    }
    Ok(())
}

pub fn uninstall_elevated() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    // Windows deletes a driver that is still in use when the computer restarts.
    let stopped = [HELPER, DRIVER].map(|name| stop(&manager, name));
    for name in [HELPER, DRIVER] {
        match manager.open_service(name, ServiceAccess::DELETE) {
            Ok(service) => service.delete()?,
            Err(error) if is_missing(&error) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let target = target()?;
    let stopped = stopped.into_iter().collect::<Result<()>>();
    if stopped.is_err() {
        // In this order, because Windows only removes an empty directory.
        for path in [target.join(DRIVER_FILE), target.join(HELPER_FILE), target] {
            let path = wide(path.as_os_str());
            // SAFETY: The path is NUL terminated, and null stands for deletion.
            unsafe { MoveFileExW(path.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
        }
        return stopped;
    }
    if target.exists() {
        retry(|| fs::remove_dir_all(&target)).context("Remove the driver")?;
    }
    Ok(())
}

fn is_current() -> Result<bool> {
    let target = target()?;
    if fs::read(target.join(DRIVER_FILE))? != DRIVER_IMAGE
        || fs::read(target.join(HELPER_FILE))? != fs::read(env::current_exe()?)?
    {
        return Ok(false);
    }
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    for name in [DRIVER, HELPER] {
        let service = manager.open_service(name, ServiceAccess::QUERY_STATUS)?;
        if service.query_status()?.current_state != ServiceState::Running {
            return Ok(false);
        }
    }
    Ok(true)
}

fn stop(manager: &ServiceManager, name: &str) -> Result<()> {
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP;
    let service = match manager.open_service(name, access) {
        Ok(service) => service,
        Err(error) if is_missing(&error) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    match service.query_status()?.current_state {
        ServiceState::Stopped => return Ok(()),
        // An earlier attempt found it in use.
        ServiceState::StopPending => {}
        _ => service
            .stop()
            .with_context(|| format!("Stop {name}"))
            .map(drop)?,
    }
    let deadline = Instant::now() + STOP;
    while service.query_status()?.current_state != ServiceState::Stopped {
        // Another user still routes connections through the driver.
        if Instant::now() > deadline {
            return Err(win32(ERROR_SUCCESS_REBOOT_REQUIRED))
                .with_context(|| format!("{name} is still in use"));
        }
        thread::sleep(RETRY);
    }
    Ok(())
}

fn is_missing(error: &Error) -> bool {
    matches!(error, Error::Winapi(error)
        if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32))
}

fn retry<T>(mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let deadline = Instant::now() + STOP;
    loop {
        match attempt() {
            Err(_) if Instant::now() < deadline => thread::sleep(RETRY),
            result => return result,
        }
    }
}

/// Where only administrators can change what Windows runs with more rights.
fn target() -> Result<PathBuf> {
    let mut path = null_mut();
    // SAFETY: Windows writes a NUL terminated string that this function frees.
    unsafe {
        let status = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut path);
        let found = (status >= 0).then(|| {
            let length = (0..).take_while(|index| *path.add(*index) != 0).count();
            OsString::from_wide(std::slice::from_raw_parts(path, length))
        });
        CoTaskMemFree(path.cast());
        let programs = found.context("Find the Program Files directory")?;
        Ok(Path::new(&programs).join("WayLine"))
    }
}

/// Runs this program again and fails with the Windows error that it exits with.
fn run_as_administrator(arguments: &str) -> Result<()> {
    let verb = wide("runas".as_ref());
    let program = wide(env::current_exe()?.as_os_str());
    let arguments = wide(arguments.as_ref());
    let mut request = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: program.as_ptr(),
        lpParameters: arguments.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    // SAFETY: The strings are NUL terminated and outlive the call. Windows
    // returns a process handle that this function owns.
    let code = unsafe {
        if ShellExecuteExW(&mut request) == 0 {
            return Err(io::Error::last_os_error()).context("Ask for an administrator");
        }
        let process = OwnedHandle::from_raw_handle(request.hProcess.cast());
        WaitForSingleObject(request.hProcess, INFINITE);
        let mut code = 0;
        let known = GetExitCodeProcess(request.hProcess, &mut code) != 0;
        let error = io::Error::last_os_error();
        drop(process);
        if !known {
            return Err(error).context("Read the result of the setup");
        }
        code
    };
    if code != 0 {
        return Err(win32(code)).context("The setup failed");
    }
    Ok(())
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

fn win32(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}
