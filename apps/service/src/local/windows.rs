use super::Instance;
use anyhow::{Context, Result, ensure};
use std::{
    env,
    ffi::c_void,
    fs::{self, File},
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::null_mut,
    time::Duration,
};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_BUSY, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
        },
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, SECURITY_IDENTIFICATION,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

pub struct Listener {
    pending: NamedPipeServer,
    address: String,
    sid: String,
}

impl Listener {
    pub fn bind(instance: Instance<'_>) -> Result<Self> {
        let sid = user_sid()?;
        let address = pipe_address(instance, &sid);
        let pending =
            create_pipe(&address, &sid, true).context("Could not bind WayLine control pipe")?;
        Ok(Self {
            pending,
            address,
            sid,
        })
    }

    pub async fn accept(&mut self) -> Result<NamedPipeServer> {
        self.pending.connect().await?;
        let next = create_pipe(&self.address, &self.sid, false)?;
        Ok(std::mem::replace(&mut self.pending, next))
    }
}

pub async fn connect(instance: Instance<'_>) -> Result<NamedPipeClient> {
    let sid = user_sid()?;
    let address = pipe_address(instance, &sid);
    let pipe = loop {
        match ClientOptions::new()
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&address)
        {
            Ok(pipe) => break pipe,
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(error) => return Err(error).context("WayLine service unavailable"),
        }
    };
    let owner = owner(&pipe)?;
    ensure!(owner == sid, "Unexpected service owner");
    Ok(pipe)
}

/// The SID of the account that owns a kernel object.
pub fn owner(object: &impl AsRawHandle) -> Result<String> {
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: The handle is live; both output pointers are writable and no other
    // parts of the descriptor are requested.
    let status = unsafe {
        GetSecurityInfo(
            object.as_raw_handle().cast(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    let _descriptor = LocalAllocation(descriptor);
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32)).context("Read the owner");
    }
    // SAFETY: On success the owner SID points into the descriptor kept alive above.
    unsafe { sid_text(owner) }
}

pub fn runtime(instance: Instance<'_>) -> Result<PathBuf> {
    // The profile of the user is private already.
    let directory = PathBuf::from(env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is not set")?)
        .join(instance.directory());
    fs::create_dir_all(&directory)?;
    Ok(directory)
}

pub fn config_path(instance: Instance<'_>) -> Result<PathBuf> {
    Ok(runtime(instance)?.join("config.json"))
}

pub fn create_private_file(path: &Path) -> Result<File> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()?;
    let path = parent.join(
        path.file_name()
            .context("Missing configuration file name")?,
    );
    let mut path = path.as_os_str().encode_wide().collect::<Vec<_>>();
    ensure!(!path.contains(&0), "Invalid configuration file name");
    path.push(0);
    let descriptor = user_descriptor(&user_sid()?)?;
    let attributes = descriptor.attributes();
    // SAFETY: The path is NUL terminated and the security attributes and descriptor
    // remain valid for the call. No template handle is used.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: CreateFileW returned a valid handle and transfers ownership to File.
    Ok(unsafe { File::from_raw_handle(handle.cast()) })
}

pub async fn shutdown() -> io::Result<()> {
    tokio::signal::ctrl_c().await
}

fn pipe_address(instance: Instance<'_>, sid: &str) -> String {
    format!(r"\\.\pipe\dev.wayline.{}.{}", instance.directory(), sid)
}

pub(crate) fn packet_pipe(address: &str) -> Result<NamedPipeServer> {
    // UAC may start the helper under a different administrator's account.
    // Only this single-instance data pipe admits elevated administrators;
    // both endpoints also verify the peer PID before exchanging packets.
    let sid = user_sid()?;
    let descriptor = descriptor(format!("O:{sid}D:P(A;;GA;;;{sid})(A;;GRGW;;;BA)\0"))?;
    bind_pipe(address, descriptor, true)
}

fn create_pipe(address: &str, sid: &str, first: bool) -> Result<NamedPipeServer> {
    bind_pipe(address, user_descriptor(sid)?, first)
}

fn bind_pipe(address: &str, descriptor: LocalAllocation, first: bool) -> Result<NamedPipeServer> {
    let mut attributes = descriptor.attributes();
    // SAFETY: Tokio passes these attributes to CreateNamedPipeW synchronously. The
    // descriptor and its attributes outlive the call.
    Ok(unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                address,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )?
    })
}

fn user_sid() -> Result<String> {
    let mut token = null_mut();
    // SAFETY: GetCurrentProcess is a valid pseudo-handle; token is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error()).context("Open WayLine process token");
    }
    // SAFETY: OpenProcessToken returned an owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token.cast()) };
    let mut length = 0;
    // SAFETY: A null, zero-length buffer requests the required size.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle().cast(),
            TokenUser,
            null_mut(),
            0,
            &mut length,
        );
    }
    ensure!(
        length as usize >= size_of::<TOKEN_USER>(),
        "Invalid process token user size"
    );
    let mut buffer = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
    // SAFETY: buffer is aligned for TOKEN_USER and writable for length bytes;
    // token remains open and length is writable.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle().cast(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error()).context("Read WayLine process token user");
    }
    // SAFETY: A successful TokenUser call initialized TOKEN_USER and its SID in buffer.
    unsafe { sid_text((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
}

/// # Safety
/// `sid` must point to a valid SID for the duration of the call.
unsafe fn sid_text(sid: PSID) -> Result<String> {
    let mut text = null_mut();
    // SAFETY: The caller guarantees a valid SID and text is a writable output pointer.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error()).context("Read Windows user SID");
    }
    let _text = LocalAllocation(text.cast());
    // SAFETY: On success the API returns a readable, NUL-terminated UTF-16 string.
    let length = unsafe { (0..).find(|&index| *text.add(index) == 0).unwrap() };
    // SAFETY: All code units up to length are initialized, and _text still owns them.
    Ok(String::from_utf16(unsafe {
        std::slice::from_raw_parts(text, length)
    })?)
}

fn user_descriptor(sid: &str) -> Result<LocalAllocation> {
    descriptor(format!("O:{sid}D:P(A;;GA;;;{sid})\0"))
}

fn descriptor(sddl: String) -> Result<LocalAllocation> {
    let sddl = sddl.encode_utf16().collect::<Vec<_>>();
    let mut descriptor = null_mut();
    // SAFETY: The SDDL string is NUL terminated and descriptor is writable.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error())
            .context("Create private WayLine security descriptor");
    }
    Ok(LocalAllocation(descriptor))
}

struct LocalAllocation(*mut c_void);

impl LocalAllocation {
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: This struct owns memory allocated by the Win32 LocalAlloc family.
            unsafe { LocalFree(self.0) };
        }
    }
}
