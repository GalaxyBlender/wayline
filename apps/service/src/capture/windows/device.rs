//! The interface of the driver, as defined in
//! `libs/platform/windows/driver/wayline.h`.

use anyhow::{Context, Result, ensure};
use std::{
    fs::OpenOptions,
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle},
    },
    ptr::{null, null_mut},
    sync::Arc,
    thread,
};
use tokio::{net::TcpStream, sync::mpsc};
use wayline_policy::{Code, Error};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_REVISION_MISMATCH,
        ERROR_SHARING_VIOLATION, HANDLE, WAIT_FAILED,
    },
    Networking::WinSock::{SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT, WSAIoctl},
    Storage::FileSystem::{FILE_FLAG_OVERLAPPED, QueryDosDeviceW},
    System::{
        IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED},
        Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects},
    },
};

const VERSION: u32 = 1;
const PATH: &str = r"\\.\WayLine";
const NAME: &str = "WayLine\0";

const ATTACH: u32 = code(0x800);
const CONFIGURE: u32 = code(0x801);
const RECEIVE: u32 = code(0x802);
const REPLY: u32 = code(0x803);

/// `CTL_CODE` for a buffered request on a network device that needs read and
/// write access.
const fn code(function: u32) -> u32 {
    0x12 << 16 | 0b11 << 14 | function << 2
}

const DATAGRAM_HEADER: usize = 8 + size_of::<Origin>();
const DATAGRAM_MAX: usize = DATAGRAM_HEADER + super::udp::UDP_MAX;
/// How many datagrams may wait for the relays.
const QUEUE: usize = 1024;

/// What an application opened.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Origin {
    /// When the process started, or 0 if the driver couldn't tell.
    pub started: u64,
    pub pid: u32,
    pub family: u16,
    pub port: u16,
    pub address: [u8; 16],
}

impl Origin {
    fn parse(bytes: &[u8; size_of::<Origin>()]) -> Self {
        // SAFETY: Origin is repr(C), has no padding and accepts any bytes.
        unsafe { bytes.as_ptr().cast::<Self>().read_unaligned() }
    }
}

pub struct Datagram {
    pub flow: u64,
    pub origin: Origin,
    pub payload: Vec<u8>,
}

/// Whether the driver is running.
pub fn present() -> bool {
    let name = NAME.encode_utf16().collect::<Vec<_>>();
    let mut target = [0; 64];
    // SAFETY: The name is NUL terminated and target is writable for its length.
    unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), target.len() as u32) != 0 }
}

/// Reads what the application connected to before the driver redirected it.
pub fn origin(socket: &TcpStream) -> Result<Origin> {
    let mut bytes = [0; size_of::<Origin>()];
    let mut length = 0;
    // SAFETY: The socket is open, the output buffer is writable for its size,
    // and the call isn't overlapped.
    let status = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT,
            null(),
            0,
            bytes.as_mut_ptr().cast(),
            bytes.len() as u32,
            &mut length,
            null_mut(),
            None,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error()).context("Original destination unavailable");
    }
    ensure!(
        length as usize == bytes.len(),
        "Invalid original destination"
    );
    Ok(Origin::parse(&bytes))
}

/// Captures connections of the current user while it exists.
pub struct Device(OwnedHandle);

impl Device {
    /// Announces the ports where this process accepts redirected connections.
    pub fn attach(tcp4: u16, tcp6: u16) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(PATH)
            .map_err(|error| {
                let (code, reason) = match error.raw_os_error().map(|code| code as u32) {
                    Some(ERROR_FILE_NOT_FOUND) => {
                        (Code::CaptureMissing, "The WayLine driver is not running")
                    }
                    Some(ERROR_ACCESS_DENIED) => {
                        (Code::CaptureFailed, "The WayLine driver refused this user")
                    }
                    _ => (Code::CaptureFailed, "Could not open the WayLine driver"),
                };
                anyhow::Error::new(error).context(Error::new(code, reason))
            })?;
        let device = Self(file.into());
        let mut input = [0; 8];
        input[..4].copy_from_slice(&VERSION.to_ne_bytes());
        input[4..6].copy_from_slice(&tcp4.to_ne_bytes());
        input[6..].copy_from_slice(&tcp6.to_ne_bytes());
        device
            .control(ATTACH, &input, &mut [], None)
            .map_err(|error| {
                let (code, reason) = match error.raw_os_error().map(|code| code as u32) {
                    Some(ERROR_SHARING_VIOLATION) => (
                        Code::CaptureFailed,
                        "Another WayLine service already captures this user's connections",
                    ),
                    Some(ERROR_REVISION_MISMATCH) => (
                        Code::CaptureOutdated,
                        "The WayLine driver has another version",
                    ),
                    _ => (
                        Code::CaptureFailed,
                        "The WayLine driver could not start capture",
                    ),
                };
                anyhow::Error::new(error).context(Error::new(code, reason))
            })?;
        Ok(device)
    }

    pub fn configure(&self, enabled: bool, bypass_loopback: bool) -> Result<()> {
        let mut input = [0; 8];
        input[..4].copy_from_slice(&u32::from(enabled).to_ne_bytes());
        input[4..].copy_from_slice(&u32::from(bypass_loopback).to_ne_bytes());
        self.control(CONFIGURE, &input, &mut [], None)
            .context("The WayLine driver rejected the settings")?;
        Ok(())
    }

    /// Delivers a reply to the application behind a flow.
    pub fn reply(&self, flow: u64, payload: &[u8]) -> Result<()> {
        let input = [&flow.to_ne_bytes(), payload].concat();
        self.control(REPLY, &input, &mut [], None)
            .context("The application can't receive the reply")?;
        Ok(())
    }

    /// Waits for the next datagram, or returns `None` once `stop` is set.
    fn receive(&self, buffer: &mut [u8], stop: &Event) -> io::Result<Option<Datagram>> {
        let Some(length) = self.control(RECEIVE, &[], buffer, Some(stop))? else {
            return Ok(None);
        };
        let (flow, rest) = buffer[..length]
            .split_first_chunk()
            .ok_or(io::ErrorKind::InvalidData)?;
        let (origin, payload) = rest.split_first_chunk().ok_or(io::ErrorKind::InvalidData)?;
        Ok(Some(Datagram {
            flow: u64::from_ne_bytes(*flow),
            origin: Origin::parse(origin),
            payload: payload.to_vec(),
        }))
    }

    /// Returns the length of the output, or `None` if `stop` was set first.
    fn control(
        &self,
        code: u32,
        input: &[u8],
        output: &mut [u8],
        stop: Option<&Event>,
    ) -> io::Result<Option<usize>> {
        let device: HANDLE = self.0.as_raw_handle().cast();
        let done = Event::new()?;
        let mut overlapped = OVERLAPPED {
            hEvent: done.raw(),
            ..Default::default()
        };
        let mut length = 0;
        // SAFETY: The buffers, the event and overlapped outlive the request,
        // because this function waits for its end below.
        let ok = unsafe {
            DeviceIoControl(
                device,
                code,
                input.as_ptr().cast(),
                input.len() as u32,
                output.as_mut_ptr().cast(),
                output.len() as u32,
                null_mut(),
                &mut overlapped,
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(error);
            }
        }
        let mut stopped = false;
        if ok == 0
            && let Some(stop) = stop
        {
            let events = [done.raw(), stop.raw()];
            // SAFETY: Both handles are live for the call.
            let signaled = unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, INFINITE) };
            if signaled != 0 {
                stopped = true;
                debug_assert_ne!(signaled, WAIT_FAILED);
                // SAFETY: The request was started on this handle with overlapped.
                unsafe { CancelIoEx(device, &overlapped) };
            }
        }
        // SAFETY: The request was started on this handle with overlapped. The
        // call returns when the driver no longer uses the buffers.
        let ok = unsafe { GetOverlappedResult(device, &overlapped, &mut length, 1) };
        if stopped {
            return Ok(None);
        }
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(length as usize))
    }
}

struct Event(OwnedHandle);

impl Event {
    fn new() -> io::Result<Self> {
        // SAFETY: The attributes and the name are optional.
        let handle = unsafe { CreateEventW(null(), 1, 0, null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateEventW returned an owned handle.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle.cast()) }))
    }

    fn raw(&self) -> HANDLE {
        self.0.as_raw_handle().cast()
    }

    fn set(&self) {
        // SAFETY: The handle is a live event.
        unsafe { SetEvent(self.raw()) };
    }
}

/// Reads datagrams from the driver on a thread of its own, because a request
/// to a device blocks.
pub struct Receiver {
    stop: Arc<Event>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Receiver {
    pub fn start(device: Arc<Device>) -> Result<(Self, mpsc::Receiver<Datagram>)> {
        let stop = Arc::new(Event::new()?);
        let (sender, datagrams) = mpsc::channel(QUEUE);
        let thread = thread::Builder::new().name("datagrams".into()).spawn({
            let stop = stop.clone();
            move || {
                let mut buffer = vec![0; DATAGRAM_MAX];
                loop {
                    match device.receive(&mut buffer, &stop) {
                        // Dropped if the relays can't keep up, like in any
                        // full socket buffer.
                        Ok(Some(datagram)) => {
                            let _ = sender.try_send(datagram);
                        }
                        Ok(None) => break,
                        Err(error) => {
                            tracing::warn!(%error, "Could not read from the WayLine driver");
                            break;
                        }
                    }
                }
            }
        })?;
        let receiver = Self {
            stop,
            thread: Some(thread),
        };
        Ok((receiver, datagrams))
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.stop.set();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
