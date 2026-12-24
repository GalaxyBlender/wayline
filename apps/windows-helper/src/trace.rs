//! Follows the trace events of the Windows resolver.

use anyhow::{Context, Result};
use std::{
    ffi::c_void,
    io,
    mem::offset_of,
    net::IpAddr,
    ptr::null,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    thread::{self, JoinHandle},
};
use tokio::sync::broadcast;
use wayline_windows_abi::Lookup;
use windows_sys::{
    Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS},
        System::Diagnostics::Etw::*,
    },
    core::GUID,
};

/// Microsoft-Windows-DNS-Client
const RESOLVER: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
/// A process got its answer. The process itself writes this event, before the
/// lookup returns.
const FINISHED: u16 = 3008;
/// Events of this helper, which show how far the trace has been read.
const HELPER: GUID = GUID::from_u128(0x7f0b9c52_3c0d_4c49_9a53_52a6c1f2a7de);
const MARK: EVENT_DESCRIPTOR = EVENT_DESCRIPTOR {
    Id: 1,
    Version: 0,
    Channel: 0,
    Level: 0,
    Opcode: 0,
    Task: 0,
    Keyword: 0,
};
const SESSION: &str = "WayLine Lookups";
/// How many events may wait for a slow client.
const QUEUE: usize = 4096;
/// The clock of the events: `QueryPerformanceCounter`.
const PRECISE: u32 = 1;

#[derive(Clone)]
pub enum Event {
    Lookup { user: Vec<u8>, lookup: Lookup },
    Mark { marker: u64, id: u64 },
}

pub struct Trace {
    session: CONTROLTRACE_HANDLE,
    marks: REGHANDLE,
    next_marker: AtomicU64,
    events: Box<broadcast::Sender<Event>>,
    reader: Option<JoinHandle<()>>,
}

impl Trace {
    pub fn start() -> Result<Self> {
        let session = start_session().context("Start the trace session")?;
        let mut trace = Self {
            session,
            marks: 0,
            next_marker: AtomicU64::new(0),
            events: Box::new(broadcast::channel(QUEUE).0),
            reader: None,
        };
        trace.enable().context("Trace the Windows resolver")?;
        trace.read().context("Read the trace")?;
        Ok(trace)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    /// Tells the marks of one client from those of the others.
    pub fn marker(&self) -> u64 {
        self.next_marker.fetch_add(1, Relaxed)
    }

    /// Adds a mark behind the events so far, and has them delivered now.
    pub fn mark(&self, marker: u64, id: u64) -> Result<()> {
        let payload = [marker, id];
        let data = EVENT_DATA_DESCRIPTOR {
            Ptr: payload.as_ptr() as u64,
            Size: size_of_val(&payload) as u32,
            ..Default::default()
        };
        // SAFETY: The provider is registered, and the descriptor and its data
        // are valid for the call.
        check(unsafe { EventWrite(self.marks, &MARK, 1, &data) })?;
        self.control(EVENT_TRACE_CONTROL_FLUSH)?;
        Ok(())
    }

    fn enable(&mut self) -> io::Result<()> {
        // SAFETY: The callback is optional and marks is writable.
        check(unsafe { EventRegister(&HELPER, None, null(), &mut self.marks) })?;
        let mut ids = EVENT_FILTER_EVENT_ID {
            FilterIn: true,
            Reserved: 0,
            Count: 1,
            Events: [FINISHED],
        };
        let mut filter = EVENT_FILTER_DESCRIPTOR {
            Ptr: (&raw mut ids) as u64,
            Size: size_of::<EVENT_FILTER_EVENT_ID>() as u32,
            Type: EVENT_FILTER_TYPE_EVENT_ID,
        };
        let lookups = ENABLE_TRACE_PARAMETERS {
            Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
            EnableProperty: EVENT_ENABLE_PROPERTY_SID,
            EnableFilterDesc: &mut filter,
            FilterDescCount: 1,
            ..Default::default()
        };
        for (provider, parameters) in [(&RESOLVER, &raw const lookups), (&HELPER, null())] {
            // SAFETY: The session exists, and the parameters with everything
            // they point to are valid for the call.
            check(unsafe {
                EnableTraceEx2(
                    self.session,
                    provider,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_VERBOSE as u8,
                    0,
                    0,
                    0,
                    parameters,
                )
            })?;
        }
        Ok(())
    }

    fn read(&mut self) -> io::Result<()> {
        let mut name = wide(SESSION);
        let mut log = EVENT_TRACE_LOGFILEW {
            LoggerName: name.as_mut_ptr(),
            Context: (&raw const *self.events).cast_mut().cast(),
            ..Default::default()
        };
        log.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.Anonymous2.EventRecordCallback = Some(receive);
        // SAFETY: The name and log are valid for the call. The context lives
        // until drop has joined the thread that uses it.
        let reader = unsafe { OpenTraceW(&mut log) };
        if reader.Value == u64::MAX {
            return Err(io::Error::last_os_error());
        }
        self.reader = Some(thread::spawn(move || {
            // SAFETY: The handle is open, and only this thread uses it. The
            // call returns when the session stops.
            unsafe {
                ProcessTrace(&reader, 1, null(), null());
                CloseTrace(reader);
            }
        }));
        Ok(())
    }

    fn control(&self, operation: EVENT_TRACE_CONTROL) -> io::Result<()> {
        let mut properties = Properties::new();
        // SAFETY: The session exists and properties has room for its name.
        check(unsafe {
            ControlTraceW(
                self.session,
                null(),
                (&raw mut properties).cast(),
                operation,
            )
        })
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        let _ = self.control(EVENT_TRACE_CONTROL_STOP);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        if self.marks != 0 {
            // SAFETY: The provider is registered and nothing writes any more.
            unsafe { EventUnregister(self.marks) };
        }
    }
}

#[repr(C)]
struct Properties {
    trace: EVENT_TRACE_PROPERTIES,
    /// Windows writes the name of the session here.
    name: [u16; 64],
}

impl Properties {
    fn new() -> Self {
        let mut trace = EVENT_TRACE_PROPERTIES {
            BufferSize: 64,
            MinimumBuffers: 4,
            MaximumBuffers: 32,
            // One stream of buffers keeps the events of all processors in order.
            LogFileMode: EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING,
            FlushTimer: 1,
            LoggerNameOffset: offset_of!(Properties, name) as u32,
            ..Default::default()
        };
        trace.Wnode.BufferSize = size_of::<Self>() as u32;
        trace.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        trace.Wnode.ClientContext = PRECISE;
        Self {
            trace,
            name: [0; 64],
        }
    }
}

fn start_session() -> io::Result<CONTROLTRACE_HANDLE> {
    let name = wide(SESSION);
    let start = || {
        let mut session = CONTROLTRACE_HANDLE::default();
        let mut properties = Properties::new();
        // SAFETY: The name is NUL terminated, and properties has room for it.
        let status =
            unsafe { StartTraceW(&mut session, name.as_ptr(), (&raw mut properties).cast()) };
        check(status).map(|()| session)
    };
    match start() {
        // A session outlives a helper that crashed.
        Err(error) if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) => {
            let mut properties = Properties::new();
            // SAFETY: As above. The name selects the session.
            check(unsafe {
                ControlTraceW(
                    CONTROLTRACE_HANDLE::default(),
                    name.as_ptr(),
                    (&raw mut properties).cast(),
                    EVENT_TRACE_CONTROL_STOP,
                )
            })?;
            start()
        }
        result => result,
    }
}

/// # Safety
/// Windows calls this with a valid record, and `UserContext` is the sender that
/// `Trace::read` passed.
unsafe extern "system" fn receive(record: *mut EVENT_RECORD) {
    // SAFETY: Guaranteed by the caller.
    let (record, events) = unsafe {
        let record = &*record;
        (
            record,
            &*record
                .UserContext
                .cast_const()
                .cast::<broadcast::Sender<Event>>(),
        )
    };
    let payload = if record.UserDataLength == 0 {
        &[]
    } else {
        // SAFETY: Windows describes the payload with this pointer and length.
        unsafe { bytes(record.UserData, record.UserDataLength) }
    };
    let id = record.EventHeader.EventDescriptor.Id;
    let event = if is(&record.EventHeader.ProviderId, &HELPER) {
        // Any process can write events under this ID.
        (record.EventHeader.ProcessId == std::process::id())
            .then(|| parse_mark(payload))
            .flatten()
    } else if is(&record.EventHeader.ProviderId, &RESOLVER) && id == FINISHED {
        user(record)
            .zip(parse_lookup(payload))
            .map(|(user, (hostname, addresses))| Event::Lookup {
                user,
                lookup: Lookup {
                    pid: record.EventHeader.ProcessId,
                    finished: record.EventHeader.TimeStamp as u64,
                    hostname,
                    addresses,
                },
            })
    } else {
        None
    };
    if let Some(event) = event {
        let _ = events.send(event);
    }
}

/// The SID of the user whose process wrote the event.
fn user(record: &EVENT_RECORD) -> Option<Vec<u8>> {
    if record.ExtendedDataCount == 0 {
        return None;
    }
    // SAFETY: Windows describes the items with this pointer and count.
    let items =
        unsafe { std::slice::from_raw_parts(record.ExtendedData, record.ExtendedDataCount.into()) };
    items
        .iter()
        .find(|item| u32::from(item.ExtType) == EVENT_HEADER_EXT_TYPE_SID)
        // SAFETY: Windows describes the SID with this pointer and length.
        .map(|item| unsafe { bytes(item.DataPtr as *const c_void, item.DataSize) }.to_vec())
}

fn parse_mark(payload: &[u8]) -> Option<Event> {
    let (marker, id) = payload.split_first_chunk()?;
    Some(Event::Mark {
        marker: u64::from_ne_bytes(*marker),
        id: u64::from_ne_bytes(id.try_into().ok()?),
    })
}

/// Reads the name, and the addresses in a list like
/// `type: 5 alias.example;192.0.2.1;`. Other lookups are of no interest.
fn parse_lookup(payload: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    let (hostname, rest) = text(payload)?;
    // The type and options of the query and its status.
    let (results, _) = text(rest.get(4 + 8 + 4..)?)?;
    let addresses = results
        .split(';')
        .filter_map(|result| result.trim().parse().ok())
        .collect::<Vec<IpAddr>>();
    (!addresses.is_empty()).then_some((hostname, addresses))
}

/// Splits a NUL-terminated UTF-16 string from the rest.
fn text(payload: &[u8]) -> Option<(String, &[u8])> {
    let units = payload
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_ne_bytes(*unit))
        .take_while(|unit| *unit != 0)
        .collect::<Vec<_>>();
    let rest = payload.get(units.len() * 2 + 2..)?;
    Some((String::from_utf16(&units).ok()?, rest))
}

/// # Safety
/// `data` must point to `length` readable bytes for as long as the result lives.
unsafe fn bytes<'a>(data: *const c_void, length: u16) -> &'a [u8] {
    // SAFETY: Guaranteed by the caller.
    unsafe { std::slice::from_raw_parts(data.cast(), length.into()) }
}

fn is(left: &GUID, right: &GUID) -> bool {
    (left.data1, left.data2, left.data3, left.data4)
        == (right.data1, right.data2, right.data3, right.data4)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn check(status: u32) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(hostname: &str, results: &str) -> Vec<u8> {
        let text = |text: &str| wide(text).into_iter().flat_map(u16::to_ne_bytes);
        text(hostname)
            .chain([0; 16])
            .chain(text(results))
            .collect::<Vec<_>>()
    }

    #[test]
    fn a_lookup_yields_its_addresses() {
        assert_eq!(
            parse_lookup(&payload(
                "www.example.com",
                "type: 5 edge.example.net;::ffff:192.0.2.1;2001:db8::1;"
            )),
            Some((
                "www.example.com".into(),
                vec![
                    "::ffff:192.0.2.1".parse().unwrap(),
                    "2001:db8::1".parse().unwrap()
                ]
            ))
        );
    }

    #[test]
    fn a_lookup_without_addresses_is_ignored() {
        assert_eq!(parse_lookup(&payload("example.com", "")), None);
        assert_eq!(
            parse_lookup(&payload("example.com", "type: 16 text;")),
            None
        );
        assert_eq!(parse_lookup(&payload("example.com", "")[..30]), None);
        assert_eq!(parse_lookup(&[]), None);
    }
}
