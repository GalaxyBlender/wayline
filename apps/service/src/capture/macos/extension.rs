//! The connection to the network extension. Its side of the messages is in
//! `libs/platform/macos/extension/Clients.swift`.

use anyhow::{Context, Result, anyhow, bail, ensure};
use block2::{DynBlock, RcBlock};
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{FromRawFd, OwnedFd},
    ptr::null_mut,
    sync::Mutex,
};
use tokio::sync::{mpsc, oneshot};
use wayline_policy::{Code, Error};

const VERSION: u64 = 1;
/// The family, the port and the address, padded to the size of IPv6.
const ENCODED_ADDRESS: usize = 19;
/// The address of a datagram and the size of its payload, which follows. The
/// other side is in `Datagram.swift`.
pub const DATAGRAM_HEADER: usize = ENCODED_ADDRESS + 2;

type Object = *mut c_void;
type Handler = DynBlock<dyn Fn(Object)>;

#[link(name = "System")]
unsafe extern "C" {
    static _xpc_type_dictionary: c_void;
    static bootstrap_port: libc::mach_port_t;

    fn bootstrap_look_up(
        bootstrap: libc::mach_port_t,
        name: *const c_char,
        port: *mut libc::mach_port_t,
    ) -> c_int;
    fn mach_port_deallocate(task: libc::mach_port_t, port: libc::mach_port_t) -> c_int;
    static mach_task_self_: libc::mach_port_t;

    fn xpc_connection_create_mach_service(name: *const c_char, queue: Object, flags: u64)
    -> Object;
    fn xpc_connection_set_event_handler(connection: Object, handler: &Handler);
    fn xpc_connection_activate(connection: Object);
    fn xpc_connection_cancel(connection: Object);
    fn xpc_connection_send_message_with_reply(
        connection: Object,
        message: Object,
        queue: Object,
        handler: &Handler,
    );
    fn xpc_dictionary_create(keys: Object, values: Object, count: usize) -> Object;
    fn xpc_dictionary_set_string(object: Object, key: *const c_char, value: *const c_char);
    fn xpc_dictionary_set_bool(object: Object, key: *const c_char, value: bool);
    fn xpc_dictionary_get_string(object: Object, key: *const c_char) -> *const c_char;
    fn xpc_dictionary_get_uint64(object: Object, key: *const c_char) -> u64;
    fn xpc_dictionary_get_data(
        object: Object,
        key: *const c_char,
        length: *mut usize,
    ) -> *const c_void;
    fn xpc_dictionary_dup_fd(object: Object, key: *const c_char) -> c_int;
    fn xpc_get_type(object: Object) -> *const c_void;
    fn xpc_release(object: Object);
}

/// A connection of an application. For UDP, a socket that can send to several
/// targets.
pub struct Flow {
    pub udp: bool,
    /// The data of the application, and what it receives.
    pub socket: OwnedFd,
    pub origin: Origin,
}

pub struct Origin {
    pub pid: u32,
    /// When the extension saw the connection, in microseconds since 1970.
    pub observed: u64,
    pub target: SocketAddr,
    /// The name that the application asked the system to connect to.
    pub hostname: Option<String>,
}

/// Whether the network extension is running.
pub fn present(service: &CStr) -> bool {
    let mut port = 0;
    // SAFETY: The name is NUL terminated and port is writable. This process
    // owns the port that a successful lookup returns.
    unsafe {
        let found = bootstrap_look_up(bootstrap_port, service.as_ptr(), &mut port) == 0;
        if found {
            mach_port_deallocate(mach_task_self_, port);
        }
        found
    }
}

/// Captures connections of the current user while it exists.
pub struct Extension(Object);

// SAFETY: XPC connections may be used and released on any thread.
unsafe impl Send for Extension {}
// SAFETY: As above.
unsafe impl Sync for Extension {}

impl Extension {
    /// The receiver ends with the connection to the extension.
    pub async fn attach(service: &CStr) -> Result<(Self, mpsc::UnboundedReceiver<Flow>)> {
        let (extension, flows) = Self::connect(service);
        extension.call(c"attach", |_| ()).await?;
        Ok((extension, flows))
    }

    fn connect(service: &CStr) -> (Self, mpsc::UnboundedReceiver<Flow>) {
        // SAFETY: The name is NUL terminated and the queue is optional.
        let extension =
            Self(unsafe { xpc_connection_create_mach_service(service.as_ptr(), null_mut(), 0) });
        let (sender, flows) = mpsc::unbounded_channel();
        let sender = Mutex::new(Some(sender));
        let handler = RcBlock::new(move |event| {
            let mut sender = sender.lock().expect("capture events");
            // SAFETY: XPC passes a valid object that lives through the call.
            match unsafe { flow(event) } {
                Some(Ok(flow)) => {
                    if let Some(sender) = &*sender {
                        let _ = sender.send(flow);
                    }
                }
                Some(Err(error)) => tracing::debug!(%error, "Unreadable captured connection"),
                None => *sender = None,
            }
        });
        // SAFETY: The connection is valid and copies the handler, which may
        // run on any thread.
        unsafe {
            xpc_connection_set_event_handler(extension.0, &handler);
            xpc_connection_activate(extension.0);
        }
        (extension, flows)
    }

    pub async fn configure(&self, enabled: bool, bypass_loopback: bool) -> Result<()> {
        self.call(c"configure", |message| {
            // SAFETY: The message is a dictionary and the keys are C strings.
            unsafe {
                xpc_dictionary_set_bool(message, c"enabled".as_ptr(), enabled);
                xpc_dictionary_set_bool(message, c"bypass_loopback".as_ptr(), bypass_loopback);
            }
        })
        .await
    }

    async fn call(&self, operation: &CStr, fill: impl FnOnce(Object)) -> Result<()> {
        let reply = {
            let (sender, reply) = oneshot::channel();
            let sender = Mutex::new(Some(sender));
            let handler = RcBlock::new(move |reply| {
                if let Some(sender) = sender.lock().expect("capture reply").take() {
                    // SAFETY: XPC passes a valid object that lives through the call.
                    let _ = sender.send(unsafe { outcome(reply) });
                }
            });
            // SAFETY: The connection is valid and copies the handler, which may
            // run on any thread. This function owns the message.
            unsafe {
                let message = xpc_dictionary_create(null_mut(), null_mut(), 0);
                xpc_dictionary_set_string(message, c"op".as_ptr(), operation.as_ptr());
                fill(message);
                xpc_connection_send_message_with_reply(self.0, message, null_mut(), &handler);
                xpc_release(message);
            }
            reply
        };
        reply
            .await
            .context("The network extension did not answer")?
    }
}

impl Drop for Extension {
    fn drop(&mut self) {
        // SAFETY: This is the only reference that Rust holds.
        unsafe {
            xpc_connection_cancel(self.0);
            xpc_release(self.0);
        }
    }
}

/// # Safety
/// `reply` must be a valid XPC object.
unsafe fn outcome(reply: Object) -> Result<()> {
    // SAFETY: Guaranteed by the caller.
    unsafe {
        if !is_dictionary(reply) {
            bail!(Error::new(
                Code::CaptureMissing,
                "The WayLine network extension is not running"
            ));
        }
        ensure!(
            xpc_dictionary_get_uint64(reply, c"version".as_ptr()) == VERSION,
            Error::new(
                Code::CaptureOutdated,
                "The WayLine network extension has another version"
            )
        );
        match text(reply, c"error")? {
            Some(error) => Err(anyhow!(error)),
            None => Ok(()),
        }
    }
}

/// Returns `None` for the end of the connection.
///
/// # Safety
/// `event` must be a valid XPC object.
unsafe fn flow(event: Object) -> Option<Result<Flow>> {
    // SAFETY: Guaranteed by the caller. The keys are C strings, and
    // xpc_dictionary_dup_fd returns a descriptor of our own.
    unsafe {
        if !is_dictionary(event) {
            return None;
        }
        let socket = match xpc_dictionary_dup_fd(event, c"socket".as_ptr()) {
            -1 => return Some(Err(anyhow!("No socket"))),
            socket => OwnedFd::from_raw_fd(socket),
        };
        let number = |key: &CStr| xpc_dictionary_get_uint64(event, key.as_ptr());
        Some((|| {
            let mut length = 0;
            let target = xpc_dictionary_get_data(event, c"target".as_ptr(), &mut length);
            ensure!(!target.is_null() && length == ENCODED_ADDRESS, "No address");
            let target = &*target.cast::<[u8; ENCODED_ADDRESS]>();
            Ok(Flow {
                udp: text(event, c"op")?.as_deref() == Some("udp"),
                socket,
                origin: Origin {
                    pid: number(c"process").try_into()?,
                    observed: number(c"observed"),
                    target: decode(target)?,
                    hostname: text(event, c"hostname")?,
                },
            })
        })())
    }
}

/// # Safety
/// `object` must be a valid XPC object.
unsafe fn is_dictionary(object: Object) -> bool {
    // SAFETY: Guaranteed by the caller.
    unsafe { xpc_get_type(object) == &raw const _xpc_type_dictionary }
}

/// # Safety
/// `dictionary` must be a valid XPC dictionary.
unsafe fn text(dictionary: Object, key: &CStr) -> Result<Option<String>> {
    // SAFETY: Guaranteed by the caller. The dictionary owns the string.
    unsafe {
        let value = xpc_dictionary_get_string(dictionary, key.as_ptr());
        if value.is_null() {
            return Ok(None);
        }
        Ok(Some(CStr::from_ptr(value).to_str()?.to_owned()))
    }
}

/// The name of a Mach service, for XPC.
pub fn service(name: &str) -> Result<CString> {
    CString::new(name).context("Invalid name of the network extension")
}

fn encode(address: SocketAddr) -> [u8; ENCODED_ADDRESS] {
    let mut encoded = [0; ENCODED_ADDRESS];
    encoded[0] = match address.ip() {
        IpAddr::V4(ip) => {
            encoded[3..7].copy_from_slice(&ip.octets());
            4
        }
        IpAddr::V6(ip) => {
            encoded[3..].copy_from_slice(&ip.octets());
            6
        }
    };
    encoded[1..3].copy_from_slice(&address.port().to_be_bytes());
    encoded
}

fn decode(encoded: &[u8; ENCODED_ADDRESS]) -> Result<SocketAddr> {
    let [family, high, low, address @ ..] = encoded;
    let ip = match (family, address) {
        (4, [a, b, c, d, ..]) => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
        (6, address) => IpAddr::V6(Ipv6Addr::from(*address)),
        _ => bail!("Unsupported address family"),
    };
    Ok(SocketAddr::new(ip, u16::from_be_bytes([*high, *low])))
}

pub fn encode_datagram(address: SocketAddr, payload: &[u8]) -> Result<Vec<u8>> {
    let size = u16::try_from(payload.len()).context("The datagram is too long")?;
    Ok([&encode(address)[..], &size.to_be_bytes(), payload].concat())
}

/// Returns the address and the size of the payload.
pub fn decode_datagram(header: &[u8; DATAGRAM_HEADER]) -> Result<(SocketAddr, usize)> {
    let [address @ .., high, low] = header;
    Ok((decode(address)?, u16::from_be_bytes([*high, *low]).into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_survive_encoding() {
        for address in ["192.0.2.1:53", "[2001:db8::1]:443", "[::ffff:192.0.2.1]:1"] {
            let address = address.parse().unwrap();
            assert_eq!(decode(&encode(address)).unwrap(), address);
        }
        assert!(decode(&[0; ENCODED_ADDRESS]).is_err());
    }
}
