#![no_std]
#![no_main]

mod udp;

use aya_ebpf::{
    EbpfContext,
    bindings::{
        BPF_SOCK_OPS_STATE_CB, BPF_SOCK_OPS_STATE_CB_FLAG, BPF_SOCK_OPS_TCP_CONNECT_CB,
        BPF_TCP_CLOSE,
    },
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_get_netns_cookie,
        bpf_get_socket_cookie, bpf_ktime_get_boot_ns,
    },
    macros::{cgroup_sock_addr, map, sock_ops},
    maps::{Array, LruHashMap},
    programs::{SockAddrContext, SockOpsContext},
};
use wayline_linux_abi::{Capture, DNS_PORT, Destination, RelayPeer};

const IPV4: u16 = 2;
const IPV6: u16 = 10;
const STREAM: u32 = 1;
const TCP: u32 = 6;
const LOOPBACK4: u32 = u32::from_ne_bytes([127, 0, 0, 1]);
const LOOPBACK6: [u32; 4] = [0, 0, 0, u32::from_ne_bytes([0, 0, 0, 1])];
const MAPPED: u32 = u32::from_ne_bytes([0, 0, 255, 255]);

#[repr(C)]
#[derive(Clone, Copy)]
struct SocketRoute {
    destination: Destination,
    // An aligned word keeps the map value initialized with one fixed store.
    relay_port: u64,
}

#[map]
// Version the map name so an older object cannot silently ignore new settings.
static CAPTURE_V5: Array<Capture> = Array::with_max_entries(1, 0);
#[map]
static SOCKETS: LruHashMap<u64, SocketRoute> = LruHashMap::with_max_entries(32768, 0);
#[map]
static PEERS: LruHashMap<RelayPeer, Destination> = LruHashMap::with_max_entries(32768, 0);

#[cgroup_sock_addr(connect4)]
pub fn capture4(ctx: SockAddrContext) -> i32 {
    capture(&ctx, IPV4)
}

#[cgroup_sock_addr(connect6)]
pub fn capture6(ctx: SockAddrContext) -> i32 {
    capture(&ctx, IPV6)
}

#[inline(always)]
fn capture(ctx: &SockAddrContext, family: u16) -> i32 {
    let Some(settings) = CAPTURE_V5.get(0).copied() else {
        return 1;
    };
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if settings.tcp4 == 0 || settings.tcp6 == 0 || pid == settings.relay_pid {
        return 1;
    }
    // SAFETY: The helper arguments and sock_addr pointer belong to this hook invocation.
    if bpf_get_current_uid_gid() as u32 != settings.uid
        || unsafe { bpf_get_netns_cookie(ctx.as_ptr()) } != settings.namespace
    {
        return 1;
    }

    // SAFETY: The hook owns this context and permits writes to its user address and port.
    let sock = unsafe { &mut *ctx.sock_addr };
    if sock.protocol == udp::UDP {
        return udp::reserve(ctx, family, pid, true, settings.bypass_loopback);
    }
    if sock.type_ != STREAM || sock.protocol != TCP || sock.user_port == 0 {
        return 1;
    }
    let address = get_address(sock, family);
    if bypass_loopback(settings.bypass_loopback, sock.user_port, family, address) {
        return 1;
    }
    // The scope ID of a link-local IPv6 address is unavailable to this hook.
    if family == IPV6 && u32::from_be(address[0]) >> 22 == 0b1111111010 {
        return 1;
    }
    let mapped = mapped(family, address);
    let relay_port = if family == IPV4 || mapped {
        settings.tcp4
    } else {
        settings.tcp6
    };
    let destination = destination(sock, family, pid, address);
    // Explicit connections to a listener aren't captured as original destinations.
    if destination.port == relay_port
        && (address == LOOPBACK6 || address[0] == LOOPBACK4 || mapped && address[3] == LOOPBACK4)
    {
        return 1;
    }
    let route = SocketRoute {
        destination,
        relay_port: u64::from(relay_port),
    };
    // SAFETY: This hook's context is a supported socket-cookie helper argument.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    if SOCKETS.insert(&cookie, &route, 0).is_err() {
        return 0;
    }

    set_loopback(sock, family, mapped, relay_port);
    1
}

#[inline(always)]
fn get_address(sock: &aya_ebpf::bindings::bpf_sock_addr, family: u16) -> [u32; 4] {
    if family == IPV4 {
        [sock.user_ip4, 0, 0, 0]
    } else {
        // SAFETY: Each field is an aligned u32 in the hook context. Scalar volatile
        // accesses keep LLVM from forming a derived context pointer for a memcpy.
        unsafe {
            [
                (&raw const sock.user_ip6[0]).read_volatile(),
                (&raw const sock.user_ip6[1]).read_volatile(),
                (&raw const sock.user_ip6[2]).read_volatile(),
                (&raw const sock.user_ip6[3]).read_volatile(),
            ]
        }
    }
}

#[inline(always)]
fn mapped(family: u16, address: [u32; 4]) -> bool {
    family == IPV6 && address[0] == 0 && address[1] == 0 && address[2] == MAPPED
}

#[inline(always)]
fn bypass_loopback(enabled: u32, port: u32, family: u16, address: [u32; 4]) -> bool {
    // Port 53 uses the existing DNS handler, including local resolver stubs.
    if enabled == 0 || port == u32::from(DNS_PORT.to_be()) {
        return false;
    }
    if family == IPV4 {
        address[0].to_ne_bytes()[0] == 127
    } else if mapped(family, address) {
        address[3].to_ne_bytes()[0] == 127
    } else {
        address == LOOPBACK6
    }
}

#[inline(always)]
fn destination(
    sock: &aya_ebpf::bindings::bpf_sock_addr,
    family: u16,
    pid: u32,
    address: [u32; 4],
) -> Destination {
    Destination {
        address,
        // SAFETY: The boot-time clock helper takes no arguments.
        observed_ns: unsafe { bpf_ktime_get_boot_ns() },
        pid,
        family,
        port: u16::from_be(sock.user_port as u16),
    }
}

#[inline(always)]
fn set_loopback(
    sock: &mut aya_ebpf::bindings::bpf_sock_addr,
    family: u16,
    mapped: bool,
    relay_port: u16,
) {
    if family == IPV4 {
        sock.user_ip4 = LOOPBACK4;
    } else if mapped {
        set_ipv6(sock, [0, 0, MAPPED, LOOPBACK4]);
    } else {
        set_ipv6(sock, LOOPBACK6);
    }
    sock.user_port = relay_port.to_be() as u32;
}

#[sock_ops]
pub fn remember_peer(ctx: SockOpsContext) -> u32 {
    let op = ctx.op();
    if op != BPF_SOCK_OPS_TCP_CONNECT_CB
        && (op != BPF_SOCK_OPS_STATE_CB || ctx.arg(1) != BPF_TCP_CLOSE)
    {
        return 1;
    }
    // SAFETY: A sock_ops context is valid for the socket-cookie helper.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    // SAFETY: Copy the initialized value without holding a reference across map operations.
    let Some(route) = (unsafe { SOCKETS.get(&cookie) }).copied() else {
        return 1;
    };
    let relay_port = route.relay_port as u16;
    if u32::from_be(ctx.remote_port()) as u16 != relay_port {
        return 1;
    }
    let peer = RelayPeer {
        client_port: ctx.local_port() as u16,
        relay_port,
    };
    if op == BPF_SOCK_OPS_TCP_CONNECT_CB {
        let _ = PEERS.insert(&peer, &route.destination, 0);
        let _ = ctx.set_cb_flags((ctx.cb_flags() | BPF_SOCK_OPS_STATE_CB_FLAG) as i32);
    } else {
        let _ = PEERS.remove(&peer);
        let _ = SOCKETS.remove(&cookie);
    }
    1
}

#[cgroup_sock_addr(getpeername4)]
pub fn original_peer4(ctx: SockAddrContext) -> i32 {
    original_peer(&ctx, IPV4)
}

#[cgroup_sock_addr(getpeername6)]
pub fn original_peer6(ctx: SockAddrContext) -> i32 {
    original_peer(&ctx, IPV6)
}

#[inline(always)]
fn original_peer(ctx: &SockAddrContext, family: u16) -> i32 {
    // SAFETY: This is a live sockaddr context provided by the caller.
    if unsafe { (*ctx.sock_addr).protocol } == udp::UDP {
        return udp::restore(ctx, family);
    }
    // SAFETY: This hook owns a valid socket address context.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    // SAFETY: Copy the initialized map value before writing to the hook context.
    let Some(route) = (unsafe { SOCKETS.get(&cookie) }).copied() else {
        return 1;
    };
    // SAFETY: The getpeername hook permits restoring the address and port here.
    let sock = unsafe { &mut *ctx.sock_addr };
    if family == route.destination.family
        && u16::from_be(sock.user_port as u16) == route.relay_port as u16
    {
        if family == IPV4 {
            sock.user_ip4 = route.destination.address[0];
        } else {
            set_ipv6(sock, route.destination.address);
        }
        sock.user_port = route.destination.port.to_be() as u32;
    }
    1
}

#[inline(always)]
fn set_ipv6(sock: &mut aya_ebpf::bindings::bpf_sock_addr, address: [u32; 4]) {
    // SAFETY: These four aligned u32 fields are writable in the calling hooks.
    // Preserve individual stores so the verifier sees the original context pointer.
    unsafe {
        (&raw mut sock.user_ip6[0]).write_volatile(address[0]);
        (&raw mut sock.user_ip6[1]).write_volatile(address[1]);
        (&raw mut sock.user_ip6[2]).write_volatile(address[2]);
        (&raw mut sock.user_ip6[3]).write_volatile(address[3]);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
