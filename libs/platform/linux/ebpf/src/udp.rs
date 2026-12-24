use aya_ebpf::{
    EbpfContext,
    bindings::{BPF_NOEXIST, bpf_sock_addr, sockaddr},
    helpers::{
        bpf_bind, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_get_netns_cookie,
        bpf_get_prandom_u32, bpf_get_socket_cookie,
    },
    macros::{cgroup_sock, cgroup_sock_addr, map},
    maps::{Array, HashMap},
    programs::{SockAddrContext, SockContext},
};
use core::mem::MaybeUninit;
use wayline_linux_abi::{DatagramRoute, RelayPeer, UDP_SLOTS};

use crate::{
    CAPTURE_V5, IPV4, IPV6, LOOPBACK4, LOOPBACK6, MAPPED, bypass_loopback, destination,
    get_address, mapped, set_ipv6, set_loopback,
};

pub const UDP: u32 = 17;

#[map]
static UDP4: Array<u16> = Array::with_max_entries(UDP_SLOTS as u32, 0);
#[map]
static UDP6: Array<u16> = Array::with_max_entries(UDP_SLOTS as u32, 0);
#[map]
static DATAGRAMS: HashMap<RelayPeer, DatagramRoute> = HashMap::with_max_entries(32768, 0);
#[map]
static CLIENT_PORTS: HashMap<u64, u16> = HashMap::with_max_entries(32768, 0);

#[cgroup_sock_addr(sendmsg4)]
pub fn datagram4(ctx: SockAddrContext) -> i32 {
    send(&ctx, IPV4)
}

#[cgroup_sock_addr(sendmsg6)]
pub fn datagram6(ctx: SockAddrContext) -> i32 {
    send(&ctx, IPV6)
}

#[cgroup_sock_addr(recvmsg4)]
pub fn reply4(ctx: SockAddrContext) -> i32 {
    restore(&ctx, IPV4)
}

#[cgroup_sock_addr(recvmsg6)]
pub fn reply6(ctx: SockAddrContext) -> i32 {
    restore(&ctx, IPV6)
}

#[inline(always)]
fn send(ctx: &SockAddrContext, family: u16) -> i32 {
    let Some(settings) = CAPTURE_V5.get(0) else {
        return 1;
    };
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if settings.tcp4 == 0 || pid == settings.relay_pid || bpf_get_current_uid_gid() as u32 != settings.uid
        // SAFETY: This is a live socket-address context.
        || unsafe { bpf_get_netns_cookie(ctx.as_ptr()) } != settings.namespace
    {
        return 1;
    }
    reserve(ctx, family, pid, false, settings.bypass_loopback)
}

#[inline(always)]
pub fn reserve(ctx: &SockAddrContext, family: u16, pid: u32, connecting: bool, bypass: u32) -> i32 {
    // SAFETY: Only the socket-address hook can mutate these fields.
    let sock = unsafe { &mut *ctx.sock_addr };
    let address = get_address(sock, family);
    if bypass_loopback(bypass, sock.user_port, family, address) {
        return 1;
    }
    let is_mapped = mapped(family, address);
    let v4 = family == IPV4 || is_mapped;
    let first = if is_mapped { address[3] } else { address[0] }.to_ne_bytes()[0];
    // Multicast and link-local discovery require the original interface.
    if sock.user_port == 0
        || v4 && first >= 224
        || !v4 && (first == 255 || u32::from_be(address[0]) >> 22 == 0b1111111010)
    {
        return 1;
    }
    let port = source_port(sock);
    let client_port = if port == 0 && connecting {
        // Linux runs UDP connect hooks before its automatic bind. The explicit
        // zero-address bind below reserves a port without choosing the source IP.
        bind_port(ctx, family)
    } else {
        port
    };
    if client_port == 0 {
        return 0;
    }
    // SAFETY: The hook provides a valid context for this helper.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    if CLIENT_PORTS.insert(&cookie, &client_port, 0).is_err() {
        return 0;
    }
    let original = destination(sock, family, pid, address);
    let route = DatagramRoute {
        destination: original,
        cookie,
    };
    let start = (address[0] ^ address[1] ^ address[2] ^ address[3] ^ u32::from(original.port))
        % UDP_SLOTS as u32;
    let ports = if v4 { &UDP4 } else { &UDP6 };
    for offset in 0..UDP_SLOTS as u32 {
        let Some(&relay_port) = ports.get((start + offset) % UDP_SLOTS as u32) else {
            return 0;
        };
        if relay_port == 0 {
            return 0;
        }
        let peer = RelayPeer {
            client_port,
            relay_port,
        };
        // SAFETY: Copy the route so no reference outlives this map lookup.
        if let Some(old) = (unsafe { DATAGRAMS.get(&peer) }).copied() {
            if old.cookie != cookie
                || old.destination.pid != pid
                || old.destination.port != original.port
                || old.destination.family != family
                || old.destination.address != address
            {
                continue;
            }
        } else if DATAGRAMS
            .insert(&peer, &route, u64::from(BPF_NOEXIST))
            .is_err()
        {
            continue;
        }
        set_loopback(sock, family, is_mapped, relay_port);
        return 1;
    }
    0
}

#[inline(always)]
fn source_port(sock: &bpf_sock_addr) -> u16 {
    // SAFETY: In this context the anonymous union stores the bpf_sock pointer.
    let sk = unsafe { sock.__bindgen_anon_1.sk };
    if sk.is_null() {
        return 0;
    }
    // SAFETY: The verifier grants access to the socket's source port after the null check.
    unsafe { (*sk).src_port as u16 }
}

#[repr(C)]
struct BindAddress {
    family: u16,
    port: u16,
    flow_info: u32,
    address_high: u64,
    address_low: u64,
    scope_id: u32,
}

#[inline(always)]
fn bind_port(ctx: &SockAddrContext, family: u16) -> u16 {
    for _ in 0..8 {
        // SAFETY: The random helper takes no arguments.
        let port = 49152 + (unsafe { bpf_get_prandom_u32() } as u16 % 16384);
        let mut address = MaybeUninit::<BindAddress>::uninit();
        let address = address.as_mut_ptr();
        let length = if family == IPV4 { 16 } else { 28 };
        // Write fixed offsets instead of letting LLVM emit a memset loop on the
        // BPF stack. Both sockaddr lengths end before any trailing padding.
        // SAFETY: The pointer is aligned, and all bytes passed to bpf_bind are
        // initialized by the stores below. The context belongs to this hook.
        let result = unsafe {
            (&raw mut (*address).family).write(family);
            (&raw mut (*address).port).write(port.to_be());
            (&raw mut (*address).flow_info).write_volatile(0);
            (&raw mut (*address).address_high).write_volatile(0);
            (&raw mut (*address).address_low).write_volatile(0);
            (&raw mut (*address).scope_id).write_volatile(0);
            bpf_bind(ctx.sock_addr, address.cast::<sockaddr>(), length)
        };
        if result == 0 {
            return port;
        }
    }
    0
}

#[inline(always)]
pub fn restore(ctx: &SockAddrContext, family: u16) -> i32 {
    // SAFETY: This is a live sockaddr context with writable peer fields.
    let sock = unsafe { &mut *ctx.sock_addr };
    let address = get_address(sock, family);
    if address != LOOPBACK6 && address[0] != LOOPBACK4 && address != [0, 0, MAPPED, LOOPBACK4] {
        return 1;
    }
    let key = RelayPeer {
        client_port: source_port(sock),
        relay_port: u16::from_be(sock.user_port as u16),
    };
    // SAFETY: Copy the map value and use this hook's context for the socket cookie.
    let Some(route) = (unsafe { DATAGRAMS.get(&key) }).copied() else {
        return 1;
    };
    // SAFETY: The context is valid for socket cookie lookup.
    if route.cookie != unsafe { bpf_get_socket_cookie(ctx.as_ptr()) } {
        return 1;
    }
    if family == IPV4 {
        sock.user_ip4 = if route.destination.family == IPV4 {
            route.destination.address[0]
        } else {
            route.destination.address[3]
        };
    } else {
        let address = if route.destination.family == IPV4 {
            [0, 0, MAPPED, route.destination.address[0]]
        } else {
            route.destination.address
        };
        set_ipv6(sock, address);
    }
    sock.user_port = route.destination.port.to_be() as u32;
    1
}

#[cgroup_sock(sock_release)]
pub fn release_datagram(ctx: SockContext) -> i32 {
    // SAFETY: The socket release hook provides the live bpf_sock metadata.
    if unsafe { (*ctx.sock).protocol } != UDP {
        return 1;
    }
    // SAFETY: The socket release context is valid for socket cookie lookup.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    // SAFETY: Copy the initialized value before touching any other map entry.
    let Some(client_port) = (unsafe { CLIENT_PORTS.get(&cookie) }).copied() else {
        return 1;
    };
    let _ = CLIENT_PORTS.remove(&cookie);
    for slot in 0..UDP_SLOTS as u32 {
        if let Some(&port) = UDP4.get(slot) {
            release_port(client_port, port, cookie);
        }
        if let Some(&port) = UDP6.get(slot) {
            release_port(client_port, port, cookie);
        }
    }
    1
}

#[inline(always)]
fn release_port(client_port: u16, relay_port: u16, cookie: u64) {
    let key = RelayPeer {
        client_port,
        relay_port,
    };
    // SAFETY: The map reference is read only before calling remove.
    if unsafe { DATAGRAMS.get(&key) }.is_some_and(|route| route.cookie == cookie) {
        let _ = DATAGRAMS.remove(&key);
    }
}
