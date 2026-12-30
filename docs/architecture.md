# Architecture

## Processes

```text
desktop app ──┐
bar widget  ──┼── wayline-ctl ── control socket ── waylined ── libbox or Concord ── proxies
command line ─┘                                       │
                                          native capture or system TUN
                                                      │
                            ┌─────────────────────────┼─────────────────────────┐
                          Linux                    Windows                    macOS
native            wayline-linux-helper      driver and               network extension
                    and eBPF programs       wayline-windows-helper
TUN                           wayline-tun-helper (TUN / Wintun / utun)
```

- **`waylined`** runs as your user. It holds the configuration, decides the route of each connection, and relays it.
- **Native desktop capture** uses a privileged helper or extension. It tells `waylined` which process opened a connection and where the connection was going. The helper never sees rules, proxies, or credentials. See [Capture](#capture).
- **System TUN** uses a separate elevated process for the device, routes and DNS. `waylined` receives IP packets, identifies socket owners and runs the user-space stack. The selected outbound core is independent of capture mode.
- **`wayline-ctl`** sends requests to `waylined`. The desktop app and the bar widget use it too.
- **The desktop app** starts its own `waylined` on Windows and macOS and stops it when you quit. On Linux, `wayline-ctl open` asks systemd to start `waylined.service` if its socket is unavailable. `wayline-ctl start` can also request authorization to start `wayline-capture@<uid>.service` when capture is missing. Named instances never manage these services.
- **[WayLine libbox](https://github.com/GalaxyBlender/wayline-libbox)** and **[Concord](https://github.com/concord-net/concord)** run in process. The active configuration can use both for different nodes.
- **Mobile clients** embed an NSH view. The Android VPN service or iOS packet tunnel extension owns the Rust runtime. The UI uses the `wayline.vpn` host channel for consent, start, stop and control requests. The host waits for a running service before acknowledging startup. Closing the view leaves the VPN running.

## Source layout

| Path | Contents |
| --- | --- |
| `apps/service/` | `waylined` and `wayline-ctl` |
| `apps/tun-helper/` | Desktop system TUN helper and packet framing |
| `apps/mobile/` | VPN worker, Android service and iOS packet extension sources |
| `libs/concord/` | Concord outbound adapter and packet stack |
| `frontend/apps/mobile/`, `frontend/apps/shared/` | Mobile NSH entry point, shared control types and translations |
| `apps/linux-helper/` | The privileged helper for Linux, and the hook for the system resolver |
| `apps/windows-helper/` | The service that reports lookups on Windows. It also installs itself and the driver |
| `libs/policy/` | Configuration, rules, and list parsing, with no platform code |
| `libs/platform/linux/abi/` | Data layouts and the protocol shared by the helper, the service, and eBPF |
| `libs/platform/linux/ebpf/` | The eBPF programs, in their own workspace |
| `libs/platform/windows/driver/` | The driver, in C |
| `libs/platform/windows/abi/` | The protocol between the Windows helper and the service |
| `libs/platform/macos/extension/` | The network extension, in Swift |
| `frontend/apps/desktop/` | The desktop app, built with [NSH](https://nsh.dev/). `ext/wayline-native/` turns on the network extension, which macOS allows only to the app itself |
| `integrations/` | The Omarchy bar widget and the systemd units |
| `packaging/` | The Arch package, the apps for Windows and macOS, and the text of a release |

Inside `apps/service/src/`, each module uses only those below it:

| Module | Responsibility |
| --- | --- |
| `control` | Reads requests and writes replies |
| `updates` | Adds and updates lists and subscriptions |
| `server` | Holds the current state and applies configuration changes |
| `store`, `subscriptions` | Save and edit the configuration, and match a subscription's proxies to the known ones |
| `capture` | Receives captured connections, relays them, and records traffic |
| `downloads`, `probe` | Download from links and test proxies |
| `https`, `outbound` | HTTPS requests, and reading proxies from links and forms |
| `upstream` | Prepares a revision's dialers and opens direct or proxied connections |
| `dns_wire`, `egress` | DNS transport, physical network selection and outbound socket binding |
| `node` | Compares provider settings and translates supported fields for Concord |

Native desktop backends supply flows. `capture/tunnel.rs` accepts an IP device and an optional socket owner lookup. The host owns socket exclusion and route lifetime. Both paths use `process` for identity, `routing` for decisions, `tcp` and `udp` for relay, `dns` for lookups and `traffic` for accounting. `Policy` keeps the proxy IDs needed for remote DNS. Credentials stay with the service and dialers.

## Capture

Native desktop capture covers one user. Other users of the computer keep their normal connections, and so does `waylined` itself. **Direct** connections still pass through the relay, so they appear under **Connections**.

When the service stops or loses its connection to capture, new connections take their normal route. **Block** rules stop working too, so don't use WayLine as a firewall.

The service and native capture check each other's version. If they differ, the service refuses to start capture with the code `capture_outdated`. If that part of WayLine isn't running, the code is `capture_missing`.

### System TUN

`Config.tun` selects system TUN (`true`), native capture (`false`) or the platform default (absent). Linux defaults to native capture, Windows and macOS to TUN. The service accepts changes only while stopped. `--capture native|tun` fixes the choice for one service. The mobile and namespace hosts supply their own packet devices.

Before authorization, `waylined` selects the default uplink, finds upstream DNS and prepares both dialers with an interface binding. The same binding applies to direct TCP, UDP, DNS, probes and downloads. Every two seconds the service checks the uplink, refreshes DNS and rebuilds dialers if the interface changed. Losing a usable uplink or failing to prepare its dialers stops capture. The service restores the ordinary dialers after stop or startup failure.

The helper creates a dual-stack device with MTU 1500, `10.73.0.1/30` and `fd73::1/126`. Four `/1` routes take priority over default routes. More specific routes, including loopback and many LANs, stay in effect. The helper accepts a `WLT1` handshake, then reports setup failure, success or success with system DNS. Each packet has a two-byte big-endian length. A zero-length request stops the helper; it acknowledges after cleanup. A broken channel also ends the device session.

- **Linux:** `wayline-tun@<uid>.socket` authorizes the UID for the login session. The helper checks peer credentials and creates a nonpersistent `wayline0`. When systemd-resolved is available it registers link DNS and `~.`. The service correlates `/proc/net` socket inodes with accessible descriptors.
- **Windows:** UAC launches the Wintun helper. Both processes check the peer PID on a local pipe. An uplink with forwarding or weak host send enabled is rejected. IP Helper supplies TCP and UDP owners. UDP exposes only the local endpoint and PID.
- **macOS:** administrator approval launches the utun helper, which connects to a private Unix socket. Routes are add-only; SystemConfiguration holds temporary DNS settings. The service inspects accessible socket descriptors and compares their generation numbers on UDP replies.

The tunnel can carry other users' traffic. An authorized UID can exchange raw IP packets with the helper. Only grant this access to a trusted account. An ambiguous owner cannot satisfy an app-specific rule; a flow fails if the missing identity could change its route.

### Linux

The optional [namespace TUN](development.md#isolated-linux-tun) covers applications in a separate network namespace. Only a short-lived setup thread enters that namespace. Closing the nonpersistent device removes its routes. Applications there lose their default route when capture stops. The following sections describe the default native backend.

The login switches read systemd's enabled units. The user manager starts `waylined.service`, and the system manager starts the account's capture helper after `user@<uid>.service`. The optional `wayline-routing.service` runs once per login. It waits for both sockets without prompting for authorization or holding up the login target. Changing these settings leaves active connections alone.

The eBPF programs run when an application opens a connection. They record the original destination and redirect the connection to a local port of `waylined`. The service asks the helper for that destination, finds the process, and evaluates the rules.

- Capture covers one user and one cgroup. The helper and the service must share a network namespace.
- Sockets that were already open, multicast discovery, and IPv6 link-local destinations aren't captured.
- **Bypass localhost connections** applies in the eBPF programs, before a connection is recorded. Applications get the kernel's own errors for local services.
- The helper checks the name of the capture map and refuses an eBPF object from another version.

### Windows

A driver uses the Windows Filtering Platform. While `waylined` has the driver's device open, the driver captures the connections of the user who opened it. Its filters end with the last open handle, also when the service crashes.

- **TCP:** the driver redirects a connection to a local port of `waylined` when it opens. The service reads the original destination and the process from the redirected socket.
- **UDP:** the driver takes the datagrams of an application out of the network stack and hands them to `waylined`. It delivers replies as if they came from the address that the application sent to. A socket can use several destinations.
- Sockets that were already open, multicast, broadcast, and IPv6 link-local destinations aren't captured.
- **Bypass localhost connections** applies in the driver.

Most Windows applications leave lookups to a system service, so the driver can't tell who asked. `wayline-windows-helper` reads this from the events that Windows traces, which takes the rights of a service. It runs as `LocalService` and sends each user's lookups only to that user. Before the service matches a rule, it asks the helper for all lookups so far, and waits at most 250 ms. Without the helper, rules for domains don't match these lookups, and everything else works.

The app carries the helper, which contains the driver. When you start routing, it runs `wayline-windows-helper install`, which does nothing if the same versions already run. Otherwise Windows asks for an administrator, and the helper writes both to `Program Files\WayLine` and registers them. It installs nothing from other files, because any program of the user could have changed them. The uninstaller runs `wayline-windows-helper uninstall`.

### macOS

A network extension with a transparent proxy receives the new connections of all users. It hands those of a user to the `waylined` that this user runs, and lets the others pass. For each connection, the service gets one end of a socket pair over XPC, with the process, the address, and the name if the application asked the system for one. A UDP socket gets one pair for all of its destinations.

- The extension only accepts a service that the same team signed.
- Once the extension took a connection, it never gives it back to the system. If the service fails, the connection closes.
- When the user turns the extension off in System Settings, it disconnects the service, which then reports `disconnected`.
- Link-local destinations aren't captured. **Bypass localhost connections** applies in the extension.

When you start routing, the app asks macOS to turn on the extension it carries, or to replace an older one. The user has to allow this in System Settings the first time. The extension needs macOS 15.

## Proxied connections

`upstream.rs` binds each complete node to one core before publishing the new ruleset, including nodes used for downloads, encrypted DNS and proxy tests. The adapters open no proxy listening port. A rejected configuration leaves the previous revision active. See [core selection](core-selection.md) for the supported combinations and remaining platform work.

A configuration change replaces the rules and the dialer together. A connection never combines a decision from one configuration with a proxy from another, and open connections finish on the dialer they started with.

If a proxy rejects a connection or can't be reached, the connection closes. Its record keeps the route and the error.

Most protocols other than SOCKS5, HTTP CONNECT, and Trojan can't signal the end of a request while the response is still arriving. For these, the relay keeps reading and closes the connection after 30 seconds without data.

## DNS

WayLine captures DNS over TCP and UDP on port 53. Where the kernel supports it, a hook on Unix sockets also covers lookups through systemd-resolved, without changing the system's resolver settings. `wayline-ctl summary` reports this as `native_dns`.

The native Windows and macOS backends observe system lookups. A proxy receives the IP address on Windows. On macOS it receives the name if the application passed the name to the system.

System TUN and mobile VPN hosts can advertise `10.73.0.2` and `fd73::2`. The OS can share lookups across applications, so these resolvers can issue device-wide temporary addresses for domain rules. The connection owner determines the route. Desktop service lookups for downloads, probes and Concord proxy servers use upstream DNS directly. System lookups for sing-box proxy servers also use upstream DNS to avoid asking a proxy to resolve itself. When a shared lookup returns real addresses, a connection can use an unambiguous, unexpired device record if it has no process-specific evidence. This hint never replaces the destination IP.

**Temporary addresses.** When a rule might send a name to a proxy that looks up domains, WayLine answers the lookup with a temporary address. It recognizes the address when the application connects, and passes the original name to the proxy. A process shares these addresses with the workers it started from the same executable.

**Known names.** For other lookups, WayLine remembers which name led to an address, per process and until the record expires. If several names share an address, the name is ambiguous and domain rules don't match it. These records only help to choose a rule: the proxy still receives the original IP address.

**Second check on connect.** A lookup doesn't reveal the port or protocol of the connection that follows. WayLine evaluates the rules again when the application connects. If an earlier IP rule could change the result, it looks up the real address and evaluates all rules with it. If the name has to go to a proxy instead, the connection fails with an error, because a local lookup would reveal the name.

Applications with their own encrypted DNS can hide names from WayLine.

## Updates

Each release has a `latest.json` with the version and the digest of every package, signed with a key that only the release workflow has. The desktop app contains the public key and refuses anything else.

- **Windows and macOS:** the app stops its service, replaces itself, and restarts. This is NSH's [updater](https://nsh.dev/docs/app-updates).
- **Linux:** the package belongs to the system, so the app runs `wayline-ctl update`. It checks the same list, then installs the package with `pkexec` and `pacman`, restarts both services, and starts routing again if it was on.

## Control protocol

Requests and replies are single lines of JSON over a Unix socket, or a named pipe on Windows. Only the same user can connect.

```sh
echo '{"v":1,"op":"summary"}' | wayline-ctl request
```

- `v` is the protocol version, and `op` is one of the requests in `control.rs`.
- Requests that change the configuration include the `revision` they are based on. If the configuration changed since then, the reply has the code `conflict`.
- A failed request returns an English `error` and a stable `code`. Clients translate the code. `libs/policy/src/error.rs` lists the service codes. For an incompatible core, `unsupported_proxy` includes `conflicts` with a profile/node ID, core and field. A complete but invalid request on the private mobile stream gets an error reply. Truncated frames and transport failures end the session.
- Replies never contain proxy credentials or subscription links, except when you check a link that you just entered.
- The service keeps the HTTPS resolver URL with the dialers. A custom path, query, fragment or user information makes the URL private. A snapshot then returns `url_withheld: true` and an empty URL. A DNS edit can send `keep_url: true` with an empty URL to preserve it.
- `managed_dns` means the backend can process DNS packets it captures on port 53. `native_dns` reports active system resolver integration. The isolated Linux namespace supplies its own DNS.
- `capture_backend` reports the effective mode; `capture_selectable` indicates whether the desktop can change it while stopped. Use `{"type":"capture_mode","tun":true}` in an `apply` request to select system TUN.
