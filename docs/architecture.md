# Architecture

## Processes

```text
desktop app ──┐
bar widget  ──┼── wayline-ctl ── control socket ── waylined ── libbox ── proxies
command line ─┘                                       │
                                                capture socket
                                                      │
                                            wayline-linux-helper ── eBPF programs
```

- **`waylined`** runs as your user. It holds the configuration, decides the route of each connection, and relays it.
- **`wayline-linux-helper`** runs as root and does one job: it attaches the eBPF programs to one user's cgroup and tells `waylined` where a captured connection was going. It never sees rules, proxies, or credentials.
- **`wayline-ctl`** sends requests to `waylined`. The desktop app and the bar widget use it too.
- **The desktop app** starts its own `waylined` on Windows and macOS and stops it when you quit. On Linux, systemd runs the service.
- **[WayLine libbox](https://github.com/GalaxyBlender/wayline-libbox)** runs inside `waylined` and makes every proxied connection. It is a separate project that other applications can use.

## Source layout

| Path | Contents |
| --- | --- |
| `apps/service/` | `waylined` and `wayline-ctl` |
| `apps/linux-helper/` | The privileged helper, and the hook for the system resolver |
| `libs/policy/` | Configuration, rules, and list parsing, with no platform code |
| `libs/platform/linux/abi/` | Data layouts and the protocol shared by the helper, the service, and eBPF |
| `libs/platform/linux/ebpf/` | The eBPF programs, in their own workspace |
| `frontend/apps/desktop/` | The desktop app, built with [NSH](https://nsh.dev/) |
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
| `upstream` | Opens connections, directly or through libbox |

Windows and macOS use `capture/unsupported.rs`, so the rest of the service is the same everywhere. A new platform adds a `Capture` type with the same methods.

## Capture

The eBPF programs run when an application opens a connection. They record the original destination and redirect the connection to a local port of `waylined`. The service asks the helper for that destination, finds the process, and evaluates the rules.

- Capture covers one user and one cgroup. The helper and the service must share a network namespace.
- Sockets that were already open, multicast discovery, and IPv6 link-local destinations aren't captured.
- **Bypass localhost connections** applies in the eBPF programs, before a connection is recorded. Applications get the kernel's own errors for local services.
- **Direct** connections still pass through the relay, so they appear under **Connections**.
- The helper checks the name of the capture map and refuses an eBPF object from another version.

When the service stops or loses the helper, the eBPF programs detach and new connections take their normal route. **Block** rules stop working too, so don't use WayLine as a firewall.

## Proxied connections

`upstream.rs` opens every proxied connection through a libbox dialer in the same process, including downloads, encrypted DNS, and proxy tests. The dialer opens no listening port.

A configuration change replaces the rules and the dialer together. A connection never combines a decision from one configuration with a proxy from another, and open connections finish on the dialer they started with.

If a proxy rejects a connection or can't be reached, the connection closes. Its record keeps the route and the error.

Most protocols other than SOCKS5, HTTP CONNECT, and Trojan can't signal the end of a request while the response is still arriving. For these, the relay keeps reading and closes the connection after 30 seconds without data.

## DNS

WayLine captures DNS over TCP and UDP on port 53. Where the kernel supports it, a hook on Unix sockets also covers lookups through systemd-resolved, without changing the system's resolver settings. `wayline-ctl summary` reports this as `native_dns`.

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
- A failed request returns an English `error` and a stable `code`. Clients translate the code. `libs/policy/src/error.rs` lists all of them.
- Replies never contain proxy credentials or subscription links, except when you check a link that you just entered.
