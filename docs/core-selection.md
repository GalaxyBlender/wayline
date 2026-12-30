# Outbound core selection and per-app routing

Implementation notes and acceptance criteria, 2026-12-29. The fixture results below use WayLine `be83820` on Linux as the baseline.

## Implementation status

- The shared service prepares sing-box and Concord together. `default_core` and the per-node `core` accept `sing_box`, `concord` or `null` (automatic and inherit, respectively). The desktop client can edit both. Configuration, preview and connection reports include the selected core. A subscription refresh carries pins forward with matching node IDs.
- Automatic currently selects Concord for supported VLESS XHTTP nodes and sing-box otherwise. Standard imports still use libbox's outbound representation. The [Concord converter](../apps/service/src/node.rs) checks a subset of SOCKS5, HTTP, Shadowsocks, Trojan, VLESS, Hysteria2 and TUIC options. It rejects one-sided HTTP credentials, explicit plain VLESS UDP and XHTTP ALPN lists that Concord would replace. Conversion failures identify the affected nodes and fields without echoing option values.
- The importer handles plain and Base64 lists of VLESS XHTTP links. A [local HTTP/2 peer](../apps/service/src/capture/tests.rs) verifies the VLESS header, paths, payloads and replies for `stream-one`, `stream-up` and `packet-up`. Independent server interoperability and performance qualification remain open.
- Linux keeps native eBPF by default. The optional [system TUN](development.md#system-tun) and [isolated application namespace](development.md#isolated-linux-tun) share the packet stack. Up to 32 queued packets share one socket table snapshot and descriptor scan. The kernel socket inode separates UDP associations across port reuse, and the relay checks the old descriptor before delivering a reply.
- With native Linux capture, the [traffic check](development.md#traffic-check) passed TCP and UDP through both cores for Shadowsocks AES-128-GCM, VLESS over gRPC, Trojan and TUIC against local libbox servers. Those fixtures exercise IPv4, IPv6, request half-close and loss of the proxy server. The TLS fixtures use self-signed certificates with verification disabled, so they do not qualify platform trust stores.
- Windows and macOS default to [system TUN](architecture.md#system-tun) and retain the native backends. The elevated helper uses Concord's device and selected [route operations](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/crates/tun/src/route/desktop.rs). The user service binds its sockets and both cores to the uplink. Runtime validation of system routing, ownership, DNS and cleanup remains open on all desktop platforms. The measurements below use the isolated Linux path or upstream fixtures.
- The [mobile projects](../apps/mobile/README.md) embed the shared NSH UI via `wayline.vpn`. Linux tests exercise the Rust control stream, packet bridge, UID separation and device-wide rule restrictions. Headless UI tests simulate the two hosts. Native packaging, platform DNS behavior, signing and device validation remain open. The UI supports a subset of the desktop editors. Android can recheck the package before delivery, but cannot detect every same-UID socket replacement.

The acceptance checks at the end of this document are targets. The neutral node model, typed application selectors, complete platform capability checks, system resolver attribution and the full performance matrix remain unfinished. Keep the current core preference until the comparison criteria below are met.

## Recommendation

Default to **Automatic**. Choose one outbound implementation per node when preparing a configuration revision. A profile can use both cores. Keep the existing [WayLine policy](../libs/policy/src/matcher.rs) responsible for choosing a route. The capture mode determines how a flow enters WayLine. It constrains an outbound only when the platform requires something specific, such as protecting its sockets from capture.

1. A node can inherit the app default or pin sing-box or Concord. The app default can be Automatic, sing-box or Concord. A pin takes precedence. Show the effective core and the reason in the editor, preview and connection log.
2. Check the complete node: version, transport, security settings, DNS behavior, required TCP/UDP support and platform socket controls. Include proxies used for [DNS, downloads and subscriptions](../apps/service/src/subscriptions.rs#L113-L149), even across profiles. Reject unsupported explicit choices and list the affected nodes and fields. Never include secrets in a diagnostic.
3. In Automatic, use the only eligible core when there is one. If both qualify, prefer sing-box for existing configurations until a WayLine comparison justifies a more specific choice. If neither qualifies, reject activation. Store pins separately from provider data so [subscription refreshes](../apps/service/src/subscriptions.rs#L16-L42) preserve them by stable node ID.
4. Prepare the rules and outbound handles together, then [publish one revision](../apps/service/src/server.rs#L73-L113). An established flow keeps its original handle across a core change. A dial failure ends that flow. Never retry it through another core or direct. When capture itself must restart, report the interruption and restore the previous routes and DNS on failure.

### Why the transport matters

An isolated Linux instance checked six fixture URLs with [`validate_proxy_address`](../apps/service/src/control.rs) at the original baseline. These checks cover import and validation only. The Concord findings come from reading [v0.1.1+3](https://github.com/concord-net/concord/tree/fcd534e14290150415c52bff02509ad330499105). An adapter must reject a conversion that silently changes the requested transport or security settings, even if the core accepts the converted node.

| Fixture | Original baseline | Implication for Automatic |
| --- | --- | --- |
| SOCKS4, SOCKS4a | Accepted, local and remote DNS respectively | Keep [sing-box](https://github.com/GalaxyBlender/wayline-libbox/blob/v0.1.1/native/internal/importer/links.go#L508-L525). Concord lists [SOCKS5](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/crates/config/src/proxy/parse.rs#L30-L61). |
| Trojan with HTTP transport | Preserved `http` | Use sing-box. [Concord's parser](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/crates/config/src/proxy/parse.rs#L342-L353) maps HTTP and H2 to TCP for Trojan. |
| VLESS with XHTTP | `unsupported_proxy` | The [current importer](https://github.com/GalaxyBlender/wayline-libbox/blob/v0.1.1/native/internal/importer/options.go#L158-L166) rejects XHTTP. Preserve the options during import and qualify [Concord's XHTTP implementation](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/crates/proxy/src/link.rs#L376-L384) against a compatible server. |
| SOCKS5h, VLESS over WebSocket | Accepted | Compare both after testing remote DNS and transport behavior. |

## Performance evidence

WayLine pins [WayLine libbox v0.1.1](../Cargo.lock), which builds [sing-box v1.14.10](https://github.com/GalaxyBlender/wayline-libbox/blob/4d023391c03a971a2dd7c0b25637fbf1e82a3c77/native/go.mod#L5-L9). `waylined` handles [capture, routing and relay](architecture.md#processes). It calls the [dialer](../apps/service/src/upstream.rs) in process for proxied TCP and UDP. Direct TCP bypasses both proxy cores.

### WayLine on Linux: SOCKS5 through TUN

[Raw trials](tun-socks-linux.jsonl) · [Reproduction](development.md#isolated-linux-tun) · 2026-12-29

The same release binary ran against a loopback SOCKS5 peer on an Intel Core i7-11700 (8 cores, 16 threads, no CPU pinning), x86-64 Linux 7.3.10-6-omarchy. This build included the UDP queue fix and preceded the single-value ALPN and gRPC shutdown fixes. The starting core alternated over ten pairs. Each trial started a fresh service, checked the core and payload, and timed one 512 MiB download and 100 serial echoes per protocol after discarding the first echo. TCP echoes were 64 bytes, UDP echoes 1,200 bytes. The 64-packet UDP burst was separate.

| Metric | sing-box | Concord | Concord / sing-box (95% interval) |
| --- | ---: | ---: | ---: |
| Download (MiB/s) | 754.2 | 1,496.4 | 1.953 (1.665–2.207) |
| Daemon CPU during download (s/GiB) | 3.03 | 0.60 | 0.214 (0.188–0.250) |
| Peak daemon RSS (KiB) | 45,068 | 41,944 | 0.932 (0.913–0.940) |
| TCP echo p50 (µs) | 82 | 40.5 | 0.513 (0.413–0.802) |
| TCP echo p99 (µs) | 286 | 105.5 | 0.327 (0.246–0.434) |
| UDP echo p50 (µs) | 8,819 | 8,402.5 | 0.907 (0.855–0.997) |
| UDP echo p99 (µs) | 13,771.5 | 11,726.5 | 0.884 (0.693–1.061) |
| Burst packets lost (total) | 0/640 | 0/640 | — |

Each core column shows the median of the ten trial values unless marked total. The last column uses the median of the ten within-pair ratios and percentile bootstrap intervals (100,000 resamples of ten pairs, Python `random.Random(20261229)` in table order). A lower ratio favors Concord for cost and latency; a higher ratio favors it for throughput.

Concord delivered more bytes per second in every pair. Both cores slowed down in the last two pairs, which are included. UDP latency includes Linux ownership scans, and the p99 interval includes a tie. These short local transfers do not cover connection setup, sustained load, uploads, concurrent streams, native capture or encrypted proxy protocols. Automatic selection remains unchanged.

### Linux TUN queue regression

The [isolated test](development.md#isolated-linux-tun) sends 64 UDP datagrams to a single destination after establishing an association. On the debug build, both cores lost 48 of 64 packets in one run with the original eight-slot queue. A single ownership batch could enqueue 32 packets before the relay had a chance to run. Sizing the queue for a whole batch brought loss to zero in the same check. Native capture retains its original queue size.

### Upstream measurements

The [libbox checks](https://github.com/GalaxyBlender/wayline-libbox/blob/v0.1.1/docs/development.md#checks) test behavior. The [sing-box benchmark](https://github.com/SagerNet/sing-box/blob/v1.14.10/cmd/internal/tun_bench/main.go#L47-L91) compares TUN stacks and MTUs.

The [report shipped with Concord v0.1.1+3](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/docs/performance.md#L37-L50) covers **pre-release builds of 0.1.0**. Its [headline figures](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/README.md#L3-L7) (+16% throughput, −31% CPU, −56% memory) combine platforms and reference cores. The Linux and macOS [SOCKS5 port tests](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/docs/performance.md#L8-L26) compare against mihomo v1.19.33. The [Android phone tests](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/docs/performance.md#L293-L315) include a comparison with the sing-box app v1.15.0-alpha.13.

The desktop comparisons against sing-box include the entire TUN path in ARM64 virtual machines. Each row gives Concord's change relative to sing-box on that platform.

| TUN workload | sing-box | Throughput | CPU per unit of work | Peak memory |
| --- | --- | ---: | ---: | ---: |
| [Linux](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/docs/performance.md#L128-L156), direct only | v1.15.0-alpha.13 | +30% | −12% | −64% |
| [macOS](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/docs/performance.md#L186-L222), direct, Shadowsocks 2022 and SOCKS5 | v1.15.0-alpha.17 | +2% | −11% | −46% |
| [Windows](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/docs/performance.md#L224-L260), same three routes | v1.15.0-alpha.17 | +5% | −13% | −67% |

These [geometric means](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/README.md#L30-L50) include ties and regressions. Throughput combines byte and transaction rates. CPU covers the core process alone. On macOS and Windows, a proxy result counts as a win or loss only if the difference exceeds 10% and the 95% bootstrap interval excludes zero change.

On Windows, every rate was a tie. UDP CPU per GB fell 39.4% with Shadowsocks 2022 and rose 19.6% with SOCKS5. On macOS, Shadowsocks 2022 handled 30.3% more transactions per second with 17.6% lower p99 latency (64 bytes each way, three rounds). Bulk TCP rates tied for both proxies on both systems.

On [Android](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/docs/performance.md#L293-L315), Concord reported 61.4% less CPU per GB of Hysteria2 downloads and 25.0% less for TUIC against the sing-box app. Wi-Fi limited throughput. Prioritize these two protocols for evaluation. A mobile build that links both runtimes needs its own memory measurements.

The [report](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/docs/performance.md#L370-L406) omits links with added delay or loss. It gives ratios and explains how to generate `results.json` but supplies no trial files to check the intervals independently.

## How to compare in WayLine

1. Run the same release binary twice, pinning a different core each time. Record both core revisions, build flags, host and CPU allocation. Hold capture and policy constant within each pair. Run native capture and TUN separately.
2. Reuse the isolated [Linux traffic check](development.md#traffic-check) and the same [local proxy servers](https://github.com/GalaxyBlender/wayline-libbox/blob/v0.1.1/native/tests/testpeer/testpeer.go#L111-L139). Verify the route and payload first. Keep direct as a control. Test SOCKS5, Shadowsocks AES-128-GCM, Trojan over TLS, VLESS, Hysteria2 and TUIC separately.
3. Add timed runs for fresh connections (16 at a time), one and eight TCP streams in each direction, and 1,200-byte UDP echoes with 64 in flight. Alternate order for ten paired rounds, restarting each daemon and warming up for 2 seconds before measuring for 10 seconds.
4. Save each trial's throughput, connection and echo p50/p99 latency, loss, errors, daemon CPU per GB and peak RSS. Report paired ratios with 95% bootstrap intervals per workload.
5. Proposed threshold to change a preference: equal behavior, no additional errors or loss, at least a 10% improvement in the chosen primary metric with a 95% interval excluding a tie, and no regression over 5% in p99 latency, throughput, CPU cost or peak memory on the other workloads. Repeat on the target platform. Defer mobile performance decisions until device measurements are available.

## Per-app rules in the first release

Enable app selectors whenever the current capture session can identify owners. Persist a process name or executable path on desktop, a package name on Android, and a signing identifier on managed iOS. Keep PID, process start time, UID and user scope as runtime evidence. Use the same matcher for preview, DNS planning and live flows.

| Platform | Target default capture | How to identify an app |
| --- | --- | --- |
| Linux | Native eBPF | Keep [native ownership](architecture.md#linux). For optional TUN, use [socket diagnostics](https://man7.org/linux/man-pages/man7/sock_diag.7.html) and verify the socket holder in `/proc`. |
| Windows | TUN | Use [TCP](https://learn.microsoft.com/en-us/windows/win32/api/tcpmib/ns-tcpmib-mib_tcprow_owner_pid) and [UDP](https://learn.microsoft.com/en-us/windows/win32/api/udpmib/ns-udpmib-mib_udprow_owner_pid) owner tables. UDP gives only the local endpoint and PID. Retain native WFP where signed. |
| macOS | TUN | Check socket tables and process descriptors under the [available permissions](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/crates/platform/src/owner/darwin.rs#L154-L180). Retain the signed transparent proxy option. |
| Android | TUN | On Android 10+, the active VPN can [query the TCP/UDP owner UID](https://developer.android.com/reference/android/net/ConnectivityManager#getConnectionOwnerUid(int,%20java.net.InetSocketAddress,%20java.net.InetSocketAddress)). Resolve [package names](https://developer.android.com/reference/android/content/pm/PackageManager#getPackagesForUid(int)), accounting for shared UIDs and [visibility](https://developer.android.com/training/package-visibility). |
| iOS | TUN | Use [source app metadata](https://developer.apple.com/documentation/networkextension/neflowmetadata) only in [managed per-app VPN mode](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment). Hide app selectors in ordinary device-wide VPN mode. |

Distinguish an unsupported selector from a lookup failure. Show incompatible imported rules before activation and require explicit resolution. On a supported system, use the full flow tuple where available. Treat multiple plausible owners, missing permissions and expired identities as unknown. If the missing identity could change the selected route, fail that flow with a visible reason. Otherwise apply the unambiguous route. Keep system resolver traffic separate from app identity; the [current DNS cache](../apps/service/src/capture/dns.rs#L46-L75) assumes a process. Test two apps contacting the same address, port reuse, shared UIDs and DNS answers shared by the OS.

## Implementation order and acceptance checks

1. **Prove integration.** Pin Concord and verify its [dependency patches](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/Cargo.toml#L340-L355) at the [Cargo workspace root](https://doc.rust-lang.org/cargo/reference/overriding-dependencies.html#the-patch-section). Exercise [one outbound](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/crates/proxy/src/build.rs#L12-L23) with TCP and UDP and a packet round trip through [`Device`, `NetStack` and `FlowSink`](https://github.com/concord-net/concord/blob/fcd534e14290150415c52bff02509ad330499105/crates/tun/src/lib.rs#L21-L35). Confirm the two cores can coexist in a build.
2. **Extract the shared runtime.** Move configuration, orchestration and flow handling out of [the desktop binary](../apps/service/src/main.rs). Introduce typed node and app selectors. Keep credentials out of policy, history and exports. Preserve Linux native behavior in the [control](../apps/service/tests/control.rs) and [traffic](../tests/traffic.py) tests.
3. **Add both adapters and selection.** Test manual pins, mixed subscriptions, reload with open connections, bad credentials, UDP, DNS, downloads and probes. Require preview and the actual dialer to agree. Run the native comparison first and repeat it with each TUN implementation as it becomes available.
4. **Add TUN and desktop ownership.** Use a single flow interface for native capture and TUN. Keep privileged device and route management separate from credentials. Verify IPv4/IPv6, self-exclusion of both cores, direct sockets and DNS, network changes, user scope, and cleanup after failure. Test Linux first, then [signed Wintun](https://www.wintun.net/) and [privileged macOS utun](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/if_utun.c).
5. **Add mobile hosts and UI.** Share client models and editors. Run the runtime in [Android's VPN service](https://developer.android.com/develop/connectivity/vpn) or the [iOS packet tunnel extension](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider), independent of the foreground UI. Verify Android socket protection and bridge Apple's public packet interface to the stack. Check the intended routing, filtering and DNS behavior against [TN3120](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers) before enabling each feature. Build Android and iOS targets in CI, exercise simulated packet flows and UI reconnection, and track signing and real-device checks separately.
