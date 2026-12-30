# Development

For the processes, modules, and design decisions, see [Architecture](architecture.md).

## Build

To install the tools and build WayLine, follow [Build from source](../README.md#build-from-source). Cargo downloads [WayLine libbox](https://github.com/GalaxyBlender/wayline-libbox) and builds sing-box from it with Go. Keep the Concord dependencies in `libs/concord/Cargo.toml` and the patches in the root `Cargo.toml` on the same revision.

On Linux, always install the helper and the eBPF programs from the same build.

## Checks

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
(cd frontend/apps/desktop && nsh check)
(cd frontend/apps/mobile && nsh check && nsh test)
```

If you change capture, routing, or DNS, also run the traffic check.

### System TUN

System TUN changes the machine's routing table. Use a disposable VM with its own network, local console and snapshot. Keep the host outside the experiment. A named WayLine instance isolates its configuration only. The namespace check below exercises a different path.

1. Install the package built from this checkout inside the VM. On Linux verify that `/usr/lib/wayline/wayline-tun-helper`, `wayline-tun@.socket` and `wayline-tun@.service` are installed and `/dev/net/tun` exists. Windows and macOS need `wayline-tun-helper` beside `waylined`. Use a single active uplink with a reachable DNS server. Disable other VPNs and automatic routing for the first run.
2. Record routes, DNS and interfaces. On Linux use `ip -4 route`, `ip -6 route` and `resolvectl status` where available. On Windows use `Get-NetRoute` and `Get-DnsClientServerAddress`; on macOS use `netstat -rn` and `scutil --dns`.
3. In the stopped app select **Settings → General → System TUN**, then start routing and authorize the helper. For a manual service launch, `waylined --capture tun` fixes the choice for that process; `wayline-ctl start` requests capture. `wayline-ctl summary` should show `capture_backend: tun` and `engine: running`. Check the two `/1` routes per address family, the original default routes, and `native_dns` against the resolver configuration.
4. Use two applications and controlled TCP, UDP and DNS endpoints. Check both address families, direct, blocked and proxied routes, both cores, proxy hostnames, subscription refresh and connection ownership. Confirm at the endpoints that the service's own traffic leaves via the uplink. Disconnect a proxy and check that its requests fail. Switch networks and check the new uplink or a stopped tunnel.
5. Stop with the power button or `wayline-ctl stop`. Compare routes and DNS with the baseline. Repeat with authorization denied and with the user service interrupted. Check the helper has released the device each time. A listening Linux socket alone does not mean the device is running.

**Recovery inside the VM:** use the local console. Stop routing, quit WayLine and turn off automatic routing. On Linux, `sudo systemctl stop "wayline-tun@$(id -u).socket" "wayline-tun@$(id -u).service"` also withdraws the current authorization. On Windows or macOS quit the bundled app to close its service channel. If settings persist, save diagnostics and revert the VM snapshot. Avoid deleting routes by prefix; another service may own them.

### Isolated Linux TUN

Linux defaults to native eBPF. `waylined --tun-netns-pid PID` instead takes a resident process in a separate network namespace. The service needs permission to enter that namespace and configure a TUN there, access to `/dev/net/tun`, and `ip` on `PATH`. Keep the resident alive. Only application traffic in that namespace enters the device. The service rejects its own network namespace and a target with any interface besides `lo`. Set up the applications' resolver separately; a loopback stub from the service namespace is unreachable there.

The test below checks for separate user, mount and network namespaces and an empty loopback-only network before creating a second, application-only network. It exercises both outbound cores against a local SOCKS peer. It never changes host routes, DNS or system proxies. Run the parent test directly, without setting `WAYLINE_PARENT_NAMESPACES`:

```sh
cargo test --locked -p wayline-service --lib isolated_tun -- --ignored --nocapture
```

The test swaps both cores during a live TCP connection, rebinds a UDP port, sends a late response on the previous association, checks an IPv6 DNS reply and verifies device removal. For a separate measurement of Linux ownership lookups, `cargo test --locked -p wayline-service --lib owner_burst -- --ignored --nocapture` uses eight local sockets and 32 queries. It does not create a TUN device or measure proxy throughput.

For a paired SOCKS5 comparison on Linux, use Python 3.12+, `unshare` with `--map-current-user --keep-caps`, `ip` and `/dev/net/tun`. Run as your regular user. The [comparison](../tests/tun_compare.py) creates private user, mount and network namespaces, checks the interfaces and creates a second network for the application. It fails if the requested core, target address, payload or device cleanup is wrong. Each line of stdout records one trial; isolation diagnostics go to stderr.

```sh
cargo build --release --locked -p wayline-service
python tests/tun_compare.py --rounds 10 --mib 512 > .local/tun-socks.jsonl
```

Read the [measurement limits](core-selection.md#performance-evidence) before using these figures to select a core.

### Mobile hosts

`cargo test -p wayline-mobile` exercises the Rust entry point, private control channel, Android owner protocol and a simulated IP packet on Linux. The [mobile workflow](../.github/workflows/mobile.yml) defines Android debug APK and unsigned iOS device builds. See [host integration](../apps/mobile/README.md) for prerequisites and verification limits.

### Traffic check

This test sends real TCP, UDP, and DNS traffic through the helper, the eBPF programs, and the service. It runs as root in its own network namespace, mount namespace, and cgroup, so it doesn't affect your connections. It needs systemd-resolved, Python 3, and the eBPF programs from the build above.

```sh
cargo build --workspace --locked
sudo unshare -nm sh -c 'ip link set lo up && exec python "$@"' wayline \
  "$PWD/tests/linux_tcp.py" "$PWD/target/debug" \
  "$PWD/libs/platform/linux/ebpf/target/bpfel-unknown-none/release/wayline-ebpf" \
  "$(id -u)" "$(id -g)"
```

SOCKS5 and HTTP CONNECT are always covered. With `wlbox-testpeer`, the test also runs nine imported links on sing-box, then pins Shadowsocks, VLESS over gRPC, Trojan and TUIC to Concord in the same profile. It checks the core recorded for TCP and UDP after each change. Build the test servers in the WayLine libbox checkout pinned by `Cargo.lock` and add the path of the program as the last argument:

```sh
cd native && go build -tags "$(cat BUILD_TAGS)" -ldflags "$(cat LDFLAGS)" -o /tmp/wlbox-testpeer ./tests/testpeer/cmd
```

## Run a second instance

A named instance has its own socket and configuration, so it doesn't touch your normal setup:

```sh
target/debug/waylined --instance check --config /tmp/wayline-check/config.json
target/debug/wayline-ctl --instance check summary
```

To use it from the desktop app, set `WAYLINE_INSTANCE=check` and put the built `wayline-ctl` on `PATH`. On Linux, a named instance needs `--helper` for native capture or a separately authorized socket for system TUN. A named instance can still affect the entire machine. Only run one system TUN at a time.

To test the interface, run `nsh test App.tsx --target linux` from `frontend/apps/desktop` with the same variables, and pass the steps on standard input.

## Work on libbox at the same time

To build with a local checkout of WayLine libbox, add a patch on the command line:

```sh
cargo build --config 'patch."https://github.com/GalaxyBlender/wayline-libbox".libbox.path="../wayline-libbox"'
```

This changes `Cargo.lock`. Don't commit that change. When the libbox change is released, update the tag in `Cargo.toml` instead.

## Windows and macOS

Build and test without the Linux helper:

```sh
cargo test -p wayline-service --locked
```

On Windows, set `WLBOX_NATIVE_LIB_DIR` for this too.

### The Windows driver

This builds the unsigned `target/windows-driver/wayline.sys` on Linux or Windows. It needs `clang-cl` and `lld-link` from LLVM 18 or later, and downloads the Windows Driver Kit:

```sh
python3 packaging/windows_driver.py
```

Windows loads a driver only with a signature from Microsoft, or with a test signature on a test machine. Use a virtual machine for this: a bug in a driver stops the whole system. In the machine:

1. Turn Secure Boot off, run `bcdedit /set testsigning on`, and restart.
2. Create a certificate with `New-SelfSignedCertificate -Type CodeSigningCert`, add it to the trusted root certificates, and sign `wayline.sys` with `Set-AuthenticodeSignature`.
3. Set `WAYLINE_DRIVER` to the full path of the signed `wayline.sys`, and build `wayline-service` and `wayline-windows-helper`. The helper then contains the driver.
4. Put `waylined.exe`, `wayline-ctl.exe`, `wayline-windows-helper.exe`, and `wlbox.dll` in one directory, and run `wayline-windows-helper install`.

The traffic check sends real TCP, UDP, and DNS traffic from test applications. Run it as an administrator with Python 3, with the directory of the programs:

```powershell
python tests\windows_capture.py C:\path\to\programs
```

Also run it with Driver Verifier on (`verifier /standard /driver wayline.sys`) after a change to the driver.

### The macOS extension

```sh
python3 packaging/macos_extension.py
```

macOS loads the extension only as part of an app that is signed with a certificate from Apple. Without one, you can still test its code. This check runs it in a normal program, which gets the connections of test applications from a library that is loaded into them:

```sh
cargo build -p wayline-service --locked
python3 tests/macos_capture.py target/debug
```

It needs a Python that allows such libraries, such as the one from Homebrew. It doesn't cover what macOS does itself: which connections it reports, the permission of the user, and the start of the extension.

### The desktop app

[Building the app](../README.md#build-from-source) bundles the service and system TUN helper. The result is `WayLine.app` with an ad hoc signature, or a `WayLine` folder, a ZIP file, and an installer. The optional native driver and extension require [additional signatures](#signing). Check that the app starts its service and that the service ends with it:

```sh
python3 tests/desktop.py .local/release/macos
# On Windows: python tests/desktop.py .local/release/windows
```

`nsh run` doesn't start the service. Start `waylined` yourself and put `wayline-ctl` on `PATH`.

## Release

Set the version in all of these files:

- `Cargo.toml`
- `libs/platform/linux/abi/Cargo.toml` and `libs/platform/linux/ebpf/Cargo.toml`
- `frontend/apps/desktop/nsh.json` and `frontend/apps/desktop/ext/wayline-native/Cargo.toml`
- `frontend/apps/mobile/nsh.json`, `apps/mobile/android/build.gradle.kts` (`versionName`) and `apps/mobile/ios/project.yml` (`MARKETING_VERSION`). Increase Android `versionCode` and iOS `CURRENT_PROJECT_VERSION` for each distributed build.
- `integrations/omarchy/dev.wayline.bar/manifest.json`
- `packaging/arch/PKGBUILD`

Build once without `--locked` in the root and in `libs/platform/linux/ebpf` to update both `Cargo.lock` files, and `nsh check` in `frontend/apps/desktop` for the one of the native module. Then commit and push. To try the packages first, run the **Release** workflow by hand. It builds everything without publishing.

Then push an annotated tag. Its message becomes the release notes:

```sh
git tag -a v1.2.3
git push origin v1.2.3
```

[The workflow](../.github/workflows/release.yml) tests and builds the packages, signs the list of updates, and publishes the release. Installed apps find it from then on, so test updates to it from an older version.

GitHub cancels a macOS job when no Mac is free for 15 minutes. Choose **Re-run failed jobs** on the workflow run to continue.

### Signing

- **Updates** are signed with the repository secret `UPDATE_KEY`, made with `nsh keygen`. Its public key is in `nsh.json`. Keep a copy of the secret key: without it, installed apps refuse every later release.
- **The macOS app** has an ad hoc signature, so users have to allow it once, and it doesn't contain the network extension. To change both, join the Apple Developer Program and create:
  - A Developer ID Application certificate.
  - The app IDs `dev.wayline.app`, with the capabilities System Extension and Network Extensions, and `dev.wayline.app.capture`, with Network Extensions and the app group `group.dev.wayline.app`.
  - A Developer ID provisioning profile for each of them.

  Then build the app with them, and [notarize](https://nsh.dev/docs/packaging#notarize-and-staple) it. Pack `WayLine.app` again under the same name after stapling.

  ```sh
  python3 packaging/desktop.py --out .local/desktop --sign "Developer ID Application: …" \
    --profile app.provisionprofile --extension-profile extension.provisionprofile
  ```

- **The Windows driver** needs a signature from Microsoft. This takes an EV certificate and an account for the [Windows Hardware Developer Program](https://learn.microsoft.com/windows-hardware/drivers/dashboard/hardware-program-register). Pack the files of the workflow's `unsigned-driver` artifact into a CAB file, sign it with the EV certificate, and submit it for [attestation signing](https://learn.microsoft.com/windows-hardware/drivers/dashboard/code-signing-attestation). Then build the app with the driver that you get back. `--sign` signs the helper and the installer with the same certificate, so that Windows shows your name when it asks the user for permission. It needs `signtool` from the Windows SDK:

  ```powershell
  python packaging/desktop.py --out .local/desktop --driver C:\path\to\wayline.sys --sign "Your Company"
  ```

- **The Windows installer** has no signature without `--sign`, which SmartScreen warns about.
