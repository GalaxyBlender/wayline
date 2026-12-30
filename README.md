# WayLine

**English** | [简体中文](README.zh-CN.md)

WayLine is a per-app proxy client. You choose which applications use a proxy, which connect directly, and which connections to block.

![The Rules page, with rules for a browser, Git, the local network, and telemetry](docs/images/rules.png)

## Why WayLine

- **Two capture modes.** Linux defaults to eBPF, which leaves your routes and DNS settings alone. Windows and macOS default to [system TUN](docs/user-guide.md#system-tun). TUN changes routing for the whole computer and can change system DNS.
- **No setup in your applications.** Any application can use a proxy, including command-line tools and programs without proxy settings.
- **A route for every app.** Send your browser through one proxy and Git through another, and leave everything else on a direct connection.

## Features

- **Rules** for applications, domains, IP ranges, ports, and online lists such as GFWList. Test a rule before you save it.
- **Live connections** show which app connects where, which rule applied, and how much data it used.
- **Proxy protocols:** SOCKS5, HTTP CONNECT, Shadowsocks, VMess, VLESS, Trojan, AnyTLS, Hysteria, Hysteria2, TUIC, Snell, and SSH.
- **Outbound cores:** Use Automatic or select sing-box or Concord globally and per proxy. See [core selection](docs/core-selection.md) for supported combinations.
- **Share links and subscriptions** add proxies for you and keep them up to date.
- **Profiles** keep separate sets of proxies and rules.
- **DNS** through the system, or encrypted through a proxy.
- **No silent fallback.** When a proxy fails, the connection fails too, instead of going direct.
- **Updates** install from within the app.
- **Languages:** English, Simplified Chinese, and Traditional Chinese.

## Supported systems

| System | Status |
| --- | --- |
| Arch Linux and distributions based on it, x86-64 | Native capture tested on Linux 7.3. Optional system TUN awaits runtime validation |
| Windows 10 or later, x86-64 | Preview. Wintun with administrator approval, awaiting runtime validation |
| macOS 14 or later, Apple silicon and Intel | Preview. utun requires administrator approval. Apple silicon build verified; Intel build and runtime testing pending |
| Android 10+ and iOS 16+, ARM64 | [VPN clients in development](apps/mobile/README.md). Android debug APK built; iOS build and signing pending. Both await device testing |

## Install

Download the file for your system from the [latest release](https://github.com/GalaxyBlender/wayline/releases/latest).

### Linux

In the download folder, install the `.pkg.tar.zst` package:

```sh
sudo pacman -U wayline-*-x86_64.pkg.tar.zst
```

Open WayLine to start its user service. Press the power button to start routing and authorize the capture service if asked. Under **Settings → General**, turn on **Start at login** to start both services in the background. To apply your rules automatically as well, turn on **Start routing at login**.

### Windows

Run the `setup.exe` file. The installer isn't signed, so SmartScreen may appear. Choose **More info → Run anyway**.

### macOS

1. Open the `macos-aarch64` file on Apple silicon, or `macos-x86_64` on Intel.
2. Move WayLine to **Applications**.
3. The app isn't signed with an Apple developer account, so macOS blocks it. Allow it once in Terminal:

   ```sh
   xattr -dr com.apple.quarantine /Applications/WayLine.app
   ```

### Update

WayLine looks for new versions by itself. To install one, choose **Settings → Updates → Update now**.

To remove WayLine, see [Uninstall](docs/user-guide.md#uninstall).

## Get started

1. Open **WayLine**, choose **Proxies → Add proxy**, and paste a share link. For a subscription link, choose **+** next to the WayLine name instead.
2. Choose **Rules → Add rule**, then select an application, a destination, and a route.
3. Press the power button to start routing.
4. Open a new connection in the application. It appears under **Connections** with the rule that applied.

Connections that match no rule go direct. To change this, choose **Rules → Other connections**.

**Settings → Outbound core** sets the default. Use **Proxies → … → Outbound core** to override it for one proxy. A failed connection stays failed. Existing connections keep their core when you change the setting.

The [user guide](docs/user-guide.md) covers profiles, lists, DNS, and the command line.

## Build from source

You need stable [Rust](https://rustup.rs/), [Go](https://go.dev/) 1.26 or later, and [NSH](https://nsh.dev/) 0.11.0 or later (0.11.1 for mobile). Start with a copy of the source:

```sh
git clone https://github.com/GalaxyBlender/wayline.git
cd wayline
```

Run the matching [packaging script](scripts/) from the repository root on the build host listed below. It writes to `.local/release/<platform>/`. These scripts do not install WayLine, start routing, create tags, or publish releases.

### Linux

Install the tools:

```sh
sudo pacman -S --needed base-devel bpf-linker clang cmake go gtk4 libbpf polkit rustup
rustup default stable
rustup toolchain install nightly --component rust-src
```

Build the Arch x86-64 package as a regular user. Install it separately if needed:

```sh
bash scripts/release-linux.sh
sudo pacman -U .local/release/linux/wayline-*-x86_64.pkg.tar.zst
```

Then open WayLine as described under [Install](#linux).

### macOS

You also need Python 3, CMake and the Xcode command-line tools (`xcode-select --install`).

```sh
bash scripts/release-macos.sh
```

The script builds for the current Mac. `.local/release/macos/` contains the ad hoc signed `WayLine.app` and an unsigned `.pkg` installer for `/Applications`.

### Windows

You also need Python 3, the Visual Studio C++ Build Tools, CMake, NASM, LLVM and [Inno Setup](https://jrsoftware.org/isinfo.php) 6. First [build `wlbox.dll`](https://github.com/GalaxyBlender/wayline-libbox/blob/master/docs/platforms.md#windows) from the revision in `Cargo.lock`, then run this in PowerShell with the directory of the DLL:

```powershell
$env:WLBOX_NATIVE_LIB_DIR = "C:\path\to\wlbox"
.\scripts\release-windows.ps1
```

The app and `WayLine-setup.exe` are in `.local/release/windows/`.

These builds include `wayline-tun-helper`. Only the optional native driver or system extension needs [additional signing](docs/development.md#signing). For first use, follow the [isolated VM checklist](docs/development.md#system-tun). Windows packages include the [Wintun license](LICENSE.wintun).

### Android and iOS

See [mobile prerequisites](apps/mobile/README.md) for the SDKs and Rust targets. Both scripts build ARM64 device packages. Sign them before installing.

- **Android (Linux x86-64):** `bash scripts/release-android.sh` produces `.local/release/android/WayLine-release-unsigned.apk` with uncompressed native libraries. For a locally installable debug APK, run `bash apps/mobile/build.sh android`.
- **iOS (macOS):** `bash scripts/release-ios.sh` produces `.local/release/ios/WayLine-unsigned.ipa`. The app and packet tunnel extension each require a provisioning profile.

## Contributing

Report bugs and suggest features in [Issues](https://github.com/GalaxyBlender/wayline/issues). For a bug, include your system version and the [logs](docs/user-guide.md#files-and-logs), and remove any proxy addresses you want to keep private.

To work on the code, see [Development](docs/development.md) and [Architecture](docs/architecture.md). Before you open a pull request, run the [checks](docs/development.md#checks).

## License

WayLine is free software under [GPL-3.0-or-later](LICENSE). The code in `libs/platform/linux/` is under the [MIT license](libs/platform/linux/LICENSE).

Proxy connections use [sing-box](https://github.com/SagerNet/sing-box) through [WayLine libbox](https://github.com/GalaxyBlender/wayline-libbox) or [Concord](https://github.com/concord-net/concord). See the [sing-box terms](LICENSE.sing-box) and [Concord third-party notices](LICENSE.concord-notices). WayLine is not affiliated with or endorsed by the sing-box project.
