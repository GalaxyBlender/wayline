# WayLine

**English** | [简体中文](README.zh-CN.md)

WayLine lets you choose how each Linux application connects to the network. Send your browser through a proxy, keep other apps on a direct connection, or block an app completely.

It captures connections per application with eBPF, so it needs no TUN device and doesn't change your system's proxy settings.

![The Rules page, with rules for a browser, Git, the local network, and telemetry](docs/images/rules.png)

## Features

- **Rules by app and destination.** Match applications, domains, IP ranges, ports, or online lists such as GFWList. Preview a rule before you save it.
- **Live connections.** See which app connects where, which rule applied, and how much data it used. Create a rule from any connection.
- **Many proxy protocols.** SOCKS5, HTTP CONNECT, Shadowsocks, VMess, VLESS, Trojan, AnyTLS, Hysteria, Hysteria2, TUIC, Snell, and SSH. Paste a share link or enter the details.
- **Profiles and subscriptions.** Keep separate sets of proxies and rules, and update proxies from a subscription link.
- **No silent fallback.** When a proxy fails, the connection fails too. It never switches to a direct connection.
- **Updates in the app.** Install new releases with one click, checked against a signature.
- **Desktop integration.** Use the app in English, Simplified Chinese, or Traditional Chinese. On Omarchy, it can follow your theme and adds an optional top bar widget.

## Requirements

- Omarchy or Arch Linux on x86-64
- cgroup v2 and a kernel with eBPF support. WayLine is tested on Linux 7.3.

There are also packages for Windows 10 or later and macOS 14 or later. They can edit profiles and preview rules, but can't route connections yet.

## Install

### Omarchy and Arch Linux

Download the `.pkg.tar.zst` file from the [latest release](https://github.com/GalaxyBlender/wayline/releases/latest). In the download folder, install it and start the services for your account:

```sh
sudo pacman -U wayline-*-x86_64.pkg.tar.zst
systemctl --user enable --now waylined.service
sudo systemctl enable --now "wayline-capture@$(id -u).service"
```

### macOS

Download the `macos-aarch64` file for Apple silicon or `macos-x86_64` for Intel from the [latest release](https://github.com/GalaxyBlender/wayline/releases/latest). Open it and move WayLine to **Applications**.

The app isn't signed with an Apple developer account, so macOS blocks it at first. Allow it in Terminal, then open it:

```sh
xattr -dr com.apple.quarantine /Applications/WayLine.app
```

### Windows

Download and run the `setup.exe` file from the [latest release](https://github.com/GalaxyBlender/wayline/releases/latest). The installer isn't signed. If SmartScreen appears, choose **More info → Run anyway**.

### Updates

WayLine checks GitHub for a new version when it starts and once a day. To install one, choose **Settings → Updates → Update now**.

## Get started

1. Open **WayLine** from your app launcher, or run `wayline`.
2. Choose **Proxies → Add proxy** and paste a share link. To use a subscription link, choose **+** next to WayLine instead.
3. Choose **Rules → Add rule**, then select an application, a destination, and a route.
4. Press the power button to start routing, then open a new connection in the application. It appears under **Connections** with the rule that applied.

Connections that match no rule go direct. Change this under **Rules → Other connections**.

## Documentation

- [User guide](docs/user-guide.md): profiles, rules, DNS, the top bar widget, the command line, updates, and removal
- [Architecture](docs/architecture.md): the processes, how capture works, and the design of DNS and routing
- [Development](docs/development.md): builds, tests, packages, and releases

## Contributing

Report bugs and suggest features in [Issues](https://github.com/GalaxyBlender/wayline/issues). For a bug, include your kernel version and the [logs](docs/user-guide.md#files-and-logs), and remove any proxy addresses you want to keep private.

Before you open a pull request, run the [checks](docs/development.md#checks).

## License

WayLine is free software under [GPL-3.0-or-later](LICENSE). The eBPF programs and their shared data layouts in `libs/platform/linux/` are under the [MIT license](libs/platform/linux/LICENSE).

Proxy connections use [sing-box](https://github.com/SagerNet/sing-box) through [WayLine libbox](https://github.com/GalaxyBlender/wayline-libbox). sing-box has [its own copyright notice and terms](LICENSE.sing-box). WayLine is not affiliated with or endorsed by the sing-box project.
