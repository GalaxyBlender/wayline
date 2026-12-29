# WayLine

[English](README.md) | **简体中文**

WayLine 是一款分应用代理客户端。你可以决定哪些应用走代理、哪些直连，以及阻止哪些连接。

![规则页，包含浏览器、Git、局域网和遥测的规则](docs/images/rules.zh-CN.png)

## 为什么选择 WayLine

- **Linux 默认原生接管。** 使用 eBPF，不修改路由、DNS 设置或系统代理。开发者也可在[独立的应用网络命名空间](docs/development.md#isolated-linux-tun)中使用 TUN。
- **应用无需任何设置。** 任何应用都可以走代理，包括命令行工具和没有代理选项的程序。
- **每个应用单独选择出口。** 浏览器走一个代理，Git 走另一个，其他应用保持直连。

## 功能

- **规则：** 按应用、域名、IP 段、端口或 GFWList 等在线列表设置，保存前可以先测试效果。
- **实时连接：** 查看哪个应用连接了哪里、命中了哪条规则、用了多少流量。
- **代理协议：** SOCKS5、HTTP CONNECT、Shadowsocks、VMess、VLESS、Trojan、AnyTLS、Hysteria、Hysteria2、TUIC、Snell 和 SSH。
- **出站内核：** 默认自动选择，支持全局指定 sing-box 或 Concord，也可以为单个节点指定内核。支持范围见[内核选择说明](docs/core-selection.md)。
- **分享链接和订阅：** 自动添加代理，并保持更新。
- **多个配置：** 分开保存不同的代理和规则。
- **DNS：** 使用系统 DNS，或通过代理使用加密 DNS。
- **不会悄悄改为直连：** 代理出错时，连接会直接失败，不会绕过代理。
- **应用内更新：** 有新版本时，在应用里就能安装。
- **界面语言：** 简体中文、繁体中文和英文。

## 支持的系统

| 系统 | 状态 |
| --- | --- |
| Arch Linux 及其衍生发行版，x86-64 | 正式支持，在 Linux 7.3 上测试 |
| Windows 10 及以上，x86-64 | 预览版，可以编辑配置和测试规则，下载的版本还不能分流连接 |
| macOS 14 及以上，Apple 芯片和 Intel | 预览版，与 Windows 相同 |
| Android 10 及以上、iOS 16 及以上，ARM64 | [VPN 客户端开发中](apps/mobile/README.md)，原生构建和签名尚未验证 |

## 安装

从[最新版本](https://github.com/GalaxyBlender/wayline/releases/latest)下载对应系统的文件。

### Linux

在下载目录中安装 `.pkg.tar.zst` 软件包：

```sh
sudo pacman -U wayline-*-x86_64.pkg.tar.zst
```

打开 WayLine 时会自动启动用户服务。点击电源按钮开启分流时，如果系统提示授权，请允许启动采集服务。

在**设置 → 常规**中打开**开机启动**，登录后两个服务就会在后台启动。如果还希望自动应用规则，请再打开**登录后自动分流**。

### Windows

运行 `setup.exe` 文件。安装程序没有签名，可能会出现 SmartScreen 提示，请选择**更多信息 → 仍要运行**。

### macOS

1. 打开下载的文件：Apple 芯片选 `macos-aarch64`，Intel 选 `macos-x86_64`。
2. 把 WayLine 移到**应用程序**文件夹。
3. 应用没有使用 Apple 开发者账号签名，会被 macOS 拦截。在“终端”中运行一次以下命令放行：

   ```sh
   xattr -dr com.apple.quarantine /Applications/WayLine.app
   ```

### 更新

WayLine 会自动检查新版本。在**设置 → 更新**中点击**立即更新**即可安装。

要卸载 WayLine，请查看[卸载说明](docs/user-guide.md#uninstall)（英文）。

## 开始使用

1. 打开 **WayLine**，选择**代理 → 添加代理**，粘贴分享链接。如果使用订阅链接，请点击 WayLine 名称旁边的 **+**。
2. 选择**规则 → 添加规则**，然后选择应用、目标和出口。
3. 点击电源按钮启动分流。
4. 在应用中打开一个新连接，它会显示在**连接**页，并标明命中的规则。

没有命中任何规则的连接会直连。可以在**规则 → 其他连接**中更改。

在**设置 → 出站内核**中选择默认内核，在**代理 → … → 出站内核**中单独指定节点。切换只影响新连接。代理失败时不会自动切换内核或改为直连。

配置、列表、DNS 和命令行的用法见[用户指南](docs/user-guide.md)（英文）。

## 从源码构建

需要稳定版 [Rust](https://rustup.rs/)、[Go](https://go.dev/) 1.26 及以上，以及 [NSH](https://nsh.dev/) 0.11.0 及以上。先下载源码：

```sh
git clone https://github.com/GalaxyBlender/wayline.git
cd wayline
```

### Linux

安装构建工具：

```sh
sudo pacman -S --needed base-devel bpf-linker clang cmake go gtk4 libbpf rustup
rustup default stable
rustup toolchain install nightly --component rust-src
```

构建并安装软件包：

```sh
cargo build --workspace --exclude wayline-mobile --release --locked
(cd libs/platform/linux/ebpf && cargo +nightly build --release --locked --target bpfel-unknown-none -Z build-std=core)
(cd frontend/apps/desktop && nsh package --target linux --out ../../../.local/desktop-package)
(cd packaging/arch && makepkg --syncdeps)
sudo pacman -U packaging/arch/wayline-*-x86_64.pkg.tar.zst
```

然后按照[安装](#linux)一节打开 WayLine。

### macOS

还需要 Python 3、CMake 和 Xcode 命令行工具（`xcode-select --install`）。

```sh
python3 packaging/desktop.py --out .local/desktop
open .local/desktop/WayLine.app
```

### Windows

还需要 Python 3、Visual Studio C++ 生成工具、CMake、NASM、LLVM 和 [Inno Setup](https://jrsoftware.org/isinfo.php) 6。先使用 `Cargo.lock` 锁定的版本[构建 `wlbox.dll`](https://github.com/GalaxyBlender/wayline-libbox/blob/master/docs/platforms.md#windows)（英文），再在 PowerShell 中填入 DLL 所在目录并运行：

```powershell
$env:WLBOX_NATIVE_LIB_DIR = "C:\path\to\wlbox"
python packaging/desktop.py --out .local/desktop
```

应用和安装程序在 `.local/desktop` 中。

在 macOS 和 Windows 上分流，还需要 [Apple 或微软的签名](docs/development.md#signing)（英文）。

## 参与贡献

在 [Issues](https://github.com/GalaxyBlender/wayline/issues) 中报告问题或提出建议。报告问题时，请附上系统版本和[日志](docs/user-guide.md#files-and-logs)，并删去不想公开的代理地址。

参与开发请先阅读[开发文档](docs/development.md)和[架构说明](docs/architecture.md)（英文）。提交 Pull Request 前，请运行[检查](docs/development.md#checks)。

## 许可证

WayLine 是自由软件，采用 [GPL-3.0-or-later](LICENSE) 许可证。`libs/platform/linux/` 中的代码采用 [MIT 许可证](libs/platform/linux/LICENSE)。

代理连接使用 [WayLine libbox](https://github.com/GalaxyBlender/wayline-libbox) 封装的 [sing-box](https://github.com/SagerNet/sing-box) 或 [Concord](https://github.com/concord-net/concord)。详见 [sing-box 版权声明和条款](LICENSE.sing-box)及 [Concord 第三方声明](LICENSE.concord-notices)。WayLine 与 sing-box 项目没有隶属关系，也未获其认可。
