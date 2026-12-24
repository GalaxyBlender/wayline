# WayLine

[English](README.md) | **简体中文**

WayLine 让你决定每个 Linux 应用如何联网：浏览器走代理，其他应用保持直连，或者完全阻止某个应用联网。

它用 eBPF 按应用接管连接，不需要 TUN 设备，也不会修改系统代理设置。

![规则页，包含浏览器、Git、局域网和遥测的规则](docs/images/rules.zh-CN.png)

## 功能

- **按应用和目标设置规则。** 可以匹配应用、域名、IP 段、端口，或 GFWList 等在线列表。保存前可以先预览规则效果。
- **实时查看连接。** 查看哪个应用连接了哪里、命中了哪条规则、用了多少流量，并从任意连接直接创建规则。
- **支持多种代理协议。** SOCKS5、HTTP CONNECT、Shadowsocks、VMess、VLESS、Trojan、AnyTLS、Hysteria、Hysteria2、TUIC、Snell 和 SSH。粘贴分享链接或手动填写即可添加。
- **配置和订阅。** 分开保存多组代理和规则，并通过订阅链接更新代理。
- **不会悄悄改为直连。** 代理出错时，连接会直接失败，不会绕过代理。
- **应用内更新。** 一键安装新版本，安装前会校验签名。
- **融入桌面。** 界面支持英文、简体中文和繁体中文。在 Omarchy 上可以跟随系统主题，并提供可选的顶栏组件。

## 环境要求

- x86-64 上的 Omarchy 或 Arch Linux
- cgroup v2，以及支持 eBPF 的内核。WayLine 在 Linux 7.3 上测试。

另外提供 Windows 10 及以上、macOS 14 及以上的安装包，目前可以编辑配置和预览规则，还不能分流连接。

## 安装

### Omarchy 和 Arch Linux

从[最新版本](https://github.com/GalaxyBlender/wayline/releases/latest)下载 `.pkg.tar.zst` 文件，在下载目录中安装，并为你的账户启动服务：

```sh
sudo pacman -U wayline-*-x86_64.pkg.tar.zst
systemctl --user enable --now waylined.service
sudo systemctl enable --now "wayline-capture@$(id -u).service"
```

### macOS

从[最新版本](https://github.com/GalaxyBlender/wayline/releases/latest)下载安装包：Apple 芯片选 `macos-aarch64`，Intel 选 `macos-x86_64`。打开后，把 WayLine 移到**应用程序**文件夹。

应用没有使用 Apple 开发者账号签名，第一次打开时会被 macOS 拦截。先在“终端”中运行以下命令放行，再打开应用：

```sh
xattr -dr com.apple.quarantine /Applications/WayLine.app
```

### Windows

从[最新版本](https://github.com/GalaxyBlender/wayline/releases/latest)下载并运行 `setup.exe` 文件。安装程序没有签名，如果出现 SmartScreen 提示，请选择**更多信息 → 仍要运行**。

### 更新

WayLine 启动时会通过 GitHub 检查新版本，之后每天检查一次。在**设置 → 更新**中点击**立即更新**即可安装。

## 开始使用

1. 从应用启动器打开 **WayLine**，或运行 `wayline`。
2. 选择**代理 → 添加代理**，粘贴分享链接。如果使用订阅链接，请点击 WayLine 旁边的 **+**。
3. 选择**规则 → 添加规则**，然后选择应用、目标和出口。
4. 点击电源按钮启动分流，再在应用中打开一个新连接。它会显示在**连接**页，并标明命中的规则。

没有命中任何规则的连接会直连。可以在**规则 → 其他连接**中更改。

## 文档

以下文档为英文。

- [用户指南](docs/user-guide.md)：配置、规则、DNS、顶栏组件、命令行、更新和卸载
- [架构](docs/architecture.md)：各个进程、接管连接的方式，以及 DNS 和路由的设计
- [开发](docs/development.md)：构建、测试、打包和发布

## 参与贡献

在 [Issues](https://github.com/GalaxyBlender/wayline/issues) 中报告问题或提出建议。报告问题时，请附上内核版本和[日志](docs/user-guide.md#files-and-logs)，并删去不想公开的代理地址。

提交 Pull Request 前，请先运行[检查](docs/development.md#checks)。

## 许可证

WayLine 是自由软件，采用 [GPL-3.0-or-later](LICENSE) 许可证。`libs/platform/linux/` 中的 eBPF 程序及其共享数据结构采用 [MIT 许可证](libs/platform/linux/LICENSE)。

代理连接通过 [WayLine libbox](https://github.com/GalaxyBlender/wayline-libbox) 使用 [sing-box](https://github.com/SagerNet/sing-box)，后者有[单独的版权声明和条款](LICENSE.sing-box)。WayLine 与 sing-box 项目没有隶属关系，也未获其认可。
