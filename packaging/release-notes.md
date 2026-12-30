
## Download

| System | File |
| --- | --- |
| Omarchy, Arch Linux (x86-64) | `wayline-…-x86_64.pkg.tar.zst` |
| Windows 10 or later (x86-64) | `WayLine-…-windows-x86_64-setup.exe` |
| macOS 14 or later, Apple silicon | `WayLine-…-macos-aarch64.tar.gz` |
| macOS 14 or later, Intel | `WayLine-…-macos-x86_64.tar.gz` |

The app uses the other files to update itself.

**System TUN is experimental.** Windows and macOS select it by default. Linux defaults to native eBPF. Starting TUN requires administrator authorization and changes routes and DNS for the computer. Use an isolated VM for initial validation.

**macOS:** the app isn't signed with an Apple developer account, so macOS blocks it the first time. Move WayLine to Applications, then run this in Terminal:

```sh
xattr -dr com.apple.quarantine /Applications/WayLine.app
```

**Windows:** the installer isn't signed. If SmartScreen appears, choose **More info → Run anyway**.
