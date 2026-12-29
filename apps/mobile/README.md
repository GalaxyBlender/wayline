# Mobile host integration

The NSH app in `frontend/apps/mobile` uses the `wayline.vpn` host channel for consent, start, stop and requests. The VPN host owns the runtime. Closing the UI leaves the worker running. Each host gives `wayline_run` ownership of the packet descriptor, a private control stream and, on Android, a separate owner query stream. Close the other end of the control stream to stop the worker. The UI can edit rules and nodes while the VPN is connected. A new profile initially routes directly.

From `frontend/apps/mobile`, run `nsh check` and `nsh test` to exercise the UI with simulated host replies. From the repository root, `cargo test -p wayline-mobile` exercises the worker on Linux. Both platform builds require Rust with the target below, Go and NSH 0.11.1. The [build script](build.sh) verifies the pinned NSH embed archive and builds the shared UI and Rust library. The [CI workflow](../../.github/workflows/mobile.yml) defines native build checks. APK and extension builds still need verification on their respective toolchains. No step installs or starts a VPN.

## Android

Run `bash apps/mobile/build.sh android` on Linux x86-64 with `aarch64-linux-android`, JDK 17, Gradle 8.11.1, Android SDK 35 and the NDK (`ANDROID_HOME`, `ANDROID_NDK_HOME`). The Gradle project targets Android 10+ ARM64. Look for a debug APK under `android/build/outputs/apk/debug/`. The activity embeds `NshView` from `nsh.aar`. The VPN service loads `libwayline_vpn.so`, built from the JNI bridge and the Rust static library.

The service excludes its own package before establishing the device. Ownership queries use the full TCP or UDP tuple and accept a single package matching the system UID name. Missing visibility or ambiguous UIDs can prevent a match. The worker rechecks the package and UID before returning a datagram. It cannot distinguish a socket rebound to the same endpoint by the same UID. A broken owner channel ends the VPN session. Package visibility, foreground service behavior, DNS and network changes need device validation.

## iOS

Run `bash apps/mobile/build.sh ios` on macOS with `aarch64-apple-ios`, Xcode and XcodeGen. The [project definition](ios/project.yml) builds an unsigned iOS 16+ device app under `ios/generated/DerivedData/Build/Products/Release-iphoneos/`. The app embeds `NshAppView` and a `.tunnel` extension. Only the extension links `libwayline_mobile.a`. Both targets need signing profiles with the Network Extension entitlement before installation.

The provider exchanges IP datagrams with the Rust stack through `packetFlow`. It opens its own private configuration directory. The app uses provider messages to request snapshots and edits. Device-wide routing disables app-specific rules. Managed per-app VPN, Apple distribution approval and device testing remain separate work.

Concord's pinned iOS adapter returns no system roots. The build script verifies the SHA-256 of [the Mozilla CA bundle distributed by curl](https://curl.se/docs/caextract.html) and sets `WAYLINE_IOS_CA_BUNDLE` for the extension build. Review the dated bundle and its digest together when updating Concord.

## DNS limitations

Neither host currently sets a system VPN resolver. WayLine handles DNS packets delivered to the tunnel on port 53. Private DNS, system resolver caches and queries made by a separate system process may bypass application-specific domain matching. Do not rely on these development builds for device-wide DNS enforcement.
