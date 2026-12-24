# Development

For the processes, modules, and design decisions, see [Architecture](architecture.md).

## Requirements

| For | You need |
| --- | --- |
| Service and helper | Stable Rust, Go 1.26 or later, Clang, libbpf |
| eBPF programs | Nightly Rust with `rust-src`, and [`bpf-linker`](https://github.com/aya-rs/bpf-linker) |
| Desktop app | [NSH](https://nsh.dev/) 0.11.0 or later, GTK 4 |
| Arch package | `base-devel` |

Cargo downloads [WayLine libbox](https://github.com/GalaxyBlender/wayline-libbox) and builds sing-box from it with Go.

## Build the Arch package

Run these commands from the repository root:

```sh
cargo build --workspace --release --locked
(cd libs/platform/linux/ebpf && cargo +nightly build --release --locked --target bpfel-unknown-none -Z build-std=core)
(cd frontend/apps/desktop && nsh package --target linux --out ../../../.local/desktop-package)
(cd packaging/arch && PKGDEST="$PWD/../../.local" makepkg)
```

The package is in `.local/`. To install it, follow the [README](../README.md#install). Always install the helper and the eBPF programs from the same build.

## Checks

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
(cd frontend/apps/desktop && nsh check)
```

If you change capture, routing, or DNS, also run the traffic check.

### Traffic check

This test sends real TCP, UDP, and DNS traffic through the helper, the eBPF programs, and the service. It runs as root in its own network namespace, mount namespace, and cgroup, so it doesn't affect your connections. It needs systemd-resolved, Python 3, and the eBPF programs from the build above.

```sh
cargo build --workspace --locked
sudo unshare -nm sh -c 'ip link set lo up && exec python "$@"' wayline \
  "$PWD/tests/linux_tcp.py" "$PWD/target/debug" \
  "$PWD/libs/platform/linux/ebpf/target/bpfel-unknown-none/release/wayline-ebpf" \
  "$(id -u)" "$(id -g)"
```

SOCKS5 and HTTP CONNECT are always covered. To cover the other protocols, build the test servers in a checkout of WayLine libbox and add the path of the program as the last argument:

```sh
cd native && go build -tags "$(cat BUILD_TAGS)" -ldflags "$(cat LDFLAGS)" -o /tmp/wlbox-testpeer ./tests/testpeer/cmd
```

## Run a second instance

A named instance has its own socket and configuration, so it doesn't touch your normal setup:

```sh
target/debug/waylined --instance check --config /tmp/wayline-check/config.json
target/debug/wayline-ctl --instance check summary
```

To use it from the desktop app, set `WAYLINE_INSTANCE=check` and put the built `wayline-ctl` on `PATH`. A named instance captures connections only if you pass `--helper` with the path of a helper's socket.

To test the interface, run `nsh test App.tsx --target linux` from `frontend/apps/desktop` with the same variables, and pass the steps on standard input.

## Work on libbox at the same time

To build with a local checkout of WayLine libbox, add a patch on the command line:

```sh
cargo build --config 'patch."https://github.com/GalaxyBlender/wayline-libbox".libbox.path="../wayline-libbox"'
```

This changes `Cargo.lock`. Don't commit that change. When the libbox change is released, update the tag in `Cargo.toml` instead.

## Windows and macOS

The service, the command line, and the desktop app run on Windows and macOS, but capture isn't available there. You can edit the configuration and preview rules.

Build and test without the Linux helper:

```sh
cargo test -p wayline-service --locked
```

On Windows, first [build the libbox DLL](https://github.com/GalaxyBlender/wayline-libbox/blob/master/docs/platforms.md#windows) and set `WLBOX_NATIVE_LIB_DIR` to its directory.

To build the app with the service inside, run this on the target system:

```sh
python3 packaging/desktop.py --out .local/desktop
```

You need Rust, NSH, and Python 3, with Go and the Xcode command-line tools on macOS, or the Visual Studio C++ Build Tools and Inno Setup 6 on Windows. The result is `WayLine.app` with an ad hoc signature, or a `WayLine` folder, a ZIP file, and an installer.

Then check that the app starts its service and that the service ends with it:

```sh
python3 tests/desktop.py .local/desktop
```

`nsh run` doesn't start the service. Start `waylined` yourself and put `wayline-ctl` on `PATH`.

## Release

Set the version in all of these files:

- `Cargo.toml`
- `libs/platform/linux/abi/Cargo.toml` and `libs/platform/linux/ebpf/Cargo.toml`
- `frontend/apps/desktop/nsh.json`
- `integrations/omarchy/dev.wayline.bar/manifest.json`
- `packaging/arch/PKGBUILD`

Build once without `--locked` in the root and in `libs/platform/linux/ebpf` to update both `Cargo.lock` files, then commit and push. To try the packages first, run the **Release** workflow by hand. It builds everything without publishing.

Then push an annotated tag. Its message becomes the release notes:

```sh
git tag -a v1.2.3
git push origin v1.2.3
```

[The workflow](../.github/workflows/release.yml) tests and builds the packages, signs the list of updates, and publishes the release. Installed apps find it from then on, so test updates to it from an older version.

GitHub cancels a macOS job when no Mac is free for 15 minutes. Choose **Re-run failed jobs** on the workflow run to continue.

### Signing

- **Updates** are signed with the repository secret `UPDATE_KEY`, made with `nsh keygen`. Its public key is in `nsh.json`. Keep a copy of the secret key: without it, installed apps refuse every later release.
- **The macOS app** has an ad hoc signature, so users have to allow it once. To avoid that, join the Apple Developer Program, sign with a Developer ID certificate, and notarize the app ([guide](https://nsh.dev/docs/packaging#sign-notarize-and-distribute)).
- **The Windows installer** has no signature, which SmartScreen warns about.
