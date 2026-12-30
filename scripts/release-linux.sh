#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -sm) == "Linux x86_64" && $EUID != 0 ]] || {
    echo "Build the Arch package as a regular user on x86-64 Linux." >&2
    exit 1
}

cargo build --release --locked --bins -p wayline-service -p wayline-linux-helper -p wayline-tun-helper
(
    cd libs/platform/linux/ebpf
    cargo +nightly build --release --locked --target bpfel-unknown-none -Z build-std=core
)
nsh package frontend/apps/desktop --target linux --out .local/desktop-package
export WAYLINE_DESKTOP_BUILD="$PWD/.local/desktop-package/WayLine"
export PKGDEST="$PWD/.local/release/linux"
mkdir -p "$PKGDEST"
cd packaging/arch
makepkg --force --nosign
makepkg --packagelist
