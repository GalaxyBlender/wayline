#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -s) == Darwin ]] || { echo "Build the macOS app on macOS." >&2; exit 1; }

out="$PWD/.local/release/macos"
python3 packaging/desktop.py --out "$out"
app="$out/WayLine.app"
codesign --verify --deep --strict "$app"
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/Contents/Info.plist")
pkg="$out/WayLine-$version-macos-$(uname -m).pkg"
pkgbuild --component "$app" --install-location /Applications \
    --identifier dev.wayline.app --version "$version" "$pkg"
echo "Installer: $pkg"
