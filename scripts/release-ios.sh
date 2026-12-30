#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -s) == Darwin ]] || { echo "Build the iOS app on macOS." >&2; exit 1; }

bash apps/mobile/build.sh ios
app=apps/mobile/ios/generated/DerivedData/Build/Products/Release-iphoneos/WayLine.app
test -x "$app/PlugIns/WayLineTunnel.appex/WayLineTunnel"
out="$PWD/.local/release/ios"
mkdir -p "$out"
stage=$(mktemp -d "$out/stage.XXXXXX")
trap 'rm -rf "$stage"' EXIT
ditto "$app" "$stage/Payload/WayLine.app"
ditto -c -k --keepParent --norsrc "$stage/Payload" "$stage/WayLine-unsigned.ipa"
mv "$stage/WayLine-unsigned.ipa" "$out/"
echo "Unsigned IPA: $out/WayLine-unsigned.ipa"
