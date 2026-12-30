#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

bash apps/mobile/build.sh android release
apk=apps/mobile/android/build/outputs/apk/release/WayLine-release-unsigned.apk
"${ANDROID_HOME:?Set ANDROID_HOME}/build-tools/35.0.0/zipalign" -c -P 16 4 "$apk"
mkdir -p .local/release/android
cp "$apk" .local/release/android/
echo "Unsigned APK: .local/release/android/${apk##*/}"
