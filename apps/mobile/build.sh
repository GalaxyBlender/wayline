#!/usr/bin/env bash
# Build an ARM64 Android APK or an unsigned iOS device app.
set -euo pipefail
cd "$(dirname "$0")/../.."
platform=${1:-}
out="$PWD/apps/mobile/$platform/generated"
case "$platform" in
  android)
    case "${2:-debug}" in
      debug) task=assembleDebug ;;
      release) task=assembleRelease ;;
      *) echo "Expected android debug or android release" >&2; exit 2 ;;
    esac
    digest=9102f125ad1effbe613f8ba07bb566d066819c179c7f1775907211337ca4e2c8
    runtime=nsh.aar
    target=aarch64-linux-android
    bin="${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64/bin"
    export CC_aarch64_linux_android="$bin/aarch64-linux-android29-clang"
    export CXX_aarch64_linux_android="$bin/aarch64-linux-android29-clang++"
    export AR_aarch64_linux_android="$bin/llvm-ar"
    export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
    export BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="--sysroot=$bin/../sysroot --target=aarch64-linux-android29"
    export BORING_BSSL_RUST_CPPLIB=c++_static
    export CMAKE_TOOLCHAIN_FILE_aarch64_linux_android="$out/android.toolchain.cmake"
    mkdir -p "$out"
    cat > "$CMAKE_TOOLCHAIN_FILE_aarch64_linux_android" <<'CMAKE'
set(ANDROID_ABI arm64-v8a)
set(ANDROID_PLATFORM android-29)
include("$ENV{ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake")
CMAKE
    ;;
  ios)
    digest=3d01eb66dca7d8f3402506ca27c8c5fe0778e7606e972faf5f62d4787e1d6541
    runtime=NativeShell.xcframework
    target=aarch64-apple-ios
    export IPHONEOS_DEPLOYMENT_TARGET=16.0
    # The pinned Concord platform adapter has no system root loader on iOS.
    export WAYLINE_IOS_CA_BUNDLE="$out/cacert-2026-09-25.pem"
    mkdir -p "$out"
    if [[ ! -f $WAYLINE_IOS_CA_BUNDLE ]]; then
      curl -fLsS "https://curl.se/ca/cacert-2026-09-25.pem" -o "$WAYLINE_IOS_CA_BUNDLE.part"
      mv "$WAYLINE_IOS_CA_BUNDLE.part" "$WAYLINE_IOS_CA_BUNDLE"
    fi
    echo "a41b5d356aea97a529fe27e0f7316d2f9d946d75927476cf9cf1b90637d00505  $WAYLINE_IOS_CA_BUNDLE" | shasum -a 256 -c -
    ;;
  *) echo "Usage: bash apps/mobile/build.sh android [debug|release] | ios" >&2; exit 2 ;;
esac

archive="$out/nsh-embed-$platform-0.11.1.zip"
mkdir -p "$out"
if [[ ! -f $archive ]]; then
  curl -fLsS "https://github.com/longbridge/nsh/releases/download/v0.11.1/nsh-embed-$platform.zip" -o "$archive.part"
  mv "$archive.part" "$archive"
fi
if [[ $(shasum -a 256 "$archive" | cut -d' ' -f1) != "$digest" ]]; then
  echo "Unexpected NSH archive checksum: $archive" >&2
  exit 1
fi
unzip -qo "$archive" -d "$out/sdk"
sdk=$(find "$out/sdk" -name "$runtime" -print)
test -e "$sdk"
cp -R "$sdk" "$out/"

assets="$out"
if [[ $platform == android ]]; then assets="$out/assets"; fi
nsh build frontend/apps/mobile --release --out "$assets/nsh"
mkdir -p "$assets/nsh/licenses"
cp LICENSE LICENSE.sing-box LICENSE.concord-notices frontend/apps/desktop/LICENSE.nsh "$assets/nsh/licenses/"

if [[ $platform == android ]]; then
  # Go on Android supports c-shared. Build the exact libbox checkout
  # selected by Cargo and ship it alongside the JNI bridge.
  native=$(cargo metadata --locked --format-version 1 --filter-platform "$target" | python3 -c '
import json, pathlib, sys
manifest, = [p["manifest_path"] for p in json.load(sys.stdin)["packages"] if p["name"] == "libbox-sys"]
print(pathlib.Path(manifest).parents[1] / "native")')
  export WLBOX_NATIVE_LIB_DIR="$out/jniLibs/arm64-v8a"
  mkdir -p "$WLBOX_NATIVE_LIB_DIR" "$out/res/drawable-nodpi"
  cp frontend/apps/desktop/wayline.png "$out/res/drawable-nodpi/"
  CGO_ENABLED=1 GOOS=android GOARCH=arm64 CC="$CC_aarch64_linux_android" \
    go -C "$native" build -buildmode=c-shared -trimpath -tags "$(<"$native/BUILD_TAGS")" \
      -ldflags "$(<"$native/LDFLAGS") -extldflags=-Wl,-soname,libwlbox.so,-z,max-page-size=16384" \
      -o "$WLBOX_NATIVE_LIB_DIR/libwlbox.so" ./cabi
fi
cargo build --lib --locked -p wayline-mobile --target "$target" --release
library="$PWD/target/$target/release/libwayline_mobile.a"
if [[ $platform == android ]]; then
  "$CXX_aarch64_linux_android" -shared -static-libstdc++ -fPIC -Wl,--no-undefined -Wl,-z,max-page-size=16384 \
    -Wl,--exclude-libs,ALL,--gc-sections -Wl,-soname,libwayline_vpn.so \
    apps/mobile/android/bridge.cpp "$library" -L"$WLBOX_NATIVE_LIB_DIR" -lwlbox -llog -ldl -lm -landroid -lz \
    -o "$out/jniLibs/arm64-v8a/libwayline_vpn.so"
  gradle -p apps/mobile/android "$task"
else
  cp "$library" "$out"
  cd apps/mobile/ios
  xcodegen generate
  xcodebuild -project WayLine.xcodeproj -scheme WayLine -configuration Release \
    -destination 'generic/platform=iOS' -derivedDataPath "$out/DerivedData" CODE_SIGNING_ALLOWED=NO build
fi
