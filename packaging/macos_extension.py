"""Builds the network extension for the processor of this Mac.

The result is unsigned. macOS loads it only as part of an app that is signed
with a certificate from Apple.
"""

import argparse
import json
import platform
import plistlib
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "libs/platform/macos/extension"
VERSION = json.loads((ROOT / "frontend/apps/desktop/nsh.json").read_text())["version"]


def build(output: Path) -> Path:
    info = plistlib.loads((SOURCE / "Info.plist").read_bytes())
    identifier = info["CFBundleIdentifier"]
    # macOS replaces an active extension only if the version differs.
    info["CFBundleShortVersionString"] = info["CFBundleVersion"] = VERSION
    bundle = output / f"{identifier}.systemextension"
    shutil.rmtree(bundle, ignore_errors=True)
    contents = bundle / "Contents"
    program = contents / "MacOS" / info["CFBundleExecutable"]
    program.parent.mkdir(parents=True)
    (contents / "Info.plist").write_bytes(plistlib.dumps(info))
    target = f"{platform.machine()}-apple-macosx{info['LSMinimumSystemVersion']}"
    command = ["swiftc", "-swift-version", "6", "-O", "-warnings-as-errors"]
    command += ["-module-name", "WayLineCapture", "-target", target]
    command += ["-framework", "NetworkExtension", "-lbsm", "-o", program]
    subprocess.run([*command, *sorted(SOURCE.glob("*.swift"))], check=True)
    return bundle


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "target/macos-extension")
    print(build(parser.parse_args().output))


if __name__ == "__main__":
    main()
