"""Build a self-contained WayLine desktop development package."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DESKTOP = ROOT / "frontend" / "apps" / "desktop"
BINARIES = ("wayline-desktop", "waylined", "waylinectl")


def build_binaries():
    binaries = {}
    with subprocess.Popen(
        [
            "cargo",
            "build",
            "--locked",
            "--release",
            "-p",
            "wayline-service",
            "--bins",
            "--message-format=json-render-diagnostics",
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        encoding="utf-8",
    ) as build:
        for line in build.stdout:
            message = json.loads(line)
            if message["reason"] == "compiler-message":
                print(message["message"]["rendered"], file=sys.stderr, end="")
            if message["reason"] == "compiler-artifact" and message.get("executable"):
                name = message["target"]["name"]
                if name in BINARIES:
                    binaries[name] = Path(message["executable"])
        if build.wait():
            raise RuntimeError("Could not build WayLine service binaries")
    return binaries


def add_binaries(directory, binaries, suffix):
    executable = directory / f"WayLine{suffix}"
    runner = directory / f"WayLine-ui{suffix}"
    executable.rename(runner)
    shutil.copy2(binaries["wayline-desktop"], executable)
    for name in ("waylined", "waylinectl"):
        shutil.copy2(binaries[name], directory / f"{name}{suffix}")
    return runner


def add_licenses(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for name in ("LICENSE", "LICENSE.sing-box"):
        shutil.copy2(ROOT / name, directory / name)
    for license_file in DESKTOP.glob("LICENSE.*"):
        shutil.copy2(license_file, directory / license_file.name)


def package(target, output, binaries, library):
    with tempfile.TemporaryDirectory(
        prefix="wayline-package-", dir=output.parent
    ) as staging:
        staging = Path(staging)
        generated = staging / "nsh"
        result = staging / "result"
        result.mkdir()
        subprocess.run(
            ["nsh", "package", "--target", target, "--out", generated],
            cwd=DESKTOP,
            check=True,
        )
        if target == "macos":
            bundle = generated / "WayLine.app"
            directory = bundle / "Contents" / "MacOS"
            runner = add_binaries(directory, binaries, "")
            add_licenses(bundle / "Contents" / "Resources" / "Licenses")
            for executable in [
                runner,
                directory / "waylined",
                directory / "waylinectl",
            ]:
                subprocess.run(
                    ["codesign", "--force", "--sign", "-", executable], check=True
                )
            subprocess.run(["codesign", "--force", "--sign", "-", bundle], check=True)
            subprocess.run(
                ["codesign", "--verify", "--deep", "--strict", bundle], check=True
            )
            bundle.rename(result / bundle.name)
        else:
            bundle = generated / "WayLine"
            add_binaries(bundle, binaries, ".exe")
            shutil.copy2(library, bundle / library.name)
            add_licenses(bundle / "licenses")
            bundle.rename(result / bundle.name)
            shutil.make_archive(str(result / "WayLine"), "zip", result, bundle.name)
        result.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="New output directory")
    parser.add_argument(
        "--bin-dir", type=Path, help="Directory of matching prebuilt service binaries"
    )
    args = parser.parse_args()
    targets = {"darwin": ("macos", ""), "win32": ("windows", ".exe")}
    if sys.platform not in targets:
        parser.error("run on the macOS or Windows host you want to package for")
    target, suffix = targets[sys.platform]
    output = args.out.resolve()
    if output.exists():
        parser.error(f"output directory already exists: {output}")
    if args.bin_dir:
        directory = args.bin_dir.resolve()
        binaries = {name: directory / f"{name}{suffix}" for name in BINARIES}
    else:
        binaries = build_binaries()
    for name in BINARIES:
        if name not in binaries or not binaries[name].is_file():
            parser.error(f"missing executable: {name}{suffix}")
    library = None
    if target == "windows":
        # The service links libbox dynamically on Windows.
        source = args.bin_dir or os.environ.get("WLBOX_NATIVE_LIB_DIR", "")
        library = Path(source).resolve() / "wlbox.dll"
        if not library.is_file():
            parser.error(f"missing library: {library}")
    output.parent.mkdir(parents=True, exist_ok=True)
    package(target, output, binaries, library)
    print(f"Built WayLine development package in {output}")


if __name__ == "__main__":
    main()
