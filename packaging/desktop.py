"""Build the WayLine app for macOS or Windows, with the service inside.

Run it on the system to build for. On Windows, WLBOX_NATIVE_LIB_DIR names the
directory of wlbox.dll.

An app that can route connections also needs signatures from Apple or
Microsoft. Pass --sign and both profiles on macOS, or --driver on Windows,
where --sign makes Windows show the publisher when it asks the user.
Without them, the app can only edit proxies and rules.
"""

import argparse
import os
import platform
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import macos_extension

ROOT = Path(__file__).resolve().parent.parent
DESKTOP = ROOT / "frontend" / "apps" / "desktop"
NETWORK_EXTENSION = "com.apple.developer.networking.networkextension"
SYSTEM_EXTENSION = "com.apple.developer.system-extension.install"
ENTITLEMENTS = ROOT / "libs/platform/macos/extension/Extension.entitlements"

# Removes the driver, for which Windows asks the user.
UNINSTALL = r"""
[UninstallRun]
Filename: "{app}\nsh\assets\bin\windows\wayline-windows-helper.exe"; Parameters: "uninstall"; Flags: runhidden; RunOnceId: "Driver"
"""


def build_programs(target, suffix, driver, certificate):
    packages = ["-p", "wayline-service"]
    names = ["waylined", "wayline-ctl"]
    environment = dict(os.environ)
    if target == "windows":
        # Without this, the programs need the Visual C++ Redistributable.
        environment["RUSTFLAGS"] = "-C target-feature=+crt-static"
    if driver:
        # The helper contains the driver and installs it.
        environment["WAYLINE_DRIVER"] = str(driver.resolve())
        packages += ["-p", "wayline-windows-helper"]
        names.append("wayline-windows-helper")
    subprocess.run(
        ["cargo", "build", "--release", "--locked", *packages, "--bins"],
        cwd=ROOT,
        env=environment,
        check=True,
    )

    # nsh.json names this directory. The app starts the programs in it.
    programs = DESKTOP / "bin" / target
    shutil.rmtree(programs, ignore_errors=True)
    licenses = programs / "licenses"
    licenses.mkdir(parents=True)
    for name in names:
        shutil.copy2(ROOT / "target" / "release" / f"{name}{suffix}", programs)
    if target == "windows":
        shutil.copy2(Path(os.environ["WLBOX_NATIVE_LIB_DIR"]) / "wlbox.dll", programs)
        if certificate:
            for name in names:
                sign_program(programs / f"{name}{suffix}", certificate)
    for file in [
        ROOT / "LICENSE",
        ROOT / "LICENSE.sing-box",
        ROOT / "LICENSE.concord-notices",
        *DESKTOP.glob("LICENSE.*"),
    ]:
        shutil.copy2(file, licenses)


def package(target, output, *options):
    command = ["nsh", "package", "--target", target, "--out", output, *options]
    subprocess.run(command, cwd=DESKTOP, check=True)


def remove_driver_on_uninstall(output):
    script = output / "WayLine.iss"
    with script.open("a", encoding="utf-8") as file:
        file.write(UNINSTALL)
    programs = [os.environ.get("ProgramFiles(x86)"), os.environ.get("LOCALAPPDATA")]
    compiler = shutil.which("ISCC") or next(
        path
        for directory in filter(None, programs)
        for path in Path(directory).glob("**/Inno Setup 6/ISCC.exe")
    )
    subprocess.run([compiler, "/Q", f"/O{output}", script], check=True)


def sign_program(file, certificate):
    command = ["signtool", "sign", "/n", certificate, "/fd", "SHA256"]
    command += ["/tr", "http://timestamp.digicert.com", "/td", "SHA256", file]
    subprocess.run(command, check=True)


def sign(bundle, identity, entitlements=None, profile=None):
    command = ["codesign", "--force", "--options", "runtime", "--timestamp"]
    if identity == "-":
        command = ["codesign", "--force"]
    with tempfile.NamedTemporaryFile(suffix=".entitlements") as file:
        if profile:
            shutil.copyfile(profile, bundle / "Contents" / "embedded.provisionprofile")
            file.write(plistlib.dumps(entitlements | granted(profile)))
            file.flush()
            command += ["--entitlements", file.name]
        subprocess.run([*command, "--sign", identity, bundle], check=True)


def granted(profile):
    """The entitlements that depend on the team and the kind of certificate."""
    decoded = subprocess.run(
        ["security", "cms", "-D", "-i", profile], check=True, capture_output=True
    )
    allowed = plistlib.loads(decoded.stdout)["Entitlements"]
    names = ("com.apple.application-identifier", "com.apple.developer.team-identifier")
    return {name: allowed[name] for name in names} | {
        NETWORK_EXTENSION: [
            value
            for value in allowed[NETWORK_EXTENSION]
            if value.startswith("app-proxy")
        ]
    }


def sign_with_extension(output, identity, profile, extension_profile):
    app = output / "WayLine.app"
    for program in (DESKTOP / "bin" / "macos").iterdir():
        if program.is_file():
            sign(next(app.rglob(program.name)), identity)
    extension = macos_extension.build(app / "Contents" / "Library" / "SystemExtensions")
    sign(
        extension,
        identity,
        plistlib.loads(ENTITLEMENTS.read_bytes()),
        extension_profile,
    )
    sign(app, identity, {SYSTEM_EXTENSION: True}, profile)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", app], check=True)
    machine = {"arm64": "aarch64"}.get(platform.machine(), platform.machine())
    archive = output / f"WayLine-{macos_extension.VERSION}-macos-{machine}.tar.gz"
    subprocess.run(["tar", "-czf", archive, "-C", output, app.name], check=True)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--out", required=True, type=Path, help="Output directory")
    parser.add_argument("--sign", help="The name of the certificate")
    parser.add_argument("--profile", type=Path, help="macOS: the app's profile")
    parser.add_argument(
        "--extension-profile", type=Path, help="macOS: the extension's profile"
    )
    parser.add_argument(
        "--driver", type=Path, help="Windows: wayline.sys, signed by Microsoft"
    )
    options = parser.parse_args()
    output = options.out.resolve()
    targets = {"darwin": ("macos", ""), "win32": ("windows", ".exe")}
    if sys.platform not in targets:
        parser.error("run this on macOS or Windows")
    target, suffix = targets[sys.platform]
    profiles = options.profile and options.extension_profile
    if target == "macos" and options.sign and not profiles:
        parser.error("--sign needs --profile and --extension-profile")

    build_programs(target, suffix, options.driver, options.sign)
    if target == "macos" and options.sign:
        package(target, output)
        sign_with_extension(
            output, options.sign, options.profile, options.extension_profile
        )
    elif target == "macos":
        # An ad hoc signature. macOS refuses programs without any.
        package(target, output, "--sign", "-")
    else:
        package(target, output)
        if options.driver:
            remove_driver_on_uninstall(output)
        if options.sign:
            sign_program(output / "WayLine-setup.exe", options.sign)


if __name__ == "__main__":
    main()
