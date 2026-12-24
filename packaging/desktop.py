"""Build the WayLine app for macOS or Windows, with the service inside.

Run it on the system to build for. On Windows, WLBOX_NATIVE_LIB_DIR names the
directory of wlbox.dll.
"""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DESKTOP = ROOT / "frontend" / "apps" / "desktop"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="Output directory")
    output = parser.parse_args().out.resolve()
    targets = {"darwin": ("macos", ""), "win32": ("windows", ".exe")}
    if sys.platform not in targets:
        parser.error("run this on macOS or Windows")
    target, suffix = targets[sys.platform]

    environment = dict(os.environ)
    if target == "windows":
        # Without this, the programs need the Visual C++ Redistributable.
        environment["RUSTFLAGS"] = "-C target-feature=+crt-static"
    subprocess.run(
        ["cargo", "build", "--release", "--locked", "-p", "wayline-service", "--bins"],
        cwd=ROOT,
        env=environment,
        check=True,
    )

    # nsh.json names this directory. The app starts the programs in it.
    programs = DESKTOP / "bin" / target
    shutil.rmtree(programs, ignore_errors=True)
    licenses = programs / "licenses"
    licenses.mkdir(parents=True)
    for name in ("waylined", "wayline-ctl"):
        shutil.copy2(ROOT / "target" / "release" / f"{name}{suffix}", programs)
    if target == "windows":
        shutil.copy2(Path(os.environ["WLBOX_NATIVE_LIB_DIR"]) / "wlbox.dll", programs)
    for file in [ROOT / "LICENSE", ROOT / "LICENSE.sing-box", *DESKTOP.glob("LICENSE.*")]:
        shutil.copy2(file, licenses)

    command = ["nsh", "package", "--target", target, "--out", output]
    if target == "macos":
        # An ad hoc signature. macOS refuses programs without any.
        command += ["--sign", "-"]
    subprocess.run(command, cwd=DESKTOP, check=True)


if __name__ == "__main__":
    main()
