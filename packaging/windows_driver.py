"""Builds the Windows driver on Linux or Windows with clang-cl and lld-link.

Downloads the Windows Driver Kit from NuGet, so nothing needs to be installed
besides LLVM. The driver is unsigned. Windows loads it only after Microsoft
has signed it, or on a test machine with test signing turned on.

Next to the driver are the files that Microsoft needs to sign it.
"""

import argparse
import datetime
import hashlib
import json
import shutil
import subprocess
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "libs/platform/windows/driver"
APP = ROOT / "frontend/apps/desktop/nsh.json"
KIT = "10.0.26100.6584"
SDK = "10.0.26100.0"
# The oldest framework that comes with Windows 10.
KMDF = "1.15"
PACKAGES = {
    "microsoft.windows.wdk.x64": "c393d03dfb640b5c92f546b32f6770ef68cd3aaf691956e7d66d8e2c28a1b55e",
    "microsoft.windows.sdk.cpp": "5d31b38205bdd9ac761b4cb39fbbc6b7209b01c11194324afc674d7d119483a0",
}


def kit(cache: Path) -> list[Path]:
    roots = []
    for name, digest in PACKAGES.items():
        root = cache / f"{name}.{KIT}"
        if not root.exists():
            url = f"https://api.nuget.org/v3-flatcontainer/{name}/{KIT}/{name}.{KIT}.nupkg"
            package = cache / f"{name}.nupkg"
            cache.mkdir(parents=True, exist_ok=True)
            with urllib.request.urlopen(url) as response, package.open("wb") as file:
                shutil.copyfileobj(response, file)
            with package.open("rb") as file:
                actual = hashlib.file_digest(file, "sha256").hexdigest()
            if actual != digest:
                raise SystemExit(f"{name} has the checksum {actual}, expected {digest}")
            partial = root.with_suffix(".partial")
            shutil.rmtree(partial, ignore_errors=True)
            with zipfile.ZipFile(package) as archive:
                archive.extractall(partial)
            partial.rename(root)
            package.unlink()
        roots.append(root / "c")
    return roots


def overlay(directories: list[Path], path: Path) -> None:
    """The headers include each other in any case, as on Windows."""
    path.write_text(
        json.dumps(
            {
                "version": 0,
                "case-sensitive": "false",
                "roots": [
                    {
                        "name": str(directory),
                        "type": "directory",
                        "contents": [
                            {
                                "name": file.name,
                                "type": "file",
                                "external-contents": str(file),
                            }
                            for file in directory.iterdir()
                            if file.is_file()
                        ],
                    }
                    for directory in directories
                ],
            }
        )
    )


def library(directory: Path, name: str) -> Path:
    return next(file for file in directory.iterdir() if file.name.lower() == name)


def build(cache: Path, output: Path, clang: str, linker: str) -> Path:
    wdk, sdk = kit(cache)
    output.mkdir(parents=True, exist_ok=True)
    include = [
        wdk / f"Include/{SDK}/km",
        wdk / f"Include/{SDK}/km/crt",
        wdk / f"Include/wdf/kmdf/{KMDF}",
        sdk / f"Include/{SDK}/shared",
    ]
    headers = output / "headers.json"
    overlay(include, headers)
    flags = ["/nologo", "/c", "/kernel", "/O2", "/Oi", "/GS", "/guard:cf"]
    flags += ["/Zi", "/W4", "/WX"]
    flags += ["--target=x86_64-pc-windows-msvc", "/X", "-Xclang", "-ivfsoverlay"]
    flags += ["-Xclang", str(headers)]
    flags += [flag for path in include for flag in ("/imsvc", str(path))]
    major, minor = KMDF.split(".")
    flags += [
        f"/D{define}"
        for define in (
            "_AMD64_",
            "AMD64",
            "_WIN64",
            "_WIN32_WINNT=0x0A00",
            "WINVER=0x0A00",
            # Windows 10 2004
            "NTDDI_VERSION=0x0A000008",
            f"KMDF_VERSION_MAJOR={major}",
            f"KMDF_VERSION_MINOR={minor}",
            "NDIS_SUPPORT_NDIS6=1",
            "NDIS_SUPPORT_NDIS630=1",
            "POOL_NX_OPTIN=1",
        )
    ]
    objects = []
    for source in sorted(SOURCE.glob("*.c")):
        objects.append(output / f"{source.stem}.obj")
        subprocess.run([clang, *flags, f"/Fo{objects[-1]}", str(source)], check=True)
    system = wdk / f"Lib/{SDK}/km/x64"
    framework = wdk / f"Lib/wdf/kmdf/x64/{KMDF}"
    driver = output / "wayline.sys"
    subprocess.run(
        [
            linker,
            "/nologo",
            "/driver",
            "/subsystem:native,10.00",
            "/machine:x64",
            "/nodefaultlib",
            "/entry:FxDriverEntry",
            "/guard:cf",
            # The kernel refuses drivers with this flag, which LLD sets by default.
            "/tsaware:no",
            "/debug",
            "/opt:ref,icf",
            "/release",
            "/pdbaltpath:wayline.pdb",
            f"/out:{driver}",
            *map(str, objects),
            *(
                str(library(system, name))
                for name in (
                    "ntoskrnl.lib",
                    "hal.lib",
                    "ndis.lib",
                    "fwpkclnt.lib",
                    "bufferoverflowfastfailk.lib",
                )
            ),
            *(
                str(library(framework, name))
                for name in ("wdfldr.lib", "wdfdriverentry.lib")
            ),
        ],
        check=True,
    )
    version = (
        f"{datetime.date.today():%m/%d/%Y},{json.loads(APP.read_text())['version']}.0"
    )
    description = (SOURCE / "wayline.inf").read_text()
    description = description.replace("$VERSION$", version).replace("$KMDF$", KMDF)
    (output / "wayline.inf").write_text(description, newline="\r\n")
    return driver


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=ROOT / "target/wdk")
    parser.add_argument("--output", type=Path, default=ROOT / "target/windows-driver")
    parser.add_argument("--clang", default="clang-cl")
    parser.add_argument("--linker", default="lld-link")
    arguments = parser.parse_args()
    print(build(arguments.cache, arguments.output, arguments.clang, arguments.linker))


if __name__ == "__main__":
    main()
