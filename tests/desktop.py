"""Open the app packaged for macOS or Windows and wait for the service inside.

Usage: python3 tests/desktop.py <output directory of packaging/desktop.py>
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

INSTANCE = "desktop-test"
PROGRAMS = {
    "darwin": "WayLine.app/Contents/MacOS/WayLine",
    "win32": "WayLine/WayLine.exe",
}


def summary(waylinectl):
    """The service's reply, or None while there is no service."""
    result = subprocess.run(
        [waylinectl, "--instance", INSTANCE, "summary"], capture_output=True, text=True
    )
    return json.loads(result.stdout)["data"] if result.returncode == 0 else None


def wait_until(condition, message, seconds=60):
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            sys.exit(message)
        time.sleep(0.5)


def main():
    output = Path(sys.argv[1]).resolve()
    program = output / PROGRAMS[sys.platform]
    waylinectl = next(output.rglob("waylinectl*"))
    assert summary(waylinectl) is None, "The test service is already running"

    app = subprocess.Popen(
        [program], env={**os.environ, "WAYLINE_INSTANCE": INSTANCE}
    )
    try:
        wait_until(lambda: summary(waylinectl), "The app did not start its service")
        print(summary(waylinectl))
    finally:
        app.terminate()
        app.wait(30)
    wait_until(lambda: not summary(waylinectl), "The service outlived the app")


if __name__ == "__main__":
    main()
