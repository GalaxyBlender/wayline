"""Run on macOS as a normal user, from a Python without a hardened runtime.

The network extension only runs with a signature from Apple. This test runs its
code in a normal program instead, which `macos/interpose.c` tells about the
connections of the test applications. It leaves out what the system does: which
connections it reports, and how.

Arguments: the directory with waylined and wayline-ctl, and optionally libbox's
wlbox-testpeer.
"""

import contextlib
import ctypes
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from traffic import Traffic, routes, terminate

ROOT = Path(__file__).resolve().parent.parent
EXTENSION = ROOT / "libs" / "platform" / "macos" / "extension"
INSTANCE = "capture-test"
SERVICE = "dev.wayline.capture-test"
DOMAIN = f"user/{os.getuid()}"

# Fetches a URL like curl, which macOS protects from `interpose.c`.
FETCH = """
import sys, urllib.request
try:
    sys.stdout.write(urllib.request.urlopen(sys.argv[1], timeout=5).read().decode())
except OSError as error:
    sys.exit(str(error))
"""


class MacTraffic(Traffic):
    curl_name = "wayline-curl"

    def __init__(self, stack, directory, bin_dir):
        super().__init__(stack, directory / f"{INSTANCE}.json")
        self.directory = directory
        self.bin_dir = bin_dir
        # The test runs the proxies as the same user, so rules for the
        # applications need other programs.
        self.python_name = "wayline-app"
        self.python = str(directory / self.python_name)
        for name in (self.python_name, self.curl_name):
            shutil.copyfile(running_program(), directory / name)
            (directory / name).chmod(0o755)

    def start_extension(self):
        host = self.directory / "host"
        subprocess.run(
            ["clang", "-dynamiclib", "-Wall", "-Werror"]
            + ["-o", self.directory / "interpose.dylib"]
            + [ROOT / "tests" / "macos" / "interpose.c"],
            check=True,
        )
        sources = [
            EXTENSION / f"{name}.swift"
            for name in ("Address", "Clients", "Datagram", "Relay", "Socket")
        ]
        subprocess.run(
            ["swiftc", "-swift-version", "6", "-o", host]
            + [*sources, ROOT / "tests" / "macos" / "main.swift"],
            check=True,
        )
        agent = self.directory / "agent.plist"
        agent.write_bytes(
            plistlib.dumps(
                {
                    "Label": SERVICE,
                    "ProgramArguments": [str(host), SERVICE, str(self.socket)],
                    "MachServices": {SERVICE: True},
                    "RunAtLoad": True,
                    "LimitLoadToSessionType": ["Aqua", "Background"],
                    "StandardErrorPath": str(self.directory / "host.log"),
                }
            )
        )
        subprocess.run(["launchctl", "bootstrap", DOMAIN, agent], check=True)
        self.stack.callback(self.stop_extension)
        self.wait_for_extension()

    def wait_for_extension(self):
        for _ in range(100):
            if self.socket.exists():
                return
            time.sleep(0.05)
        raise AssertionError((self.directory / "host.log").read_text())

    def stop_extension(self):
        subprocess.run(
            ["launchctl", "bootout", f"{DOMAIN}/{SERVICE}"],
            check=False,
            capture_output=True,
        )

    def signal_extension(self, name):
        target = f"{DOMAIN}/{SERVICE}"
        subprocess.run(["launchctl", "kill", name, target], check=True)

    def wait_for_engine(self, state):
        for _ in range(100):
            if self.ctl("summary")["engine"] == state:
                return
            time.sleep(0.05)
        raise AssertionError(self.ctl("summary"))

    @property
    def socket(self):
        return self.directory / "host.sock"

    def service(self, instance, *options):
        service = subprocess.Popen(
            [self.bin_dir / "waylined", "--instance", instance, "--capture", "native"]
            + ["--config", self.directory / f"{instance}.json"]
            + ["--extension", SERVICE, *options]
        )
        self.stack.callback(terminate, service)
        for _ in range(100):
            result = self.request('{"v": 1, "op": "summary"}', instance)
            if result.returncode == 0:
                return service
            assert service.poll() is None, service.returncode
            time.sleep(0.05)
        raise AssertionError(result.stderr)

    def request(self, request, instance):
        return subprocess.run(
            [self.bin_dir / "wayline-ctl", "--instance", instance, "request"],
            check=False,
            input=request,
            text=True,
            capture_output=True,
            timeout=25,
        )

    def control(self, request):
        return self.request(request, INSTANCE)

    def start_app(self, command, user=None, **options):
        if command[0] == self.curl_name:
            command = [self.directory / self.curl_name, "-c", FETCH, command[-1]]
        env = {
            "DYLD_INSERT_LIBRARIES": str(self.directory / "interpose.dylib"),
            "WAYLINE_TEST_HOST": str(self.socket),
            "PATH": os.environ["PATH"],
        }
        if user is not None:
            env["WAYLINE_TEST_USER"] = str(user)
        return subprocess.Popen(command, env=env, **options)

    def check_isolation(self):
        self.socks5()
        self.rule("block")
        assert self.curl("inside").returncode != 0
        assert self.curl("other-user", user=os.getuid() + 1).stdout == "/other-user"
        # Only one service may capture for a user.
        self.service("capture-second")
        second = self.request('{"v": 1, "op": "start"}', "capture-second")
        assert "already captures" in second.stdout, second
        assert self.ctl("summary")["engine"] == "running"

    def check_load(self):
        """Bytes and datagrams of parallel connections stay apart, and closed
        sockets make room for others."""
        self.rule("direct", name=self.python_name, protocol="both")
        client = """
import concurrent.futures, resource, socket, sys
port, udp = map(int, sys.argv[1:])
resource.setrlimit(resource.RLIMIT_NOFILE, (1000, resource.RLIM_INFINITY))
def fetch(index):
    with socket.create_connection(("127.0.0.1", port), 10) as sock:
        body = (b"%d " % index) * 200000
        head = b"POST /echo HTTP/1.0\\r\\nContent-Length: %d\\r\\n\\r\\n" % len(body)
        with concurrent.futures.ThreadPoolExecutor(1) as sender:
            sender.submit(sock.sendall, head + body)
            assert sock.makefile("rb").read().endswith(body)
def exchange(index):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    for size in (0, 1, 1472, 8000):
        body = bytes([index % 256]) * size
        sock.sendto(body, ("127.0.0.1", udp))
        assert sock.recvfrom(9000) == (body, ("127.0.0.1", udp))
    return sock
with concurrent.futures.ThreadPoolExecutor(16) as pool:
    list(pool.map(fetch, range(32)))
    for _ in range(6):
        for sock in list(pool.map(exchange, range(200))):
            sock.close()
"""
        result = self.app(
            [self.python, "-c", client, str(self.target4), str(self.udp4)]
        )
        assert result.returncode == 0, result


def running_program():
    """The file of this process. Homebrew's Python starts another one."""
    path = ctypes.create_string_buffer(4096)
    library = ctypes.CDLL("/usr/lib/libproc.dylib")
    assert library.proc_pidpath(os.getpid(), path, len(path)) > 0
    return path.value.decode()


def run(bin_dir, testpeer=None):
    with contextlib.ExitStack() as stack:
        # The paths of sockets have to be short.
        directory = Path(
            stack.enter_context(tempfile.TemporaryDirectory(prefix="wl-", dir="/tmp"))
        )
        traffic = MacTraffic(stack, directory, bin_dir)
        traffic.start_extension()
        service = traffic.service(INSTANCE, "--start")
        traffic.check_tcp()
        traffic.check_isolation()
        traffic.check_udp()
        if testpeer:
            traffic.check_protocols(testpeer)
        traffic.check_load()
        traffic.ctl("stop")
        traffic.rule("block")
        assert traffic.curl("stopped").stdout == "/stopped"
        traffic.ctl("start")
        assert traffic.curl("restarted").returncode != 0
        # The extension lets connections pass once the service is gone.
        service.kill()
        service.wait(timeout=5)
        assert traffic.curl("service-killed").stdout == "/service-killed"
        traffic.service(INSTANCE, "--start")
        assert traffic.curl("service-back").returncode != 0
        # The program of the extension still runs after the user turned it off.
        traffic.signal_extension("SIGUSR1")
        traffic.wait_for_engine("disconnected")
        assert traffic.curl("turned-off").stdout == "/turned-off"
        assert traffic.ctl("start", expect_ok=False)["code"] == "capture_missing"
        traffic.socket.unlink()
        traffic.signal_extension("SIGKILL")
        # The request starts the program again.
        traffic.ctl("start")
        traffic.wait_for_extension()
        assert traffic.curl("turned-on").returncode != 0
        traffic.stop_extension()
        traffic.wait_for_engine("disconnected")
        assert traffic.ctl("start", expect_ok=False)["code"] == "capture_missing"
        assert routes
        print("PASS: macOS capture without the system")


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(), *sys.argv[2:])
