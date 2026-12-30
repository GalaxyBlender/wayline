"""Run as an administrator on a test machine whose WayLine driver and helper run.

Captures the connections of the current user under a named instance, so quit
the installed app first.

Arguments: the directory with waylined.exe, wayline-ctl.exe and wlbox.dll, and
optionally libbox's wlbox-testpeer.exe.
"""

import concurrent.futures
import contextlib
import ctypes
import http.server
import json
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from ctypes import wintypes
from pathlib import Path

from traffic import Echo, Target, Traffic, background, routes, targets, terminate

INSTANCE = "capture-test"

KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)
KERNEL.CreateFileW.restype = wintypes.HANDLE
OVERLAPPED = 0x40000000


class WindowsTraffic(Traffic):
    curl_name = "curl.exe"

    def __init__(self, stack, directory, bin_dir):
        super().__init__(stack, directory / f"{INSTANCE}.json")
        self.directory = directory
        self.bin_dir = bin_dir
        # The test runs the proxies as the same user, so rules for the
        # applications need another program. It loads Python's own library.
        self.python_name = "wayline-app.exe"
        app = Path(sys.executable).with_name(self.python_name)
        shutil.copyfile(sys.executable, app)
        stack.callback(app.unlink)
        self.python = str(app)

    def service(self, instance, *options):
        service = subprocess.Popen(
            [
                self.bin_dir / "waylined.exe",
                "--instance",
                instance,
                "--capture",
                "native",
            ]
            + ["--config", self.directory / f"{instance}.json", *options]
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
            [self.bin_dir / "wayline-ctl.exe", "--instance", instance, "request"],
            check=False,
            input=request,
            text=True,
            capture_output=True,
            timeout=25,
        )

    def control(self, request):
        return self.request(request, INSTANCE)

    def start_app(self, command, **options):
        return subprocess.Popen(command, **options)

    def check_addresses(self):
        """Traffic of this machine that doesn't use the loopback interface."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))
            address = probe.getsockname()[0]
        http4 = background(
            self.stack, http.server.ThreadingHTTPServer((address, 0), Target)
        ).server_port
        udp4 = background(
            self.stack, socketserver.UDPServer((address, 0), Echo)
        ).server_address[1]
        self.socks5()
        self.rule("socks5")
        for options in ([], ["--interface", address]):
            result = self.app(
                [self.curl_name, "-fsS", *options, f"http://{address}:{http4}/own"]
            )
            assert result.stdout == "/own", result
            assert routes[-1] == ("socks5", address, http4), routes[-1]
        client = """
import socket, sys
target = (sys.argv[1], int(sys.argv[2]))
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(3)
    for size in (0, 1, 1472, 8000):
        sock.sendto(b"x" * size, target)
        assert sock.recvfrom(65535) == (b"x" * size, target), size
"""
        for action in ("direct", "block"):
            self.rule(action, name=self.python_name, protocol="udp")
            result = self.app([self.python, "-c", client, address, str(udp4)])
            assert (result.returncode == 0) == (action == "direct"), (action, result)

    def check_isolation(self):
        """Connections of the system pass, although the rule blocks the program."""
        self.rule("block")
        assert self.curl("inside").returncode != 0
        curl = r"C:\Windows\System32\curl.exe"
        url = f"http://127.0.0.1:{self.target4}/other-user"
        task = ["schtasks", "/tn", INSTANCE]
        create = ["/create", "/f", "/ru", "SYSTEM", "/sc", "once", "/st", "00:00"]
        for command in ([*create, "/tr", f"{curl} {url}"], ["/run"]):
            subprocess.run([task[0], *command, *task[1:]], check=True)
        try:
            for _ in range(100):
                if "/other-user" in targets:
                    return
                time.sleep(0.1)
            raise AssertionError("The system could not connect")
        finally:
            subprocess.run([task[0], "/delete", "/f", *task[1:]], check=True)

    def check_second_instance(self):
        """Only one service may capture for a user."""
        self.service("capture-second")
        second = self.request('{"v": 1, "op": "start"}', "capture-second")
        assert json.loads(second.stdout)["ok"] is False, second
        assert self.ctl("summary")["engine"] == "running"

    def check_lookups(self):
        """Names from the Windows resolver, with the one of `check_dns`."""
        rules = "Get-DnsClientNrptRule | Where-Object Comment -eq wayline-test"
        self.stack.callback(powershell, f"{rules} | Remove-DnsClientNrptRule -Force")
        powershell(
            "Add-DnsClientNrptRule -Namespace .fixture.test"
            " -NameServers 127.0.0.1 -Comment wayline-test"
        )
        # Names of two applications for one address stay apart.
        client = """
import socket, sys
port, *names = sys.argv[1:]
for name in names:
    with socket.create_connection((name, int(port)), 5) as http:
        http.sendall(b"GET /%s HTTP/1.0\\r\\n\\r\\n" % name.encode())
        assert http.makefile("rb").read().endswith(name.encode())
"""
        self.rule("socks5", name=self.python_name, target="one.fixture.test")
        for name, proxied in [("one.fixture.test", 1), ("two.fixture.test", 0)] * 10:
            count = len(routes)
            result = self.app([self.python, "-c", client, str(self.target4), name])
            assert result.returncode == 0, (name, result)
            assert len(routes) == count + proxied, name
            decision = self.latest()["decision"]
            assert decision["hostname"] == name, decision
            assert decision["dns"] == "system", decision

    def check_load(self):
        """Many short connections and datagrams keep their own destinations."""
        self.socks5()
        self.rule("direct", name=self.python_name, protocol="both")
        client = """
import concurrent.futures, socket, sys
port, udp = int(sys.argv[1]), int(sys.argv[2])
def fetch(index):
    with socket.create_connection(("127.0.0.1", port), 10) as sock:
        path = b"/%s-%d" % (sys.argv[3].encode(), index)
        sock.sendall(b"GET " + path + b" HTTP/1.0\\r\\n\\r\\n")
        assert sock.makefile("rb").read().endswith(path)
def exchange(index):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        for count in range(20):
            body = b"%d-%d" % (index, count)
            sock.sendto(body, ("127.0.0.1", udp))
            assert sock.recvfrom(64) == (body, ("127.0.0.1", udp))
with concurrent.futures.ThreadPoolExecutor(16) as pool:
    list(pool.map(fetch, range(100)))
    list(pool.map(exchange, range(32)))
"""
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            commands = [
                [self.python, "-c", client]
                + [str(self.target4), str(self.udp4), f"load{index}"]
                for index in range(4)
            ]
            for result in pool.map(self.run_long, commands):
                assert result.returncode == 0, result

    def check_aborted(self):
        """Applications that give up at once don't end capture."""
        client = """
import concurrent.futures, socket, struct, sys
def abort(index):
    with socket.socket() as sock:
        sock.setblocking(index % 2)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("HH", 1, 0))
        sock.connect_ex(("127.0.0.1", int(sys.argv[1])))
with concurrent.futures.ThreadPoolExecutor(32) as pool:
    list(pool.map(abort, range(2000)))
"""
        result = self.app([self.python, "-c", client, str(self.target4)])
        assert result.returncode == 0, result
        assert self.ctl("summary")["engine"] == "running"
        assert self.curl("after-aborted").stdout == "/after-aborted"

    def run_long(self, command):
        return subprocess.run(
            command, check=False, capture_output=True, text=True, timeout=60
        )


class Handle:
    """Uses the driver or the helper directly, as any program of a user can."""

    def __init__(self, path, access=0xC0000000, flags=0):
        self.value = wintypes.HANDLE(
            KERNEL.CreateFileW(path, access, 0, None, 3, flags, None)
        )
        if self.value.value == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())

    def close(self):
        KERNEL.CloseHandle(self.value)

    def control(self, function, data=b"", output=None, overlapped=None):
        """Returns whether the driver accepted the request, as in `wayline.h`."""
        code = 0x12 << 16 | 3 << 14 | function << 2
        size = len(output) if output else 0
        done = wintypes.DWORD()
        return KERNEL.DeviceIoControl(
            *(self.value, code, data, len(data), output, size),
            *(ctypes.byref(done), overlapped),
        )

    def attach(self, overlapped=None):
        return self.control(0x800, struct.pack("IHH", 1, 9, 9), overlapped=overlapped)

    def write(self, data):
        done = wintypes.DWORD()
        return KERNEL.WriteFile(self.value, data, len(data), ctypes.byref(done), None)

    def read(self, size):
        data, done = ctypes.create_string_buffer(size), wintypes.DWORD()
        KERNEL.ReadFile(self.value, data, size, ctypes.byref(done), None)
        return data.raw[: done.value]


def check_device():
    """No program of a user can harm the system through the driver."""
    path = r"\\.\WayLine"
    requests = []
    for index in range(200):
        # The handle closes while the driver still answers.
        device = Handle(path, flags=OVERLAPPED)
        requests.append(ctypes.create_string_buffer(32))
        attach = threading.Thread(target=device.attach, args=(requests[-1],))
        attach.start()
        until = time.perf_counter() + index / 10000
        while time.perf_counter() < until:
            pass
        device.close()
        attach.join()
        device = Handle(path)
        assert device.attach(), (index, ctypes.get_last_error())
        device.close()

    # The driver keeps a limited number of datagrams that nobody reads.
    device = Handle(path)
    assert device.attach()
    assert device.control(0x801, struct.pack("II", 1, 0))
    client = """
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    for _ in range(100000):
        sock.sendto(b"", ("192.0.2.1", 9))
"""
    subprocess.run([sys.executable, "-c", client], check=True)
    kept = 0

    def receive():
        nonlocal kept
        while device.control(0x802, output=ctypes.create_string_buffer(65600)):
            kept += 1

    threading.Thread(target=receive, daemon=True).start()
    before = None
    while before != kept:
        before = kept
        time.sleep(0.5)
    assert 1000 < kept < 70000, kept
    # Closing waits for the request of the thread, so another handle ends it.
    KERNEL.CancelIoEx(device.value, None)
    device.close()


def check_helper():
    """No program of a user can keep the helper from serving others."""
    path, access = r"\\.\pipe\dev.wayline.helper", 0x12019B
    pipe = Handle(path, access)
    while pipe.write(b"x" * 1000):
        pass
    pipe.close()
    pipes = []
    for _ in range(20):
        # The helper needs a moment to offer the next instance.
        KERNEL.WaitNamedPipeW(path, 5000)
        pipes.append(Handle(path, access))
        pipes[-1].write(b'{"op":"hello","version":1}\n')
    ready = sum(pipe.read(100).startswith(b'{"op":"ready"') for pipe in pipes)
    for pipe in pipes:
        pipe.close()
    assert ready == 8, ready


def powershell(script):
    subprocess.run(
        ["powershell", "-NoProfile", "-Command", script],
        check=True,
        capture_output=True,
    )


def filters(directory):
    """How many filters of WayLine the system has."""
    path = directory / "filters.xml"
    subprocess.run(
        ["netsh", "wfp", "show", "filters", f"file={path}", "verbose=on"],
        check=True,
        capture_output=True,
    )
    return path.read_text(encoding="utf-8").count("<name>WayLine</name>")


def run(bin_dir, testpeer=None):
    with contextlib.ExitStack() as stack:
        directory = Path(
            stack.enter_context(tempfile.TemporaryDirectory(prefix="wayline-test-"))
        )
        check_device()
        check_helper()
        traffic = WindowsTraffic(stack, directory, bin_dir)
        service = traffic.service(INSTANCE, "--start")
        assert filters(directory) > 0
        traffic.check_tcp()
        traffic.check_isolation()
        traffic.check_second_instance()
        traffic.check_udp()
        traffic.check_addresses()
        if testpeer:
            traffic.check_protocols(testpeer)
        traffic.check_dns()
        traffic.check_lookups()
        traffic.check_dns_settings()
        traffic.apply("dns", settings={"mode": "system"})
        traffic.check_load()
        traffic.check_aborted()
        traffic.ctl("stop")
        traffic.rule("block")
        assert traffic.curl("stopped").stdout == "/stopped"
        traffic.ctl("start")
        assert traffic.curl("restarted").returncode != 0
        # The driver lets connections pass once the service is gone.
        service.kill()
        service.wait(timeout=5)
        assert traffic.curl("service-killed").stdout == "/service-killed"
        assert filters(directory) == 0
        traffic.service(INSTANCE, "--start")
        assert traffic.curl("service-back").returncode != 0
        print("PASS: Windows capture")


if __name__ == "__main__":
    run(Path(sys.argv[1]), *sys.argv[2:])
