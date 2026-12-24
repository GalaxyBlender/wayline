"""Run as root inside fresh mount and network namespaces with loopback enabled.

Arguments: binary directory, eBPF object, UID, GID and optionally libbox's
wlbox-testpeer, which serves the protocols beyond SOCKS5 and HTTP.
"""

import contextlib
import json
import os
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from traffic import Traffic, background, routes, targets, terminate


class NativeResolver(socketserver.BaseRequestHandler):
    def handle(self):
        packet = bytearray()
        while not packet.endswith(b"\0"):
            data = self.request.recv(4096)
            if not data:
                return
            packet.extend(data)
        request = json.loads(packet[:-1])
        if request["method"] != "io.systemd.Resolve.ResolveHostname":
            self.request.sendall(
                b'{"error":"io.systemd.Resolve.NoSuchResourceRecord","parameters":{}}\0'
            )
            return
        name = request["parameters"]["name"].rstrip(".")
        native_queries.append(name)
        if name in ("one.fixture.test", "two.fixture.test", "mixed.fixture.test"):
            response = {
                "parameters": {
                    "addresses": [
                        {"family": socket.AF_INET, "address": [127, 0, 0, 1]}
                    ],
                    "name": name,
                    "flags": 1,
                }
            }
        else:
            response = {
                "error": "io.systemd.Resolve.DNSError",
                "parameters": {"rcode": 3},
            }
        self.request.sendall(json.dumps(response).encode() + b"\0")


def wait_socket(path, process):
    for _ in range(200):
        if path.is_socket():
            return
        assert process.poll() is None, process.returncode
        time.sleep(0.02)
    raise AssertionError(f"Missing socket {path}")


class LinuxTraffic(Traffic):
    def __init__(self, stack, config, bin_dir, user, gid, cgroup, env):
        super().__init__(stack, config)
        self.bin_dir = bin_dir
        self.user = user
        self.gid = gid
        self.cgroup = cgroup
        self.env = env

    def control(self, request):
        return subprocess.run(
            as_user(self.user, self.gid) + [self.bin_dir / "wayline-ctl", "request"],
            check=False,
            env=self.env,
            input=request,
            text=True,
            capture_output=True,
            timeout=25,
        )

    def start_app(self, command, scoped=True, user=None, **options):
        prefix = as_user(user or self.user, self.gid)
        if scoped:
            prefix = [
                "bash",
                "-c",
                'echo "$$" > "$1/cgroup.procs"; shift; exec "$@"',
                "wayline",
                self.cgroup,
                *prefix,
            ]
        return subprocess.Popen(prefix + command, env=self.env, **options)

    def check_isolation(self):
        self.socks5()
        self.rule("block")
        assert self.curl("inside").returncode != 0
        assert self.curl("outside", scoped=False).stdout == "/outside"
        assert self.curl("other-uid", user="65534").stdout == "/other-uid"

    def check_native_dns(self):
        """Lookups through systemd-resolved, with the resolver of `check_dns`."""
        self.apply("bypass_loopback", enabled=True)
        assert self.ctl("summary")["native_dns"], "systemd-resolved capture unavailable"
        self.rule("socks5", target="remote.fixture.test")
        assert (
            self.curl("native-outside", "remote.fixture.test", scoped=False).returncode
            != 0
        )
        query_count = len(native_queries)
        result = self.curl("native-socks5h", "remote.fixture.test")
        assert result.stdout == "/native-socks5h", result
        assert routes[-1] == ("socks5", "remote.fixture.test", self.target4)
        assert len(native_queries) == query_count
        self.apply("bypass_loopback", enabled=False)
        self.rule("socks5", target="mixed.fixture.test", ports="1")
        result = self.curl("native-local-port", "mixed.fixture.test")
        assert result.stdout == "/native-local-port", result
        assert native_queries[-1] == "mixed.fixture.test"
        assert targets[-1] == "/native-local-port"
        # A port-specific direct CIDR must win over the later block. A
        # different port still requires a synthetic DNS address for this name.
        self.rule("direct", target="127.0.0.0/8", ports=str(self.target4))
        self.rule("block", ports=str(self.target4), rule_id="deny")
        self.rule(
            "socks5", target="mixed.fixture.test", ports="1", rule_id="other-port"
        )
        local_port = self.curl("cidr-first", "mixed.fixture.test")
        self.apply("remove_rule", id="deny")
        self.apply("remove_rule", id="other-port")

        # A child of the same executable may consume the parent's alias.
        # An unrelated invocation, even from the same executable, may not.
        self.rule("socks5", name=self.python_name, target="remote.fixture.test")
        use_address = """
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3) as stream:
    stream.sendall(b'GET /child HTTP/1.0\\r\\n\\r\\n')
    assert b'/child' in stream.makefile('rb').read()
"""
        share_alias = """
import socket, subprocess, sys
address = socket.gethostbyname("remote.fixture.test")
print(address)
subprocess.run([sys.executable, "-c", sys.argv[1], address, sys.argv[2]], check=True)
"""
        child = self.app(
            [self.python, "-c", share_alias, use_address, str(self.target4)]
        )
        assert child.returncode == 0, child
        unrelated = self.app(
            [self.python, "-c", use_address, child.stdout.strip(), str(self.target4)]
        )
        assert local_port.stdout == "/cidr-first", local_port
        assert unrelated.returncode != 0, unrelated

        self.socks5()
        self.rule("socks5", target="one.fixture.test")
        result = self.curl("native-socks5", "one.fixture.test")
        assert result.stdout == "/native-socks5", result
        assert native_queries[-1] == "one.fixture.test"
        assert routes[-1] == ("socks5", "127.0.0.1", self.target4)


def as_user(user, gid):
    return ["setpriv", "--reuid", user, "--regid", gid, "--clear-groups"]


def run(bin_dir, obj, uid, gid, testpeer=None):
    env = os.environ.copy()
    env.pop("HTTP_PROXY", None)
    with contextlib.ExitStack() as stack:
        run_dir = Path(
            stack.enter_context(
                tempfile.TemporaryDirectory(prefix="wayline-test-", dir="/run")
            )
        )
        run_dir.chmod(0o755)
        runtime = run_dir / "user"
        runtime.mkdir(mode=0o700)
        os.chown(runtime, int(uid), int(gid))
        env["XDG_RUNTIME_DIR"] = str(runtime)
        resolver_dir = Path("/run/systemd/resolve")
        if os.path.samefile("/proc/self/ns/mnt", "/proc/1/ns/mnt"):
            raise RuntimeError("Run in an isolated mount namespace (unshare -m)")
        fixture_dir = run_dir / "resolve"
        fixture_dir.mkdir(mode=0o755)
        subprocess.run(["mount", "--bind", fixture_dir, resolver_dir], check=True)
        stack.callback(subprocess.run, ["umount", resolver_dir], check=True)
        resolver_sock = resolver_dir / "io.systemd.Resolve"
        background(
            stack,
            socketserver.ThreadingUnixStreamServer(str(resolver_sock), NativeResolver),
        )
        resolver_sock.chmod(0o777)
        cg = Path(tempfile.mkdtemp(prefix="wayline-test-", dir="/sys/fs/cgroup"))
        stack.callback(cg.rmdir)
        # The restricted helper cannot traverse a private build cache.
        helper_exe = run_dir / "wayline-linux-helper"
        helper_object = run_dir / "wayline-ebpf"
        shutil.copyfile(bin_dir / helper_exe.name, helper_exe)
        shutil.copyfile(obj, helper_object)
        helper_exe.chmod(0o755)
        helper_object.chmod(0o644)
        helper = subprocess.Popen(
            [
                "setpriv",
                "--no-new-privs",
                # Use the same capabilities as the installed systemd service.
                "--bounding-set=-all,+bpf,+net_admin,+perfmon,+sys_resource",
                helper_exe,
                "--uid",
                uid,
                "--cgroup",
                cg,
                "--socket",
                run_dir / "capture.sock",
                "--object",
                helper_object,
            ]
        )
        stack.callback(terminate, helper)
        wait_socket(run_dir / "capture.sock", helper)
        daemon = subprocess.Popen(
            as_user(uid, gid)
            + [
                bin_dir / "waylined",
                "--helper",
                run_dir / "capture.sock",
                "--config",
                runtime / "config.json",
                "--start",
            ],
            env=env,
        )
        stack.callback(terminate, daemon)
        wait_socket(runtime / "wayline/control.sock", daemon)
        traffic = LinuxTraffic(
            stack, runtime / "config.json", bin_dir, uid, gid, cg, env
        )
        traffic.check_tcp()
        traffic.check_isolation()
        traffic.check_udp()
        if testpeer:
            traffic.check_protocols(testpeer)
        traffic.check_dns()
        traffic.check_native_dns()
        traffic.check_dns_settings()
        traffic.ctl("stop")
        assert traffic.curl("stopped").stdout == "/stopped"
        traffic.ctl("start")
        traffic.rule("block")
        assert traffic.curl("capture-restarted").returncode != 0
        helper.kill()
        helper.wait(timeout=5)
        assert traffic.curl("helper-killed").stdout == "/helper-killed"
        deadline = time.monotonic() + 5
        while traffic.ctl("summary")["engine"] != "disconnected":
            assert time.monotonic() < deadline
            time.sleep(0.1)
        print(
            "PASS: TCP and UDP loopback bypass, IPv4, IPv6, DNS over port 53 and Varlink, process isolation, proxy failure, pause, stop, and helper crash"
        )


native_queries = []
if __name__ == "__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]), *sys.argv[3:])
