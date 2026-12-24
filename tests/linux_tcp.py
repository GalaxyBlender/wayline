"""Run as root inside fresh mount and network namespaces with loopback enabled.

Arguments: binary directory, eBPF object, UID, GID and optionally libbox's
wlbox-testpeer, which serves the protocols beyond SOCKS5 and HTTP.
"""

import base64
import contextlib
import http.server
import ipaddress
import json
import os
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        targets.append(self.path)
        body = self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Proxy(socketserver.StreamRequestHandler):
    def handle(self):
        if self.server.kind == "socks5":
            assert self.rfile.read(3) == b"\x05\x01\x02"
            self.wfile.write(b"\x05\x02")
            assert self.rfile.read(1) == b"\x01"
            assert self.rfile.read(self.rfile.read(1)[0]) == b"name"
            assert self.rfile.read(self.rfile.read(1)[0]) == b"password"
            self.wfile.write(b"\x01\x00")
            header = self.rfile.read(4)
            assert header[0] == 5 and header[2] == 0
            if header[3] == 3:
                host = self.rfile.read(self.rfile.read(1)[0]).decode()
            else:
                host = str(
                    ipaddress.ip_address(self.rfile.read({1: 4, 4: 16}[header[3]]))
                )
            port = int.from_bytes(self.rfile.read(2), "big")
            if header[1] == 3:
                self.associate()
                return
            assert header[1] == 1
            response = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        else:
            method, authority, _ = self.rfile.readline().decode().split()
            assert method == "CONNECT"
            host, port = authority.rsplit(":", 1)
            host, port = host.strip("[]"), int(port)
            headers = []
            while (line := self.rfile.readline()) != b"\r\n":
                assert line
                headers.append(line.strip())
            assert (
                b"Proxy-Authorization: Basic " + base64.b64encode(b"name:password")
                in headers
            )
            response = b"HTTP/1.1 200 Connection established\r\n\r\n"
        routes.append((self.server.kind, host, port))
        if host == "dns.fixture.test":
            self.wfile.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        upstream_host = "127.0.0.1" if host == "remote.fixture.test" else host
        with socket.create_connection((upstream_host, port), timeout=5) as upstream:
            self.wfile.write(response)
            while (line := self.rfile.readline()) != b"\r\n":
                assert line
                upstream.sendall(line)
            upstream.sendall(b"\r\n")
            while data := upstream.recv(65536):
                self.wfile.write(data)

    def associate(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
            relay.bind(("127.0.0.1", 0))
            relay.settimeout(4)
            port = relay.getsockname()[1]
            self.wfile.write(
                b"\x05\x00\x00\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big")
            )
            packet, client = relay.recvfrom(65535)
            assert packet[:3] == b"\0\0\0"
            if packet[3] == 3:
                address_end = 5 + packet[4]
                host = packet[5:address_end].decode()
                assert host == "remote.fixture.test"
                address = ipaddress.ip_address("127.0.0.1")
            else:
                address_end = 4 + {1: 4, 4: 16}[packet[3]]
                address = ipaddress.ip_address(packet[4:address_end])
                host = str(address)
            port = int.from_bytes(packet[address_end : address_end + 2], "big")
            udp_routes.append((host, port))
            family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
            with socket.socket(family, socket.SOCK_DGRAM) as target:
                target.settimeout(4)
                target.sendto(packet[address_end + 2 :], (str(address), port))
                body, _ = target.recvfrom(65535)
            header = b"\0\0\0" + bytes([4 if address.version == 6 else 1])
            relay.sendto(
                header + address.packed + port.to_bytes(2, "big") + body, client
            )
            self.rfile.read(1)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


class Echo6(socketserver.UDPServer):
    address_family = socket.AF_INET6


class Resolver(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        labels = []
        pos = 12
        while length := wire[pos]:
            labels.append(wire[pos + 1 : pos + 1 + length].decode())
            pos += length + 1
        name_len = pos + 1
        name = ".".join(labels)
        queries.append(name)
        qtype = wire[name_len : name_len + 2]
        if name == "remote.fixture.test":
            sock.sendto(
                wire[:2] + b"\x81\x83\x00\x01" + b"\0" * 6 + wire[12 : name_len + 4],
                self.client_address,
            )
            return
        address = (
            socket.inet_pton(socket.AF_INET6, "::1")
            if qtype == b"\0\x1c"
            else socket.inet_aton("127.0.0.1")
        )
        owner = b"\xc0\x0c"
        aliases = b""
        if name == "alias.fixture.test":
            target = b"\x09canonical\xc0\x12"
            aliases = (
                owner
                + b"\0\x05\0\x01\0\0\0\x3c"
                + len(target).to_bytes(2, "big")
                + target
            )
            owner = target
        count = 2 if aliases else 1
        ttl = 1 if name == "expiry.fixture.test" else 60
        answer = (
            wire[:2]
            + b"\x81\x80\x00\x01"
            + count.to_bytes(2, "big")
            + b"\0\0\0\0"
            + wire[12 : name_len + 4]
            + aliases
            + owner
            + qtype
            + b"\0\x01"
            + ttl.to_bytes(4, "big")
            + len(address).to_bytes(2, "big")
            + address
        )
        sock.sendto(answer, self.client_address)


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


class Target6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


def background(stack, server):
    stack.callback(server.server_close)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stack.callback(server.shutdown)
    return server


def terminate(process):
    if process.poll() is None:
        process.terminate()
    process.wait(timeout=8)


def wait_socket(path, process):
    for _ in range(200):
        if path.is_socket():
            return
        assert process.poll() is None, process.returncode
        time.sleep(0.02)
    raise AssertionError(f"Missing socket {path}")


def run(bin_dir, obj, uid, gid, testpeer=None):
    user = ["setpriv", "--reuid", uid, "--regid", gid, "--clear-groups"]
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
            user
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
        target4 = background(
            stack, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
        ).server_port
        target6 = background(stack, Target6(("::1", 0), Target)).server_port
        ports = {}
        for kind in ("socks5", "http"):
            srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy)
            srv.kind = kind
            ports[kind] = background(stack, srv).server_address[1]

        def ctl(op, *, expect_ok=True, **fields):
            request = json.dumps({"v": 1, "op": op, **fields})
            res = subprocess.run(
                user + [bin_dir / "wayline-ctl", "request"],
                check=False,
                env=env,
                input=request,
                text=True,
                capture_output=True,
                timeout=25,
            )
            assert (res.returncode == 0) == expect_ok, (res.stdout, res.stderr)
            reply = json.loads(res.stdout)
            assert reply["ok"] == expect_ok, reply
            return reply["data"] if expect_ok else reply

        def apply(change_type, *, expect_ok=True, **fields):
            revision = ctl("summary")["revision"]
            return ctl(
                "apply",
                expect_ok=expect_ok,
                revision=revision,
                change={"type": change_type, **fields},
            )

        def app_command(command, scoped=True, scoped_uid=uid):
            prefix = [
                "setpriv",
                "--reuid",
                scoped_uid,
                "--regid",
                gid,
                "--clear-groups",
            ]
            if scoped:
                prefix = [
                    "bash",
                    "-c",
                    'echo "$$" > "$1/cgroup.procs"; shift; exec "$@"',
                    "wayline",
                    cg,
                    *prefix,
                ]
            return prefix + command

        def app(command, scoped=True, scoped_uid=uid):
            return subprocess.run(
                app_command(command, scoped, scoped_uid),
                check=False,
                text=True,
                capture_output=True,
                timeout=8,
                env=env,
            )

        def curl(name, host="127.0.0.1", port=target4, **kwargs):
            return app(
                [
                    "curl",
                    "--noproxy",
                    "*",
                    "-fsS",
                    "--max-time",
                    "5",
                    f"http://{host}:{port}/{name}",
                ],
                **kwargs,
            )

        def proxy(kind, port, *, remote_dns=False, **options):
            return apply(
                "proxy",
                id=kind,
                name=kind,
                remote_dns=remote_dns,
                options={
                    "type": {"socks5": "socks"}.get(kind, kind),
                    "server": "127.0.0.1",
                    "server_port": port,
                    **options,
                },
            )

        def socks5(**fields):
            proxy(
                "socks5",
                ports["socks5"],
                username="name",
                password="password",
                **fields,
            )

        socks5()
        proxy("http", ports["http"], username="name", password="password")

        def rule(
            action, name="curl", target="*", protocol="tcp", ports="*", rule_id="route"
        ):
            return apply(
                "rule",
                rule={
                    "id": rule_id,
                    "name": "Selected route",
                    "enabled": True,
                    "process": name,
                    "target": target,
                    "ports": ports,
                    "protocol": protocol,
                    "action": action,
                },
            )

        assert ctl("snapshot")["config"]["bypass_loopback"] is True
        rule("block")
        for host, port, bypassed in [
            ("127.0.0.2", target4, True),
            ("::1", target6, True),
            ("::ffff:127.0.0.1", target4, True),
            ("127.0.0.53", 53, False),
            ("192.168.1.2", target4, False),
        ]:
            preview = ctl(
                "explain", process="curl", host=host, port=port, protocol="tcp"
            )
            assert preview.get("bypassed_loopback", False) == bypassed, preview
        for host, port in [
            ("127.0.0.1", target4),
            ("[::1]", target6),
            ("[::ffff:127.0.0.1]", target4),
        ]:
            result = curl("bypassed", host, port)
            assert result.returncode == 0 and result.stdout == "/bypassed", result
        with socket.socket() as unlistened:
            unlistened.bind(("127.0.0.2", 0))
            client = """
import errno, socket, sys
try:
    socket.create_connection(("127.0.0.2", int(sys.argv[1])), 3)
except OSError as error:
    assert error.errno == errno.ECONNREFUSED, error
else:
    raise AssertionError("connect() succeeded without a listener")
"""
            result = app(["python", "-c", client, str(unlistened.getsockname()[1])])
            assert result.returncode == 0, result
        assert not ctl("snapshot")["connections"]

        ctl("pause")
        apply("bypass_loopback", enabled=False)
        assert ctl("summary")["engine"] == "paused"
        ctl("resume")
        assert curl("block-after-resume").returncode != 0
        config_file = runtime / "config.json"
        saved_config = config_file.with_suffix(".saved")
        config_file.rename(saved_config)
        config_file.mkdir()
        try:
            apply("bypass_loopback", enabled=True, expect_ok=False)
            assert ctl("snapshot")["config"]["bypass_loopback"] is False
            assert curl("block-after-save-failure").returncode != 0
            assert ctl("summary")["native_dns"] is True
        finally:
            config_file.rmdir()
            saved_config.rename(config_file)
        rule("socks5")
        for host, port, ip in [
            ("127.0.0.1", target4, "127.0.0.1"),
            ("[::1]", target6, "::1"),
            ("[::ffff:127.0.0.1]", target4, "127.0.0.1"),
        ]:
            result = curl(f"socks-{port}", host, port)
            assert result.returncode == 0 and result.stdout == f"/socks-{port}", result
            assert routes[-1] == ("socks5", ip, port), routes

        direct_code = (
            "import socket,sys; target=('127.0.0.1',int(sys.argv[1])); "
            "s=socket.create_connection(target,5); assert s.getpeername()==target; "
            "s.sendall(b'GET /python HTTP/1.0\\r\\n\\r\\n'); "
            "assert b'/python' in s.makefile('rb').read()"
        )
        result = app(["python", "-c", direct_code, str(target4)])
        assert result.returncode == 0 and targets[-1] == "/python", result
        assert len(routes) == 3, routes

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(4)
            port = listener.getsockname()[1]
            code = """
import socket, sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5) as sock:
    sock.sendall(b"up")
    assert sock.makefile("rb").read(4) == b"down"
    sock.sendall(b"ack")
    assert sock.recv(1) == b""
"""
            with subprocess.Popen(
                app_command(["python", "-c", code, str(port)]), env=env
            ) as client:
                try:
                    peer, _ = listener.accept()
                    with peer:
                        peer.settimeout(3)
                        stream = peer.makefile("rb")
                        assert stream.read(2) == b"up"
                        peer.sendall(b"down")
                        assert stream.read(3) == b"ack"
                        rows = ctl("desktop_snapshot")["connections"]
                        assert len(rows) == 1, rows
                        live = rows[0]
                        assert (
                            live["status"] == "open"
                            and live["target"] == f"127.0.0.1:{port}"
                        ), live
                        assert live["sent"] == 5 and live["received"] == 4, live
                        peer.shutdown(socket.SHUT_RDWR)
                        stream.close()
                    assert client.wait(timeout=5) == 0
                finally:
                    if client.poll() is None:
                        client.terminate()
                for _ in range(40):
                    if not ctl("desktop_snapshot")["connections"]:
                        break
                    time.sleep(0.025)
                else:
                    raise AssertionError("Closed connection stayed in the live list")
                assert any(row["id"] == live["id"] for row in ctl("history"))

        rule("http", target="::1/128")
        result = curl("http", "[::1]", target6)
        assert result.returncode == 0 and routes[-1] == ("http", "::1", target6), (
            result,
            routes,
        )
        rule("block")
        assert curl("blocked").returncode != 0 and "/blocked" not in targets
        assert curl("outside", scoped=False).stdout == "/outside"
        assert curl("other-uid", scoped_uid="65534").stdout == "/other-uid"
        ctl("pause")
        assert curl("paused").stdout == "/paused"
        ctl("resume")
        assert curl("resumed").returncode != 0 and "/resumed" not in targets
        rule("socks5")
        offline = stack.enter_context(socket.socket())
        offline.bind(("127.0.0.1", 0))
        proxy("socks5", offline.getsockname()[1])
        assert curl("offline").returncode != 0 and "/offline" not in targets
        history = ctl("snapshot")["connections"]
        assert any(
            row["status"] == "blocked" and row["decision"]["rule_id"] == "route"
            for row in history
        ), history
        assert any(row["status"] == "failed" for row in history), history
        assert any(
            row["decision"]["route"]["action"] == "direct" and row["received"] > 0
            for row in history
        ), history
        assert ctl("summary")["traffic"]["proxy_bytes"] > 0
        udp4 = background(
            stack, socketserver.UDPServer(("127.0.0.1", 0), Echo)
        ).server_address[1]
        udp4_second = background(
            stack, socketserver.UDPServer(("127.0.0.1", 0), Echo)
        ).server_address[1]
        udp6 = background(stack, Echo6(("::1", 0), Echo)).server_address[1]
        sample = """
import socket, sys
port, port2, port6 = map(int, sys.argv[1:4])
mode = sys.argv[4]
if mode == "connected":
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        target = ("127.0.0.1",port)
        sock.connect(target)
        assert sock.getpeername() == target, sock.getpeername()
        sock.send(b"connected")
        assert sock.recv(32) == b"connected"
elif mode == "unconnected":
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        addresses = [("127.0.0.1", port), ("127.0.0.1", port2)]
        for index, address in enumerate(addresses):
            sock.sendto(bytes([index]), address)
        responses = {sock.recvfrom(32) for address in addresses}
        assert responses == {(bytes([i]), address) for i, address in enumerate(addresses)}, responses
else:
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        address = ("::1", port6, 0, 0) if mode == "v6" else ("::ffff:127.0.0.1", port, 0, 0)
        sock.sendto(b"v6", address)
        assert sock.recvfrom(32) == (b"v6", address)
"""
        python_name = Path(sys.executable).resolve().name
        rule("direct", name=python_name, protocol="udp")

        def udp(mode):
            return app(
                ["python", "-c", sample, str(udp4), str(udp4_second), str(udp6), mode]
            )

        for mode in ("connected", "unconnected", "v6"):
            result = udp(mode)
            assert result.returncode == 0, (mode, result)
        assert not udp_routes
        socks5()
        rule("socks5", name=python_name, protocol="udp")
        for mode in ("connected", "unconnected", "v6"):
            result = udp(mode)
            assert result.returncode == 0, (mode, result)
        assert sorted(udp_routes) == sorted(
            [
                ("127.0.0.1", udp4),
                ("127.0.0.1", udp4),
                ("127.0.0.1", udp4_second),
                ("::1", udp6),
            ]
        ), udp_routes
        rule("block", name=python_name, protocol="udp")
        assert udp("connected").returncode != 0
        assert any(
            row["protocol"] == "udp" and row["status"] == "blocked"
            for row in ctl("snapshot")["connections"]
        )
        last_connection = max(row["id"] for row in ctl("snapshot")["connections"])
        apply("bypass_loopback", enabled=True)
        for mode in ("connected", "unconnected", "v6", "mapped"):
            result = udp(mode)
            assert result.returncode == 0, (mode, result)
        assert (
            max(row["id"] for row in ctl("snapshot")["connections"]) == last_connection
        )
        apply("bypass_loopback", enabled=False)

        if testpeer:
            peer = subprocess.Popen(
                [testpeer], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
            )
            stack.callback(terminate, peer)
            links = json.loads(peer.stdout.readline())["links"]
            imported = ctl(
                "import_proxies",
                revision=ctl("summary")["revision"],
                content="\n".join(links),
            )
            assert imported["imported"]["added"] == len(links), imported
            nodes = [
                node
                for node in imported["profile"]["proxies"]
                if node["id"].startswith("link-")
            ]
            assert len(nodes) == len(links), nodes
            echo_client = """
import socket, sys
payload = bytes(range(256)) * 2048
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5) as sock:
    sock.sendall(b"POST /echo HTTP/1.0\\r\\nContent-Length: %d\\r\\n\\r\\n" % len(payload))
    sock.sendall(payload)
    # Not every protocol can forward this, but the response must still arrive.
    sock.shutdown(socket.SHUT_WR)
    assert sock.makefile("rb").read().endswith(payload)
"""
            for node in nodes:
                name, node_id = node["name"], node["id"]
                assert node["udp"], node
                assert ctl("test", id=node_id, target=f"127.0.0.1:{target4}"), name
                rule(node_id)
                for host, port in [("127.0.0.1", target4), ("[::1]", target6)]:
                    result = curl(name, host, port)
                    assert result.stdout == f"/{name}", (name, result)
                rule(node_id, name=python_name, protocol="both")
                result = app(["python", "-c", echo_client, str(target4)])
                assert result.returncode == 0, (name, result)
                for mode in ("connected", "unconnected", "v6"):
                    result = udp(mode)
                    assert result.returncode == 0, (name, mode, result)
                used = [
                    row
                    for row in ctl("snapshot")["connections"]
                    if row["decision"]["route"].get("id") == node_id
                ]
                assert {row["protocol"] for row in used} == {"tcp", "udp"}, used
                assert all(row["status"] != "failed" for row in used), used
            terminate(peer)
            for node in nodes:
                rule(node["id"])
                path = f"stopped-{node['name']}"
                assert curl(path).returncode != 0 and f"/{path}" not in targets
            print(f"PASS: {', '.join(node['name'] for node in nodes)}")

        background(stack, socketserver.UDPServer(("127.0.0.1", 53), Resolver))
        dns_client = """
import socket, sys, time
port, flags, *names = sys.argv[1:]
ipv6 = flags == "v6"
def resolve(name):
    query = b'\\x1a\\x2b\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00'
    qname = b''.join(bytes([len(label)]) + label.encode() for label in name.split('.'))
    query += qname + bytes((0, 0, 28 if ipv6 else 1, 0, 1))
    if flags == "tcp":
        with socket.create_connection(('127.0.0.1', 53), 5) as dns:
            dns.sendall(len(query).to_bytes(2, "big") + query)
            with dns.makefile('rb') as stream:
                size = int.from_bytes(stream.read(2), "big")
                assert size > 0
                reply = stream.read(size)
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
            dns.settimeout(5)
            dns.connect(('127.0.0.1', 53))
            dns.send(query)
            reply = dns.recv(512)
    if flags == "servfail":
        assert reply[3] & 15 == 2, reply.hex()
        return None
    assert reply[3] & 15 == 0, reply.hex()
    if ipv6:
        return socket.inet_ntop(socket.AF_INET6, reply[-16:])
    return socket.inet_ntoa(reply[-4:])
ips = [resolve(name) for name in names]
if flags == "servfail":
    sys.exit(0)
if flags == "expired":
    time.sleep(1.1)
if flags == "udp":
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(3)
        udp.connect((ips[-1], int(port)))
        udp.send(b"named UDP")
        assert udp.recv(64) == b"named UDP"
    sys.exit(0)
with socket.create_connection((ips[-1], int(port)), timeout=5) as http:
    http.sendall(b'GET /dns HTTP/1.0\\r\\n\\r\\n')
    assert b'/dns' in http.makefile('rb').read()
"""

        def resolve_through_wayline(*names, flags="v4"):
            port = {"v6": target6, "udp": udp4}.get(flags, target4)
            result = app(["python", "-c", dns_client, str(port), flags, *names])
            assert result.returncode == 0, result

        rule("socks5", name=python_name, target="one.fixture.test")
        route_count = len(routes)
        resolve_through_wayline("one.fixture.test")
        assert len(routes) == route_count + 1
        assert routes[-1] == ("socks5", "127.0.0.1", target4)
        latest = max(ctl("snapshot")["connections"], key=lambda row: row["id"])
        assert latest["decision"]["hostname"] == "one.fixture.test", latest
        resolve_through_wayline("one.fixture.test", "two.fixture.test")
        assert len(routes) == route_count + 1
        assert any(
            row["decision"]["dns"] == "ambiguous"
            for row in ctl("snapshot")["connections"]
        )
        rule("socks5", name=python_name, target="expiry.fixture.test")
        resolve_through_wayline("expiry.fixture.test", flags="expired")
        assert len(routes) == route_count + 1
        latest = max(ctl("snapshot")["connections"], key=lambda row: row["id"])
        assert latest["decision"]["dns"] == "unknown", latest
        rule("socks5", name=python_name, target="alias.fixture.test")
        resolve_through_wayline("alias.fixture.test", flags="v6")
        assert routes[-1] == ("socks5", "::1", target6)
        latest = max(ctl("snapshot")["connections"], key=lambda row: row["id"])
        assert latest["decision"]["hostname"] == "alias.fixture.test", latest
        socks5(remote_dns=True)
        rule("socks5", name=python_name, target="remote.fixture.test")
        # The system resolver would return NXDOMAIN. The SOCKS5 server has
        # the name in its own DNS view and can reach the target.
        apply("bypass_loopback", enabled=True)
        old_queries = len(queries)
        for flags in ("v4", "tcp"):
            resolve_through_wayline("remote.fixture.test", flags=flags)
            assert routes[-1] == ("socks5", "remote.fixture.test", target4)
        assert len(queries) == old_queries
        saved_proxies = ctl("snapshot")["config"]["profile"]["proxies"]
        assert next(proxy for proxy in saved_proxies if proxy["id"] == "socks5")[
            "remote_dns"
        ]
        rule("socks5", name=python_name, target="remote.fixture.test", protocol="udp")
        resolve_through_wayline("remote.fixture.test", flags="udp")
        assert udp_routes[-1] == ("remote.fixture.test", udp4)
        assert ctl("summary")["native_dns"], "systemd-resolved capture unavailable"
        rule("socks5", target="remote.fixture.test")
        assert (
            curl("native-outside", "remote.fixture.test", scoped=False).returncode != 0
        )
        query_count = len(native_queries)
        result = curl("native-socks5h", "remote.fixture.test")
        assert result.stdout == "/native-socks5h", result
        assert routes[-1] == ("socks5", "remote.fixture.test", target4)
        assert len(native_queries) == query_count
        apply("bypass_loopback", enabled=False)
        rule("socks5", target="mixed.fixture.test", ports="1")
        result = curl("native-local-port", "mixed.fixture.test")
        assert result.stdout == "/native-local-port", result
        assert native_queries[-1] == "mixed.fixture.test"
        assert targets[-1] == "/native-local-port"
        # A port-specific direct CIDR must win over the later block. A
        # different port still requires a synthetic DNS address for this name.
        rule("direct", target="127.0.0.0/8", ports=str(target4))
        rule("block", ports=str(target4), rule_id="deny")
        rule("socks5", target="mixed.fixture.test", ports="1", rule_id="other-port")
        local_port = curl("cidr-first", "mixed.fixture.test")
        apply("remove_rule", id="deny")
        apply("remove_rule", id="other-port")

        # A child of the same executable may consume the parent's alias.
        # An unrelated invocation, even from the same executable, may not.
        rule("socks5", name=python_name, target="remote.fixture.test")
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
        child = app(["python", "-c", share_alias, use_address, str(target4)])
        assert child.returncode == 0, child
        unrelated = app(
            ["python", "-c", use_address, child.stdout.strip(), str(target4)]
        )
        assert local_port.stdout == "/cidr-first", local_port
        assert unrelated.returncode != 0, unrelated

        # A cached domain is not a reason to send it for an IP-only rule.
        rule("socks5", name=python_name, target="127.0.0.0/8")
        resolve_through_wayline("one.fixture.test")
        assert routes[-1] == ("socks5", "127.0.0.1", target4)
        socks5()
        rule("socks5", target="one.fixture.test")
        result = curl("native-socks5", "one.fixture.test")
        assert result.stdout == "/native-socks5", result
        assert native_queries[-1] == "one.fixture.test"
        assert routes[-1] == ("socks5", "127.0.0.1", target4)
        rule("socks5", name=python_name)
        resolve_through_wayline("one.fixture.test", "two.fixture.test")
        assert routes[-1] == ("socks5", "127.0.0.1", target4)
        socks5(remote_dns=True)
        rule("socks5", name=python_name, target="dns.fixture.test")
        target_count = len(targets)
        rejected = app(
            ["python", "-c", dns_client, str(target4), "v4", "dns.fixture.test"]
        )
        assert rejected.returncode != 0
        assert len(targets) == target_count
        assert routes[-1] == ("socks5", "dns.fixture.test", target4)
        latest = max(ctl("snapshot")["connections"], key=lambda row: row["id"])
        assert latest["status"] == "failed", latest
        # With system DNS, the per-proxy setting selects destination resolution.
        old_queries = len(queries)
        apply("dns", settings={"mode": "system"})
        rule("socks5", name=python_name, target="remote.fixture.test")
        resolve_through_wayline("remote.fixture.test")
        assert routes[-1] == ("socks5", "remote.fixture.test", target4)
        assert len(queries) == old_queries
        socks5()
        rule("socks5", name=python_name, target="one.fixture.test")
        resolve_through_wayline("one.fixture.test")
        assert queries[-1] == "one.fixture.test"
        assert routes[-1] == ("socks5", "127.0.0.1", target4)
        socks5(remote_dns=True)
        apply("dns", settings={"mode": "system", "exclude": ["one.fixture.test"]})
        rule("socks5", name=python_name, target="one.fixture.test")
        resolve_through_wayline("one.fixture.test")
        assert queries[-1] == "one.fixture.test"
        assert routes[-1] == ("socks5", "127.0.0.1", target4)
        socks5()
        apply(
            "dns",
            settings={
                "mode": "proxy_query",
                "proxy": "socks5",
                "url": "https://dns.fixture.test/dns-query",
            },
        )
        apply("bypass_loopback", enabled=True)
        old_queries = len(queries)
        resolve_through_wayline("one.fixture.test", flags="servfail")
        assert len(queries) == old_queries
        assert routes[-1] == ("socks5", "dns.fixture.test", 443)
        # Deferring resolution until the port is known must still honor DoH.
        socks5(remote_dns=True)
        rule("socks5", name=python_name, target="one.fixture.test", ports="1")
        previous_routes = len(routes)
        deferred = app(
            ["python", "-c", dns_client, str(target4), "v4", "one.fixture.test"]
        )
        assert deferred.returncode != 0, deferred
        assert routes[previous_routes:] == [("socks5", "dns.fixture.test", 443)]
        assert len(queries) == old_queries
        apply("bypass_loopback", enabled=False)
        ctl("stop")
        assert curl("stopped").stdout == "/stopped"
        ctl("start")
        rule("block")
        assert curl("capture-restarted").returncode != 0
        helper.kill()
        helper.wait(timeout=5)
        assert curl("helper-killed").stdout == "/helper-killed"
        deadline = time.monotonic() + 5
        while ctl("summary")["engine"] != "disconnected":
            assert time.monotonic() < deadline
            time.sleep(0.1)
        print(
            "PASS: TCP and UDP loopback bypass, IPv4, IPv6, DNS over port 53 and Varlink, process isolation, proxy failure, pause, stop, and helper crash"
        )


targets = []
routes = []
udp_routes = []
queries = []
native_queries = []
if __name__ == "__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]), *sys.argv[3:])
