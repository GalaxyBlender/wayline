"""The traffic that capture must carry on every platform.

Each platform's test starts the service, tells [`Traffic`] how to run an
application, and calls the checks it supports.
"""

import base64
import contextlib
import http.server
import ipaddress
import json
import socket
import socketserver
import subprocess
import sys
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
            # Windows resets the connection when the service drops it.
            with contextlib.suppress(ConnectionResetError):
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


# Sends datagrams and checks which address answers.
DATAGRAMS = """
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
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.settimeout(2)
        address = ("::1", port6, 0, 0) if mode == "v6" else ("::ffff:127.0.0.1", port, 0, 0)
        sock.sendto(b"v6", address)
        assert sock.recvfrom(32) == (b"v6", address)
"""

# Asks the test resolver itself, then connects to the last answer.
RESOLVE = """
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


class Traffic:
    """The servers, a configuration with two proxies, and one rule at a time."""

    python = "python"
    curl_name = "curl"

    def __init__(self, stack: contextlib.ExitStack, config: Path):
        self.stack = stack
        self.config = config
        self.python_name = Path(sys.executable).resolve().name
        self.target4 = background(
            stack, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
        ).server_port
        self.target6 = background(stack, Target6(("::1", 0), Target)).server_port
        self.udp4 = background(
            stack, socketserver.UDPServer(("127.0.0.1", 0), Echo)
        ).server_address[1]
        self.udp4_second = background(
            stack, socketserver.UDPServer(("127.0.0.1", 0), Echo)
        ).server_address[1]
        self.udp6 = background(stack, Echo6(("::1", 0), Echo)).server_address[1]
        self.ports = {}
        for kind in ("socks5", "http"):
            server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy)
            server.kind = kind
            self.ports[kind] = background(stack, server).server_address[1]

    def control(self, request: str) -> subprocess.CompletedProcess:
        """Runs `wayline-ctl request`."""
        raise NotImplementedError

    def start_app(self, command, **options) -> subprocess.Popen:
        """Starts a program whose connections are captured."""
        raise NotImplementedError

    def app(self, command, **options):
        with self.start_app(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            **options,
        ) as process:
            try:
                output, errors = process.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                raise
            return subprocess.CompletedProcess(
                command, process.returncode, output, errors
            )

    def curl(self, name, host="127.0.0.1", port=None, **options):
        url = f"http://{host}:{port or self.target4}/{name}"
        command = [self.curl_name, "--noproxy", "*", "-fsS", "--max-time", "5", url]
        return self.app(command, **options)

    def ctl(self, op, *, expect_ok=True, **fields):
        result = self.control(json.dumps({"v": 1, "op": op, **fields}))
        assert (result.returncode == 0) == expect_ok, (result.stdout, result.stderr)
        reply = json.loads(result.stdout)
        assert reply["ok"] == expect_ok, reply
        return reply["data"] if expect_ok else reply

    def apply(self, change_type, *, expect_ok=True, **fields):
        revision = self.ctl("summary")["revision"]
        return self.ctl(
            "apply",
            expect_ok=expect_ok,
            revision=revision,
            change={"type": change_type, **fields},
        )

    def proxy(self, kind, port, *, remote_dns=False, **options):
        return self.apply(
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

    def socks5(self, **fields):
        self.proxy(
            "socks5",
            self.ports["socks5"],
            username="name",
            password="password",
            **fields,
        )

    def rule(
        self, action, name=None, target="*", protocol="tcp", ports="*", rule_id="route"
    ):
        return self.apply(
            "rule",
            rule={
                "id": rule_id,
                "name": "Selected route",
                "enabled": True,
                "process": name or self.curl_name,
                "target": target,
                "ports": ports,
                "protocol": protocol,
                "action": action,
            },
        )

    def latest(self):
        """The newest connection of the Python application."""
        rows = self.ctl("snapshot")["connections"]
        rows = [row for row in rows if row["process"] == self.python_name]
        return max(rows, key=lambda row: row["id"])

    def udp(self, mode):
        ports = [str(self.udp4), str(self.udp4_second), str(self.udp6)]
        return self.app([self.python, "-c", DATAGRAMS, *ports, mode])

    def resolve(self, *names, flags="v4"):
        port = {"v6": self.target6, "udp": self.udp4}.get(flags, self.target4)
        result = self.app([self.python, "-c", RESOLVE, str(port), flags, *names])
        assert result.returncode == 0, result

    def check_tcp(self):
        self.socks5()
        self.proxy("http", self.ports["http"], username="name", password="password")
        assert self.ctl("snapshot")["config"]["bypass_loopback"] is True
        self.rule("block")
        for host, port, bypassed in [
            ("127.0.0.2", self.target4, True),
            ("::1", self.target6, True),
            ("::ffff:127.0.0.1", self.target4, True),
            ("127.0.0.53", 53, False),
            ("192.168.1.2", self.target4, False),
        ]:
            preview = self.ctl(
                "explain", process=self.curl_name, host=host, port=port, protocol="tcp"
            )
            assert preview.get("bypassed_loopback", False) == bypassed, preview
        for host, port in [
            ("127.0.0.1", self.target4),
            ("[::1]", self.target6),
            ("[::ffff:127.0.0.1]", self.target4),
        ]:
            result = self.curl("bypassed", host, port)
            assert result.returncode == 0 and result.stdout == "/bypassed", result
        # macOS ignores connections to a port that is bound but not listening.
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            closed_port = unused.getsockname()[1]
        client = """
import errno, socket, sys
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3)
except OSError as error:
    assert error.errno == errno.ECONNREFUSED, error
else:
    raise AssertionError("connect() succeeded without a listener")
"""
        result = self.app([self.python, "-c", client, str(closed_port)])
        assert result.returncode == 0, result
        assert not self.ctl("snapshot")["connections"]

        self.ctl("pause")
        self.apply("bypass_loopback", enabled=False)
        assert self.ctl("summary")["engine"] == "paused"
        self.ctl("resume")
        assert self.curl("block-after-resume").returncode != 0
        saved_config = self.config.with_suffix(".saved")
        self.config.rename(saved_config)
        self.config.mkdir()
        try:
            self.apply("bypass_loopback", enabled=True, expect_ok=False)
            assert self.ctl("snapshot")["config"]["bypass_loopback"] is False
            assert self.curl("block-after-save-failure").returncode != 0
        finally:
            self.config.rmdir()
            saved_config.rename(self.config)
        self.rule("socks5")
        for host, port, ip in [
            ("127.0.0.1", self.target4, "127.0.0.1"),
            ("[::1]", self.target6, "::1"),
            ("[::ffff:127.0.0.1]", self.target4, "127.0.0.1"),
        ]:
            result = self.curl(f"socks-{port}", host, port)
            assert result.returncode == 0 and result.stdout == f"/socks-{port}", result
            assert routes[-1] == ("socks5", ip, port), routes

        direct_code = (
            "import socket,sys; target=('127.0.0.1',int(sys.argv[1])); "
            "s=socket.create_connection(target,5); assert s.getpeername()==target; "
            "s.sendall(b'GET /python HTTP/1.0\\r\\n\\r\\n'); "
            "assert b'/python' in s.makefile('rb').read()"
        )
        result = self.app([self.python, "-c", direct_code, str(self.target4)])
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
            with self.start_app([self.python, "-c", code, str(port)]) as client:
                try:
                    peer, _ = listener.accept()
                    with peer:
                        peer.settimeout(3)
                        stream = peer.makefile("rb")
                        assert stream.read(2) == b"up"
                        peer.sendall(b"down")
                        assert stream.read(3) == b"ack"
                        rows = self.ctl("desktop_snapshot")["connections"]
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
                    if not self.ctl("desktop_snapshot")["connections"]:
                        break
                    time.sleep(0.025)
                else:
                    raise AssertionError("Closed connection stayed in the live list")
                assert any(row["id"] == live["id"] for row in self.ctl("history"))

        self.rule("http", target="::1/128")
        result = self.curl("http", "[::1]", self.target6)
        assert result.returncode == 0 and routes[-1] == ("http", "::1", self.target6), (
            result,
            routes,
        )
        self.rule("block")
        assert self.curl("blocked").returncode != 0 and "/blocked" not in targets
        self.ctl("pause")
        assert self.curl("paused").stdout == "/paused"
        self.ctl("resume")
        assert self.curl("resumed").returncode != 0 and "/resumed" not in targets
        self.rule("socks5")
        offline = self.stack.enter_context(socket.socket())
        offline.bind(("127.0.0.1", 0))
        self.proxy("socks5", offline.getsockname()[1])
        assert self.curl("offline").returncode != 0 and "/offline" not in targets
        history = self.ctl("snapshot")["connections"]
        assert any(
            row["status"] == "blocked" and row["decision"]["rule_id"] == "route"
            for row in history
        ), history
        assert any(row["status"] == "failed" for row in history), history
        assert any(
            row["decision"]["route"]["action"] == "direct" and row["received"] > 0
            for row in history
        ), history
        assert self.ctl("summary")["traffic"]["proxy_bytes"] > 0

    def check_udp(self):
        """Leaves loopback under the rules."""
        self.rule("direct", name=self.python_name, protocol="udp")
        for mode in ("connected", "unconnected", "v6"):
            result = self.udp(mode)
            assert result.returncode == 0, (mode, result)
        assert not udp_routes
        self.socks5()
        self.rule("socks5", name=self.python_name, protocol="udp")
        for mode in ("connected", "unconnected", "v6"):
            result = self.udp(mode)
            assert result.returncode == 0, (mode, result)
        assert sorted(udp_routes) == sorted(
            [
                ("127.0.0.1", self.udp4),
                ("127.0.0.1", self.udp4),
                ("127.0.0.1", self.udp4_second),
                ("::1", self.udp6),
            ]
        ), udp_routes
        self.rule("block", name=self.python_name, protocol="udp")
        assert self.udp("connected").returncode != 0
        assert any(
            row["protocol"] == "udp" and row["status"] == "blocked"
            for row in self.ctl("snapshot")["connections"]
        )
        last_connection = max(row["id"] for row in self.ctl("snapshot")["connections"])
        self.apply("bypass_loopback", enabled=True)
        for mode in ("connected", "unconnected", "v6", "mapped"):
            result = self.udp(mode)
            assert result.returncode == 0, (mode, result)
        assert (
            max(row["id"] for row in self.ctl("snapshot")["connections"])
            == last_connection
        )
        self.apply("bypass_loopback", enabled=False)

    def check_protocols(self, testpeer):
        """Carries traffic through the servers of libbox's `wlbox-testpeer`."""
        peer = subprocess.Popen(
            [testpeer], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        self.stack.callback(terminate, peer)
        links = json.loads(peer.stdout.readline())["links"]
        imported = self.ctl(
            "import_proxies",
            revision=self.ctl("summary")["revision"],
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

        def check_node(node, core):
            name, node_id = node["name"], node["id"]
            revision = self.ctl("summary")["revision"]
            assert node["udp"], node
            assert self.ctl("test", id=node_id, target=f"127.0.0.1:{self.target4}"), (
                name
            )
            self.rule(node_id)
            for host, port in [("127.0.0.1", self.target4), ("[::1]", self.target6)]:
                result = self.curl(name, host, port)
                assert result.stdout == f"/{name}", (name, result)
            self.rule(node_id, name=self.python_name, protocol="both")
            result = self.app([self.python, "-c", echo_client, str(self.target4)])
            assert result.returncode == 0, (name, result)
            for mode in ("connected", "unconnected", "v6"):
                result = self.udp(mode)
                assert result.returncode == 0, (name, mode, result)
            used = [
                row
                for row in self.ctl("snapshot")["connections"]
                if row["decision"]["route"].get("id") == node_id
                and row["decision"]["revision"] >= revision
            ]
            assert {row["protocol"] for row in used} == {"tcp", "udp"}, used
            assert all(row["selection"]["core"] == core for row in used), used
            assert all(row["status"] != "failed" for row in used), used

        for node in nodes:
            check_node(node, "sing_box")
        # Keep the other nodes on sing-box while replaying compatible links.
        for node in nodes:
            if node["name"] in ("shadowsocks", "vless-grpc", "trojan", "tuic"):
                self.apply("proxy_core", id=node["id"], core="concord")
                check_node(node, "concord")
        terminate(peer)
        for node in nodes:
            self.rule(node["id"])
            path = f"stopped-{node['name']}"
            assert self.curl(path).returncode != 0 and f"/{path}" not in targets
        print(f"PASS: {', '.join(node['name'] for node in nodes)}")

    def check_dns(self):
        """Leaves a resolver on port 53 that the later checks use."""
        background(self.stack, socketserver.UDPServer(("127.0.0.1", 53), Resolver))
        self.rule("socks5", name=self.python_name, target="one.fixture.test")
        route_count = len(routes)
        self.resolve("one.fixture.test")
        assert len(routes) == route_count + 1
        assert routes[-1] == ("socks5", "127.0.0.1", self.target4)
        latest = self.latest()
        assert latest["decision"]["hostname"] == "one.fixture.test", latest
        self.resolve("one.fixture.test", "two.fixture.test")
        assert len(routes) == route_count + 1
        assert any(
            row["decision"]["dns"] == "ambiguous"
            for row in self.ctl("snapshot")["connections"]
        )
        self.rule("socks5", name=self.python_name, target="expiry.fixture.test")
        self.resolve("expiry.fixture.test", flags="expired")
        assert len(routes) == route_count + 1
        latest = self.latest()
        assert latest["decision"]["dns"] == "unknown", latest
        self.rule("socks5", name=self.python_name, target="alias.fixture.test")
        self.resolve("alias.fixture.test", flags="v6")
        assert routes[-1] == ("socks5", "::1", self.target6)
        latest = self.latest()
        assert latest["decision"]["hostname"] == "alias.fixture.test", latest
        self.socks5(remote_dns=True)
        self.rule("socks5", name=self.python_name, target="remote.fixture.test")
        # The system resolver would return NXDOMAIN. The SOCKS5 server has
        # the name in its own DNS view and can reach the target.
        self.apply("bypass_loopback", enabled=True)
        old_queries = len(queries)
        for flags in ("v4", "tcp"):
            self.resolve("remote.fixture.test", flags=flags)
            assert routes[-1] == ("socks5", "remote.fixture.test", self.target4)
        assert len(queries) == old_queries
        saved_proxies = self.ctl("snapshot")["config"]["profile"]["proxies"]
        assert next(proxy for proxy in saved_proxies if proxy["id"] == "socks5")[
            "remote_dns"
        ]
        self.rule(
            "socks5",
            name=self.python_name,
            target="remote.fixture.test",
            protocol="udp",
        )
        self.resolve("remote.fixture.test", flags="udp")
        assert udp_routes[-1] == ("remote.fixture.test", self.udp4)
        self.apply("bypass_loopback", enabled=False)

    def check_dns_settings(self):
        """Needs the resolver of `check_dns`."""
        # A cached domain is not a reason to send it for an IP-only rule.
        self.rule("socks5", name=self.python_name, target="127.0.0.0/8")
        self.resolve("one.fixture.test")
        assert routes[-1] == ("socks5", "127.0.0.1", self.target4)
        self.socks5()
        self.rule("socks5", name=self.python_name)
        self.resolve("one.fixture.test", "two.fixture.test")
        assert routes[-1] == ("socks5", "127.0.0.1", self.target4)
        self.socks5(remote_dns=True)
        self.rule("socks5", name=self.python_name, target="dns.fixture.test")
        target_count = len(targets)
        rejected = self.app(
            [self.python, "-c", RESOLVE, str(self.target4), "v4", "dns.fixture.test"]
        )
        assert rejected.returncode != 0
        assert len(targets) == target_count
        assert routes[-1] == ("socks5", "dns.fixture.test", self.target4)
        latest = self.latest()
        assert latest["status"] == "failed", latest
        # With system DNS, the per-proxy setting selects destination resolution.
        old_queries = len(queries)
        self.apply("dns", settings={"mode": "system"})
        self.rule("socks5", name=self.python_name, target="remote.fixture.test")
        self.resolve("remote.fixture.test")
        assert routes[-1] == ("socks5", "remote.fixture.test", self.target4)
        assert len(queries) == old_queries
        self.socks5()
        self.rule("socks5", name=self.python_name, target="one.fixture.test")
        self.resolve("one.fixture.test")
        assert queries[-1] == "one.fixture.test"
        assert routes[-1] == ("socks5", "127.0.0.1", self.target4)
        self.socks5(remote_dns=True)
        self.apply("dns", settings={"mode": "system", "exclude": ["one.fixture.test"]})
        self.rule("socks5", name=self.python_name, target="one.fixture.test")
        self.resolve("one.fixture.test")
        assert queries[-1] == "one.fixture.test"
        assert routes[-1] == ("socks5", "127.0.0.1", self.target4)
        self.socks5()
        self.apply(
            "dns",
            settings={
                "mode": "proxy_query",
                "proxy": "socks5",
                "url": "https://dns.fixture.test/dns-query",
            },
        )
        self.apply("bypass_loopback", enabled=True)
        old_queries = len(queries)
        self.resolve("one.fixture.test", flags="servfail")
        assert len(queries) == old_queries
        assert routes[-1] == ("socks5", "dns.fixture.test", 443)
        # Deferring resolution until the port is known must still honor DoH.
        self.socks5(remote_dns=True)
        self.rule("socks5", name=self.python_name, target="one.fixture.test", ports="1")
        previous_routes = len(routes)
        deferred = self.app(
            [self.python, "-c", RESOLVE, str(self.target4), "v4", "one.fixture.test"]
        )
        assert deferred.returncode != 0, deferred
        assert routes[previous_routes:] == [("socks5", "dns.fixture.test", 443)]
        assert len(queries) == old_queries
        self.apply("bypass_loopback", enabled=False)


targets = []
routes = []
udp_routes = []
queries = []
