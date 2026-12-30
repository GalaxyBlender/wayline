"""Compare WayLine's two SOCKS5 dialers inside disposable Linux networks.

Python 3.12+, util-linux, iproute2 and /dev/net/tun. Run without sudo.
The outer namespace contains the Rust test service and a loopback-only SOCKS peer.
The application creates a second network with no path except WayLine.
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


DESTINATION = ("192.0.2.2", 8080)
ADDRESS = b"\x01\xc0\x00\x02\x02\x1f\x90"
BLOCK = bytes(range(256)) * 256
ECHOES = 100
BURST = 64
SERVICE_TEST = "capture::tunnel::linux::tests::comparison_service"


def build_service_test():
    # Resolve Cargo's hashed test executable before entering the offline sandbox.
    build = subprocess.run(
        [
            "cargo",
            "test",
            "--locked",
            "--release",
            "-p",
            "wayline-service",
            "--lib",
            "--no-run",
            "--message-format=json-render-diagnostics",
        ],
        cwd=Path(__file__).resolve().parents[1],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    (binary,) = (
        event["executable"]
        for event in map(json.loads, build.stdout.splitlines())
        if event["reason"] == "compiler-artifact"
        and event["target"]["name"] == "wayline_service"
        and event["profile"]["test"]
        and event["executable"]
    )
    return binary


def namespaces(pid="self"):
    return [os.stat(f"/proc/{pid}/ns/{name}").st_ino for name in ("user", "mnt", "net")]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def receive(stream, size):
    data = stream.recv(size)
    while len(data) < size:
        more = stream.recv(size - len(data))
        require(more, "short TCP read")
        data += more
    return data


def application(mib):
    before = namespaces()
    os.unshare(os.CLONE_NEWNET)
    require(namespaces()[2] != before[2], "shared application network")
    require(socket.if_nameindex() == [(1, "lo")], "unexpected application interfaces")
    print("ready", flush=True)
    if sys.stdin.readline() != "start\n":
        return
    result = {}
    with socket.create_connection(DESTINATION, timeout=15) as tcp:
        tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        samples = []
        for i in range(ECHOES + 1):
            data = bytes([i]) * 64
            start = time.monotonic_ns()
            tcp.sendall(data)
            require(receive(tcp, len(data)) == data, "TCP echo mismatch")
            samples.append(time.monotonic_ns() - start)
        result["tcp_us"] = percentiles(samples[1:])
        print("download", flush=True)
        if sys.stdin.readline() != "go\n":
            return
        start = time.monotonic()
        tcp.sendall(b"D")
        for _ in range(mib * 16):
            require(receive(tcp, len(BLOCK)) == BLOCK, "download mismatch")
        result["download_mib_s"] = round(mib / (time.monotonic() - start), 2)
        print("received", flush=True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(5)
        samples = []
        for i in range(ECHOES + 1):
            data = bytes([i]) * 1200
            start = time.monotonic_ns()
            udp.sendto(data, DESTINATION)
            require(udp.recvfrom(65535) == (data, DESTINATION), "UDP echo mismatch")
            samples.append(time.monotonic_ns() - start)
        result["udp_us"] = percentiles(samples[1:])
        start = time.monotonic()
        for i in range(BURST):
            udp.sendto(bytes([128 + i]) * 1200, DESTINATION)
        received = set()
        while len(received) < BURST:
            udp.settimeout(max(0.001, 2 - (time.monotonic() - start)))
            try:
                data, source = udp.recvfrom(65535)
            except TimeoutError:
                break
            require(
                source == DESTINATION and 128 <= data[0] < 128 + BURST,
                "unexpected UDP echo",
            )
            require(
                data == data[:1] * 1200 and data[0] not in received,
                "corrupt or repeated echo",
            )
            received.add(data[0])
        result["burst_lost"] = BURST - len(received)
    print(json.dumps(result), flush=True)
    if sys.stdin.readline() == "stopped\n":
        require(socket.if_nameindex() == [(1, "lo")], "TUN survived shutdown")


def percentiles(samples):
    ordered = sorted(samples)
    return {f"p{p}": round(ordered[p - 1] / 1000) for p in (50, 99)}


def command(path, op, **args):
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(15)
        channel.connect(str(path))
        channel.sendall(json.dumps(dict(v=1, op=op, **args)).encode() + b"\n")
        with channel.makefile("rb") as reader:
            reply = json.loads(reader.readline())
    require(reply["ok"], reply.get("error"))
    return reply["data"]


def accept(listener, operation, port):
    stream, _ = listener.accept()
    stream.settimeout(15)
    stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    header = receive(stream, 2)
    require(header[0] == 5 and 0 in receive(stream, header[1]), "SOCKS auth")
    stream.sendall(b"\x05\x00")
    request = receive(stream, 10)
    require(request[:4] == bytes([5, operation, 0, 1]), "unexpected SOCKS request")
    if operation == 1:
        require(request[3:] == ADDRESS, "unexpected SOCKS destination")
    stream.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big"))
    return stream


def cpu_ticks(pid):
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    return int(stat[11]) + int(stat[12])


def trial(args, core, directory, app, daemon, listener):
    control = directory / "wayline-bench/control.sock"
    config = command(
        control,
        "import_proxies",
        revision=0,
        content=f"socks5://127.0.0.1:{listener.getsockname()[1]}",
    )
    proxy = config["profile"]["proxies"][0]["id"]
    for change in [
        dict(type="default_core", core=core),
        dict(type="default_action", action=proxy),
    ]:
        config = command(control, "apply", revision=config["revision"], change=change)
    require(command(control, "start")["capture_backend"] == "tun", "wrong backend")
    print("start", file=app.stdin, flush=True)
    with accept(listener, 1, 0) as stream:
        for i in range(ECHOES + 1):
            data = receive(stream, 64)
            require(data == bytes([i]) * 64, "wrong upload")
            stream.sendall(data)
        require(app.stdout.readline() == "download\n", "no download")
        ticks = cpu_ticks(daemon.pid)
        print("go", file=app.stdin, flush=True)
        require(stream.recv(1) == b"D", "missing download request")
        for _ in range(args.mib * 16):
            stream.sendall(BLOCK)
        require(app.stdout.readline() == "received\n", "incomplete download")
        ticks = cpu_ticks(daemon.pid) - ticks
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        relay.bind(("127.0.0.1", 0))
        relay.settimeout(15)
        with accept(listener, 3, relay.getsockname()[1]):
            for i in range(ECHOES + 1):
                data, address = relay.recvfrom(65535)
                require(
                    data == b"\0\0\0" + ADDRESS + bytes([i]) * 1200, "wrong UDP request"
                )
                relay.sendto(data, address)
            relay.settimeout(1)
            for _ in range(BURST):
                try:
                    data, address = relay.recvfrom(65535)
                except TimeoutError:
                    break
                require(data.startswith(b"\0\0\0" + ADDRESS), "wrong UDP burst target")
                relay.sendto(data, address)
            result = json.loads(app.stdout.readline())
            records = command(control, "snapshot")["connections"]
            require(
                {row["protocol"] for row in records} == {"tcp", "udp"}, "missing flow"
            )
            require(
                all(row["selection"]["core"] == core for row in records), "wrong core"
            )
    status = Path(f"/proc/{daemon.pid}/status").read_text()
    result["peak_kib"] = int(status.split("VmHWM:")[1].split()[0])
    result["download_cpu_s_per_gib"] = round(
        ticks * 1024 / os.sysconf("SC_CLK_TCK") / args.mib, 3
    )
    command(control, "stop")
    print("stopped", file=app.stdin, flush=True)
    require(app.wait(timeout=10) == 0, "application failed")
    return result


def run(args, core):
    with tempfile.TemporaryDirectory() as temp, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(15)
        pipes = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        with subprocess.Popen(
            [sys.executable, __file__, "--app", "--mib", str(args.mib)], **pipes
        ) as app:
            require(app.stdout.readline() == "ready\n", "application failed to isolate")
            require(
                namespaces(app.pid)[2] != namespaces()[2],
                "application shares the daemon network",
            )
            service = [
                args.service_test,
                "--ignored",
                "--exact",
                SERVICE_TEST,
                "--nocapture",
            ]
            env = dict(
                os.environ, XDG_RUNTIME_DIR=temp, WAYLINE_TEST_APP_PID=str(app.pid)
            )
            with subprocess.Popen(
                service, env=env, stderr=subprocess.STDOUT, **pipes
            ) as daemon:
                for line in daemon.stdout:
                    if "comparison service ready" in line:
                        break
                    print(line, file=sys.stderr, end="")
                else:
                    raise RuntimeError("daemon failed to start")
                try:
                    result = trial(args, core, Path(temp), app, daemon, listener)
                finally:
                    daemon.stdin.close()
                require(daemon.wait(timeout=10) == 0, "test service failed")
                return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service-test", help=argparse.SUPPRESS)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--mib", type=int, default=64)
    parser.add_argument("--app", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--parent-ns", type=int, nargs=3, help=argparse.SUPPRESS)
    args = parser.parse_args()
    require(args.mib > 0 and args.rounds > 0, "expected positive MiB and rounds")
    if args.app:
        return application(args.mib)
    if not args.parent_ns:
        require(os.getuid() != 0, "run without sudo")
        return subprocess.run(
            [
                "unshare",
                "--map-current-user",
                "--keep-caps",
                "--mount",
                "--net",
                sys.executable,
                __file__,
                "--service-test",
                build_service_test(),
                "--parent-ns",
                *map(str, namespaces()),
                *sys.argv[1:],
            ],
            check=True,
        )
    parent = args.parent_ns
    current = namespaces()
    require(all(a != b for a, b in zip(parent, current)), "namespace isolation failed")
    require(socket.if_nameindex() == [(1, "lo")], "expected loopback only")
    print(f"parent={parent} sandbox={current}", file=sys.stderr)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    cores = ["sing_box", "concord"]
    for index in range(args.rounds):
        for core in cores:
            result = run(args, core)
            print(
                json.dumps(dict(round=index + 1, core=core, mib=args.mib, **result)),
                flush=True,
            )
        cores.reverse()


if __name__ == "__main__":
    main()
