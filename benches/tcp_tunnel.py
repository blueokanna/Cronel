"""Measure real reverse TCP tunnels over IPv4 loopback with Python 3.11+."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import socket
import socketserver
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone

LOOPBACK = "127.0.0.1"
MIB = 1024**2
PAYLOAD_BYTES = 64
CHUNK_BYTES = 256 * 1024
IO_TIMEOUT = 15
UPSTREAM = {
    "frp": ("0.72.1", "e5b06c767f624883bfde83313ff244100d73630b"),
    "orbien": ("3.10.0", "e1680857f1e0744b52821848b5d547833f6a6c42"),
}
BINARIES = {
    "cronel": ("cronel-server", "cronel"),
    "cronel_baseline": ("cronel-server", "cronel"),
    "frp": ("frps", "frpc"),
    "orbien": ("orbien-server", "orbien"),
}


def receive_exact(conn, count):
    data = bytearray()
    while len(data) < count:
        piece = conn.recv(count - len(data))
        if not piece:
            raise EOFError(f"received {len(data)} of {count} expected bytes")
        data.extend(piece)
    return data


class Backend(socketserver.BaseRequestHandler):
    def handle(self):
        conn = self.request
        conn.settimeout(IO_TIMEOUT)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            mode = conn.recv(1)
            if mode == b"E":
                while data := conn.recv(CHUNK_BYTES):
                    conn.sendall(data)
            elif mode == b"I":
                conn.settimeout(None)
                conn.sendall(b"R")
                while conn.recv(CHUNK_BYTES):
                    pass
            elif mode == b"U":
                remaining, = struct.unpack("!Q", receive_exact(conn, 8))
                buffer = bytearray(CHUNK_BYTES)
                conn.sendall(b"R")
                while remaining:
                    count = conn.recv_into(buffer, min(remaining, CHUNK_BYTES))
                    if not count:
                        return
                    remaining -= count
                conn.sendall(b"K")
        except (OSError, EOFError):
            # A closed test connection does not stop the backend. The probe reports failures.
            return


@contextmanager
def backend_service():
    with socketserver.ThreadingTCPServer((LOOPBACK, 0), Backend) as server:
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


def reserve_port():
    conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        conn.bind((LOOPBACK, 0))
    except OSError:
        conn.close()
        raise
    return conn


def connect(port, timeout=IO_TIMEOUT):
    conn = socket.create_connection((LOOPBACK, port), timeout)
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        conn.close()
        raise
    return conn


def check_running(processes):
    for name, process in processes.items():
        if process.poll() is not None:
            raise RuntimeError(f"{name} exited with status {process.returncode}")


def wait_ready(port, processes, timeout, stage, payload=b""):
    deadline = time.monotonic() + timeout
    last_error = None
    while (remaining := deadline - time.monotonic()) > 0:
        check_running(processes)
        try:
            with connect(port, timeout=min(0.25, remaining)) as conn:
                if payload:
                    conn.sendall(b"E" + payload)
                    if receive_exact(conn, len(payload)) != payload:
                        raise ConnectionError("unexpected echo")
                return
        except (OSError, EOFError) as error:
            last_error = error
            time.sleep(0.05)
    raise RuntimeError(f"{stage} on {LOOPBACK}:{port} timed out: {last_error}")


def configs(product, control, visitor, backend, multiplex):
    mux = str(multiplex).lower()
    if product == "frp":
        return (
            f'''bindAddr = "{LOOPBACK}"
proxyBindAddr = "{LOOPBACK}"
bindPort = {control}
transport.tcpMux = {mux}
transport.tls.force = false
log.level = "warn"
''',
            f'''serverAddr = "{LOOPBACK}"
serverPort = {control}
transport.protocol = "tcp"
transport.tcpMux = {mux}
transport.tls.enable = false
transport.wireProtocol = "v1"
transport.poolCount = 0
log.level = "warn"

[[proxies]]
name = "bench"
type = "tcp"
localIP = "{LOOPBACK}"
localPort = {backend}
remotePort = {visitor}
transport.useEncryption = false
transport.useCompression = false
''',
        )
    return (
        f'''listen = "{LOOPBACK}:{control}"
proxyAddr = "{LOOPBACK}"
quicPort = 0
kcpPort = 0
httpGwPort = 0
httpsGwPort = 0
transport.tcpMux = {mux}
transport.tls.force = false
dashboard.port = 0
log.level = "warn"
''',
        f'''server = "{LOOPBACK}:{control}"
transport.protocol = "tcp"
transport.tcpMux = {mux}
transport.tls.enable = false
log.level = "warn"

[[tunnels]]
name = "bench"
protocol = "tcp"
service = "{LOOPBACK}:{backend}"
remotePort = {visitor}
''',
    )


def measure_latency(port, warmup, samples):
    payload = bytes(range(PAYLOAD_BYTES))
    rtt_ns = []
    with connect(port) as conn:
        conn.sendall(b"E")
        for index in range(warmup + samples):
            start = time.perf_counter_ns()
            conn.sendall(payload)
            response = receive_exact(conn, len(payload))
            elapsed = time.perf_counter_ns() - start
            if response != payload:
                raise RuntimeError("corrupt latency echo")
            if index >= warmup:
                rtt_ns.append(elapsed)
    return rtt_ns


def measure_upload(port, total, block):
    with connect(port) as conn:
        conn.sendall(struct.pack("!cQ", b"U", total))
        if receive_exact(conn, 1) != b"R":
            raise RuntimeError("unexpected upload readiness response")
        remaining = total
        start = time.perf_counter_ns()
        while remaining:
            size = min(remaining, len(block))
            conn.sendall(block[:size])
            remaining -= size
        response = receive_exact(conn, 1)
        elapsed = time.perf_counter_ns() - start
        if response != b"K":
            raise RuntimeError("backend did not acknowledge the upload")
    return elapsed


def measure_idle_memory(port, processes, count):
    import ctypes
    from ctypes import wintypes

    class ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("size", wintypes.DWORD),
            ("page_faults", wintypes.DWORD),
            ("peak_working_set", ctypes.c_size_t),
            ("working_set", ctypes.c_size_t),
            ("peak_paged_pool", ctypes.c_size_t),
            ("paged_pool", ctypes.c_size_t),
            ("peak_nonpaged_pool", ctypes.c_size_t),
            ("nonpaged_pool", ctypes.c_size_t),
            ("pagefile_usage", ctypes.c_size_t),
            ("peak_pagefile_usage", ctypes.c_size_t),
            ("private_usage", ctypes.c_size_t),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.K32GetProcessMemoryInfo.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(ProcessMemoryCounters), wintypes.DWORD,
    )
    kernel.K32GetProcessMemoryInfo.restype = wintypes.BOOL

    def snapshot(handles):
        time.sleep(0.25)
        readings = {}
        for name, handle in handles.items():
            counters = ProcessMemoryCounters()
            counters.size = ctypes.sizeof(counters)
            if not kernel.K32GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.size):
                raise ctypes.WinError(ctypes.get_last_error())
            readings[name] = {
                "private_commit": counters.private_usage,
                "working_set": counters.working_set,
            }
        return readings

    query_limited_information = 0x1000
    with ExitStack() as stack:
        handles = {}
        for name, process in processes.items():
            handle = kernel.OpenProcess(query_limited_information, False, process.pid)
            if not handle:
                raise ctypes.WinError(ctypes.get_last_error())
            stack.callback(kernel.CloseHandle, handle)
            handles[name] = handle
        without_idle = snapshot(handles)
        for index in range(1, count + 1):
            try:
                conn = stack.enter_context(connect(port))
                conn.sendall(b"I")
                if receive_exact(conn, 1) != b"R":
                    raise ConnectionError("unexpected readiness response")
            except (OSError, EOFError) as error:
                raise RuntimeError(f"idle connection {index} of {count} failed: {error}") from error
        with_idle = snapshot(handles)
    return {"without_idle": without_idle, "with_idle": with_idle}


def stop_process(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=5)


def start_process(stack, binary, config, cwd, env):
    log = stack.enter_context((cwd / f"{binary.stem}.log").open("wb"))
    process = subprocess.Popen(
        [str(binary), "-c", config.name], cwd=cwd, env=env,
        stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
    )
    stack.callback(stop_process, process)
    return process


def run_round(product, binaries, cwd, backend, args, block):
    cwd.mkdir()
    # frpc uses http_proxy for its control connection when no proxy is configured.
    excluded = {"http_proxy", "https_proxy", "all_proxy", "rust_log"}
    env = {key: value for key, value in os.environ.items() if key.lower() not in excluded}
    env.update(TMP=str(cwd), TEMP=str(cwd), TMPDIR=str(cwd))
    if product in ("cronel", "orbien"):
        env[f"{product.upper()}_CONTROL_SOCKET"] = (
            rf"\\.\pipe\{cwd.parent.name}-{cwd.name}" if os.name == "nt" else "control.sock"
        )
    processes = {}
    try:
        with ExitStack() as stack:
            control = stack.enter_context(reserve_port())
            visitor = stack.enter_context(reserve_port())
            control_port, visitor_port = control.getsockname()[1], visitor.getsockname()[1]
            server_config = cwd / "server.toml"
            client_config = cwd / "client.toml"
            server_text, client_text = configs(
                product, control_port, visitor_port, backend, args.mux == "on",
            )
            server_config.write_text(server_text, encoding="utf-8")
            client_config.write_text(client_text, encoding="utf-8")
            control.close()
            processes["server"] = start_process(stack, binaries[0], server_config, cwd, env)
            wait_ready(control_port, processes, args.startup_timeout, "control listener")
            visitor.close()
            processes["client"] = start_process(stack, binaries[1], client_config, cwd, env)
            wait_ready(visitor_port, processes, args.startup_timeout, "tunnel echo", os.urandom(32))
            rtt = measure_latency(visitor_port, args.warmup_samples, args.samples)
            measure_upload(visitor_port, args.warmup_mib * MIB, block)
            elapsed = measure_upload(visitor_port, args.upload_mib * MIB, block)
            memory = None
            if args.idle_connections:
                memory = measure_idle_memory(visitor_port, processes, args.idle_connections)
            check_running(processes)
            return rtt, elapsed, memory
    except (OSError, EOFError, RuntimeError, subprocess.SubprocessError) as error:
        logs = []
        for path in sorted(cwd.glob("*.log")):
            with path.open("rb") as log:
                log.seek(max(0, path.stat().st_size - 4096))
                tail = log.read().decode("utf-8", errors="replace").strip()
            if tail:
                logs.append(f"{path.name}:\n{tail}")
        raise RuntimeError("\n".join([str(error), *logs])) from error


def percentiles(samples):
    ordered = sorted(samples)
    return {
        f"p{p}": round(ordered[math.ceil(len(ordered) * p / 100) - 1] / 1000, 3)
        for p in (50, 95, 99)
    }


def positive_int(value):
    result = int(value)
    if result <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return result


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    for product in BINARIES:
        name = product.replace("_", "-")
        parser.add_argument(f"--{name}-bin", type=Path, help=f"directory of {name} binaries")
    parser.add_argument("--cronel-revision", help="source commit or label, including dirty state")
    parser.add_argument("--cronel-version", default="0.0.1")
    parser.add_argument("--cronel-baseline-revision", help="source identity of the Cronel baseline")
    parser.add_argument("--cronel-baseline-version", default="0.0.1")
    parser.add_argument("--mux", choices=("on", "off"), default="on")
    parser.add_argument("--rounds", type=positive_int, default=5)
    parser.add_argument("--samples", type=positive_int, default=2000, help="measured RTTs per round")
    parser.add_argument("--warmup-samples", type=positive_int, default=200)
    parser.add_argument("--upload-mib", type=positive_int, default=256)
    parser.add_argument("--warmup-mib", type=positive_int, default=16)
    parser.add_argument("--startup-timeout", type=positive_int, default=15)
    parser.add_argument("--idle-connections", type=positive_int,
                        help="hold this many established tunnels for process memory measurements (Windows)")
    parser.add_argument("--output", type=Path, help="JSON report file (default: stdout)")
    args = parser.parse_args()
    if args.idle_connections and os.name != "nt":
        parser.error("--idle-connections requires Windows")
    if not any(getattr(args, f"{product}_bin") for product in BINARIES):
        parser.error("choose at least one executable directory")
    if args.cronel_bin and not args.cronel_revision:
        parser.error("--cronel-bin requires --cronel-revision")
    if args.cronel_baseline_bin and not args.cronel_baseline_revision:
        parser.error("--cronel-baseline-bin requires --cronel-baseline-revision")
    return args


def main():
    args = arguments()
    target = Path(__file__).resolve().parent.parent / "target"
    target.mkdir(exist_ok=True)
    suffix = ".exe" if os.name == "nt" else ""
    report = {
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "host": {"platform": platform.platform(), "processor": platform.processor(),
                 "logical_cpus": os.cpu_count(), "python": platform.python_version()},
        "settings": {"address": LOOPBACK, "transport": "tcp", "tls": False,
                     "tcp_mux": args.mux == "on", "rounds": args.rounds,
                     "latency_payload_bytes": PAYLOAD_BYTES, "rtt_samples_per_round": args.samples,
                     "rtt_warmup_per_round": args.warmup_samples, "upload_mib": args.upload_mib,
                     "upload_warmup_mib": args.warmup_mib},
        "products": {},
    }
    if args.idle_connections:
        report["settings"]["idle_connections"] = args.idle_connections
    products = report["products"]
    binaries = {}
    all_rtt = {}
    upload_rates = {}
    block = random.Random(0).randbytes(CHUNK_BYTES)
    for product, names in BINARIES.items():
        directory = getattr(args, f"{product}_bin")
        if directory is None:
            continue
        if product == "cronel_baseline":
            version, revision = args.cronel_baseline_version, args.cronel_baseline_revision
        else:
            version, revision = UPSTREAM.get(product, (args.cronel_version, args.cronel_revision))
        result = products[product] = {"version": version, "revision": revision,
                                      "binary_sha256": {}, "rounds": []}
        binaries[product] = [directory.resolve() / f"{name}{suffix}" for name in names]
        all_rtt[product] = []
        upload_rates[product] = []
        try:
            for binary in binaries[product]:
                with binary.open("rb") as file:
                    result["binary_sha256"][binary.name] = hashlib.file_digest(file, "sha256").hexdigest()
                if product == "frp":
                    actual = subprocess.check_output([str(binary), "--version"], text=True, timeout=5).strip()
                    if actual != version:
                        raise RuntimeError(f"{binary.name} reported {actual!r}, expected {version}")
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            result["error"] = str(error)

    order = list(products)
    with tempfile.TemporaryDirectory(prefix="tcp-tunnel-", dir=target) as scratch, backend_service() as backend:
        for index in range(args.rounds):
            offset = index % len(order)
            for product in order[offset:] + order[:offset]:
                result = products[product]
                if "error" in result:
                    continue
                print(f"Round {index + 1}/{args.rounds} {product}", file=sys.stderr, flush=True)
                try:
                    family = "cronel" if product == "cronel_baseline" else product
                    rtt, elapsed, memory = run_round(
                        family, binaries[product], Path(scratch) / f"{product}-{index+1}",
                        backend, args, block,
                    )
                except (OSError, RuntimeError) as error:
                    result["error"] = str(error)
                    continue
                all_rtt[product].extend(rtt)
                rate = args.upload_mib * 1e9 / elapsed
                upload_rates[product].append(rate)
                round_result = {"round": index + 1, "rtt_us": percentiles(rtt),
                                "upload_seconds": round(elapsed / 1e9, 9),
                                "upload_mib_s": round(rate, 3)}
                if memory is not None:
                    round_result["memory_bytes"] = memory
                result["rounds"].append(round_result)
    failed = False
    for product, result in products.items():
        if "error" in result:
            failed = True
            print(f"{product}: {result['error']}", file=sys.stderr)
            continue
        result["rtt_us"] = percentiles(all_rtt[product])
        result["median_upload_mib_s"] = round(statistics.median(upload_rates[product]), 3)
    output = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
