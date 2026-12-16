#!/usr/bin/env python3
"""Paired Linux benchmarks for completed network input transfers and listener recovery."""
import argparse
from contextlib import ExitStack, closing, contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import socket
from statistics import median
import subprocess
import threading
import time

CASES = {
    "forward": ("forward", 500000, 0),
    "forward8": ("forward", 500000, 8),
    "http8": ("http", 4096, 8),
    "http-long8": ("http", 32768, 8),
    "otlp": ("opentelemetry", 32, 0),
    "recovery": ("http", 21, 0),
}
HOST = "127.0.0.1"
HERE = Path(__file__).resolve().parent


def ports():
    with socket.socket() as first, socket.socket() as second:
        for sock in (first, second):
            sock.bind((HOST, 0))
        return first.getsockname()[1], second.getsockname()[1]


def records(port):
    with closing(http.client.HTTPConnection(HOST, port, timeout=5)) as client:
        client.request("GET", "/api/v1/metrics")
        response = client.getresponse()
        if response.status == 404:
            return None
        if response.status != 200:
            raise RuntimeError(f"metrics endpoint returned {response.status}")
        return json.load(response)["output"]["null.0"]["proc_records"]


def wait_records(port, count, proc):
    deadline = time.monotonic() + 15
    observed = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited with {proc.returncode}")
        try:
            observed = records(port)
        except ConnectionRefusedError:
            pass
        if observed == count:
            return
        time.sleep(0.05)
    raise RuntimeError(f"expected {count} output records, observed {observed}")


def payload_for(plugin):
    if plugin == "forward":
        import msgpack

        record = ["bench", 1700000000, {"message": "sample"}]
        return msgpack.packb(record) * 999 + msgpack.packb(record + [{"chunk": "ok"}])
    if plugin == "opentelemetry":
        entry = {"timeUnixNano": "1700000000000000000", "body": {"stringValue": "x" * 1048576}}
        return json.dumps({"resourceLogs": [{"resource": {}, "scopeLogs": [
            {"scope": {}, "logRecords": [entry]}]}]}).encode()
    return json.dumps({"message": "x" * 1000}).encode()


def transfer(stack, case, port, payload):
    plugin, count, _ = CASES[case]
    if plugin == "forward":
        import msgpack

        ack = msgpack.packb({"ack": "ok"})
        sock = stack.enter_context(socket.create_connection((HOST, port), timeout=10))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        for _ in range(count // 1000):
            sock.sendall(payload)
            reply = bytearray()
            while len(reply) < len(ack):
                part = sock.recv(len(ack) - len(reply))
                if not part:
                    raise EOFError("Forward closed before acknowledgement")
                reply.extend(part)
            if reply != ack:
                raise ValueError("unexpected Forward acknowledgement")
        return {}
    if case == "recovery":
        start = time.perf_counter()
        for index in range(count):
            with closing(http.client.HTTPConnection(HOST, port, timeout=10)) as client:
                client.request("GET", "/health")
                response = client.getresponse()
                response.read()
                if response.status != 200:
                    raise RuntimeError(f"health endpoint returned {response.status}")
            if index == 0:
                first = time.perf_counter() - start
        return {"first_ok_seconds": first, "followup_ok": count - 1}
    client = stack.enter_context(closing(http.client.HTTPConnection(HOST, port, timeout=10)))
    path = "/v1/logs" if plugin == "opentelemetry" else "/bench"
    for _ in range(count):
        client.request("POST", path, payload, {"Content-Type": "application/json"})
        response = client.getresponse()
        response.read()
        if response.status != 201:
            raise RuntimeError(f"{path} returned {response.status}")
    return {"body_bytes": len(payload)}


def cpu_seconds(procdir):
    total = 0
    for entry in (procdir / "task").iterdir():
        try:
            total += int((entry / "schedstat").read_text().split()[0])
        except FileNotFoundError:
            continue
    return total / 1e9


def fd_count(procdir):
    return len(list((procdir / "fd").iterdir()))


@contextmanager
def server(command, config, log, env):
    with log.open("wb") as output:
        proc = subprocess.Popen([*command, "-c", str(config)], env=env, stdout=output, stderr=output)
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    if proc.returncode:
        raise RuntimeError(f"server exited with {proc.returncode}; see {log}")


def callgrind_control(proc, option):
    result = subprocess.run(["callgrind_control", option, str(proc.pid)], capture_output=True,
                            text=True, check=True, timeout=15)
    if "OK" not in result.stdout + result.stderr:
        raise RuntimeError(f"Callgrind control failed: {result.stdout}{result.stderr}")


def run(args, case, chunk, role, trial, hooks):
    plugin, count, idle = CASES[case]
    if case == "otlp" and args.otlp_idle:
        idle = 8
    directory = args.output / f"{case}-{chunk}-{trial}-{role}"
    directory.mkdir()
    listen, monitor = ports()
    config = directory / "server.conf"
    options = []
    if plugin == "http":
        options.append("enable_health_endpoint On")
    if plugin != "forward":
        if role == "candidate" or args.protected_baseline:
            options.extend(["http_server.request_timeout 60s", "http_server.buffer_budget 268435456"])
        if chunk != "default":
            options.append(f"http_server.buffer_chunk_size {chunk}")
    config.write_text("[SERVICE]\n    Flush 1\n    Grace 1\n    Log_Level warn\n"
                      f"    HTTP_Server On\n    HTTP_Listen {HOST}\n    HTTP_Port {monitor}\n"
                      f"[INPUT]\n    Name {plugin}\n    Listen {HOST}\n    Port {listen}\n"
                      + "".join(f"    {option}\n" for option in options)
                      + "[OUTPUT]\n    Name null\n    Match *\n")
    env = dict(os.environ, MALLOC_ARENA_MAX="1")
    if case == "recovery" or args.probe:
        env.update(LD_PRELOAD=str(hooks), FLB_BENCH_PORT=str(listen),
                   FLB_BENCH_MODE="recovery" if case == "recovery" else "reads")
    command = [str(getattr(args, role))]
    if args.callgrind:
        command = ["valgrind", "--tool=callgrind", f"--callgrind-out-file={directory}/profile",
                   *command]
    if args.server_cpu is not None:
        command = ["taskset", "-c", str(args.server_cpu), *command]
    log = directory / "server.log"
    payload = payload_for(plugin)
    with server(command, config, log, env) as proc:
        wait_records(monitor, 0, proc)
        time.sleep(0.25)
        procdir = Path("/proc") / str(proc.pid)
        base_fd = fd_count(procdir)
        with ExitStack() as clients:
            if args.callgrind and idle:
                callgrind_control(proc, "-z")
            peers = [clients.enter_context(socket.create_connection((HOST, listen), timeout=5))
                     for _ in range(idle)]
            time.sleep(0.15)
            before_fd = fd_count(procdir)
            if before_fd < base_fd + idle:
                raise RuntimeError("server has not accepted every idle peer")
            if args.callgrind:
                if idle:
                    callgrind_control(proc, "-d")
                callgrind_control(proc, "-z")
            samples = [before_fd]
            stop = threading.Event()

            def sample():
                while not stop.wait(0.01):
                    samples.append(fd_count(procdir))

            sampler = threading.Thread(target=sample)
            sampler.start()
            try:
                cpu_start = cpu_seconds(procdir)
                start = time.perf_counter()
                extra = transfer(clients, case, listen, payload)
                seconds = time.perf_counter() - start
                cpu = cpu_seconds(procdir) - cpu_start
                samples.append(fd_count(procdir))
            finally:
                stop.set()
                sampler.join()
            if args.callgrind:
                callgrind_control(proc, "-d")
            rss = next(line for line in (procdir / "status").read_text().splitlines()
                       if line.startswith("VmHWM:"))
            for peer in peers:
                peer.setblocking(False)
                try:
                    data = peer.recv(1, socket.MSG_PEEK)
                except BlockingIOError:
                    continue
                raise RuntimeError(f"idle peer closed or sent unexpected data: {data!r}")
            if case != "recovery":
                wait_records(monitor, count, proc)
        time.sleep(0.2)
        after_fd = fd_count(procdir)
    if case == "recovery" or args.probe:
        markers = [line for line in log.read_text(errors="replace").splitlines()
                   if line.startswith("FLB_BENCH ")]
        if len(markers) != 1:
            raise RuntimeError(f"missing benchmark hook results in {log}")
        _, injected, reads, responses, receive_ns, dispatch_ns = markers[0].split()
        if case == "recovery" and int(injected) != 3:
            raise RuntimeError("expected three injected descriptor errors")
        if args.probe and int(responses) != count:
            raise RuntimeError("read probe did not match every response")
        if case == "recovery":
            extra["injected_errors"] = int(injected)
        else:
            extra.update(successful_reads=int(reads), receive_ms=int(receive_ns) / 1e6,
                         dispatch_ms=int(dispatch_ns) / 1e6)
    return dict(case=case, chunk=chunk, trial=trial, role=role, count=count, seconds=seconds,
                rate=count / seconds, server_cpu_seconds=cpu, peak_rss_kib=int(rss.split()[1]),
                start_fd=base_fd, peak_fd=max(samples), after_fd=after_fd, **extra)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in ("baseline", "candidate"):
        parser.add_argument("--" + role, type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new directory")
    parser.add_argument("--cases", choices=CASES, nargs="+", default=["otlp"])
    parser.add_argument("--chunks", choices=["default", "10K", "512K", "2M"],
                        nargs="+", default=["default"], help="OTLP read chunk controls")
    parser.add_argument("--pairs", type=int, default=8)
    parser.add_argument("--client-cpu", type=int)
    parser.add_argument("--server-cpu", type=int)
    parser.add_argument("--protected-baseline", action="store_true",
                        help="set deadline and budget explicitly on the baseline too")
    parser.add_argument("--probe", action="store_true", help="count native OTLP socket reads")
    parser.add_argument("--callgrind", action="store_true", help="collect server instruction profiles")
    parser.add_argument("--otlp-idle", action="store_true", help="open eight idle peers for OTLP")
    args = parser.parse_args()
    if args.callgrind and (args.probe or "recovery" in args.cases):
        parser.error("run Callgrind separately from interposition hooks")
    if args.otlp_idle and "otlp" not in args.cases:
        parser.error("--otlp-idle requires an OTLP workload")
    if args.pairs < 1 or len(set(args.cases)) != len(args.cases) or len(set(args.chunks)) != len(args.chunks):
        parser.error("use positive pairs and unique cases and chunks")
    if args.probe and args.cases != ["otlp"]:
        parser.error("--probe requires the otlp case alone")
    if args.chunks != ["default"] and "otlp" not in args.cases:
        parser.error("--chunks applies to otlp")
    allowed = os.sched_getaffinity(0)
    if any(c is not None and c not in allowed for c in (args.client_cpu, args.server_cpu)):
        parser.error(f"choose CPUs from {sorted(allowed)}")
    if (args.server_cpu is None) != (args.client_cpu is None) or (
            args.client_cpu is not None and args.client_cpu == args.server_cpu):
        parser.error("choose two distinct CPUs or omit both for unrestricted placement")
    for role in ("baseline", "candidate"):
        binary = getattr(args, role).resolve()
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"{role} executable unavailable: {binary}")
        setattr(args, role, binary)
    args.output = args.output.resolve()
    return args


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def main():
    args = arguments()
    args.output.mkdir(parents=True, exist_ok=False)
    manifest = dict(platform=platform.platform(), allowed_cpus=sorted(os.sched_getaffinity(0)),
                    parameters={key: str(v) if isinstance(v, Path) else v for key, v in vars(args).items()},
                    binaries={})
    for role in ("baseline", "candidate"):
        binary = getattr(args, role)
        version = subprocess.check_output([binary, "--version"], text=True, stderr=subprocess.STDOUT)
        manifest["binaries"][role] = dict(version=version.strip(),
                                          sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
    write_json(args.output / "manifest.json", manifest)
    hooks = args.output / "hooks.so"
    if args.probe or "recovery" in args.cases:
        subprocess.run(["cc", "-std=c11", "-O2", "-shared", "-fPIC", str(HERE / "hooks.c"),
                        "-o", str(hooks), "-ldl"], check=True)
    if args.client_cpu is not None:
        os.sched_setaffinity(0, {args.client_cpu})
    results = []
    with (args.output / "runs.jsonl").open("x") as output:
        for trial in range(args.pairs):
            for case in args.cases:
                chunks = args.chunks if case == "otlp" else ["default"]
                shift = trial % len(chunks)
                for chunk in chunks[shift:] + chunks[:shift]:
                    roles = ["candidate", "baseline"] if trial % 2 else ["baseline", "candidate"]
                    for role in roles:
                        result = run(args, case, chunk, role, trial + 1, hooks)
                        output.write(json.dumps(result) + "\n")
                        output.flush()
                        print(f"{case}/{chunk} pair {trial + 1} {role}: {result['seconds']:.4f} s", flush=True)
                        results.append(result)
    summary = []
    for case, chunk in dict.fromkeys((r["case"], r["chunk"]) for r in results):
        rows = [r for r in results if (r["case"], r["chunk"]) == (case, chunk)]
        group = {role: sorted((r for r in rows if r["role"] == role), key=lambda r: r["trial"])
                 for role in ("baseline", "candidate")}
        changes = [100 * (b["rate"] / a["rate"] - 1)
                   for a, b in zip(group["baseline"], group["candidate"])]
        entry = dict(case=case, chunk=chunk, pairs=args.pairs, median_paired_pct=median(changes),
                     min_paired_pct=min(changes), max_paired_pct=max(changes))
        for role, runs in group.items():
            entry[role] = dict(median_rate=median(r["rate"] for r in runs),
                               median_cpu_seconds=median(r["server_cpu_seconds"] for r in runs),
                               peak_rss_kib=max(r["peak_rss_kib"] for r in runs),
                               peak_fd=max(r["peak_fd"] for r in runs))
            for field in ("successful_reads", "receive_ms", "dispatch_ms", "first_ok_seconds"):
                if field in runs[0]:
                    entry[role]["median_" + field] = median(r[field] for r in runs)
        summary.append(entry)
    write_json(args.output / "summary.json", summary)


if __name__ == "__main__":
    main()
