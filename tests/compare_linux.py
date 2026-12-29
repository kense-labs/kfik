from contextlib import contextmanager
import json
import hashlib
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import time

result = Path("/results") / sys.argv[1]
result.mkdir()
layout = sys.argv[1]
proxy_cpus, upstream_cpus, load_cpus = {
    "shared": ("0-7", "0-7", "0-7"),
    "split": ("0-3", "4-5", "6-7"),
}[layout]
prefix = {name: ["taskset", "-c", cpus] for name, cpus in zip(
    ("proxy", "upstream", "load"), (proxy_cpus, upstream_cpus, load_cpus), strict=True
)}
modes = {
    "rust": ("/baseline/final/kfik", None),
    "klang": ("/results/kfik-final", None),
    "traefik": ("/tools/traefik", None),
}
port = 19081
workloads = {"tcp64": (64, 32), "tcp256": (256, 32),
             "tcp-large": (8, 262144), "websocket64": (64, 32)}
workloads.update({"udp64": (64, 32)})
for profile in ("http1-small", "https-http1", "https-http2", "sse-finite", "grpc-unary", "openai-json", "openai-stream"):
    workloads[profile] = (64, None)
if os.getenv("PROFILES"):
    workloads = {p: workloads[p] for p in os.environ["PROFILES"].split(",")}
seconds = int(os.getenv("SECONDS_PER_TRIAL", "5"))
rounds = int(os.getenv("ROUNDS", "3"))
if seconds <= 0 or rounds < 1:
    raise ValueError("positive duration and round count required")
base_env = os.environ.copy()
for key in ("TOKIO_WORKER_THREADS", "GOMAXPROCS"):
    base_env.pop(key, None)
(result / "environment.json").write_text(json.dumps({
    "linux": list(os.uname()),
    "allowed_cpus": sorted(os.sched_getaffinity(0)),
    "process_cpus": {"proxy": proxy_cpus, "upstream": upstream_cpus, "load": load_cpus},
    "proxy_port": port, "upstream_port": 18091,
    "worker_counts": {key: value[1] for key, value in modes.items()},
    "workloads": workloads, "rounds": rounds, "seconds": seconds, "warmup": 1,
    "sha256": {p: hashlib.file_digest(open(p, "rb"), "sha256").hexdigest()
               for p in [v[0] for v in modes.values()] + ["/tools/oha", "/baseline/final/examples/protocol_benchmark_upstream",
                                                          "/baseline/final/examples/protocol_benchmark_load", __file__]},
}, indent=2))
acl = result / "gateway.acl"
acl.write_text(Path("/repo/benchmarks/proxy-comparison/gateway.acl").read_text())
k_acl = result / "klang.acl"
text = acl.read_text()
for proto in ("tcp", "udp"):
    text = text.replace(f'protocol = "{proto}"', f'protocol = "{proto}"\n  {proto}_service = "{proto}"')
k_acl.write_text(text)
cert, key = "/tmp/a3s-benchmark-cert.pem", "/tmp/a3s-benchmark-key.pem"
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-out", cert, "-keyout", key], stderr=subprocess.DEVNULL, check=True)
frame = result / "grpc-request.bin"
frame.write_bytes(bytes(5))
fixture = result / "traefik"
subprocess.run(["python3", "/repo/scripts/traefik-benchmark-config.py",
                str(fixture), "protocol", "--cert", cert, "--key", key], check=True)
static = fixture / "traefik.yml"
config = json.loads(static.read_text())
for name, address in {"plain": "18081", "tcp": "19081", "tls": "18443", "udp": "19082/udp"}.items():
    config["entryPoints"][name]["address"] = "127.0.0.1:" + address
static.write_text(json.dumps(config))

def http_load(profile, duration, output):
    h2 = profile in ("https-http2", "grpc-unary")
    tls = h2 or profile == "https-http1"
    target = "https://127.0.0.1:18443" if tls else "http://127.0.0.1:18081"
    args = ["--http2", "-c", "4", "-p", "16"] if h2 else ["--http-version", "1.1", "-c", "64"]
    if tls:
        args.append("--insecure")
    path = "/benchmark"
    if profile == "sse-finite":
        path = "/events"
        args.extend(["-A", "text/event-stream"])
    elif profile == "grpc-unary":
        path = "/grpc.echo.Echo/Unary"
        headers = result / "grpc.headers"
        response = subprocess.check_output(["curl", "-fsS", "--max-time", "5", "--http2", "--cacert", cert,
            "-H", "content-type: application/grpc", "-H", "te: trailers", "--data-binary", "@" + str(frame),
            "--dump-header", str(headers), target + path])
        lines = headers.read_text().lower().splitlines()
        if response != frame.read_bytes() or "grpc-status: 0" not in lines or "http/2 200" not in map(str.strip, lines):
            raise ValueError((response, lines))
        args.extend(["-m", "POST", "-T", "application/grpc", "-H", "TE: trailers", "-D", str(frame)])
    elif profile.startswith("openai"):
        stream = profile == "openai-stream"
        path = "/v1/completions" if stream else "/v1/chat/completions"
        payload = {"model": "bench", "stream": stream}
        if stream:
            payload["prompt"] = "ping"
        else:
            payload["messages"] = [{"role": "user", "content": "ping"}]
        args.extend(["-m", "POST", "-T", "application/json", "-d", json.dumps(payload, separators=(",", ":"))])
    subprocess.run(prefix["load"] + ["/tools/oha", "--no-tui", "--output-format", "json",
        "--output", str(output), "--wait-ongoing-requests-after-deadline", "-z", str(duration)+"s",
        *args, target + path], check=True, timeout=duration + 15)
    raw = json.loads(output.read_text())
    stats = raw["summary"]
    codes = raw["statusCodeDistribution"]
    if set(codes) != {"200"} or not codes["200"] or raw["errorDistribution"] or stats["successRate"] != 1:
        raise ValueError((profile, codes, raw["errorDistribution"]))
    return {"operations_per_second": stats["requestsPerSec"], "success_rate": stats["successRate"],
            "operations": codes["200"], "average_latency_us": stats["average"] * 1e6,
            **{k+"_latency_us": raw["latencyPercentiles"][k] * 1e6 for k in ("p50", "p90", "p99")}}

@contextmanager
def running(command, log, env, expected_exit=(0,)):
    with log.open("wb") as stream:
        process = subprocess.Popen(command, stdout=stream, stderr=subprocess.STDOUT, env=env)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
                    raise RuntimeError(f"shutdown timeout for {command[0]}")
            if process.returncode not in expected_exit:
                raise RuntimeError(f"{command} exited with {process.returncode}, see {log}")

def ready(process, listen_port):
    limit = time.monotonic() + 15
    while time.monotonic() < limit and process.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", listen_port), timeout=.25) as conn:
                conn.settimeout(.25)
                conn.sendall(b"kfik-real-tcp")
                if conn.recv(64) == b"kfik-real-tcp":
                    return
        except OSError:
            pass
        time.sleep(.05)
    raise RuntimeError(f"Proxy or backend did not echo on {listen_port}")

def load(profile, seconds, output):
    conn, size = workloads[profile]
    if size is None:
        return http_load(profile, seconds, output)
    protocol, target = (("websocket", "ws://127.0.0.1:18081/socket")
                        if profile == "websocket64" else ("tcp", f"127.0.0.1:{port}"))
    if profile == "udp64":
        protocol, target = "udp", "127.0.0.1:19082"
    subprocess.run(prefix["load"] + [
        "/baseline/final/examples/protocol_benchmark_load", "--protocol", protocol,
        "--target", target, "--connections", str(conn),
        "--duration-seconds", str(seconds), "--payload-bytes", str(size),
        "--output", str(output),
    ], timeout=seconds + 12, check=True, stdout=subprocess.DEVNULL)
    data = json.loads(output.read_text())
    if data["success_rate"] != 1 or data["operations"] <= 0:
        raise RuntimeError(f"Incomplete samples in {output}")
    return data

def ticks(pid):
    return sum(int(value) for value in
               Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[11:13])

# Rotate the starting mode each round and reverse the order in the second layout.
names = list(modes)
random.Random(20261212 + int(layout == "split")).shuffle(names)
sequence = [0, 2, 1] if layout == "split" else [0, 1, 2]
upstream = prefix["upstream"] + ["/baseline/final/examples/protocol_benchmark_upstream"]
with running(upstream, result / "upstream.log", base_env, expected_exit=(0, -15)) as backend:
    ready(backend, 18091)
    with (result / "observations.jsonl").open("w", buffering=1) as output, \
            (result / "warmups.jsonl").open("w", buffering=1) as warmups:
        for turn in range(rounds):
            for position, index in enumerate(sequence):
                mode = names[(index + turn) % len(modes)]
                binary, workers = modes[mode]
                env = base_env.copy()
                if workers:
                    env["TOKIO_WORKER_THREADS"] = workers
                command = [binary, f"--configFile={static}"] if mode == "traefik" else [
                    binary, "--config", str(k_acl if mode == "klang" else acl)
                ]
                with running(prefix["proxy"] + command, result / f"{turn}-{mode}.log", env) as proxy:
                    ready(proxy, port)
                    profiles = list(workloads)
                    if (turn + position) % 2:
                        profiles.reverse()
                    for profile in profiles:
                        print("warmup", mode, profile, flush=True)
                        warm_file = result / f"{turn}-{mode}-{profile}-warmup.json"
                        warm = load(profile, 1, warm_file)
                        warmups.write(json.dumps({"round": turn, "position": position, "mode": mode,
                                                 "profile": profile, "file": warm_file.name,
                                                 "operations": warm["operations"]}) + "\n")
                        start = ticks(proxy.pid)
                        data = load(profile, seconds, result / f"{turn}-{mode}-{profile}.json")
                        data.update({"cpu_ticks": ticks(proxy.pid) - start, "round": turn,
                                     "position": position, "mode": mode, "profile": profile})
                        output.write(json.dumps(data) + "\n")
                        print(turn, position, mode, profile, data["operations_per_second"],
                              data["p99_latency_us"], data["cpu_ticks"], flush=True)
