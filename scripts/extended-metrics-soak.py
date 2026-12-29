#!/usr/bin/env python3
"""Extended Linux ARM64 metrics & lab soak verifier for K-language kfik.

Collects:
- Cold startup latency (10 iterations)
- SIGHUP config/TLS hot-reload latency with 0 dropped requests under live load
- Extended HTTP/1.1 metrics: req/s, MB/s, P50/P90/P95/P99/P99.9, CPU ticks,
  CPU ticks/M-req, VmRSS, VmHWM, open FDs, error rate
- Connection capacity scaling: 256 / 512 / 1024 concurrent connections
- Multi-minute lab soak (RSS & FD drift tracking); tagged envelope_status='lab-soak'
  (never impersonates the >=24h dedicated-hardware published-long-soak gate).
- An explicitly authorized dedicated-hardware envelope can be tagged only when the
  run lasts at least 24 hours and has a hardware identity plus bounded RSS and FD drift.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def wait_port(port: int, timeout: float = 5.0) -> float:
    t0 = time.monotonic()
    deadline = t0 + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.05):
                return (time.monotonic() - t0) * 1000.0
        except OSError:
            time.sleep(0.002)
    raise RuntimeError(f"port {port} did not become ready within {timeout}s")


def read_proc_metrics(pid: int) -> dict[str, int]:
    stat = Path(f"/proc/{pid}/stat").read_text().split()
    utime, stime = int(stat[13]), int(stat[14])
    vm_rss = vm_hwm = 0
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            vm_rss = int(line.split()[1])
        elif line.startswith("VmHWM:"):
            vm_hwm = int(line.split()[1])
    fds = len(os.listdir(f"/proc/{pid}/fd"))
    return {
        "cpu_ticks": utime + stime,
        "utime_ticks": utime,
        "stime_ticks": stime,
        "vm_rss_kib": vm_rss,
        "vm_hwm_kib": vm_hwm,
        "open_fds": fds,
    }


def make_acl(http_port: int, tcp_port: int, up_http: int, up_tcp: int) -> str:
    return f"""
entrypoints "web" {{
  address = "127.0.0.1:{http_port}"
}}
entrypoints "tcp" {{
  address = "127.0.0.1:{tcp_port}"
  protocol = "tcp"
  tcp_service = "tcp_echo"
}}
routers "http_bench" {{
  rule = "PathPrefix(`/`)"
  service = "http_echo"
  entrypoints = ["web"]
}}
services "http_echo" {{
  load_balancer {{
    servers = [{{ url = "http://127.0.0.1:{up_http}" }}]
  }}
}}
services "tcp_echo" {{
  load_balancer {{
    servers = [{{ url = "tcp://127.0.0.1:{up_tcp}" }}]
  }}
}}
"""


def run_oha(oha_bin: str, url: str, conns: int, secs: int) -> dict:
    cmd = [
        "taskset", "-c", "6-7",
        oha_bin, "-z", f"{secs}s", "-c", str(conns),
        "--wait-ongoing-requests-after-deadline",
        "--http-version", "1.1", "--no-tui", "--output-format", "json", url,
    ]
    out = subprocess.check_output(cmd, text=True)
    return json.loads(out)


def measure_cold_start(kfik_bin: str, cfg_path: str, http_port: int, runs: int = 10) -> dict:
    latencies = []
    for _ in range(runs):
        t0 = time.monotonic()
        p = subprocess.Popen(
            ["taskset", "-c", "0-3", kfik_bin, "--config", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_port(http_port, timeout=5.0)
            latencies.append((time.monotonic() - t0) * 1000.0)
        finally:
            p.terminate()
            p.wait(timeout=5)
    latencies.sort()
    return {
        "runs": runs,
        "min_ms": round(latencies[0], 2),
        "p50_ms": round(statistics.median(latencies), 2),
        "max_ms": round(latencies[-1], 2),
    }


def measure_sighup_reload(kfik_bin: str, cfg_path: str, http_port: int, tcp_port: int, up_http: int, up_tcp: int) -> dict:
    p = subprocess.Popen(
        ["taskset", "-c", "0-3", kfik_bin, "--config", cfg_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    wait_port(http_port, timeout=5.0)
    stop_ev = threading.Event()
    ok_count = 0
    err_count = 0
    lock = threading.Lock()

    def hammer() -> None:
        nonlocal ok_count, err_count
        req = b"GET /benchmark HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
        while not stop_ev.is_set():
            try:
                with socket.create_connection(("127.0.0.1", http_port), timeout=2.0) as s:
                    s.settimeout(2.0)
                    for _ in range(50):
                        if stop_ev.is_set():
                            break
                        s.sendall(req)
                        resp = s.recv(4096)
                        if b"200 OK" not in resp:
                            with lock:
                                err_count += 1
                            break
                        with lock:
                            ok_count += 1
            except OSError:
                with lock:
                    err_count += 1

    workers = [threading.Thread(target=hammer, daemon=True) for _ in range(16)]
    for w in workers:
        w.start()
    time.sleep(0.3)

    reload_ms = []
    try:
        for i in range(5):
            # Rewrite config identically (with comment bump) and send SIGHUP.
            Path(cfg_path).write_text(f"# reload {i}\n" + make_acl(http_port, tcp_port, up_http, up_tcp))
            t0 = time.monotonic()
            p.send_signal(signal.SIGHUP)
            # Confirm fresh request succeeds immediately after SIGHUP.
            with socket.create_connection(("127.0.0.1", http_port), timeout=2.0) as s:
                s.sendall(b"GET /benchmark HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                data = s.recv(4096)
                assert b"200 OK" in data
            reload_ms.append((time.monotonic() - t0) * 1000.0)
            time.sleep(0.25)
    finally:
        stop_ev.set()
        for w in workers:
            w.join(timeout=3.0)
        p.terminate()
        p.wait(timeout=5)

    return {
        "sighup_count": len(reload_ms),
        "reload_p50_ms": round(statistics.median(reload_ms), 2),
        "reload_max_ms": round(max(reload_ms), 2),
        "concurrent_requests_ok": ok_count,
        "concurrent_requests_err": err_count,
    }


def extract_oha_metrics(data: dict, cpu_delta: int, proc_end: dict) -> dict:
    summary = data["summary"]
    lat = data["latencyPercentiles"]
    rps = float(summary["requestsPerSec"])
    total_reqs = sum(data.get("statusCodeDistribution", {}).values())
    ok_reqs = data.get("statusCodeDistribution", {}).get("200", 0)
    err_reqs = sum(data.get("errorDistribution", {}).values()) + (total_reqs - ok_reqs)
    mbps = float(summary.get("sizePerSec", 0.0)) / (1024.0 * 1024.0)
    cpu_per_m = (cpu_delta / total_reqs * 1_000_000.0) if total_reqs > 0 else 0.0
    return {
        "rps": round(rps, 1),
        "bandwidth_mb_s": round(mbps, 2),
        "total_requests": total_reqs,
        "error_count": err_reqs,
        "error_rate_pct": round((err_reqs / max(1, total_reqs + err_reqs)) * 100.0, 4),
        "p50_us": round(float(lat.get("p50", 0.0)) * 1e6, 1),
        "p90_us": round(float(lat.get("p90", 0.0)) * 1e6, 1),
        "p95_us": round(float(lat.get("p95", 0.0)) * 1e6, 1),
        "p99_us": round(float(lat.get("p99", 0.0)) * 1e6, 1),
        "p99_9_us": round(float(lat.get("p99.9", 0.0)) * 1e6, 1),
        "cpu_ticks": cpu_delta,
        "cpu_ticks_per_mreq": round(cpu_per_m, 2),
        "vm_rss_kib": proc_end["vm_rss_kib"],
        "vm_hwm_kib": proc_end["vm_hwm_kib"],
        "open_fds": proc_end["open_fds"],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--kfik", required=True)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--load", required=True)
    parser.add_argument("--oha", required=True)
    parser.add_argument("--soak-seconds", type=int, default=60)
    parser.add_argument(
        "--envelope-status",
        choices=("lab-soak", "dedicated-hardware-long-soak"),
        default="lab-soak",
    )
    parser.add_argument("--hardware-id", default="")
    parser.add_argument("--max-rss-drift-kib", type=int, default=4096)
    parser.add_argument("--max-fd-drift", type=int, default=32)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    if args.soak_seconds < 1:
        parser.error("--soak-seconds must be positive")
    if args.max_rss_drift_kib < 0 or args.max_fd_drift < 0:
        parser.error("drift bounds must be non-negative")
    if args.envelope_status == "dedicated-hardware-long-soak":
        if args.soak_seconds < 86400:
            parser.error("dedicated-hardware-long-soak requires --soak-seconds >= 86400")
        if not args.hardware_id.strip():
            parser.error("dedicated-hardware-long-soak requires --hardware-id")
        if "\n" in args.hardware_id or "\r" in args.hardware_id:
            parser.error("--hardware-id must be a single line")

    up_http, up_tcp = 18080, 18091
    gw_http, gw_tcp = 19080, 19081

    with tempfile.TemporaryDirectory() as td:
        cfg_path = str(Path(td) / "kfik.acl")
        Path(cfg_path).write_text(make_acl(gw_http, gw_tcp, up_http, up_tcp))

        # Start protocol_benchmark_upstream on CPUs 4-5.
        up = subprocess.Popen(
            ["taskset", "-c", "4-5", args.upstream],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_port(up_http, timeout=5.0)
            wait_port(up_tcp, timeout=5.0)

            report: dict = {
                "envelope_status": args.envelope_status,
                "hardware_id_sha256": (
                    hashlib.sha256(args.hardware_id.encode("utf-8")).hexdigest()
                    if args.envelope_status == "dedicated-hardware-long-soak"
                    else ""
                ),
                "max_rss_drift_kib": args.max_rss_drift_kib,
                "max_fd_drift": args.max_fd_drift,
                "note": (
                    "Dedicated hardware envelope; requires independent review before closing "
                    "the published-long-soak gate."
                    if args.envelope_status == "dedicated-hardware-long-soak"
                    else "Local lab soak & extended metrics; does not close dedicated-hardware 24h+ published-long-soak gate."
                ),
                "uname": list(os.uname()),
                "cold_start": measure_cold_start(args.kfik, cfg_path, gw_http, runs=10),
                "sighup_hot_reload": measure_sighup_reload(args.kfik, cfg_path, gw_http, gw_tcp, up_http, up_tcp),
                "http_capacity": {},
                "tcp_capacity": {},
                "soak": {},
            }

            gw = subprocess.Popen(
                ["taskset", "-c", "0-3", args.kfik, "--config", cfg_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                wait_port(gw_http, timeout=5.0)
                wait_port(gw_tcp, timeout=5.0)

                # Warmup
                run_oha(args.oha, f"http://127.0.0.1:{gw_http}/benchmark", 64, 1)

                # HTTP/1.1 extended latency & connection capacity (64, 256, 512, 1024)
                for conns in (64, 256, 512, 1024):
                    m0 = read_proc_metrics(gw.pid)
                    data = run_oha(args.oha, f"http://127.0.0.1:{gw_http}/benchmark", conns, 3)
                    m1 = read_proc_metrics(gw.pid)
                    report["http_capacity"][str(conns)] = extract_oha_metrics(
                        data, m1["cpu_ticks"] - m0["cpu_ticks"], m1
                    )

                # TCP connection capacity (256, 512, 1024)
                for conns in (256, 512, 1024):
                    m0 = read_proc_metrics(gw.pid)
                    tcp_out = Path(td) / f"tcp-{conns}.json"
                    subprocess.run(
                        [
                            "taskset", "-c", "6-7", args.load,
                            "--protocol", "tcp", "--target", f"127.0.0.1:{gw_tcp}",
                            "--connections", str(conns), "--payload-bytes", "32",
                            "--duration-seconds", "2", "--output", str(tcp_out),
                        ],
                        check=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    m1 = read_proc_metrics(gw.pid)
                    parsed = json.loads(tcp_out.read_text())
                    parsed["cpu_ticks"] = m1["cpu_ticks"] - m0["cpu_ticks"]
                    parsed["vm_rss_kib"] = m1["vm_rss_kib"]
                    parsed["vm_hwm_kib"] = m1["vm_hwm_kib"]
                    parsed["open_fds"] = m1["open_fds"]
                    report["tcp_capacity"][str(conns)] = parsed

                # Lab soak stability (RSS & FD drift over soak_seconds)
                samples = []
                soak_proc = subprocess.Popen(
                    [
                        "taskset", "-c", "6-7", args.oha,
                        "-z", f"{args.soak_seconds}s", "-c", "64",
                        "--wait-ongoing-requests-after-deadline",
                        "--http-version", "1.1", "--no-tui", "--output-format", "json",
                        f"http://127.0.0.1:{gw_http}/benchmark",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                t_start = time.monotonic()
                while soak_proc.poll() is None:
                    elapsed = round(time.monotonic() - t_start, 1)
                    pm = read_proc_metrics(gw.pid)
                    samples.append({"t_sec": elapsed, **pm})
                    time.sleep(min(5.0, max(0.5, args.soak_seconds / 12.0)))
                soak_out, soak_err = soak_proc.communicate(timeout=10)
                if soak_proc.returncode != 0:
                    raise RuntimeError(f"soak oha failed: {soak_err}")
                soak_json = json.loads(soak_out)
                # Wait briefly for idle FDs to settle and sample once more
                time.sleep(1.0)
                post_idle = read_proc_metrics(gw.pid)
                rss_vals = [s["vm_rss_kib"] for s in samples]
                fd_vals = [s["open_fds"] for s in samples]
                # Compare second-half median vs first-half median RSS to check drift
                mid = max(1, len(rss_vals) // 2)
                report["soak"] = {
                    "duration_s": args.soak_seconds,
                    "rps": round(float(soak_json["summary"]["requestsPerSec"]), 1),
                    "p99_us": round(float(soak_json["latencyPercentiles"]["p99"]) * 1e6, 1),
                    "total_requests": sum(soak_json.get("statusCodeDistribution", {}).values()),
                    "errors": sum(soak_json.get("errorDistribution", {}).values()),
                    "rss_first_half_median_kib": int(statistics.median(rss_vals[:mid])),
                    "rss_second_half_median_kib": int(statistics.median(rss_vals[mid:])),
                    "rss_peak_kib": max(rss_vals),
                    "vm_hwm_kib": post_idle["vm_hwm_kib"],
                    "fds_min": min(fd_vals),
                    "fds_max": max(fd_vals),
                    "post_idle_fds": post_idle["open_fds"],
                    "post_idle_rss_kib": post_idle["vm_rss_kib"],
                    "samples": samples,
                }
                rss_drift = report["soak"]["rss_second_half_median_kib"] - report["soak"]["rss_first_half_median_kib"]
                fd_drift = report["soak"]["fds_max"] - report["soak"]["fds_min"]
                report["soak"]["rss_drift_kib"] = rss_drift
                report["soak"]["fd_drift"] = fd_drift
                if args.envelope_status == "dedicated-hardware-long-soak":
                    if abs(rss_drift) > args.max_rss_drift_kib:
                        raise RuntimeError(
                            f"RSS drift {rss_drift} KiB exceeds {args.max_rss_drift_kib} KiB"
                        )
                    if fd_drift > args.max_fd_drift:
                        raise RuntimeError(
                            f"FD drift {fd_drift} exceeds {args.max_fd_drift}"
                        )
                    if report["soak"]["errors"] != 0:
                        raise RuntimeError("dedicated hardware soak recorded request errors")
            finally:
                gw.terminate()
                gw.wait(timeout=5)
        finally:
            up.terminate()
            up.wait(timeout=5)

    Path(args.output).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "soak"}, indent=2))
    soak_summary = {k: v for k, v in report["soak"].items() if k != "samples"}
    print("SOAK:", json.dumps(soak_summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
