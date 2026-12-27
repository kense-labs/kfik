#!/usr/bin/env python3
"""Exercise provider, listener and backend validation through the Linux CLI."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def run(binary, directory):
    path = directory / "config.json"
    checks = 0

    def check(config, error=None, view=None):
        nonlocal checks
        path.write_text(config if isinstance(config, str) else json.dumps(config))
        args = ["config" if view else "validate", "-c", path]
        if view:
            args.append(view)
        proc = subprocess.run([binary, *args], cwd=directory, capture_output=True,
                              text=True, timeout=8)
        if error:
            assert proc.returncode > 0 and error in proc.stderr, (config, error, proc)
        else:
            assert proc.returncode == 0, (config, proc)
        checks += 1
        return proc.stdout

    check({"access_log": {"file": "access.log", "max_bytes": 8192}})
    check({"access_log": {"max_bytes": 8192}}, "access_log max_bytes requires file")
    for limit in (0, -1, "8192", 1.5):
        check({"access_log": {"file": "access.log", "max_bytes": limit}},
              "access_log max_bytes must be positive")
    check('access_log { file = "access.log" max_bytes = 0 }', "access_log max_bytes must be positive")

    for provider, options, message in (
        ("file", {"directory": str(directory / "absent")}, "directory does not exist"),
        ("discovery", {"poll_interval_secs": 0}, "poll_interval_secs must be positive"),
        ("discovery", {"timeout_secs": -1}, "timeout_secs must be positive"),
        ("discovery", {"seeds": ["ftp://localhost"]}, "must use http:// or https://"),
        ("discovery", {"seeds": [{"url": "http://"}]}, "seed URL invalid"),
        ("docker", {"poll_interval_secs": 0}, "poll_interval_secs must be >= 1"),
        ("docker", {"host": "invalid"}, "host must be a unix socket path"),
        ("docker", {"label_prefix": "a" * 65}, "label_prefix must be 1..64 bytes"),
        ("docker", {"label_prefix": "bad prefix"}, "label_prefix contains invalid"),
        ("kubernetes", {"namespace": "Bad_NS"}, "invalid Kubernetes provider"),
        ("kubernetes", {"watch_interval_secs": 0}, "invalid Kubernetes provider"),
    ):
        check({"providers": {provider: options}}, message)
    providers = {
        "file": {"watch": False, "directory": str(directory)},
        "discovery": {"seeds": ["http://127.0.0.1:1", {"url": "https://localhost:2"}]},
        "docker": {"host": "/tmp/test.sock", "label_prefix": "test.v1"},
    }
    assert check({"providers": providers}, view="providers").splitlines() == list(providers)
    kube = {"namespace": "default", "watch_interval_secs": 5,
            "label_selector": "app=echo", "ingress_route_crd": True}
    assert check({"providers": {"kubernetes": kube}}, view="providers").strip() == "kubernetes"
    check({"entrypoints": {"bad": {"address": "localhost"}}}, "host:port")
    for proto in ("tcp", "udp"):
        check({"entrypoints": {"bad": {"protocol": proto, "address": "127.0.0.1:9000",
                                       proto + "_service": "absent"}}},
              f"{proto} entrypoint requires valid")
    server = {"url": "http://127.0.0.1:1"}
    check({"services": {"empty": {}}}, "no backend servers")
    static_root = directory / "static"
    static_root.mkdir()
    check({"services": {"assets": {"static_root": str(static_root), "static_precompressed": True}}})
    check('services "assets" { static_root = "' + str(static_root) + '" static_precompressed = true }')
    for field in ("connect_timeout", "request_timeout", "stream_idle_timeout", "stream_total_timeout"):
        check({"services": {"bad": {"servers": [server], field: "broken"}}}, "invalid service " + field)
    for percent, message in ((-1, "non-negative"), (0, "must be positive"), (100, None)):
        check({"services": {"live": {"servers": [server]},
                            "rev": {"revisions": [{"name": "canary", "service": "live",
                                                   "traffic_percent": percent}]}}}, message)
    for opts, message in (
        ({"executor": "bad"}, "unknown scaling executor"),
        ({"executor": "k8s"}, "k8s scaling executor requires"),
        ({"executor": "box", "executor_endpoint": "file://bad"}, "valid http/https"),
    ):
        check({"services": {"Bad_Name": {"servers": [server], "scaling": opts}}}, message)
    max_seconds = (2**53 - 1) // 1000
    for seconds in (1, max_seconds, 0, -1, max_seconds + 1, 2**63 - 1):
        error = None if 0 < seconds <= max_seconds else "executor_timeout_secs"
        check({"services": {"demo": {"servers": [server],
                                     "scaling": {"executor_timeout_secs": seconds}}}}, error)
        check('services "demo" { load_balancer { servers = [{ url = "http://127.0.0.1:1" }] } '
              'scaling { executor_timeout_secs = ' + str(seconds) + ' } }', error)
    for invalid in ("1", False, None, 1.5):
        check({"services": {"demo": {"servers": [server],
                                     "scaling": {"executor_timeout_secs": invalid}}}},
              "executor_timeout_secs must be an integer")
    check('services "demo" { scaling { executor_timeout_secs = 18446744073709551617 } }',
          "invalid services block")
    views = {
        "entrypoints": {
            "web": {"address": "127.0.0.1:8000"},
            "dns": {"protocol": "udp", "address": "127.0.0.1:8053", "udp_service": "random"},
            "edge": {"protocol": "tcp", "address": "127.0.0.1:8888", "tcp_service": "least"},
            "api": {"address": "127.0.0.1:8001"},
        },
        "services": {
            "weighted": {"load_balancer": {"strategy": "weighted", "servers": [server]}},
            "split": {"revisions": [{"name": "trial", "service": "random", "traffic_percent": 100}]},
            "random": {"load_balancer": {"strategy": "random", "servers": [server, server]}},
            "least": {"load_balancer": {"strategy": "least_conn", "servers": [server]}},
        },
        "routers": {"demo": {"rule": "PathPrefix(`/api`)", "service": "split", "entrypoints": ["web", "api"]}},
        "middlewares": {"strip": {"type": "strip_prefix", "prefix": "/api"},
                        "again": {"kind": "retry", "max_retries": 1}},
    }
    for view, lines in {
        "entrypoints": ["api\t127.0.0.1:8001\tHttp", "dns\t127.0.0.1:8053\tUdp",
                        "edge\t127.0.0.1:8888\tTcp", "web\t127.0.0.1:8000\tHttp"],
        "routes": ["demo\tservice=split\trule=PathPrefix(`/api`)\tentrypoints=web,api"],
        "middlewares": ["again", "strip"],
        "providers": ["none"],
        "services": ["least\tbase_backends=1\trevision_backends=0\tstrategy=LeastConnections",
                     "random\tbase_backends=2\trevision_backends=0\tstrategy=Random",
                     "split\tbase_backends=0\trevision_backends=2\tstrategy=RoundRobin",
                     "weighted\tbase_backends=1\trevision_backends=0\tstrategy=Weighted"],
    }.items():
        actual = check(views, view=view).splitlines()
        assert actual == lines, (view, actual)
    acl = """
services "demo" {
    load_balancer { servers = ["http://127.0.0.1:1" "http://127.0.0.1:2"] }
    min_replicas = 1 max_replicas = 4 container_concurrency = 2
    inference { allowed_models = ["one" "two"] }
}
"""
    assert check(acl, view="services").startswith("demo\tbase_backends=2\t")
    check(acl.replace("min_replicas = 1", "min_replicas = 5"), "min_replicas exceeds")
    print(f"PASS {checks} JSON provider, listener and backend CLI checks")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        run(Path(sys.argv[1]).resolve(), Path(temp))
