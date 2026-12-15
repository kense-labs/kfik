"""Verify a Linux acceptance bundle. A pass applies only to the listed tests."""
import hashlib
import json
from pathlib import Path
import re
import sys

CHECKS = """dns witness-k witness-r snapshot-k snapshot-r snapshot-kr admission-kr control-kr
usage-kr-normal usage-kr-upload usage-kr-recover-staging snapshot-rk admission-rk control-rk
usage-rk-normal usage-rk-upload usage-rk-recover-staging acme metered mcp mcp-h1 inference power
kube-k dial-k box-k fallback-k kube-r dial-r box-r fallback-r sdk""".split()
PROPERTIES = """budget/validated-inputs budget/exact-denial budget/positive-debit-no-overflow
revocation/no-gap-or-wrap revocation/monotone-generation snapshot/idempotent-replay
snapshot/compare-and-swap grpc/receive-boundary grpc/credit-conservation""".split()


def require(test, name):
    if not test:
        raise ValueError(name)


def check(root):
    def read(name):
        return (root / name).read_text()

    def sha(name):
        value = read(name).split()[0]
        require(re.fullmatch("[0-9a-f]{64}", value), name)
        return value

    expected_suites = sorted(path.name for path in Path(__file__).resolve().parents[1].glob("tests/*_test.k"))
    require(len(expected_suites) >= 16, "suite inventory")
    candidate = {}
    for arch in ("arm64", "amd64"):
        candidate[arch] = sha(arch + ".sha256")
        log = read(arch + "-e2e.log")
        require([int(i) for i in re.findall(r"^\[(\d+)/21\]", log, re.M)] == list(range(1, 22)), arch)
        require(log.rstrip().endswith("PASS: e2e_parity") and
                "PASS 100 TLS witness restarts and 1000 health checks" in log, arch + " shutdown")
        suites = re.findall(r"^SUITE OK tests/(\S+)$", read(arch + "-suites.log"), re.M)
        require(sorted(suites) == expected_suites, arch + " suites")
        require(read("registry-" + arch + ".sha256") == read("registry-rust.sha256"), arch + " registry")
        require(candidate[arch] in read("dual.log"), arch + " cross-VM digest")
    require(candidate["arm64"] != candidate["amd64"], "architecture binaries")
    for source, proxy in (("arm64", "amd64"), ("amd64", "arm64")):
        require(f"PASS kfik-{source} -> kfik-{proxy} -> kfik-{source}: 100/100 HTTP POST echoes"
                in read("dual.log"), source)
    files = read("registry-rust.sha256").splitlines()
    require([line.split()[1] for line in files] ==
            ["openapi.json", "routers.acl", "client.rs", "client.go", "manifest.json"], "registry inventory")
    require(read("compat.log").splitlines() == ["PASS " + name for name in CHECKS], "compatibility")
    k, rust, kube = [line.split()[0] for line in read("compat.sha256").splitlines()]
    require(k == candidate["arm64"] and k != rust and k != kube, "compatibility binary identity")
    for label in ("kk", "kr", "rk", "rr", "default", "openbao"):
        data = json.loads(read(label + ".json"))
        require(data["result"] == "passed" and data["schema"] == "kfik.paired-maas-evidence.v1", label)
        selection = label if len(label) == 2 else "kk"
        for role, impl in zip(("gateway", "control", "witness"), selection + selection[1]):
            require(data["binaries"][role]["sha256"] == (k if impl == "k" else rust), label + role)
            require(any(proc["role"] == role for proc in data["processes"]), label + role)
        if len(label) == 2:
            require(any(proc["log"].endswith("control-recovered.log") for proc in data["processes"]), label)
            require("queued usage records reconciled" in read(label + ".log"), label + " reconciliation")
        else:
            require("hard limits through budget rollover" in read(label + ".log"), label + " rollover")
    require("OpenBao Transit verified TLS" in read("openbao.log"), "OpenBao")
    properties = list(PROPERTIES)
    if k != "84a81571112ad6c1afd65bbd2f20bdbeb1560c788f29f6e21f1639a4dfc93f98":
        properties.append("redis/timestamp-split")
        require(k in read("k3s.log") and "PASS zero-to-one Deployment scale" in read("k3s.log") and
                "PASS Ingress create, patch, restart and delete" in read("k3s.log"), "K3s")
        require(sha("redis.sha256") == k, "redis candidate")
        for pair in ("kk", "kr", "rk", "rr"):
            require("PASS shared burst, credential isolation, refill and fail-closed outage"
                    in read("redis-" + pair + ".log"), "Redis " + pair)
    for marker in ("PROVED", "DETECTED"):
        require(sorted(re.findall("^" + marker + r" (\S+)$", read("formal.log"), re.M)) ==
                sorted(properties), marker)
    for marker in ("forwarding, body framing", "HTTPS trust", "shutdown with pending"):
        require("PASS kgateway-wire: " + marker in read("wire.log"), marker)
    manifest = read("SHA256SUMS").splitlines()
    require(sorted(line.split("  ", 1)[1] for line in manifest) ==
            sorted(p.name for p in root.iterdir() if p.name != "SHA256SUMS"), "incomplete manifest")
    for line in manifest:
        digest, name = line.split("  ", 1)
        require(hashlib.sha256((root / name).read_bytes()).hexdigest() == digest, name)
    print(f"PASS Linux evidence: 2 architectures, {len(expected_suites)} suites each, 21 stages each, "
          f"{len(CHECKS)} compatibility checks, 6 paired runs, {len(properties)} proof/negative-control pairs")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
