"""Check source identity, measured coverage and results for the Linux router fix."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from check_evidence import CHECKS, PROPERTIES, require


def check(root, full):
    def read(name):
        return (root / name).read_text()

    project = Path(__file__).resolve().parents[1]
    for manifest, base in (("SHA256SUMS", root), ("sources.sha256", project)):
        rows = read(manifest).splitlines()
        included = {row.split("  ", 1)[1] for row in rows}
        if manifest == "SHA256SUMS":
            required = {str(p.relative_to(root)) for p in root.rglob("*")
                        if p.is_file() and p.name != manifest}
        else:
            required = {"Makefile", "kgateway.build", "kgateway.k", "CMakeLists.txt"}
            for folder in ("cmd", "gateway", "domain", "control_plane", "native", "tests", "verification"):
                required.update(str(p.relative_to(project)) for p in (project / folder).rglob("*")
                                if p.is_file() and "__pycache__" not in p.parts)
        require(included == required and len(rows) == len(required), manifest + " inventory")
        for row in rows:
            digest, name = row.split("  ", 1)
            require(hashlib.sha256((base / name).read_bytes()).hexdigest() == digest, name)

    dual = read("v10-dual.log")
    expected = sorted(str(p.relative_to(project)) for p in (project / "tests").glob("*_test.k"))
    require(len(expected) == 16, "suite inventory")
    for arch, peer, stage in (("arm64", "amd64", "final"), ("amd64", "arm64", "idle")):
        log = read(f"v10-{arch}-{stage}.log")
        require(log.split()[0] in dual, arch + " gateway hash")
        require(f"kfik-{peer} -> kfik-{arch} -> kfik-{peer}: 100/100 HTTP POST echoes" in dual, arch)
        require("PASS 100 TLS witness restarts and 1000 health checks" in
                read(f"v10-{arch}-witness.log"), arch + " witness")
        require(sorted(re.findall(r"^SUITE OK (.+)$", read(f"v10-{arch}-resuite.log"), re.M)) ==
                expected, arch + " native suites")
        require(re.findall(r"^\[(\d+)/21\]", log, re.M) == list(map(str, range(1, 22))), arch)
        for marker in ("PASS 44 JSON", "PASS 83 control", "PASS 45 static", "PASS JSON listener",
                       "PASS: h2_http_relay", "PASS: e2e_parity"):
            require(marker in log, arch + " " + marker)
        require("PASS 22 CLI" in read(f"v10-{arch}-cli.log"), arch + " CLI")
        require("PASS Docker Unix fixture" in (read("v10-arm64-unix.log") if arch == "arm64" else log),
                arch + " Unix socket")

    properties = PROPERTIES + ["redis/timestamp-split", "router/acl-list-bounds",
                                "router/json-list-bounds", "scaling/timeout-ms"]
    for marker in ("PROVED", "DETECTED"):
        require(sorted(re.findall("^" + marker + r" (\S+)$", read("formal.log"), re.M)) ==
                sorted(properties), marker)
    cov = root / "coverage-10"
    require(sorted(re.findall(r"^PASS (\S+)$", (cov / "compatibility.log").read_text(), re.M))
            == sorted(CHECKS), "compatibility")
    require("PASS: e2e_parity" in (cov / "e2e.log").read_text(), "instrumented e2e")
    binary = (cov / "binary.sha256").read_text().split()[0]
    for test in ("openbao", "rollout"):
        evidence = json.loads((cov / f"cov10-{test}.json").read_text())
        for role in ("gateway", "control", "witness"):
            require(evidence["binaries"][role]["sha256"] == binary, role)
    containers = (cov / "cov10-containers.log").read_text()
    for marker in (binary, "PASS zero-to-one Deployment", "PASS Ingress create", "PASS Docker provider"):
        require(marker in containers, marker)
    for name, marker in (("control", "PASS 83"), ("static", "PASS 45"), ("cli", "PASS 22"),
                         ("unix", "PASS Docker Unix"), ("more", "OpenBao Transit verified"),
                         ("more", "queued usage records reconciled")):
        require(marker in (cov / f"cov10-{name}.log").read_text(), name)

    report = json.loads((cov / "mapped.json").read_text())
    missing = 0
    for group, metrics in report["totals"].items():
        sums = Counter()
        for name, item in report["files"].items():
            if (group == "native") != name.endswith(".c"):
                continue
            require(len(set(item["missed"])) == item["lines"] - item["lines_hit"], name)
            sums.update({k: item.get(k, 0) for k in metrics})
        require(dict(sums) == metrics and sums["lines"] > 0, group)
        missing += sums["lines"] - sums["lines_hit"]
        print(f"{group}: {sums['lines_hit']}/{sums['lines']} ({100*sums['lines_hit']/sums['lines']:.2f}%)")
    require(set(report["totals"]) == {"mapped_k", "native"}, "coverage groups")
    print("PASS recorded Linux checks, source hashes and 13 local proof pairs")
    if full and missing:
        raise SystemExit(f"FAIL full measured line coverage: {missing} missed lines")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--require-full-lines", action="store_true")
    args = parser.parse_args()
    check(args.root, args.require_full_lines)
