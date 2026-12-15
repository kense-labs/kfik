"""Summarize complete Linux runs without dropping slower or failed trials."""
import argparse
from collections import defaultdict
import itertools
import json
import math
import re
import sys
from pathlib import Path
from statistics import median


FULL_MATRIX = {"http1-small", "https-http1", "https-http2", "grpc-unary", "sse-finite",
               "tcp64", "tcp256", "tcp-large", "udp64", "websocket64", "openai-json", "openai-stream"}


def summarize(root, *, paired=False):
    env = json.loads((root / "environment.json").read_text())
    names = ("klang", "rust", "traefik")
    rounds = int(env.get("rounds", 3))
    if rounds < 1 or not env["workloads"] or set(env["workloads"]) - FULL_MATRIX:
        raise ValueError("empty or unknown workload")
    required = set(itertools.product(range(rounds), names, env["workloads"]))
    samples = defaultdict(list)
    for line in (root / "observations.jsonl").read_text().splitlines():
        row = json.loads(line)
        key = row["round"], row["mode"], row["profile"]
        if key not in required:
            raise ValueError(f"duplicate or unexpected trial {key}")
        required.remove(key)
        if row["success_rate"] != 1 or type(row["operations"]) is not int or row["operations"] <= 0:
            raise ValueError(f"failed workload {key}")
        for metric in ("operations_per_second", "p99_latency_us", "cpu_ticks"):
            if not math.isfinite(row[metric]) or row[metric] <= 0:
                raise ValueError(f"invalid {metric} in {key}")
        samples[key[2], key[1]].append(row)
    if required:
        raise ValueError(f"missing {len(required)} trials")
    result = {}
    for workload in env["workloads"]:
        summary = {}
        for name in names:
            rows = samples[workload, name]
            summary[name] = {
                "ops": median(x["operations_per_second"] for x in rows),
                "p99_us": median(x["p99_latency_us"] for x in rows),
                "ticks_per_million": median(x["cpu_ticks"] * 1e6 / x["operations"] for x in rows),
                "min_ops": min(x["operations_per_second"] for x in rows),
                "max_ops": max(x["operations_per_second"] for x in rows),
            }
        if paired:
            # Position and file order change when the proxy order rotates.
            by_round = {name: {row["round"]: row for row in samples[workload, name]}
                        for name in names}
            for name in ("rust", "traefik"):
                summary[name]["rounds"] = rounds
                summary[name]["k_wins"] = sum(
                    k["operations_per_second"] > by_round[name][i]["operations_per_second"]
                    and k["p99_latency_us"] < by_round[name][i]["p99_latency_us"]
                    for i, k in by_round["klang"].items()
                )
        result[workload] = summary
    return result


def gaps(root, report):
    env = json.loads((root / "environment.json").read_text())
    if env.get("rounds", 0) < 3:
        yield "need at least three recorded rounds"
    hashes = env.get("sha256")
    for path in ("/results/kfik-final", "/baseline/final/kfik", "/tools/traefik"):
        digest = hashes.get(path) if isinstance(hashes, dict) else None
        if not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
            yield f"missing or invalid SHA-256 fingerprint for {path}"
    missing = sorted(FULL_MATRIX - report.keys())
    if missing:
        yield "missing profiles " + ", ".join(missing)
    for profile, products in report.items():
        k = products["klang"]
        for other in ("rust", "traefik"):
            if k["ops"] <= products[other]["ops"]:
                yield f"{profile} throughput does not exceed {other}"
            if k["p99_us"] >= products[other]["p99_us"]:
                yield f"{profile} P99 is not lower than {other}"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("run", type=Path)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--require-lead", action="store_true",
                        help="require all 12 profiles to lead both references on median throughput and P99")
    parser.add_argument("--paired", action="store_true",
                        help="show same-round K wins on both throughput and P99 against each reference")
    args = parser.parse_args()
    report = summarize(args.run, paired=args.paired)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("profile          K ops/s   Rust ops/s  Traefik ops/s  K/Rust  K/Traefik   P99 us (K/Rust/Traefik)")
        for profile, trial in report.items():
            k, r, t = (trial[name] for name in ("klang", "rust", "traefik"))
            print(f"{profile:16} {k['ops']:8.0f} {r['ops']:12.0f} {t['ops']:14.0f}  "
                  f"{k['ops']/r['ops']:5.2f}x      {k['ops']/t['ops']:5.2f}x   "
                  f"{k['p99_us']:.0f}/{r['p99_us']:.0f}/{t['p99_us']:.0f}")

        if args.paired:
            print("K wins on throughput and P99 in the same round")
            print("profile             vs Rust  vs Traefik")
            pairs = list(report.values())
            for profile, trial in [*report.items(), ("total", None)]:
                group = pairs if trial is None else [trial]
                counts = []
                for name in ("rust", "traefik"):
                    wins = sum(item[name]["k_wins"] for item in group)
                    rounds = sum(item[name]["rounds"] for item in group)
                    counts.append(f"{wins}/{rounds}")
                print(f"{profile:16} {counts[0]:>10} {counts[1]:>11}")

    if args.require_lead:
        failures = list(gaps(args.run, report))
        for failure in failures:
            print(failure, file=sys.stderr)
        if failures:
            raise SystemExit(1)
