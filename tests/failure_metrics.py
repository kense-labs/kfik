"""Compare simultaneous probes to ClusterIP Services during one worker freeze."""
import json
from pathlib import Path
import sys


def verify(value, reason):
    if not value:
        raise ValueError(reason)


def compare(rows, events):
    routes = ("baseline", "preferred")
    phases = ("warmup", "detecting", "isolated", "restored")
    verify(list(events) == list(phases), "incomplete phase markers")
    fault = events["detecting"]
    result = {"isolation_seconds": events["isolated"] - fault,
              "restored_seconds": events["restored"] - fault}
    verify(0 < result["isolation_seconds"] < result["restored_seconds"], "invalid timeline")
    reference = None
    for route in routes:
        records = [row for row in rows if row["route"] == route]
        schedule = [(r["seq"], r["phase"], r["sent"]) for r in records]
        verify(reference is None or schedule == reference, "unpaired probes")
        reference = schedule
        verify([r["seq"] for r in records] == list(range(len(records))), "missing sample")
        verify(all(r["delay"] < .2 for r in records), "saturated probe executor")
        verify(all(0 < b["sent"] - a["sent"] < .6 for a, b in zip(records, records[1:])),
               "gap in probe schedule")
        verify(list(dict.fromkeys(r["phase"] for r in records)) == list(phases), "missing phase")
        stats = result[route] = {}
        for phase in phases:
            group = [r for r in records if r["phase"] == phase]
            failed = sum(r["result"] != "ok" for r in group)
            stats[phase] = {"requests": len(group), "failed": failed,
                            "loss_pct": round(100 * failed / len(group), 2),
                            "max_seconds": max(r["latency"] for r in group)}
        # First probe after the final loss, before unfreezing the node. Require
        # ten successful starts through the end of isolation to confirm recovery.
        outage = [r for r in records if r["phase"] in ("detecting", "isolated")]
        last = max((i for i, r in enumerate(outage) if r["result"] != "ok"), default=-1)
        verify(len(outage) - last - 1 >= 10, "insufficient stable recovery samples")
        stats["recovery_seconds"] = 0 if last < 0 else round(max(0, outage[last + 1]["sent"] - fault), 3)
    baseline = result["baseline"]
    preferred = result["preferred"]
    result["optimization"] = {
        "loss_rate_before_pct": baseline["detecting"]["loss_pct"],
        "loss_rate_after_pct": preferred["detecting"]["loss_pct"],
        "loss_rate_reduction_pct": round(
            baseline["detecting"]["loss_pct"] - preferred["detecting"]["loss_pct"], 2),
        "recovery_time_before_seconds": baseline["recovery_seconds"],
        "recovery_time_after_seconds": preferred["recovery_seconds"],
        "recovery_time_reduction_seconds": round(
            baseline["recovery_seconds"] - preferred["recovery_seconds"], 3),
    }
    return result


def gate(metrics):
    for route in ("baseline", "preferred"):
        for phase in ("warmup", "isolated", "restored"):
            verify(metrics[route][phase]["failed"] == 0, f"{route} lost traffic in {phase}")
    baseline = metrics["baseline"]["detecting"]
    verify(0 < baseline["failed"] < baseline["requests"], "fault did not exercise both endpoints")
    verify(metrics["preferred"]["detecting"]["failed"] == 0, "local route lost requests")
    optimization = metrics["optimization"]
    verify(optimization["loss_rate_after_pct"] <= optimization["loss_rate_before_pct"],
           "optimized route increased request loss")
    verify(optimization["recovery_time_after_seconds"] <= optimization["recovery_time_before_seconds"],
           "optimized route increased recovery time")


if __name__ == "__main__":
    out = Path(sys.argv[1])
    rows = [json.loads(line) for line in (out / "requests.jsonl").read_text().splitlines()]
    events = [json.loads(line) for line in (out / "timeline.jsonl").read_text().splitlines()]
    report = compare(rows, {e["event"]: e["at"] for e in events})
    encoded = json.dumps(report, indent=2)
    (out / "traffic.json").write_text(encoded + "\n")
    print(encoded)
    gate(report)
