#!/usr/bin/env python3
"""Verify the dedicated long-soak command fails closed before starting work."""

from __future__ import annotations

import runpy
import subprocess
import unittest.mock as mock
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "extended-metrics-soak.py"


def run(*extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--kfik",
            "/does/not/exist/kfik",
            "--upstream",
            "/does/not/exist/upstream",
            "--load",
            "/does/not/exist/load",
            "--oha",
            "/does/not/exist/oha",
            "--output",
            "/tmp/kfik-long-soak-contract.json",
            *extra,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def main() -> None:
    short = run(
        "--envelope-status",
        "dedicated-hardware-long-soak",
        "--soak-seconds",
        "86399",
        "--hardware-id",
        "fixture",
    )
    assert short.returncode != 0
    assert "requires --soak-seconds >= 86400" in short.stderr

    missing_id = run(
        "--envelope-status",
        "dedicated-hardware-long-soak",
        "--soak-seconds",
        "86400",
    )
    assert missing_id.returncode != 0
    assert "requires --hardware-id" in missing_id.stderr
    print("PASS dedicated long-soak fail-closed guards")
    m = runpy.run_path(str(SCRIPT))
    sample = {"open_fds": 43, "vm_rss_kib": 1000, "vm_hwm_kib": 1000}
    samples = [dict(sample, t_sec=t, open_fds=f) for t, f in
               [(0, 43), (5, 223), (10, 222), (15, 223)]]
    data = {"summary": {"requestsPerSec": 10, "total": 86400}, "latencyPercentiles": {"p99": .001}}

    def assess(duration, series):
        return m["assess_soak"](data, series, sample, sample, 86400, duration, 5, True)

    def rejected(call, reason):
        try:
            call()
        except RuntimeError as err:
            assert reason in str(err), err
        else:
            raise AssertionError(f"expected rejection: {reason}")

    for good, bad, lost, pct in [(90,10,0,10), (0,100,0,100), (0,0,5,100), (0,0,0,0), (90,5,5,10)]:
        data.update(statusCodeDistribution={"200": good, "503": bad}, errorDistribution={"io": lost})
        capacity = m["extract_oha_metrics"](data, 120, sample)
        assert capacity["total_requests"] == good + bad + lost
        assert capacity["error_count"] == bad + lost
        assert capacity["error_rate_pct"] == pct
        rejected(lambda: assess(15, samples), "successful")
    print("PASS HTTP status + transport counts, all failures and zero traffic")
    data.update(statusCodeDistribution={"200": 100}, errorDistribution={})
    rejected(lambda: assess(15, samples), "incomplete soak")
    rejected(lambda: assess(86400, samples), "incomplete soak")
    full = [dict(sample, t_sec=5*i, open_fds=223) for i in range(4, 17280)]
    assert assess(86400, samples+full)["fd_drift"] == 1
    rising = full[:-1] + [dict(full[-1], open_fds=300)]
    assert assess(86400, samples+rising)["fd_drift"] > 32
    idle_tail = samples + full + [dict(sample, t_sec=86400.21)]
    assert assess(86401, idle_tail)["fd_drift"] == 1
    rejected(lambda: assess(86400, samples + full[-1:]), "incomplete soak")
    for duration in (0, 15, 86399.99, float("nan"), float("inf")):
        data["summary"]["total"] = duration
        rejected(lambda: assess(86401, idle_tail), "incomplete soak")
    print("PASS short process/load, interrupted sampling, stable vs rising FDs and post-load idle")

    wait = m["wait_for_generation"]
    with mock.patch.dict(wait.__globals__, generation_active=mock.Mock(side_effect=[False, True])):
        wait(80, 1)
    with mock.patch.dict(wait.__globals__, generation_active=mock.Mock(return_value=False)):
        rejected(lambda: wait(80, 2, .02), "failed to activate")
    print("PASS delayed and rejected generation changes")


if __name__ == "__main__":
    main()
