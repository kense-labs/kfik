#!/usr/bin/env python3
"""Verify the dedicated long-soak command fails closed before starting work."""

from __future__ import annotations

import subprocess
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


if __name__ == "__main__":
    main()
