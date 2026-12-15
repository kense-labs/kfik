#!/usr/bin/env python3
"""Check argument errors, diagnostics and absence of partial state on CLI failure."""
from pathlib import Path
import subprocess
import sys
import tempfile


def main(binary, folder):
    cases = [
        ("unknown", "unknown command"),
        ("config", "--config <path> is required"),
        ("validate --config absent", "cannot read config file"),
        ("registry", "--output/--out"),
        ("registry --config absent --out target", "cannot read config"),
        ("control", "--config <path> is required"),
        ("control --config absent", "cannot read config"),
        ("witness --config", "requires a file"),
        ("recovery", "expected 'handoff' or 'restore'"),
        ("recovery other", "unknown subcommand"),
        ("recovery handoff", "--signing-key required"),
        ("recovery restore", "--verify-key required"),
        ("recovery handoff --config absent", "usage:"),
        ("recovery restore --config absent", "usage:"),
        ("recovery handoff --db state --out target --recipient demo --signing-key missing",
         "cannot read signing key"),
        ("recovery restore --bundle absent --db state --identity demo --verify-key missing",
         "cannot read verify key"),
        ("wire", "--upstream is required"),
        ("wire --listen", "missing value for --listen"),
        ("wire --listen --upstream", "missing value for --listen"),
        ("wire --unknown", "unexpected or repeated option"),
        ("wire --upstream=http://localhost --upstream=http://localhost", "repeated option"),
        ("wire --sentry-config demo --listen=127.0.0.1:9877 --upstream=", "--upstream is required"),
    ]
    for args, diagnostic in cases:
        proc = subprocess.run([binary, *args.split()], cwd=folder, timeout=5,
                              capture_output=True, text=True)
        assert proc.returncode == (2 if args.startswith("wire") else 1), (args, proc)
        assert diagnostic in proc.stderr, (args, proc)
        assert not (folder / "state").exists() and not (folder / "target").exists(), args
    print(f"PASS {len(cases)} CLI errors without partial state")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        main(Path(sys.argv[1]).resolve(), Path(tmp))
