"""Run paired Linux acceptance and bind evidence to every selected executable."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def sha(path):
    with path.open("rb") as fp:
        return hashlib.file_digest(fp, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser()
    for name in ("candidate", "reference", "kstack", "fleet-host"):
        parser.add_argument("--" + name, type=lambda s: Path(s).resolve(strict=True), required=True)
    parser.add_argument("--rust-repo", type=Path, default=Path(__file__).resolve().parents[2] / "kfik")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mode", choices=["default", "rollout", "openbao"], required=True)
    args = parser.parse_args()
    if sys.platform != "linux" or not __debug__:
        parser.error("requires Linux and Python assertions")
    repo = args.rust_repo.resolve(strict=True)
    impl = {"k": args.candidate, "r": args.reference}
    if sha(impl["k"]) == sha(impl["r"]):
        parser.error("candidate and reference must differ")
    args.output.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix=args.mode + "-", dir=args.output)).resolve()
    print("Evidence", root, flush=True)
    harness = repo / "tests/kstack_maas_transport.py"
    options = {"rollout": ["--release-rollout", "--recovery"], "default": [], "openbao": ["--openbao"]}
    success = True
    for pair in ("kk", "kr", "rk", "rr"):
        binaries = {"gateway": impl[pair[0]], "control": impl[pair[1]], "witness": impl[pair[1]],
                    "kstack": args.kstack, "fleet-host": args.fleet_host}
        expected = {key: sha(path) for key, path in binaries.items()}
        evidence = root / (pair + ".json")
        command = [sys.executable, "-u", str(harness), "--evidence-output", str(evidence), *options[args.mode]]
        for role, binary in binaries.items():
            flag = role if role in ("kstack", "fleet-host") else role + "-binary"
            command.extend(["--" + flag, str(binary)])
        with (root / (pair + ".log")).open("wb") as log:
            result = subprocess.run(command, cwd=repo, stdout=log, stderr=subprocess.STDOUT)
        data = json.loads(evidence.read_text()) if evidence.exists() else {}
        observed = {k: v["sha256"] for k, v in data.get("binaries", {}).items()}
        roles = {proc["role"] for proc in data.get("processes", [])}
        ok = (result.returncode == 0 and data.get("result") == "passed" and
              data.get("schema") == "kfik.paired-maas-evidence.v1" and
              observed == expected and {"gateway", "control", "witness"} <= roles and
              all(sha(path) == expected[key] for key, path in binaries.items()))
        if args.mode == "rollout":
            ok = ok and any(p.get("log", "").endswith("control-recovered.log")
                            for p in data.get("processes", []))
        success &= ok
        print("PASS" if ok else "FAIL", pair, flush=True)
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
