"""Cross-check release evidence against the actual Make recipes without running tests."""
import json
from pathlib import Path
import re
import shlex
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def commands(name):
    return subprocess.check_output(
        ["make", "--no-print-directory", "-n", name], text=True, cwd=ROOT
    )


def check_e2e(recipe, release):
    # A set of paths alone cannot distinguish plain HTTP from the TLS run.
    paths = release["evidence"]["e2e_suites"]
    variants = release["e2e_variants"]
    if not variants.keys() <= set(paths):
        raise SystemExit("e2e_variants contains an undeclared suite")
    actual = {}
    for path, args in re.findall(r"^(?:python3(?: -B)?|bash) (tests/[\w./-]+\.(?:py|sh))(.*)$", recipe, re.M):
        actual.setdefault(path, []).append(shlex.split(args))
    for path in paths:
        expected = variants.get(path, [["build/kfik"]] if path.endswith(".py") else [[]])
        if not expected or sorted(actual.get(path, [])) != sorted(expected):
            raise SystemExit(f"{path} expected {expected}, found {actual.get(path, [])}")


def inventory(release):
    unit = commands("test")
    built = set(re.findall(r"build tests/(\w+_test)\.k -o build/\1\b", unit))
    executed = set(re.findall(r"\./build/(\w+_test)\b", unit))
    if built != executed:
        raise SystemExit(f"Unit builds differ from executions {sorted(built ^ executed)}")
    e2e = commands("e2e")
    check_e2e(e2e, release)
    suites = {}
    for key, recipe in (("unit_suites", unit), ("e2e_suites", e2e),
                        ("regression_suites", commands("regression"))):
        suites[key] = set(re.findall(r"tests/[\w./-]+\.(?:k|py|sh)\b", recipe))
    return suites, len(executed)


def main():
    release = json.loads((ROOT / "release.json").read_text())
    suites, count = inventory(release)
    evidence = release["evidence"]
    for key, paths in suites.items():
        declared = evidence[key]
        missing = [path for path in paths if not (ROOT / path).is_file()]
        if missing or paths != set(declared) or len(declared) != len(paths):
            raise SystemExit(f"{key} mismatch {sorted(paths ^ set(declared))}, missing {missing}")
    for name in ("README.md", "README.zh-CN.md"):
        readme = (ROOT / name).read_text()
        for target, total in (("test", count), ("e2e", len(suites["e2e_suites"]))):
            if not re.search(rf"^make {target}\s+##?\s+{total}\b", readme, re.M):
                raise SystemExit(f"{name} needs {total} for make {target}")
    print(f"PASS {count} K unit suites, {len(suites['unit_suites']) - count} Python suites, "
          f"{len(suites['e2e_suites'])} E2E scripts, {len(suites['regression_suites'])} regression scripts")


if __name__ == "__main__":
    main()
