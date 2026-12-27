"""Source-bound ACL cache equivalence and four-worker handoff checks."""
from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile


TLC_VERSION = "1.8.0"
TLC_SHA256 = "660e7b331afbf57249801377f8352d12d953c838bf94e1dedd6b4c42bc6766c8"

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ENTRY = "cmd/pod/main.k"
GATEWAY = "cmd/pod/src/application/gateway.k"
ROUTES = "cmd/pod/src/domain/routes.k"
FORWARD = "cmd/pod/src/infrastructure/http.k"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def mutate(text, before, after):
    require(text.count(before) == 1, "ambiguous mutation: " + before)
    return text.replace(before, after)


def check_z3(source, label, witness=""):
    # A non-empty accepted byte string is owned by the shared directory.
    # Old, accepted and worker-local ACLs range over arbitrary SMT strings.
    publish = re.findall(r'size (!=|==) raw.len \|\| ffi::bytes\(old, size\)\[\.\.\] (!=|==) raw\[\.\.\]', source)
    validate = re.findall(r'if (!?)parse\(cfg, state, raw\[\.\.\]\) \{', source)
    reuse = re.findall(r'return state.last\[\.\.\] (==|!=) accepted\[\.\.\] \|\| parse\(cfg, state, accepted\[\.\.\]\);', source)
    require(len(publish) == len(validate) == len(reuse) == 1, "unrecognized ACL selection")
    def op(value):
        return "=" if value == "==" else "distinct"
    length, content = map(op, publish[0])
    valid = "(not valid)" if validate[0] else "valid"
    # Assumes successful allocation and deterministic parsing, with parse
    # invalidating the worker's cached bytes before attempting validation.
    query = f"""(declare-const old String)
(declare-const local String)
(declare-const candidate String)
(declare-const valid Bool)
(assert (and (> (str.len old) 0) (> (str.len candidate) 0)))
(assert (=> (= candidate old) valid))
(define-fun changed () Bool (or ({length} (str.len old) (str.len candidate)) ({content} old candidate)))
(define-fun accepted () String (ite (and changed {valid}) candidate old))
(define-fun cached () String (ite changed (ite {valid} candidate "") local))
(define-fun selected () String (ite ({op(reuse[0])} cached accepted) cached accepted))
(define-fun expected () String (ite valid candidate old))
(assert (or (distinct selected expected) (distinct accepted expected)))
{witness}
(check-sat)
"""
    if witness:
        query += "(get-value (old local candidate valid selected accepted expected))"
    result = subprocess.run(["z3", "-in"], input=query, text=True, capture_output=True, timeout=15, check=True)
    answer = result.stdout.strip()
    require(not result.stderr and (answer.startswith('sat\n((old ') if witness else answer == 'unsat'), answer)
    print("Z3 GatewayWorkers", label, answer.replace("\n", " "))


def resolve_java():
    """Find a working Java 17 runtime instead of trusting a platform stub."""
    candidates = []
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        candidates.append(Path(java_home) / "bin" / "java")
    on_path = shutil.which("java")
    if on_path:
        candidates.append(Path(on_path))
    if sys.platform == "darwin":
        candidates.extend(
            [
                Path("/opt/homebrew/opt/openjdk@17/bin/java"),
                Path("/usr/local/opt/openjdk@17/bin/java"),
            ]
        )
        brew = shutil.which("brew")
        if brew:
            try:
                prefix = subprocess.run(
                    [brew, "--prefix", "openjdk@17"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=True,
                ).stdout.strip()
                if prefix:
                    candidates.append(Path(prefix) / "bin" / "java")
            except (OSError, subprocess.SubprocessError):
                pass
    seen = set()
    for candidate in candidates:
        candidate = candidate.expanduser()
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
        try:
            runtime = subprocess.run(
                [str(candidate), "-version"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        version = runtime.stderr + runtime.stdout
        if runtime.returncode == 0 and re.search(r'version "17(?:\.|")', version):
            return candidate
    return None


def resolve_tlc():
    """Return a verified TLC 1.8.0 JAR and a working Java 17 executable.

    The arithmetic/Z3 checks remain useful on hosts without Java. Returning
    ``None`` records that environment blocker unless the strict CI flag is set.
    """
    def blocked(reason):
        message = "BLOCKED TLC GatewayWorkers: " + reason
        print(message)
        if os.environ.get("KFI_TLC_REQUIRED") == "1":
            raise RuntimeError(message)
        return None

    java = resolve_java()
    if java is None:
        return blocked("Java 17 runtime not found or unavailable")
    configured = os.environ.get("TLA2TOOLS_JAR")
    cache_root = os.environ.get("XDG_CACHE_HOME", "~/.cache")
    jar_candidates = (
        [Path(configured)]
        if configured
        else [
            Path(cache_root) / "kfik" / "tlc" / f"tla2tools-{TLC_VERSION}.jar",
            Path(f"~/.cache/model-check-design/tla2tools-{TLC_VERSION}.jar"),
        ]
    )
    jar = next((candidate.expanduser().resolve() for candidate in jar_candidates if candidate.expanduser().is_file()), None)
    if jar is None:
        return blocked(f"TLA2TOOLS_JAR not found for TLC {TLC_VERSION}")
    actual_sha256 = hashlib.sha256(jar.read_bytes()).hexdigest()
    if actual_sha256 != TLC_SHA256:
        return blocked(f"TLC {TLC_VERSION} checksum mismatch: {actual_sha256}")
    return jar, java


def check_tlc(text, label, violation="", jar=None, java=None):
    if jar is None or java is None:
        return False
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)
        (path/"GatewayWorkers.tla").write_text(text)
        (path/"GatewayWorkers.cfg").write_bytes((HERE/"GatewayWorkers.cfg").read_bytes())
        command = [str(java), "-cp", str(jar), "tlc2.TLC", "-workers", "1"]
        if violation:
            command.append("-continue")
        result = subprocess.run(command + ["GatewayWorkers"], cwd=path, text=True, timeout=180,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log = result.stdout
    stats = re.findall(r"^([\d,]+) states generated, ([\d,]+) distinct states found, 0 states left on queue\.$", log, re.M)
    require(len(stats) == 1 and int(stats[0][1].replace(",", "")) > 0, log[-1200:])
    errors = set(re.findall(r"^Error: (.*)$", log, re.M))
    if violation:
        temporal = violation.startswith("Temporal")
        trace = "The following behavior constitutes a counter-example:" if temporal else "The behavior up to this point is:"
        require(result.returncode == (13 if temporal else 0) and errors == {trace, violation}
                and "State 1:" in log and "State 2:" in log, (errors, log[-900:]))
    else:
        require(not result.returncode and not errors and "No error has been found" in log
                and "Finished checking temporal properties" in log, log[-1200:])
    print("TLC GatewayWorkers", label, *stats[0], "0 states left on queue", violation or "PASS")


def main():
    reviewed = json.loads((HERE/"gateway_workers.json").read_text())
    require(set(reviewed) == {ENTRY, GATEWAY, ROUTES, FORWARD}, "missing source binding")
    for path, digest in reviewed.items():
        require(hashlib.sha256((ROOT/path).read_bytes()).hexdigest() == digest, "review changed source: " + path)
    require("const WORKERS: i32 = 4;" in (ROOT/ENTRY).read_text(), "worker count changed")
    source = (ROOT/GATEWAY).read_text()
    check_z3(source, "base")
    check_z3(mutate(source, "if parse(cfg, state, raw[..])", "if !parse(cfg, state, raw[..])"),
             "invalid", "(assert (not valid))")
    check_z3(mutate(source, "size)[..] != raw[..]", "size)[..] == raw[..]"),
             "same-length", "(assert (and valid (= (str.len old) (str.len candidate))))")
    check_z3(mutate(source, "state.last[..] == accepted[..]", "state.last[..] != accepted[..]"),
             "stale", "(assert (and (= candidate old) (> (str.len local) 0)))")
    resolved_tlc = resolve_tlc()
    if resolved_tlc is None:
        return
    jar, java = resolved_tlc
    text = (HERE/"GatewayWorkers.tla").read_text()
    check_tlc(text, "base", jar=jar, java=java)
    check_tlc(mutate(text, "IF file \\in Valid THEN file ELSE accepted", "file"),
              "invalid", "Invariant LastValid is violated.", jar=jar, java=java)
    check_tlc(mutate(text, "selected == next", "selected == IF cached[i] # 0 THEN cached[i] ELSE next"),
              "stale", "Invariant Consistent is violated.", jar=jar, java=java)
    check_tlc(mutate(text, "WF_vars(Finish(i))", "TRUE"), "stall", "Temporal property Drain was violated.", jar=jar, java=java)


if __name__ == "__main__":
    main()
