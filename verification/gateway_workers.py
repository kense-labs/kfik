"""Source-bound ACL cache equivalence and four-worker handoff checks."""
from pathlib import Path
import hashlib
import json
import os
import re
import subprocess
import tempfile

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


def check_tlc(text, label, violation=""):
    jar = Path(os.environ.get("TLA2TOOLS_JAR", "~/.cache/model-check-design/tla2tools-1.8.0.jar")).expanduser().resolve()
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)
        (path/"GatewayWorkers.tla").write_text(text)
        (path/"GatewayWorkers.cfg").write_bytes((HERE/"GatewayWorkers.cfg").read_bytes())
        command = ["java", "-cp", str(jar), "tlc2.TLC", "-workers", "1"]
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
    text = (HERE/"GatewayWorkers.tla").read_text()
    check_tlc(text, "base")
    check_tlc(mutate(text, "IF file \\in Valid THEN file ELSE accepted", "file"),
              "invalid", "Invariant LastValid is violated.")
    check_tlc(mutate(text, "selected == next", "selected == IF cached[i] # 0 THEN cached[i] ELSE next"),
              "stale", "Invariant Consistent is violated.")
    check_tlc(mutate(text, "WF_vars(Finish(i))", "TRUE"), "stall", "Temporal property Drain was violated.")


if __name__ == "__main__":
    main()
