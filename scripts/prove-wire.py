"""Local Z3 checks on the actual wire body guards, with two negative controls."""
from contextlib import redirect_stdout
import io
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "verification"))
import prove


def check():
    limit = int(prove.extract("wire", r"let WIRE_MAX_BODY: i64 = (\d+) \* 1024 \* 1024;")) * 1024**2
    if limit != 8 * 1024**2:
        raise ValueError("wire API contract is 8 MiB")
    prove.extract("wire", r"http_read_request_buffered\(t, buf, req, false, WIRE_MAX_BODY, true\)")
    prove.extract("http", r"var body_limit = request_limit;\s*if restrict_node_body &&")
    fixed = prove.extract("http",
        r"if body_limit >= 0 && req.content_length ([><=]+) body_limit \{\s*"
        r"req.body_limit_exceeded = true;\s*req.keep_alive = false;\s*return 1;")
    blocked = prove.cmp(fixed, "length", limit)
    prove.prove("wire/content-length", "length",
                f"(and (>= length 0) (<= length {prove.MAX_I64}))",
                f"(= (not {blocked}) (<= length {limit}))")

    prove.extract("http", r"read_chunked_body\(t, raw, body_off, body_buf, body_limit, unbounded, consumed\)")
    shift, comparison, sign = prove.extract("http",
        r"chunk_sz = \(chunk_sz << (\d+)\) \| v;\s*"
        r"if body_limit >= 0 && chunk_sz ([><=]+) body_limit ([+-]) out_body.len \{ return -2; \}")
    if int(shift) != 4:
        raise ValueError("unexpected hexadecimal shift")
    # Each accepted prefix has already passed the guard. The low four
    # bits after a left shift are zero, so OR with one nibble equals addition.
    size = f"(+ (* {1 << int(shift)} prefix) digit)"
    reject = prove.cmp(comparison, size, f"({sign} {limit} written)")
    prove.prove("wire/chunk-prefix", "prefix digit written",
                f"(and (>= prefix 0) (>= written 0) (<= (+ prefix written) {limit}) "
                "(>= digit 0) (<= digit 15))",
                f"(and (<= {size} {prove.MAX_I64}) "
                f"(= (not {reject}) (<= (+ written {size}) {limit})))")


def main():
    check()
    original = (prove.ROOT / "http.k").read_text()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "wire.k").write_bytes((prove.ROOT / "wire.k").read_bytes())
        for before, after, prop in (
            ("req.content_length > body_limit {", "req.content_length >= body_limit {", "wire/content-length"),
            ("chunk_sz > body_limit - out_body.len", "chunk_sz > body_limit + out_body.len", "wire/chunk-prefix"),
        ):
            if original.count(before) != 1:
                raise ValueError("ambiguous mutation for " + prop)
            (root / "http.k").write_text(original.replace(before, after))
            try:
                with patch.object(prove, "ROOT", root), redirect_stdout(io.StringIO()):
                    check()
            except prove.Counterexample as err:
                if err.args[0] != prop:
                    raise
                print("DETECTED", prop)
            else:
                raise RuntimeError("undetected mutation for " + prop)


if __name__ == "__main__":
    main()
