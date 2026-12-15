"""Map instrumented generated C back to explicit K line directives, with limits visible."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re


def source_map(file, root):
    # Only the instruction immediately following a #line is unambiguous.
    # Later physical lines may be generated braces or cleanup code.
    mapping = {}
    source = None
    directives = re.compile(r'^#line\s+(\d+)(?:\s+"([^"]+)")?')
    with file.open(errors="replace") as stream:
        for number, line in enumerate(stream, 1):
            match = directives.match(line)
            if not match:
                continue
            if match[2]:
                source = None
                if match[2].endswith(".k"):
                    path = (root / match[2]).resolve()
                    if path.is_relative_to(root) and path.is_file():
                        source = path.relative_to(root).as_posix()
            if source:
                mapping[number + 1] = (source, int(match[1]))
    return mapping


def analyze(folder):
    root = (folder / "src").resolve()
    mapped = defaultdict(Counter)
    counts = defaultdict(Counter)
    kinds = defaultdict(Counter)
    unmapped = Counter()
    lookup = {}
    group = None
    for raw in (folder / "coverage.lcov").read_text().splitlines():
        if raw.startswith("SF:"):
            path = Path(raw[3:]).resolve()
            group = None
            if path.name == "main.c" and "prog" in path.parts:
                lookup = source_map(path, root)
                group = "generated"
            elif path.is_relative_to(root / "native"):
                group = "native"
                name = path.relative_to(root).as_posix()
            continue
        if not group or not raw.startswith(("DA:", "BRDA:")):
            continue
        entry, payload = raw.split(":", 1)
        fields = payload.split(",")
        number = int(fields[0])
        hit = int(fields[1] if entry == "DA" else fields[3].replace("-", "0")) > 0
        what = "lines" if entry == "DA" else "branch_outcomes"
        kinds[group][what] += 1
        kinds[group][what + "_hit"] += int(hit)
        if group == "generated":
            if number not in lookup:
                unmapped[what] += 1
                continue
            name, line = lookup[number]
        else:
            line = number
        if entry == "DA":
            mapped[name][line] |= int(hit)
        else:
            counts[name]["branch_outcomes"] += 1
            counts[name]["branch_outcomes_hit"] += int(hit)
    if not any(name.startswith("gateway/") for name in mapped):
        raise ValueError("no source mapping for gateway K files")
    by_file = {}
    totals = defaultdict(Counter)
    for name, rows in sorted(mapped.items()):
        record = counts[name]
        record.update({"lines": len(rows), "lines_hit": sum(rows.values())})
        totals["native" if name.endswith(".c") else "mapped_k"].update(record)
        by_file[name] = dict(record, missed=sorted(n for n, hit in rows.items() if not hit))
    result = dict(totals=totals, physical=kinds, without_directive=unmapped, files=by_file)
    (folder / "mapped.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(totals))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    analyze(parser.parse_args().folder)
