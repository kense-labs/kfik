"""Determine and check restored PVC capacity from Kubernetes Quantity values."""
import json
import re
import sys
from decimal import Decimal
from math import ceil
from pathlib import Path


def quantity(value):
    match = re.fullmatch(r"\+?(\d+(?:\.\d*)?|\.\d+)([KMGTPE]i|[numkMGTPE]|[eE][+-]?\d+)?", str(value))
    if not match:
        raise ValueError(f"invalid capacity: {value!r}")
    num, unit = match.groups()
    scale = Decimal(1)
    if unit and unit.endswith("i"):
        scale = Decimal(1024) ** ("KMGTPE".index(unit[0]) + 1)
    elif unit and len(unit) > 1:
        scale = Decimal(10) ** int(unit[1:])
    elif unit:
        scale = Decimal(1000) ** ("num kMGTPE".index(unit) - 3)
    result = Decimal(num) * scale
    if not 0 < result <= 2**63 - 1:
        raise ValueError(f"capacity out of range: {value!r}")
    return ceil(result)


def restore_capacity(snapshot, source, restored=None):
    raw = snapshot["status"].get("restoreSize")
    size = quantity(source["status"]["capacity"]["storage"])
    if raw is not None:
        size = max(size, quantity(raw))
    if restored is not None and quantity(restored["status"]["capacity"]["storage"]) < size:
        raise ValueError("restored PVC is smaller than the snapshot or source")
    return size


if __name__ == "__main__":
    print(restore_capacity(*(json.loads(Path(f).read_text()) for f in sys.argv[1:])))
