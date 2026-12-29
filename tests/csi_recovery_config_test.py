#!/usr/bin/env python3
"""Verify CSI recovery rejects mutable fixture image references before cluster access."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "drill-pvc-csi.sh"
DEFAULT_DIGEST = re.compile(
    r"busybox@sha256:[0-9a-f]{64}",
)


def run_with_image(image: str, root: Path) -> subprocess.CompletedProcess[str]:
    kubeconfig = root / "isolated-kubeconfig"
    kubeconfig.write_text("apiVersion: v1\nkind: Config\n", encoding="utf-8")
    evidence = root / "evidence"
    env = {
        **os.environ,
        "KFI_CSI_RECOVERY": "1",
        "KUBECONFIG": str(kubeconfig),
        "KFI_CSI_CONTEXT": "production-cluster",
        "KFI_CSI_STORAGE_CLASS": "fast",
        "KFI_CSI_SNAPSHOT_CLASS": "fast-snap",
        "KFI_CSI_FIXTURE_IMAGE": image,
    }
    return subprocess.run(
        ["bash", str(SCRIPT), str(evidence)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def main() -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    match = DEFAULT_DIGEST.search(source)
    assert match, "CSI recovery default fixture must be pinned to an image digest"
    with tempfile.TemporaryDirectory(prefix="kfik-csi-config-") as directory:
        root = Path(directory)
        result = run_with_image("busybox:1.36.1", root)
        assert result.returncode != 0, result.stdout
        assert "immutable @sha256 digest" in result.stderr, result.stderr
        assert not (root / "evidence").exists(), "mutable fixture must fail before evidence creation"
    print("PASS CSI recovery fixture digest gate")


if __name__ == "__main__":
    main()
