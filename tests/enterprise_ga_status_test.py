#!/usr/bin/env python3
"""Unit tests for fail-closed Enterprise GA status verifier."""

from __future__ import annotations

import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "check_enterprise_ga_status",
    ROOT / "scripts" / "check-enterprise-ga-status.py",
)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def make_fixture(tmp: Path) -> Path:
    (tmp / "docs" / "ops").mkdir(parents=True)
    (tmp / "verification").mkdir(parents=True)
    (tmp / "scripts").mkdir(parents=True)
    (tmp / "tests").mkdir(parents=True)
    (tmp / "verification" / "prove.py").write_text("# ok\n", encoding="utf-8")
    (tmp / "docs" / "ops" / "enterprise-capability-matrix.md").write_text("# matrix\n", encoding="utf-8")
    shutil.copy2(ROOT / "docs" / "ops" / "enterprise-ga-checklist.md", tmp / "docs" / "ops" / "enterprise-ga-checklist.md")
    release = {
        "version": "1.4.0",
        "implementation": "klang",
        "maturity": "production-candidate",
        "open_gates": [
            "published-long-soak",
            "independent-security-review",
            "production-adoption",
        ],
        "notes": ["K-language kfik release."],
        "evidence": {
            "formal_proofs": ["verification/prove.py"],
            "docs": [
                "docs/ops/enterprise-ga-checklist.md",
                "docs/ops/enterprise-capability-matrix.md",
            ],
        },
    }
    (tmp / "release.json").write_text(json.dumps(release, indent=2), encoding="utf-8")
    (tmp / "README.md").write_text("# kfik\n\nMaturity: `production-candidate`.\n", encoding="utf-8")
    return tmp


class EnterpriseGaStatusTests(unittest.TestCase):
    def test_valid_production_candidate_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = make_fixture(Path(td))
            self.assertEqual(MOD.verify_repo(root), [])

    def test_refuses_false_enterprise_ga_promotion_with_open_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = make_fixture(Path(td))
            rel = json.loads((root / "release.json").read_text(encoding="utf-8"))
            rel["maturity"] = "enterprise-ga"
            (root / "release.json").write_text(json.dumps(rel), encoding="utf-8")
            errs = MOD.verify_repo(root)
            self.assertTrue(any("enterprise-ga" in e for e in errs), errs)

    def test_refuses_closing_security_gate_without_signed_marker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = make_fixture(Path(td))
            rel = json.loads((root / "release.json").read_text(encoding="utf-8"))
            rel["open_gates"].remove("independent-security-review")
            (root / "release.json").write_text(json.dumps(rel), encoding="utf-8")
            chk = (root / "docs" / "ops" / "enterprise-ga-checklist.md").read_text(encoding="utf-8")
            chk = chk.replace(
                "(`independent-security-review`) | Open",
                "(`independent-security-review`) | Landed",
            )
            (root / "docs" / "ops" / "enterprise-ga-checklist.md").write_text(chk, encoding="utf-8")
            errs = MOD.verify_repo(root)
            self.assertTrue(any("review_status != signed" in e for e in errs), errs)

    def test_refuses_missing_evidence_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = make_fixture(Path(td))
            (root / "verification" / "prove.py").unlink()
            errs = MOD.verify_repo(root)
            self.assertTrue(any("missing evidence file" in e for e in errs), errs)

    def test_refuses_readme_false_ga_claim(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = make_fixture(Path(td))
            (root / "README.md").write_text("# kfik\n\nMaturity: `enterprise-ga`\n", encoding="utf-8")
            errs = MOD.verify_repo(root)
            self.assertTrue(any("README.md falsely claims enterprise-ga" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
