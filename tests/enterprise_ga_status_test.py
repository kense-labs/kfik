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
        "version": "1.5.2",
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


def make_landed_fixture(tmp: Path, with_attestations: bool = True) -> Path:
    root = make_fixture(tmp)
    release_path = root / "release.json"
    release = json.loads(release_path.read_text(encoding="utf-8"))
    release["maturity"] = "enterprise-ga"
    release["open_gates"] = []
    checklist_path = root / "docs" / "ops" / "enterprise-ga-checklist.md"
    checklist = checklist_path.read_text(encoding="utf-8")
    checklist = checklist.replace("maturity=production-candidate", "maturity=enterprise-ga")
    checklist = checklist.replace("review_status=unsigned", "review_status=signed")
    checklist = checklist.replace("adoption_status=template", "adoption_status=complete")
    checklist = checklist.replace(
        "(`published-long-soak`) | Open", "(`published-long-soak`) | Landed"
    )
    checklist = checklist.replace(
        "(`independent-security-review`) | Open", "(`independent-security-review`) | Landed"
    )
    checklist = checklist.replace(
        "(`production-adoption`) | Open", "(`production-adoption`) | Landed"
    )
    checklist_path.write_text(checklist, encoding="utf-8")
    if with_attestations:
        evidence_dir = root / "external"
        evidence_dir.mkdir()
        evidence_paths = {
            "published-long-soak": "external/long-soak.json",
            "independent-security-review": "external/security-review.json",
            "production-adoption": "external/adoption-case-study.json",
        }
        for rel in evidence_paths.values():
            (root / rel).write_text("signed external fixture\n", encoding="utf-8")
        release["external_attestations"] = {
            "published-long-soak": {
                "status": "signed",
                "signer": "soak-reviewer@example.invalid",
                "dedicated_hardware": True,
                "duration_hours": 24,
                "evidence": [evidence_paths["published-long-soak"]],
            },
            "independent-security-review": {
                "status": "signed",
                "signer": "security-reviewer@example.invalid",
                "evidence": [evidence_paths["independent-security-review"]],
            },
            "production-adoption": {
                "status": "complete",
                "signer": "adoption-owner@example.invalid",
                "evidence": [evidence_paths["production-adoption"]],
            },
        }
    release_path.write_text(json.dumps(release, indent=2), encoding="utf-8")
    return root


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

    def test_bilingual_release_declarations(self):
        for name, line in (("README.md", "Current release `v1.5.2` carries maturity status **`{}`**"),
                           ("README.zh-CN.md", "当前版本 `v1.5.2` 的成熟度声明为 **`{}`**（详情）")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as td:
                root = make_fixture(Path(td))
                (root / name).write_text(line.format("production-candidate"))
                self.assertEqual(MOD.verify_repo(root), [])
                (root / name).write_text(line.format("enterprise-ga"))
                self.assertTrue(any(name in e for e in MOD.verify_repo(root)))

    def test_accepts_closed_external_gates_with_attestations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = make_landed_fixture(Path(td))
            self.assertEqual(MOD.verify_repo(root), [])

    def test_refuses_closed_external_gates_without_attestations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = make_landed_fixture(Path(td), with_attestations=False)
            errs = MOD.verify_repo(root)
            self.assertTrue(any("external_attestations must be an object" in e for e in errs), errs)

    def test_refuses_short_dedicated_hardware_soak_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = make_landed_fixture(Path(td))
            release_path = root / "release.json"
            release = json.loads(release_path.read_text(encoding="utf-8"))
            release["external_attestations"]["published-long-soak"]["duration_hours"] = 23
            release_path.write_text(json.dumps(release, indent=2), encoding="utf-8")
            errs = MOD.verify_repo(root)
            self.assertTrue(any("duration_hours must be at least 24" in e for e in errs), errs)

    def test_refuses_external_evidence_path_outside_repository(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = make_landed_fixture(Path(td))
            release_path = root / "release.json"
            release = json.loads(release_path.read_text(encoding="utf-8"))
            release["external_attestations"]["production-adoption"]["evidence"] = ["../outside.json"]
            release_path.write_text(json.dumps(release, indent=2), encoding="utf-8")
            errs = MOD.verify_repo(root)
            self.assertTrue(any("must stay inside the repository" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
