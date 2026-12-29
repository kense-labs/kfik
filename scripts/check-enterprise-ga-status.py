#!/usr/bin/env python3
"""Fail-closed Enterprise GA status verifier for K-language kfik.

Refuses false promotion: while any external gate (published-long-soak,
independent-security-review, production-adoption) remains Open, release.json,
the checklist, and README must not claim enterprise-ga maturity, and all
Landed gates and referenced evidence files must exist in the repository.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


REQUIRED_EXTERNAL_GATES = (
    "published-long-soak",
    "independent-security-review",
    "production-adoption",
)

REVIEW_STATUS_RE = re.compile(
    r"<!--\s*enterprise-ga:\s*review_status\s*=\s*(unsigned|signed)\s*-->",
    re.I,
)
ADOPTION_STATUS_RE = re.compile(
    r"<!--\s*enterprise-ga:\s*adoption_status\s*=\s*(template|complete)\s*-->",
    re.I,
)
MATURITY_MARKER_RE = re.compile(
    r"<!--\s*enterprise-ga:\s*maturity\s*=\s*([a-z0-9-]+)\s*-->",
    re.I,
)


def parse_checklist_gates(text: str) -> dict[str, str]:
    gates: dict[str, str] = {}
    for line in text.splitlines():
        if not line.startswith("|") or line.startswith("| ---"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 2:
            continue
        gate, status = cells[0], cells[1]
        if gate.lower() == "gate" or status.lower() == "status":
            continue
        norm = "Open" if "Open" in status else ("Landed" if "Landed" in status else "")
        if not norm:
            continue
        key = gate.lower()
        if "published-long-soak" in key:
            gates["published-long-soak"] = norm
        elif "independent-security-review" in key:
            gates["independent-security-review"] = norm
        elif "production-adoption" in key:
            gates["production-adoption"] = norm
        else:
            gates[gate] = norm
    return gates


def verify_external_attestations(
    release: dict, root: Path, gates: dict[str, str], errors: list[str]
) -> None:
    """Require auditable external evidence whenever an external gate is closed."""
    landed = [gate for gate in REQUIRED_EXTERNAL_GATES if gates.get(gate) == "Landed"]
    if not landed:
        return

    attestations = release.get("external_attestations")
    if not isinstance(attestations, dict):
        errors.append("release.json external_attestations must be an object when an external gate is Landed")
        return

    for gate in landed:
        entry = attestations.get(gate)
        if not isinstance(entry, dict):
            errors.append(f"external_attestations.{gate} must be an object when the gate is Landed")
            continue
        evidence = entry.get("evidence")
        if (
            not isinstance(evidence, list)
            or not evidence
            or not all(isinstance(path, str) for path in evidence)
        ):
            errors.append(f"external_attestations.{gate}.evidence must be a non-empty list of paths")
        else:
            for rel in evidence:
                relative = Path(rel)
                if (
                    not rel
                    or relative.is_absolute()
                    or rel.startswith(("/", "\\"))
                    or ".." in relative.parts
                ):
                    errors.append(f"external attestation evidence path must stay inside the repository for {gate}: {rel}")
                    continue
                candidate = (root / relative).resolve()
                try:
                    candidate.relative_to(root.resolve())
                except ValueError:
                    errors.append(f"external attestation evidence path must stay inside the repository for {gate}: {rel}")
                    continue
                if not candidate.is_file():
                    errors.append(f"missing external attestation evidence for {gate}: {rel}")

        signer = entry.get("signer")
        if not isinstance(signer, str) or not signer.strip():
            errors.append(f"external_attestations.{gate}.signer must be a non-empty string")

        if gate == "published-long-soak":
            if entry.get("status") != "signed":
                errors.append("published-long-soak attestation status must be signed")
            if entry.get("dedicated_hardware") is not True:
                errors.append("published-long-soak attestation must set dedicated_hardware=true")
            duration_hours = entry.get("duration_hours")
            if (
                not isinstance(duration_hours, (int, float))
                or isinstance(duration_hours, bool)
                or duration_hours < 24
            ):
                errors.append("published-long-soak attestation duration_hours must be at least 24")
        elif gate == "independent-security-review" and entry.get("status") != "signed":
            errors.append("independent-security-review attestation status must be signed")
        elif gate == "production-adoption" and entry.get("status") != "complete":
            errors.append("production-adoption attestation status must be complete")


def verify_repo(root: Path) -> list[str]:
    errors: list[str] = []
    release_path = root / "release.json"
    checklist_path = root / "docs" / "ops" / "enterprise-ga-checklist.md"

    if not release_path.is_file():
        return [f"missing release manifest: {release_path}"]
    if not checklist_path.is_file():
        return [f"missing enterprise GA checklist: {checklist_path}"]

    try:
        release = json.loads(release_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"invalid release.json: {exc}"]

    checklist_text = checklist_path.read_text(encoding="utf-8")
    gates = parse_checklist_gates(checklist_text)

    maturity = release.get("maturity")
    open_gates = release.get("open_gates")
    if not isinstance(open_gates, list) or not all(isinstance(g, str) for g in open_gates):
        errors.append("release.json open_gates must be a list of gate strings")
        open_gates = []

    if maturity not in ("production-candidate", "enterprise-ga"):
        errors.append(f"unexpected release.json maturity: {maturity!r}")

    version = release.get("version", "")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        errors.append(f"release.json version must be MAJOR.MINOR.PATCH, got {version!r}")

    notes = release.get("notes")
    if not isinstance(notes, list) or not notes or not all(isinstance(n, str) and n.strip() for n in notes):
        errors.append("release.json notes must be a non-empty list of non-empty strings")

    # Verify checklist markers and external gates.
    m_mat = MATURITY_MARKER_RE.search(checklist_text)
    if not m_mat or m_mat.group(1).lower() != maturity:
        errors.append(
            f"checklist maturity marker {m_mat.group(1) if m_mat else None!r} does not match release.json maturity {maturity!r}"
        )

    m_rev = REVIEW_STATUS_RE.search(checklist_text)
    rev_status = m_rev.group(1).lower() if m_rev else None
    m_ado = ADOPTION_STATUS_RE.search(checklist_text)
    ado_status = m_ado.group(1).lower() if m_ado else None

    for ext in REQUIRED_EXTERNAL_GATES:
        if ext not in gates:
            errors.append(f"checklist is missing required external gate {ext!r}")
            continue
        is_open_in_checklist = gates[ext] == "Open"
        is_open_in_release = ext in open_gates
        if is_open_in_checklist != is_open_in_release:
            errors.append(
                f"gate {ext!r} status mismatch: checklist={gates[ext]!r}, in release.json open_gates={is_open_in_release}"
            )

    if gates.get("independent-security-review") == "Landed" and rev_status != "signed":
        errors.append("independent-security-review cannot be Landed while review_status != signed")
    if gates.get("production-adoption") == "Landed" and ado_status != "complete":
        errors.append("production-adoption cannot be Landed while adoption_status != complete")

    verify_external_attestations(release, root, gates, errors)

    any_open = any(st == "Open" for st in gates.values()) or bool(open_gates)
    if any_open and maturity == "enterprise-ga":
        errors.append("cannot claim maturity='enterprise-ga' while gates remain Open")
    if not any_open and maturity != "enterprise-ga":
        errors.append("all gates are closed; update maturity explicitly")

    # Verify all evidence paths listed in release.json exist on disk.
    evidence = release.get("evidence")
    if not isinstance(evidence, dict) or not evidence:
        errors.append("release.json evidence must be a non-empty object")
    else:
        for group, paths in evidence.items():
            if not isinstance(paths, list) or not paths:
                errors.append(f"release.json evidence.{group} must be a non-empty list")
                continue
            for rel in paths:
                if not isinstance(rel, str) or not (root / rel).is_file():
                    errors.append(f"missing evidence file for {group}: {rel}")

    # Refuse false Enterprise GA claims in README files while any gate is Open.
    if any_open:
        for readme_name in ("README.md", "README.zh-CN.md"):
            readme = root / readme_name
            if readme.is_file():
                text = readme.read_text(encoding="utf-8")
                # Strip inline Markdown markers before recognizing both release declarations.
                plain = re.sub(r"[`*_]", "", text)
                declaration = r"(?:\bmaturity(?:\s+status)?|成熟度(?:声明)?)\s*(?:[:：=]|is\b|为)?\s*enterprise-ga\b"
                if re.search(declaration, plain, re.IGNORECASE):
                    errors.append(f"{readme_name} falsely claims enterprise-ga while gates are Open")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify K-language kfik Enterprise GA status (fail-closed).")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    errors = verify_repo(args.root)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    release = json.loads((args.root / "release.json").read_text(encoding="utf-8"))
    print(
        f"PASS: enterprise-ga status verified (version={release['version']}, "
        f"maturity={release['maturity']}, open_gates={release['open_gates']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
