#!/usr/bin/env python3
"""Fail-closed checks for the K release and deployment surface."""

from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def require(path: str, needles: tuple[str, ...], errors: list[str]) -> None:
    target = ROOT / path
    if not target.is_file():
        errors.append(f"missing required release file: {path}")
        return
    text = target.read_text(encoding="utf-8")
    for needle in needles:
        if needle not in text:
            errors.append(f"{path} is missing required marker: {needle}")


def forbid(path: str, needles: tuple[str, ...], errors: list[str]) -> None:
    target = ROOT / path
    if not target.is_file():
        errors.append(f"missing checked release file: {path}")
        return
    text = target.read_text(encoding="utf-8")
    for needle in needles:
        if needle in text:
            errors.append(f"{path} contains forbidden release marker: {needle}")


def main() -> int:
    errors: list[str] = []

    require(
        ".github/workflows/paired-maas.yml",
        ("Dockerfile.debian", "--kfik", "--out", "tests/kstack_maas_transport.py"),
        errors,
    )
    require(
        ".github/workflows/ci.yml",
        (
            "workflow-lint-and-scan",
            "bash scripts/check-workflows.sh",
            "KFI_JRE_VERSION: \"17.0.21+9\"",
            "OpenJDK17U-jre_x64_linux_hotspot_17.0.21_9.tar.gz",
            "OpenJDK17U-jre_aarch64_linux_hotspot_17.0.21_9.tar.gz",
            "9f41bf88c7900c7097444a1bdeb84146ae692bc08842490ab098063c74bf9a8a",
            "1114f09d6174f54270c3117410b5e4022b43ebc0b43b751af08b927c55ed7bb5",
        ),
        errors,
    )
    forbid(
        ".github/workflows/paired-maas.yml",
        ("cargo test", "cargo build", "target/debug/kfik", "dtolnay/rust-toolchain", "Swatinem/rust-cache"),
        errors,
    )
    require(
        ".github/workflows/release.yml",
        (
            "provenance: mode=max",
            "sbom: true",
            "cosign sign",
            "cosign verify-attestation",
            "steps.push-amd64.outputs.digest",
            "steps.push-arm64.outputs.digest",
            "Generate signed SPDX SBOM attestation for linux/amd64",
            "Generate signed SPDX SBOM attestation for linux/arm64",
            "sbom-path: evidence/sbom-amd64.json",
            "sbom-path: evidence/sbom-arm64.json",
            "uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6",
            "attestations: write",
            "artifact-metadata: write",
            "--type slsaprovenance1",
            "--type https://spdx.dev/Document/v2.3",
            "cosign verify \\",
            "--certificate-identity",
            "id-token: write",
            "cosign sign-blob --yes --bundle",
            "cosign verify-blob --bundle",
            "for asset in release/*.tar.gz release/*.sha256 release/SHA256SUMS; do",
            "test -s \"$bundle\"",
            "release-asset-signatures-${{ github.ref_name }}",
            "release/*.sigstore.json",
            "aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25",
            "version: v0.77.0",
            "scanners: vuln,secret,misconfig",
            "scan-type: fs",
            "vuln-type: library",
            "output: trivy-source.json",
            "output: evidence/trivy-amd64.json",
            "output: evidence/trivy-arm64.json",
            "Export immutable supply-chain evidence",
            "evidence/image-digests.txt",
            "actions/upload-artifact@v4",
        ),
        errors,
    )
    require(
        ".github/workflows/long-soak.yml",
        (
            "name: Dedicated hardware long soak",
            "kfik-dedicated-soak",
            "soak_seconds",
            "KFI_SOAK_HARDWARE_ID",
            "KFI_SOAK_KFIK_SHA256",
            "dedicated-hardware-long-soak",
            "scripts/extended-metrics-soak.py",
            "timeout-minutes: 1470",
            "dedicated-long-soak-${{ github.run_id }}",
        ),
        errors,
    )
    forbid(".github/workflows/release.yml", ("provenance: false",), errors)
    forbid(".github/workflows/release.yml", ("cosign download sbom",), errors)
    require(
        "scripts/check-workflows.sh",
        (
            'ACTIONLINT_VERSION="1.7.12"',
            'TRIVY_VERSION="0.77.0"',
            "actionlint_sha256=",
            "trivy_sha256=",
            "--scanners vuln,secret,misconfig",
            "--exit-code 1",
        ),
        errors,
    )
    for path in ("Dockerfile", "Dockerfile.musl"):
        require(path, ("apk upgrade --no-cache",), errors)
    require("Dockerfile", ("ARG ALPINE_BASE=alpine:3.24@sha256:", "FROM ${ALPINE_BASE}"), errors)

    require(
        "deploy/helm/kfik/values.yaml",
        ("type: ClusterIP", "runAsNonRoot: true", "readOnlyRootFilesystem: true", "startup:", "failureThreshold: 30"),
        errors,
    )
    require(
        "deploy/helm/kfik/templates/deployment.yaml",
        ("lifecycle:", "preStop:", "sleep:", "seconds: 5", 'command: ["/bin/sleep", "5"]', "startupProbe:"),
        errors,
    )
    require("deploy/helm/kfik/values-dev.yaml", ("type: NodePort",), errors)
    forbid("deploy/compose.yaml", ("change-me-",), errors)

    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("PASS: release hygiene checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
