"""Offline release and recovery contracts. No registry or cluster required."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from unittest.mock import Mock

from grpc_forwarding import read_exact

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"


class DeliveryTests(unittest.TestCase):
    def test_tcp_short_reads(self):
        for source in ("e2e_parity.sh", "compose_smoke.py"):
            self.assertNotIn("MSG_WAITALL", (ROOT / "tests" / source).read_text())
        stream = Mock()
        stream.recv.side_effect = [b"pi", b"ng", b"\n"]
        self.assertEqual(read_exact(stream, 5), b"ping\n")
        stream.recv.side_effect = [b"pi", b""]
        with self.assertRaises(EOFError):
            read_exact(stream, 5)

    def test_e2e_variants(self):
        check = runpy.run_path(str(ROOT / "scripts/check-test-inventory.py"))["check_e2e"]
        path = "tests/http1_edge_readiness.py"
        release = {"evidence": {"e2e_suites": [path]},
                   "e2e_variants": {path: [["build/kfik"], ["build/kfik", "--tls"]]}}
        plain = f"python3 {path} build/kfik"
        tls = plain + " --tls"
        check(plain + "\n" + tls, release)
        for recipe in (plain, tls, plain + "\n" + plain, plain + "\n" + tls + " --skip"):
            with self.subTest(recipe=recipe), self.assertRaises(SystemExit):
                check(recipe, release)

    def test_release_candidates(self):
        workflow = (WORKFLOWS / "release.yml").read_text().split("\n  publish-oci:", 1)[1]
        setup, promotion = workflow.split("      - name: Promote verified images and index by digest")
        self.assertIn("Upload OCI supply-chain evidence", setup)
        self.assertIn("if: success()", promotion)
        tags = re.findall(r"^ +tags: (.*)", setup, re.M)
        self.assertEqual(len(tags), 2)
        self.assertTrue(all(":candidate-" in tag for tag in tags))
        self.assertIn('-t "$REGISTRY:$CANDIDATE"', setup)
        self.assertNotIn(":latest", setup)
        self.assertNotIn(":$VER", setup)
        script = textwrap.dedent(promotion.split("run: |\n", 1)[1])
        env = dict(REGISTRY="example/kfik", VER="1.2.3", AMD64="image@x", ARM64="image@y", INDEX="image@z")
        # Simulate the step's success condition and record each docker invocation.
        for status in ("true", "false"):
            result = subprocess.run(["bash", "-ec", "docker() { echo \"$@\"; }\n" + status + "\n" + script],
                                    env=env, text=True, capture_output=True)
            if status == "false":
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                continue
            self.assertEqual(result.returncode, 0, result.stderr)
            rows = result.stdout.splitlines()
            self.assertEqual(len(rows), 3)
            self.assertIn("example/kfik:1.2.3-amd64 image@x", rows[0])
            self.assertIn("example/kfik:1.2.3-arm64 image@y", rows[1])
            self.assertIn("example/kfik:1.2.3 -t example/kfik:latest image@z", rows[2])

    def test_soak_contract(self):
        workflow = (WORKFLOWS / "long-soak.yml").read_text()
        self.assertIn("inputs.architecture == 'amd64' && 'x64' || 'arm64'", workflow)
        duration = "\n".join(line.strip() for line in workflow.splitlines()
                             if line.strip().startswith(('[[ "$SOAK_SECONDS"', '(( SOAK_SECONDS')))
        self.assertTrue(duration)
        for seconds, allowed in ((86399, False), (86400, True), (87000, True), (87001, False), ("", False)):
            self.assertEqual(subprocess.call(["bash", "-ec", duration], env={"SOAK_SECONDS": str(seconds)}) == 0, allowed)
        verify = textwrap.dedent(workflow.split("<<'PY'\n", 1)[1].split("\n          PY", 1)[0])
        digest = hashlib.sha256(b"demo runner").hexdigest()
        report = dict(envelope_status="dedicated-hardware-long-soak", hardware_id_sha256=digest,
                      max_fd_drift=32, max_rss_drift_kib=4096,
                      soak=dict(duration_s=86400, load_duration_s=86400, target_duration_s=86400,
                                sample_coverage_s=86395, max_sample_gap_s=5.1, idle_fd_change=0,
                                successful_requests=123, errors=0, rss_drift_kib=500, fd_drift=1))
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "report.json"
            path.write_text(json.dumps(report))
            cmd = ["python3", "-O", "-c", verify, str(path)]
            env = dict(os.environ, SOAK_SECONDS="86400")
            subprocess.run(cmd, check=True, env=env)
            self.assertEqual(path.with_name("hardware-id.sha256").read_text().strip(), digest)

            for key, value in (("load_duration_s", 15), ("max_sample_gap_s", 11), ("idle_fd_change", 33),
                               ("target_duration_s", 86399), ("errors", 1), ("successful_requests", 0)):
                with self.subTest(field=key):
                    actual = dict(report["soak"], **{key: value})
                    path.write_text(json.dumps(dict(report, soak=actual)))
                    result = subprocess.run(cmd, env=env, text=True, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("Incomplete or unstable", result.stderr)

    def test_csi_contract(self):
        recovery = (WORKFLOWS / "recovery.yml").read_text()
        csi = (WORKFLOWS / "csi-recovery.yml").read_text()
        digest = re.search(r"echo '([0-9a-f]{64})  kubectl'", csi).group(1)
        self.assertIn("kubectl: " + digest, recovery)
        self.assertNotIn('mkdir -p "$RUNNER_TEMP/csi-evidence"', csi)
        self.assertIn('scripts/drill-pvc-csi.sh "$RUNNER_TEMP/csi-evidence"', csi)
        quantities = runpy.run_path(str(ROOT / "scripts/csi_quantity.py"))
        size = quantities["restore_capacity"]
        source = {"status": {"capacity": {"storage": "1Gi"}}}
        self.assertEqual(size({"status": {}}, source), 2**30)
        for value, expected in (("2Gi", 2**31), ("2G", 2*10**9), (2000000000, 2*10**9), ("1.5e9", 1500000000)):
            snapshot = {"status": {"restoreSize": value}}
            self.assertEqual(size(snapshot, source), expected)
            with self.assertRaises(ValueError):
                size(snapshot, source, source)

    @unittest.skipUnless(shutil.which("jq") and shutil.which("timeout"), "requires jq and timeout")
    def test_csi_offline_drill(self):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            stub = work / "kubectl"
            stub.write_text("""#!/bin/bash
set -eu
case "$*" in
    *api-resources*) printf '%s\\n' volumesnapshots.snapshot.storage.k8s.io volumesnapshotcontents.snapshot.storage.k8s.io ;;
    *'get volumesnapshotclass'*) echo '{"metadata":{"name":"snap"},"driver":"example"}' ;;
    *'get volumesnapshotcontent'*) echo '{"metadata":{"name":"content"},"status":{"readyToUse":true}}' ;;
    *'get volumesnapshot '*) echo '{"status":{"readyToUse":true,"boundVolumeSnapshotContentName":"content","restoreSize":"1Gi"}}' ;;
    *'get pvc '*) echo '{"status":{"capacity":{"storage":"1Gi"}}}' ;;
    *'apply -f -'*) cat > manifest
        if grep -q 'name: source-fixture' manifest; then
            grep 'run-id.txt' manifest | head -1 | grep -q "$(cat csi-evidence/run-id.txt)"
            cp csi-evidence/run-id.txt run-id.txt
            sha256sum run-id.txt > expected.sha256
        fi ;;
    *'exec source-fixture -- cat'*) cat expected.sha256 ;;
    *'exec -i restored-fixture'*)
        if [[ "$STALE" == 1 ]]; then echo old >run-id.txt; sha256sum run-id.txt >expected.sha256; fi
        sha256sum -c expected.sha256
        sha256sum -c - ;;
    *'exec source-fixture'*) sha256sum -c expected.sha256 ;;
    *'get '*) echo '{}' ;;
esac
""")
            stub.chmod(0o755)
            cfg = work / "empty-config"
            cfg.touch()
            env = dict(os.environ, PATH=d + ":" + os.environ["PATH"], KUBECONFIG=str(cfg),
                       KFI_CSI_CONTEXT="offline", KFI_CSI_STORAGE_CLASS="fast", KFI_CSI_SNAPSHOT_CLASS="snap",
                       KFI_CSI_RECOVERY="1", KFI_CSI_TIMEOUT_SECONDS="4")
            evidence = work / "csi-evidence"
            for stale in ("0", "1"):
                result = subprocess.run(["bash", ROOT / "scripts/drill-pvc-csi.sh", evidence],
                                        cwd=work, env=dict(env, STALE=stale), capture_output=True, text=True, timeout=15)
                if stale == "0":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads((evidence / "timings.json").read_text())["restore_size_bytes"], 2**30)
                    evidence.rename(work / "previous")
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("FAILED", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
