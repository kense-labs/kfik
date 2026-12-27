"""Offline Helm regression tests. Requires helm and PyYAML."""

import subprocess
import unittest
from pathlib import Path

import yaml


CHART = Path(__file__).resolve().parents[1] / "deploy/helm/kfik"
RELEASE = "upgrade-test"
STANDARD = {"app.kubernetes.io/name": "kfik", "app.kubernetes.io/instance": RELEASE}
LEGACY = {"app": RELEASE}


def render(*args):
    output = subprocess.check_output(["helm", "template", RELEASE, str(CHART), *args])
    return {obj["kind"]: obj for obj in yaml.safe_load_all(output) if obj}


class ChartUpgradeTest(unittest.TestCase):
    def check_selectors(self, objects, expected):
        deployment = objects["Deployment"]["spec"]
        labels = deployment["template"]["metadata"]["labels"]
        self.assertEqual(deployment["selector"], {"matchLabels": expected})
        self.assertEqual(objects["Service"]["spec"]["selector"], expected)
        self.assertEqual(objects["PodDisruptionBudget"]["spec"]["selector"], deployment["selector"])
        self.assertEqual(objects["NetworkPolicy"]["spec"]["podSelector"], deployment["selector"])
        self.assertEqual(labels, {**STANDARD, **expected})
        self.assertEqual(deployment["strategy"]["rollingUpdate"]["maxUnavailable"], 0)

    def test_install_and_upgrade(self):
        self.check_selectors(render(), STANDARD)
        self.check_selectors(render("--is-upgrade"), STANDARD)

    def test_v150_offline_upgrade(self):
        self.check_selectors(render("--is-upgrade", "--set", "legacySelector=true"), LEGACY)

    def test_config_only_rollout(self):
        def checksum(*args):
            pod = render(*args)["Deployment"]["spec"]["template"]["metadata"]
            value = pod["annotations"]["checksum/config"]
            self.assertRegex(value, r"^[a-f0-9]{64}$")
            return value

        original = checksum()
        self.assertEqual(original, checksum("--is-upgrade", "--set", "replicaCount=3"))
        changed = 'entrypoints "web" { address = "0.0.0.0:8081" }'
        self.assertNotEqual(original, checksum("--is-upgrade", "--set-string", f"config={changed}"))


if __name__ == "__main__":
    unittest.main()
