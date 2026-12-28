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
        security = deployment["template"]["spec"]["securityContext"]
        self.assertEqual(security["fsGroupChangePolicy"], "OnRootMismatch")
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
        objects = render("--is-upgrade", "--set", "legacySelector=true")
        self.check_selectors(objects, LEGACY)
        self.assertNotIn("name", objects["Service"]["spec"]["ports"][0])
        pod = objects["Deployment"]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccount"], pod["serviceAccountName"])
        self.assertFalse(pod["automountServiceAccountToken"])

    def test_endpoint_drain_before_term(self):
        for version, hook in (
            ("1.29.0", {"exec": {"command": ["/bin/sleep", "5"]}}),
            ("1.30.0", {"sleep": {"seconds": 5}}),
        ):
            objects = render("--kube-version", version)
            pod = objects["Deployment"]["spec"]["template"]["spec"]
            self.assertEqual(pod["containers"][0]["lifecycle"]["preStop"], hook)
            self.assertGreater(pod["terminationGracePeriodSeconds"], 5)
            self.assertEqual(objects["Service"]["spec"]["ports"][0]["name"], "http")

    def test_node_preference(self):
        args = ("--set", "service.preferSameNode=true", "--kube-version")
        self.assertNotIn("trafficDistribution", render()["Service"]["spec"])
        spec = render(*args, "1.36.0")["Service"]["spec"]
        self.assertEqual(spec["trafficDistribution"], "PreferSameNode")
        self.assertNotIn("internalTrafficPolicy", spec)
        with self.assertRaises(subprocess.CalledProcessError):
            render(*args, "1.33.0")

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
