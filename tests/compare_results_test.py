"""Regression checks for matching by round and complete benchmark evidence."""
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest


compare = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/compare-results.py"))


class CompareResults(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.env = dict(rounds=3, workloads={"tcp64": [64, 32]}, sha256={
            "/results/kfik-final": "a" * 64,
            "/baseline/final/kfik": "b" * 64,
            "/tools/traefik": "c" * 64,
        })
        self.rows = [
            dict(profile="tcp64", mode=mode, round=i, operations=100, success_rate=1,
                 operations_per_second=ops, p99_latency_us=p99, cpu_ticks=5)
            for mode, cases in (
                ("klang", [(0, 10, 10), (1, 20, 20), (2, 30, 30)]),
                ("rust", [(2, 21, 40), (0, 11, 15), (1, 18, 20)]),
                ("traefik", [(1, 19, 25), (0, 9, 11), (2, 29, 31)]),
            ) for i, ops, p99 in cases
        ]

    def measure(self, paired=True):
        (self.root / "environment.json").write_text(json.dumps(self.env))
        (self.root / "observations.jsonl").write_text("\n".join(map(json.dumps, self.rows)))
        return compare["summarize"](self.root, paired=paired)

    def test_paired_order_and_strict_ties(self):
        row = self.measure()["tcp64"]
        self.assertEqual(row["rust"]["k_wins"], 1)
        self.assertEqual(row["traefik"]["k_wins"], 3)
        self.assertNotIn("k_wins", self.measure(False)["tcp64"]["rust"])

    def test_invalid_fingerprints_and_missing_profiles(self):
        del self.env["sha256"]["/tools/traefik"]
        self.env["sha256"]["/baseline/final/kfik"] = "z" * 64
        failures = list(compare["gaps"](self.root, self.measure()))
        for text in ("missing profiles", "/tools/traefik", "/baseline/final/kfik"):
            self.assertTrue(any(text in failure for failure in failures))

    def test_incomplete_or_duplicate_round(self):
        lost = self.rows.pop()
        with self.assertRaisesRegex(ValueError, "missing"):
            self.measure()
        self.rows.extend([lost, lost])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.measure()


if __name__ == "__main__":
    unittest.main()
