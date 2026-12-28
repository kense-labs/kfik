import unittest
from failure_metrics import compare, gate


class MetricsTest(unittest.TestCase):
    def setUp(self):
        self.events = dict(warmup=0, detecting=2, isolated=6, restored=10)
        self.rows = []
        for seq in range(60):
            phase = list(self.events)[(seq >= 10) + (seq >= 30) + (seq >= 50)]
            for route in ("baseline", "preferred"):
                lost = route == "baseline" and seq in (11, 25)
                self.rows.append(dict(seq=seq, route=route, phase=phase, sent=seq / 5,
                                      delay=0, latency=2 if lost else .01,
                                      result="TimeoutError" if lost else "ok"))

    def test_last_failure(self):
        metrics = compare(self.rows, self.events)
        self.assertEqual(metrics["baseline"]["detecting"]["loss_pct"], 10)
        self.assertEqual(metrics["baseline"]["recovery_seconds"], 3.2)
        self.assertEqual(metrics["preferred"]["recovery_seconds"], 0)
        self.assertEqual(metrics["optimization"]["loss_rate_before_pct"], 10)
        self.assertEqual(metrics["optimization"]["loss_rate_after_pct"], 0)
        self.assertEqual(metrics["optimization"]["loss_rate_reduction_pct"], 10)
        self.assertEqual(metrics["optimization"]["recovery_time_reduction_seconds"], 3.2)
        gate(metrics)

    def test_no_hidden_failures(self):
        for pos in (1, 23, 60, 119):
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                rows = self.rows.copy()
                rows[pos] = dict(rows[pos], result="TimeoutError")
                gate(compare(rows, self.events))

    def test_drop_or_no_fault(self):
        with self.assertRaises(ValueError):
            compare(self.rows[:-1], self.events)
        with self.assertRaises(ValueError):
            gate(compare([dict(r, result="ok") for r in self.rows], self.events))


if __name__ == "__main__":
    unittest.main()
