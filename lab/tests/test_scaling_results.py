"""Regression checks for the geometric scaling results.

The manuscript's Table 6 and Figure 3 depend on the stored JSON having exactly
the three geometric levels and a monotonic response. A stale 487-keyed run or a
non-monotonic result would silently contradict the text, so the check lives with
the experiment data rather than only in the manuscript.
"""
import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LEVELS = ["1000", "5000", "25000"]


class ScalingResultsTest(unittest.TestCase):
    def load(self, relative_path):
        with open(os.path.join(ROOT, relative_path), encoding="utf-8") as fh:
            return json.load(fh)["dataset_scaling_R30"]

    def assert_monotonic(self, data, latitude_label):
        self.assertEqual(sorted(data, key=int), LEVELS, latitude_label)
        latency = [data[k]["mitigated"]["mean"]["mean"] for k in LEVELS]
        dos = [data[k]["dos_attack_ms"]["vulnerable"]["median"] for k in LEVELS]
        self.assertEqual(latency, sorted(latency),
                         f"{latitude_label}: posture C latency is not monotonic: {latency}")
        self.assertEqual(dos, sorted(dos),
                         f"{latitude_label}: DoS median is not monotonic: {dos}")

    def test_lima_geometric_levels(self):
        self.assert_monotonic(self.load("experimental_results_v2.json"), "Lima")

    def test_arequipa_geometric_levels(self):
        self.assert_monotonic(
            self.load(os.path.join("lab", "results", "experimental_results_arequipa.json")),
            "Arequipa",
        )


if __name__ == "__main__":
    unittest.main()
