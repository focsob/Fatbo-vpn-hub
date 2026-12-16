#!/usr/bin/env python3
"""Unit tests for the publish regression guard in collect.py.

Stdlib only. Run from the repo root:
    python -m unittest discover -s collector -v
or directly:
    python collector/test_collect_guard.py
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import collect  # noqa: E402

# Healthy previous run, shaped like the real published list (2026-12-16:
# 2,083 nodes, JP 278 / residential 71, KR 132 / residential 112).
PREV = {
    "total": 2083,
    "residential": 320,
    "jp_residential": 71,
    "kr_residential": 112,
    "jp_total": 278,
    "kr_total": 132,
}


def cur(**overrides):
    """Current metrics identical to PREV unless overridden."""
    m = dict(PREV)
    m.update(overrides)
    return m


class RegressionGuardTest(unittest.TestCase):
    def test_total_collapse_refused(self):
        v = collect.regression_guard_violations(cur(total=900), PREV)
        self.assertEqual(len(v), 1)
        self.assertIn("total nodes: 900", v[0])
        self.assertIn("2083", v[0])

    def test_jp_residential_collapse_refused_despite_healthy_total(self):
        # The ovpn-shard-died case: total barely moves, JP residential craters.
        v = collect.regression_guard_violations(
            cur(total=1900, jp_residential=10), PREV)
        self.assertEqual(len(v), 1)
        self.assertIn("JP residential: 10", v[0])
        self.assertIn("71", v[0])

    def test_kr_residential_collapse_refused(self):
        v = collect.regression_guard_violations(cur(kr_residential=20), PREV)
        self.assertEqual(len(v), 1)
        self.assertIn("KR residential: 20", v[0])

    def test_residential_total_and_country_totals_refused(self):
        v = collect.regression_guard_violations(
            cur(residential=100, jp_total=100, kr_total=40), PREV)
        labels = " | ".join(v)
        self.assertEqual(len(v), 3)
        for label in ("residential total", "JP total", "KR total"):
            self.assertIn(label, labels)

    def test_normal_fluctuation_publishes(self):
        # ~20% down across the board is churn, not collapse.
        v = collect.regression_guard_violations(
            cur(total=1700, residential=260, jp_residential=55,
                kr_residential=90, jp_total=220, kr_total=105), PREV)
        self.assertEqual(v, [])

    def test_exactly_half_publishes(self):
        v = collect.regression_guard_violations(cur(jp_residential=35.5), PREV)
        self.assertEqual(v, [])

    def test_small_previous_base_publishes(self):
        prev = cur(jp_residential=9, kr_residential=0, residential=9)
        v = collect.regression_guard_violations(
            cur(jp_residential=0, kr_residential=0, residential=0), prev)
        self.assertEqual(v, [])

    def test_total_small_base_keeps_historical_threshold(self):
        # Historical rule: total guard only arms when previous > 100.
        prev = cur(total=100)
        self.assertEqual(
            collect.regression_guard_violations(cur(total=10), prev), [])
        prev = cur(total=101)
        self.assertEqual(
            len(collect.regression_guard_violations(cur(total=10), prev)), 1)

    def test_force_publish_bypasses(self):
        v = collect.regression_guard_violations(
            cur(total=1, jp_residential=0, kr_residential=0), PREV, force=True)
        self.assertEqual(v, [])

    def test_missing_previous_publishes(self):
        # Fetch failure / no history: fail open, never stall updates.
        self.assertEqual(
            collect.regression_guard_violations(cur(total=1), None), [])
        self.assertEqual(
            collect.regression_guard_violations(cur(total=1), {}), [])


class MissingOvpnAliveTest(unittest.TestCase):
    def test_missing_ovpn_file_flagged(self):
        found = [f"alive-{i}.json" for i in range(12)]
        self.assertEqual(collect.missing_ovpn_alive(found, ["ovpn"]),
                         ["alive-ovpn.json"])

    def test_present_but_empty_ovpn_file_not_flagged(self):
        # phase_test always writes the file; empty list = shard ran, found
        # nothing. Only absence means the shard job died.
        found = ["alive-0.json", "alive-ovpn.json"]
        self.assertEqual(collect.missing_ovpn_alive(found, ["ovpn"]), [])

    def test_multiple_shards(self):
        found = ["alive-ovpn0.json"]
        self.assertEqual(
            collect.missing_ovpn_alive(found, ["ovpn0", "ovpn1"]),
            ["alive-ovpn1.json"])


class MetricsExtractionTest(unittest.TestCase):
    def test_from_prev_summary_fields(self):
        data = {
            "count": 2083,
            "countries": {"JP": {"count": 278}, "KR": {"count": 132}},
            "stats": {"residential": 320,
                      "residential_by_country": {"JP": 71, "KR": 112}},
            "nodes": [],
        }
        self.assertEqual(collect.guard_metrics_from_prev(data), PREV)

    def test_from_prev_falls_back_to_node_records(self):
        nodes = ([{"country": "JP", "ip_type": "residential"}] * 3
                 + [{"country": "KR", "ip_type": "isp"}] * 2
                 + [{"country": "US", "ip_type": "dc"}] * 5)
        m = collect.guard_metrics_from_prev({"nodes": nodes})
        self.assertEqual(m, {"total": 10, "residential": 5,
                             "jp_residential": 3, "kr_residential": 2,
                             "jp_total": 3, "kr_total": 2})

    def test_from_prev_empty_is_zeroes(self):
        m = collect.guard_metrics_from_prev({})
        self.assertTrue(all(v == 0 for v in m.values()))
        # ...and zeroes never arm the guard.
        self.assertEqual(collect.regression_guard_violations(cur(), m), [])

    def test_from_nodes_counts(self):
        nodes = ([{"country": "JP", "ip_type": "residential"}]
                 + [{"country": "JP", "ip_type": "dc"}]
                 + [{"country": "KR", "ip_type": "isp"}]
                 + [{"country": "KR", "ip_type": "unknown"}])
        self.assertEqual(collect.guard_metrics_from_nodes(nodes),
                         {"total": 4, "residential": 2, "jp_residential": 1,
                          "kr_residential": 1, "jp_total": 2, "kr_total": 2})


if __name__ == "__main__":
    unittest.main()
