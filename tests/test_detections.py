"""SIEM queries are written from the traffic: field names, ranges, exclusions and thresholds."""
import os
import tempfile
import unittest

from garita import cli, detections

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")


class Detections(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = cls.tmp.name
        result = cli.analyze([os.path.join(ROOT, "small"), os.path.join(ROOT, "medium")], cls.out, quiet=True)
        cls.det = result["detections"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def rule(self, rid):
        return next(r for r in self.det["rules"] if r["id"] == rid)

    def test_every_platform_has_every_counting_rule_for_both_log_types(self):
        for rid in ("horizontal", "vertical", "admin_ports", "service_sweep"):
            for p in ("splunk", "esql", "kusto", "sigma"):
                self.assertEqual(sorted(self.rule(rid)["queries"][p]), ["paloalto", "zeek"], (rid, p))

    def test_sigma_has_no_scan_then_connect(self):
        q = self.rule("scan_then_connect")["queries"]
        self.assertNotIn("sigma", q)
        self.assertIn("last_data > first_probe", q["splunk"]["zeek"])

    def test_zeek_queries_use_the_field_names_in_the_files(self):
        self.assertIn("'id.orig_h'", self.rule("horizontal")["queries"]["splunk"]["zeek"])
        self.assertIn("id.resp_h|cidr", self.rule("horizontal")["queries"]["sigma"]["zeek"])

    def test_only_ranges_and_scanners_seen_in_the_traffic_are_written(self):
        self.assertEqual(self.det["internal"], ["10.0.0.0/8"])
        ranges = {e["range"] for e in self.det["excluded"]}
        self.assertIn("198.51.100.200/32", ranges)       # the authorized scanner in both samples
        self.assertIn("167.94.138.0/24", ranges)         # Censys, seen in small
        self.assertNotIn("206.168.34.0/24", ranges)      # Censys range that never showed up

    def test_tuning_counts_match_the_planted_scans(self):
        t = self.det["tuning"]["horizontal"]
        row = next(r for r in t["rows"] if r["threshold"] == t["default"])
        # small: 203.0.113.77; medium: 203.0.113.45. Research and authorized scanners are listed.
        self.assertEqual(row["sources"], 2)
        self.assertGreaterEqual(row["listed"], 3)

    def test_files_have_the_default_threshold_filled_in(self):
        path = os.path.join(self.out, "detections", "kusto", "paloalto_horizontal.kql")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn(detections.TOKEN, text)
        self.assertIn("where hosts > 50", text)
        self.assertIn("CommonSecurityLog", text)

    def test_an_expired_authorization_is_not_an_exclusion(self):
        self.assertFalse(detections._valid({"kind": "authorized", "expires": "2026-11-01"}, "2026-12-06"))
        self.assertTrue(detections._valid({"kind": "authorized", "expires": "2027-06-30"}, "2026-12-06"))
        self.assertFalse(detections._valid({"kind": "known_bad"}, "2026-12-06"))
