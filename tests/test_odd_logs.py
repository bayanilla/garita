"""Exports that came out the wrong shape, and logs no named reader knows, still get read."""
import csv
import io
import json
import os
import tempfile
import unittest

from garita import cli
from garita.parsers import generic, kind, paloalto
from garita.config import load as load_config

HERE = os.path.dirname(os.path.abspath(__file__))
MEDIUM = os.path.join(HERE, "..", "samples", "medium", "traffic.csv")
T0 = 1795996800


def medium_rows(n=3000):
    with open(MEDIUM, newline="") as fh:
        rows = list(csv.reader(fh))
    return rows[0], rows[1:n + 1]


def text(rows, delimiter=","):
    out = io.StringIO()
    csv.writer(out, delimiter=delimiter, lineterminator="\n").writerows(rows)
    return out.getvalue()


def run(content, name="export.csv"):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, name)
        with open(path, "w", newline="") as fh:
            fh.write(content)
        k = kind(path)
        stats = {}
        if k == "paloalto":
            rows = list(paloalto.read(path, stats, load_config(None).paloalto))
        elif k == "generic":
            rows = list(generic.read(path, stats))
        else:
            rows = []
        return k, rows, stats


def key(rows):
    """What matters for the picture: who, to whom, which port, and how it ended."""
    return sorted((r[1], r[3], r[4], r[14]) for r in rows)


class PaloAltoOddExports(unittest.TestCase):
    def setUp(self):
        self.head, self.rows = medium_rows()
        _, good, _ = run(text([self.head] + self.rows))
        self.good = key(good)
        self.assertEqual(len(good), len(self.rows))

    def test_title_lines_above_the_header(self):
        k, rows, _ = run("Traffic log export\nGenerated 2026/12/01 by admin\n\n" + text([self.head] + self.rows))
        self.assertEqual(k, "paloalto")
        self.assertEqual(key(rows), self.good)

    def test_extra_column_in_header_and_rows(self):
        k, rows, _ = run(text([["Row"] + self.head] + [[str(i)] + r for i, r in enumerate(self.rows)]))
        self.assertEqual(k, "paloalto")
        self.assertEqual(key(rows), self.good)

    def test_extra_field_in_rows_only(self):
        k, rows, stats = run(text([self.head] + [["fw01"] + r for r in self.rows]))
        self.assertEqual(k, "paloalto")
        self.assertEqual(key(rows), self.good)
        self.assertEqual(stats["realigned"], len(self.rows))

    def test_some_rows_shift_partway_through(self):
        rows = [r if i % 7 else r[:2] + ["x"] + r[2:] for i, r in enumerate(self.rows)]
        k, got, stats = run(text([self.head] + rows))
        self.assertEqual(key(got), self.good)
        self.assertGreater(stats["realigned"], 300)

    def test_header_repeated_where_files_were_joined(self):
        half = len(self.rows) // 2
        k, rows, stats = run(text([self.head] + self.rows[:half] + [self.head] + self.rows[half:]))
        self.assertEqual(key(rows), self.good)
        self.assertFalse(stats.get("skipped"))

    def test_renamed_headers_fall_back_to_the_general_reader(self):
        names = {"Source address": "Src", "Destination address": "Dst", "Source Port": "SPort",
                 "Destination Port": "DPort", "Start Time": "When"}
        k, rows, stats = run(text([[names.get(h, h) for h in self.head]] + self.rows))
        self.assertEqual(k, "generic")
        self.assertEqual([(a, b, c) for a, b, c, _ in key(rows)], [(a, b, c) for a, b, c, _ in self.good])
        self.assertEqual(stats["fields"]["src"], "Src")
        self.assertEqual(stats["fields"]["dport"], "DPort")

    def test_semicolons_instead_of_commas(self):
        k, rows, _ = run(text([self.head] + self.rows, delimiter=";"))
        self.assertEqual(k, "generic")
        self.assertEqual(len(rows), len(self.rows))


def flows(n=600):
    """A plain made-up log: a scanner hitting 80 hosts, and ordinary web traffic."""
    out = []
    for i in range(80):
        out.append((T0 + i, "203.0.113.50", 40000 + i, f"10.9.1.{i + 1}", 22, "tcp", "deny", 0))
    for i in range(n - 80):
        out.append((T0 + i * 3, f"198.51.100.{i % 200 + 1}", 50000 + i % 1000, "10.9.1.10", 443, "tcp", "allow",
                    5000 + i))
    return out


class UnknownLogs(unittest.TestCase):
    def check(self, k, rows, n=600):
        self.assertEqual(k, "generic")
        self.assertEqual(len(rows), n)
        scan = [r for r in rows if r[1] == "203.0.113.50"]
        self.assertEqual(len(scan), 80)
        self.assertTrue(all(r[4] == 22 and r[14] == "failed" for r in scan))
        self.assertEqual({r[14] for r in rows if r[1] != "203.0.113.50"}, {"answered"})

    def test_csv_with_other_column_names(self):
        head = ["event_time", "client_ip", "client_port", "server_ip", "server_port", "transport", "verdict",
                "bytes_in"]
        k, rows, stats = run(text([head] + [list(map(str, f)) for f in flows()]))
        self.check(k, rows)
        self.assertEqual(stats["fields"]["src"], "client_ip")
        self.assertEqual(stats["read_as"], "header")

    def test_no_header_at_all(self):
        k, rows, stats = run(text([list(map(str, f)) for f in flows()]))
        self.assertEqual(k, "generic")
        self.assertEqual(len(rows), 600)
        self.assertEqual(stats["read_as"], "values only")
        self.assertEqual(stats["fields"]["src"], "column 2")
        self.assertEqual(stats["fields"]["dport"], "column 5")
        scan = [r for r in rows if r[1] == "203.0.113.50"]
        self.assertTrue(all(r[4] == 22 and r[14] == "failed" for r in scan))

    def test_addresses_each_followed_by_their_port(self):
        rows = [[str(f[0]), f[1], str(f[2]), f[3], str(f[4]), f[5], f[6]] for f in flows()]
        k, got, stats = run(text(rows, delimiter="\t"), "flows.tsv")
        self.assertEqual(k, "generic")
        self.assertEqual({r[4] for r in got}, {22, 443})

    def test_json_lines_with_nested_names(self):
        lines = [json.dumps({"@timestamp": f[0] * 1000, "source": {"ip": f[1], "port": f[2]},
                             "destination": {"ip": f[3], "port": f[4], "bytes": f[7]},
                             "network": {"transport": f[5]}, "event": {"action": f[6]}}) for f in flows()]
        k, rows, stats = run("\n".join(lines) + "\n", "events.ndjson")
        self.check(k, rows)
        self.assertEqual(stats["fields"]["src"], "source.ip")

    def test_key_value_syslog(self):
        lines = [f'date=2026-11-30 time=00:{(f[0] - T0) // 60 % 60:02d}:{(f[0] - T0) % 60:02d} devname="fw1" '
                 f'srcip={f[1]} srcport={f[2]} dstip={f[3]} dstport={f[4]} proto=6 action="{f[6]}" rcvdbyte={f[7]}'
                 for f in flows()]
        k, rows, stats = run("\n".join(lines) + "\n", "fw.log")
        self.check(k, rows)

    def test_not_traffic_is_left_alone(self):
        k, _, _ = run("name,team,score\n" + "\n".join(f"p{i},blue,{i}" for i in range(50)) + "\n", "scores.csv")
        self.assertIsNone(k)
        k, _, _ = run("# Notes\n\nSome text about 10.1.1.1 and nothing else.\n", "notes.md")
        self.assertIsNone(k)

    def test_report_and_queries_from_an_unknown_log(self):
        head = ["event_time", "client_ip", "client_port", "server_ip", "server_port", "transport", "verdict",
                "bytes_in"]
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "edge.csv"), "w", newline="") as fh:
                fh.write(text([head] + [list(map(str, f)) for f in flows()]))
            out = os.path.join(d, "out")
            res = cli.analyze([os.path.join(d, "edge.csv")], out, internal_nets=["10.9.0.0/16"], quiet=True)
            src = {s["source"]: s for s in res["sources"]}
            self.assertIn("horizontal", [r["rule"] for r in src["203.0.113.50"]["rules"]])
            spl = open(os.path.join(out, "detections", "splunk", "generic_horizontal.spl")).read()
            self.assertIn("client_ip", spl)
            self.assertIn("server_ip", spl)
            self.assertIn("verdict", spl)
            self.assertTrue(os.path.exists(os.path.join(out, "report.html")))


if __name__ == "__main__":
    unittest.main()
