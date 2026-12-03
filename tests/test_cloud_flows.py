"""AWS VPC flow logs and Azure flow logs: two directions joined into one session, and judged."""
import gzip
import json
import os
import tempfile
import unittest

from garita import cli
from garita.parsers import azureflow, kind, vpcflow

T0 = 1795996800  # 2026-11-30 00:00:00 UTC


def vpc(src, dst, sport, dport, pkts, byts, action="ACCEPT", t=T0, proto=6):
    return f"2 123456789012 eni-0a1b2c3d {src} {dst} {sport} {dport} {proto} {pkts} {byts} {t} {t + 50} {action} OK"


def read(reader, lines, name="flow.log", gz=False):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, name)
        text = "\n".join(lines) + "\n"
        if gz:
            with gzip.open(path, "wt") as fh:
                fh.write(text)
        else:
            with open(path, "w") as fh:
                fh.write(text)
        stats = {}
        return kind(path), list(reader.read(path, stats)), stats


class VpcFlow(unittest.TestCase):
    def test_request_and_reply_become_one_answered_session(self):
        k, rows, stats = read(vpcflow, [
            vpc("203.0.113.9", "10.20.1.15", 51000, 443, 12, 1800),
            vpc("10.20.1.15", "203.0.113.9", 443, 51000, 30, 42000),
        ])
        self.assertEqual(k, "aws_vpc")
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual((r[1], r[3], r[4], r[9], r[14], r[15]),
                         ("203.0.113.9", "10.20.1.15", 443, 42000, "answered", "aws_vpc"))
        self.assertEqual(stats["records"], 2)

    def test_reject_and_unanswered_syn_are_failed_and_open_port_is_empty(self):
        _, rows, _ = read(vpcflow, [
            vpc("203.0.113.9", "10.20.1.1", 51001, 22, 1, 44, "REJECT"),
            vpc("203.0.113.9", "10.20.1.2", 51002, 22, 1, 44),                 # allowed in, no reply logged
            vpc("203.0.113.9", "10.20.1.3", 51003, 22, 2, 84),                 # SYN, then RST after the SYN-ACK
            vpc("10.20.1.3", "203.0.113.9", 22, 51003, 2, 88),                 # SYN-ACK only: headers, no data
        ])
        got = {r[3]: r[14] for r in rows}
        self.assertEqual(got, {"10.20.1.1": "failed", "10.20.1.2": "failed", "10.20.1.3": "empty"})

    def test_header_line_custom_order_gzip_and_cloudwatch_prefix(self):
        k, rows, stats = read(vpcflow, [
            "srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status tcp-flags",
            f"203.0.113.9 10.20.1.4 51004 3389 6 1 44 {T0} {T0 + 9} REJECT OK 2",
            f"- - - - - - - {T0} {T0 + 9} - NODATA -",
        ], gz=True)
        self.assertEqual((k, len(rows), rows[0][14], stats["skipped"]), ("aws_vpc", 1, "failed", 1))
        k, rows, _ = read(vpcflow, ["2026-11-30T00:00:10.000Z " + vpc("203.0.113.9", "10.20.1.5", 51005, 80, 1, 44, "REJECT")])
        self.assertEqual((k, rows[0][3]), ("aws_vpc", "10.20.1.5"))

    def test_a_scan_in_vpc_flow_logs_is_found_end_to_end(self):
        lines = [vpc("203.0.113.9", f"10.20.1.{i}", 40000 + i, 22, 1, 44, "REJECT", T0 + i) for i in range(1, 81)]
        lines += [vpc("203.0.113.9", "10.20.1.15", 52000, 443, 20, 3000, t=T0 + 900),
                  vpc("10.20.1.15", "203.0.113.9", 443, 52000, 60, 80000, t=T0 + 900)]
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "vpc.log"), "w") as fh:
                fh.write("\n".join(lines) + "\n")
            result = cli.analyze([d], os.path.join(d, "out"), quiet=True)
            self.assertEqual([(s["source"], s["tier"]) for s in result["sources"]], [("203.0.113.9", "alert")])
            q = next(r for r in result["detections"]["rules"] if r["id"] == "horizontal")["queries"]
            self.assertIn("AWSVPCFlow", q["kusto"]["aws_vpc"])
            self.assertTrue(os.path.isfile(os.path.join(d, "out", "detections", "splunk", "aws_vpc_horizontal.spl")))


def nsg(tuples, version=2):
    return json.dumps({"records": [{"time": "2026-11-30T00:00:00Z", "category": "NetworkSecurityGroupFlowEvent",
                                    "properties": {"Version": version, "flows": [
                                        {"rule": "DefaultRule", "flows": [{"mac": "000D3A", "flowTuples": tuples}]}]}}]})


class AzureFlow(unittest.TestCase):
    def test_nsg_version_2_tuples(self):
        k, rows, stats = read(azureflow, [nsg([
            f"{T0},203.0.113.9,10.20.1.1,50001,22,T,I,D,B,,,,",
            f"{T0 + 1},203.0.113.9,10.20.1.15,50002,443,T,I,A,B,,,,",
            f"{T0 + 30},203.0.113.9,10.20.1.15,50002,443,T,I,A,E,14,1900,40,52000",
            f"{T0 + 2},203.0.113.9,10.20.1.2,50003,22,T,I,A,E,1,60,0,0",
            f"{T0 + 3},203.0.113.9,10.20.1.3,50004,22,T,I,A,E,2,120,1,60",
        ])], name="PT1H.json")
        self.assertEqual(k, "azure_flow")
        got = {r[3]: (r[14], r[9]) for r in rows}
        self.assertEqual(got, {"10.20.1.1": ("failed", None), "10.20.1.15": ("answered", 52000),
                               "10.20.1.2": ("failed", 0), "10.20.1.3": ("empty", 60)})
        self.assertEqual(stats["records"], 5)

    def test_version_1_has_no_counts_so_allowed_is_not_judged(self):
        _, rows, _ = read(azureflow, [nsg([f"{T0},203.0.113.9,10.20.1.1,50001,22,T,I,D",
                                           f"{T0},203.0.113.9,10.20.1.2,50002,443,T,I,A"], version=1)])
        self.assertEqual({r[3]: r[14] for r in rows}, {"10.20.1.1": "failed", "10.20.1.2": "other"})

    def test_virtual_network_flow_logs(self):
        doc = json.dumps({"records": [{"time": "2026-11-30T00:00:00Z", "category": "FlowLogFlowEvent", "flowLogVersion": 4,
                                       "flowRecords": {"flows": [{"aclID": "x", "flowGroups": [{"rule": "r", "flowTuples": [
                                           f"{T0 * 1000},203.0.113.9,10.20.1.1,50001,3389,6,I,D,NX,0,0,0,0",
                                           f"{T0 * 1000 + 5000},203.0.113.9,10.20.1.15,50002,443,6,I,E,NX,10,1500,25,30000",
                                       ]}]}]}}]})
        k, rows, _ = read(azureflow, [doc], name="PT1H.json")
        self.assertEqual(k, "azure_flow")
        self.assertEqual({r[3]: (r[5], r[14], r[0]) for r in rows},
                         {"10.20.1.1": ("tcp", "failed", float(T0)), "10.20.1.15": ("tcp", "answered", float(T0 + 5))})
