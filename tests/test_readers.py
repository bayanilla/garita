import os
import tempfile
import unittest

import duckdb

from garita import store
from garita.config import Config
from garita.parsers import outcome
from tests.synth import T0, conn, pa, write_pa, write_zeek


class Outcomes(unittest.TestCase):
    def test_zeek_states(self):
        z = lambda st, back=0, out=0, hist="": outcome.zeek("tcp", st, hist, out, back, None)
        self.assertEqual([z("S0"), z("REJ"), z("RSTOS0"), z("SH")], ["failed"] * 4)
        self.assertEqual([z("SHR"), z("RSTRH"), z("OTH", hist="H")], ["backscatter"] * 3)
        self.assertEqual((z("RSTO"), z("SF", 500)), ("empty", "answered"))

    def test_udp_and_icmp_need_a_reply(self):
        self.assertEqual(outcome.zeek("udp", "S0", "D", 40, 0, 0), "failed")
        self.assertEqual(outcome.zeek("icmp", "OTH", "", 64, 64, 1), "answered")

    def test_paloalto(self):
        p = lambda action, back, pkts, app="ssl": outcome.paloalto(action, ("deny", "drop", "reset"), back, pkts, app,
                                                                   {"incomplete"})
        self.assertEqual(p("reset-both", 0, 0), "failed")
        self.assertEqual(p("allow", 0, 0), "failed")
        self.assertEqual(p("allow", 60, 1, "incomplete"), "empty")
        self.assertEqual(p("allow", 5000, 6), "answered")


class Store(unittest.TestCase):
    def test_zeek_and_paloalto_load_with_their_states(self):
        with tempfile.TemporaryDirectory() as d:
            write_zeek(d, [conn(T0, "203.0.113.5", "10.0.0.1", 22, "REJ")])
            write_pa(d, [pa(T0 + 1, "203.0.113.5", "10.0.0.2", 445)])
            con = duckdb.connect()
            info = store.load(con, [d], Config())
            self.assertEqual(info["sessions"], 2)
            rows = con.execute("SELECT sensor, state, outcome FROM probes ORDER BY t").fetchall()
            self.assertEqual(rows, [("zeek", "REJ", "failed"), ("paloalto", "deny", "failed")])

    def test_other_files_are_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            write_zeek(d, [conn(T0, "203.0.113.5", "10.0.0.1", 22)])
            with open(os.path.join(d, "notes.txt"), "w") as fh:
                fh.write("hello\n")
            info = store.load(duckdb.connect(), [d], Config())
            self.assertEqual(len(info["ignored"]), 1)


if __name__ == "__main__":
    unittest.main()
