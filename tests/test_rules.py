import os
import tempfile
import unittest

from garita.cli import analyze
from garita.errors import UserError
from tests.synth import T0, conn, pa, sweep, write_pa, write_zeek

OUT = "203.0.113.77"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.logs = os.path.join(self.dir, "logs")

    def tearDown(self):
        self.tmp.cleanup()

    def run_rows(self, rows, **kw):
        write_zeek(self.logs, rows)
        return self.go(**kw)

    def go(self, **kw):
        return analyze([self.logs], os.path.join(self.dir, "out"), quiet=True, **kw)

    def src(self, result, ip=OUT):
        return next((s for s in result["sources"] if s["source"] == ip), None)

    def rules(self, result, ip=OUT):
        s = self.src(result, ip)
        return {r["rule"]: r for r in s["rules"]} if s else {}


class Horizontal(Base):
    def test_more_than_50_hosts_in_5_minutes_fires(self):
        r = self.rules(self.run_rows(sweep(OUT, 51, gap=4)))
        self.assertEqual(r["horizontal"]["peak"], 51)

    def test_exactly_50_does_not(self):
        self.assertNotIn("horizontal", self.rules(self.run_rows(sweep(OUT, 50, gap=4))))

    def test_burst_across_a_clock_boundary_is_counted_whole(self):
        # 60 hosts from 2.5 minutes before a 5-minute boundary to 2.5 minutes after it.
        boundary = (T0 // 300 + 1) * 300
        r = self.rules(self.run_rows(sweep(OUT, 60, start=boundary - 150, gap=5)))
        self.assertEqual(r["horizontal"]["peak"], 60)

    def test_slow_sweep_stays_under(self):
        self.assertNotIn("horizontal", self.rules(self.run_rows(sweep(OUT, 60, gap=60))))

    def test_retries_do_not_inflate(self):
        rows = [conn(T0 + i, OUT, f"10.20.1.{i % 30 + 1}", 443) for i in range(200)]
        self.assertNotIn("horizontal", self.rules(self.run_rows(rows)))

    def test_backscatter_is_not_a_probe(self):
        rows = [conn(T0 + i, OUT, f"10.20.1.{i + 1}", 443, state=st)
                for i, st in enumerate(["SHR", "RSTRH", "OTH"] * 30)]
        self.assertIsNone(self.src(self.run_rows(rows)))

    def test_open_ports_with_no_data_count_as_probes(self):
        rows = sweep(OUT, 30) + sweep(OUT, 30, start=T0 + 40, net="10.20.2", state="RSTO")
        self.assertEqual(self.rules(self.run_rows(rows))["horizontal"]["peak"], 60)

    def test_inside_to_inside_is_ignored(self):
        self.assertIsNone(self.src(self.run_rows(sweep("10.9.9.9", 80)), "10.9.9.9"))

    def test_your_public_range_needs_internal_net(self):
        rows = sweep(OUT, 60, net="198.51.100")
        self.assertIsNone(self.src(self.run_rows(rows)))
        self.assertIn("horizontal", self.rules(self.go(internal_nets=["198.51.100.0/24"])))


class Vertical(Base):
    def test_more_than_20_ports_on_one_host(self):
        rows = [conn(T0 + i, OUT, "10.20.1.5", 1000 + i) for i in range(21)]
        r = self.rules(self.run_rows(rows))
        self.assertEqual((r["vertical"]["peak"], r["vertical"]["detail"]), (21, "10.20.1.5"))

    def test_ports_spread_over_hosts_are_not_vertical(self):
        rows = [conn(T0 + i, OUT, f"10.20.1.{i + 1}", 1000 + i) for i in range(25)]
        self.assertNotIn("vertical", self.rules(self.run_rows(rows)))

    def test_five_admin_ports_fire_alone(self):
        rows = [conn(T0 + i, OUT, "10.20.1.5", p) for i, p in enumerate([22, 23, 445, 3389, 5985])]
        r = self.rules(self.run_rows(rows))
        self.assertEqual(r["admin_ports"]["peak"], 5)
        self.assertNotIn("vertical", r)


class ServiceSweep(Base):
    def test_admin_port_needs_10_hosts(self):
        self.assertEqual(self.rules(self.run_rows(sweep(OUT, 10, port=3389)))["service_sweep"]["detail"], "tcp/3389")

    def test_other_port_needs_20(self):
        self.assertNotIn("service_sweep", self.rules(self.run_rows(sweep(OUT, 19, port=8081))))
        self.assertIn("service_sweep", self.rules(self.run_rows(sweep(OUT, 20, port=8081))))


class Tiers(Base):
    def test_scan_then_data_is_alert(self):
        rows = sweep(OUT, 60) + [conn(T0 + 400, OUT, "10.20.1.15", 443, "SF", out=500, back=2_300_000)]
        s = self.src(self.run_rows(rows))
        self.assertEqual(s["tier"], "alert")
        self.assertEqual(s["reached"][0]["host"], "10.20.1.15")
        self.assertTrue(s["reached"][0]["probed_first"])

    def test_scan_alone_is_lead(self):
        self.assertEqual(self.src(self.run_rows(sweep(OUT, 60)))["tier"], "lead")

    def test_research_scanner_banner_is_context_but_real_data_is_alert(self):
        censys = "167.94.138.120"
        banner = sweep(censys, 60) + [conn(T0 + 100, censys, "10.20.1.15", 443, "SF", out=200, back=900)]
        self.assertEqual(self.src(self.run_rows(banner), censys)["tier"], "context")
        more = banner + [conn(T0 + 200, censys, "10.20.1.16", 443, "SF", out=200, back=50_000)]
        self.assertEqual(self.src(self.run_rows(more), censys)["tier"], "alert")

    def test_authorized_scanner_and_expired_authorization(self):
        write_zeek(self.logs, sweep(OUT, 60))
        path = os.path.join(self.logs, "known_scanners.csv")
        with open(path, "w") as fh:
            fh.write(f"address,name,owner,expires,scope\n{OUT},Quarterly scan,SOC,2099-01-31,10.20.0.0/16\n")
        self.assertEqual(self.src(self.go())["tier"], "authorized")
        with open(path, "w") as fh:
            fh.write(f"{OUT},Quarterly scan,SOC,2020-01-31,\n")
        s = self.src(self.go())
        self.assertEqual(s["tier"], "lead")
        self.assertIn("expired", s["notes"][0])
        with open(path, "w") as fh:
            fh.write(f"{OUT},Quarterly scan,SOC,,10.99.0.0/16\n")
        self.assertIn("outside its authorized scope", self.src(self.go())["notes"][0])


class PaloAlto(Base):
    def test_denied_sweep_from_csv(self):
        write_pa(self.logs, [pa(T0 + i, OUT, f"10.20.1.{i + 1}", 445) for i in range(55)])
        r = self.rules(self.go())
        self.assertEqual(r["horizontal"]["peak"], 55)

    def test_allowed_with_data_is_not_a_probe(self):
        write_pa(self.logs, [pa(T0 + i, OUT, f"10.20.1.{i + 1}", 443, "allow", "ssl", 5000, 8) for i in range(55)])
        self.assertIsNone(self.src(self.go()))

    def test_untrust_zone_makes_a_private_source_outside(self):
        write_pa(self.logs, [pa(T0 + i, "192.168.50.5", f"10.20.1.{i + 1}", 445) for i in range(55)])
        self.assertIn("horizontal", self.rules(self.go(), "192.168.50.5"))


class Inputs(Base):
    def test_gzip(self):
        write_zeek(self.logs, sweep(OUT, 55), gz=True)
        self.assertIn("horizontal", self.rules(self.go()))

    def test_json_lines_with_underscore_keys(self):
        import json
        os.makedirs(self.logs)
        with open(os.path.join(self.logs, "conn.json"), "w") as fh:
            for i in range(55):
                fh.write(json.dumps({"ts": T0 + i, "id_orig_h": OUT, "id_orig_p": 5000, "id_resp_h": f"10.20.1.{i + 1}",
                                     "id_resp_p": 22, "proto": "tcp", "conn_state": "S0", "resp_bytes": 0}) + "\n")
        self.assertIn("horizontal", self.rules(self.go()))

    def test_unknown_setting_stops_the_run(self):
        write_zeek(self.logs, sweep(OUT, 5))
        cfg = os.path.join(self.dir, "garita.json")
        with open(cfg, "w") as fh:
            fh.write('{"horizontal": {"more_than_host": 10}}')
        with self.assertRaises(UserError):
            self.go(cfg_path=cfg)

    def test_outputs_written(self):
        self.run_rows(sweep(OUT, 60))
        for name in ("scans.json", "scanners.csv", "report.html"):
            self.assertTrue(os.path.isfile(os.path.join(self.dir, "out", name)), name)


if __name__ == "__main__":
    unittest.main()
