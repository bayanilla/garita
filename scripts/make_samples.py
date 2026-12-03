"""Writes samples/small, medium, large, aws_vpc and azure_flow: made-up perimeter traffic of three
sizes, each with an EXPECTED.md answer key of what Garita should flag.

    small   1 day,  Zeek conn.log (TSV),          about 0.2 MB
    medium  2 days, Palo Alto traffic log (CSV),  about 2 MB
    large   7 days, Zeek conn.log, one per day,   about 8 MB
    aws_vpc     1 day, AWS VPC flow logs,         about 0.4 MB
    azure_flow  1 day, Azure VNet flow logs,      about 0.2 MB

Documentation addresses only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 198.18.0.0/15),
except published research scanner ranges. Our network is 10.20.0.0/16 (and 10.30.0.0/16 in large).
The output is the same on every run.

    python scripts/make_samples.py
"""
from __future__ import annotations

import datetime
import os
import random
import shutil

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")
DAY = 86400.0
T0 = 1795996800.0  # 2026-11-30 00:00:00 UTC

ZEEK_HEAD = ["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", "#path\tconn",
             "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\t"
             "orig_bytes\tresp_bytes\tconn_state\thistory\torig_pkts\tresp_pkts",
             "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tstring\tcount\tcount"]
PA_HEAD = ("Receive Time,Serial #,Type,Threat/Content Type,Source address,Destination address,Rule,Application,"
           "Source Zone,Destination Zone,Source Port,Destination Port,IP Protocol,Action,Bytes,Bytes Sent,"
           "Bytes Received,Packets Received,Start Time")
SERVICE = {22: "ssh", 80: "http", 443: "ssl", 3389: "rdp", 8443: "ssl", 25: "smtp", 53: "dns"}
PA_APP = {22: "ssh", 80: "web-browsing", 443: "ssl", 3389: "ms-rdp", 8443: "ssl", 25: "smtp", 53: "dns"}
NOISE_PORTS = [22, 23, 80, 443, 445, 1433, 3389, 5900, 8080, 8443]
ADMIN = [21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986, 6379]


class Log:
    """Collects sessions as (ts, src, dst, port, kind, out, back), kind one of
    failed / reject / empty / data / backscatter, and writes them as Zeek or Palo Alto."""

    def __init__(self, seed: int):
        self.rnd = random.Random(seed)
        self.rows: list[tuple] = []

    def add(self, ts, src, dst, port, kind="failed", out=0, back=0):
        self.rows.append((round(ts, 6), src, dst, port, kind, out, back))

    def zeek_line(self, r) -> str:
        ts, src, dst, port, kind, out, back = r
        state, hist, pb = {"failed": ("S0", "S", 0), "reject": ("REJ", "Sr", 1), "empty": ("RSTO", "ShR", 1),
                           "data": ("SF", "ShADadFf", max(1, back // 1400)),
                           "backscatter": (self.rnd.choice(["SHR", "RSTRH"]), "Hr", 1)}[kind]
        dur = f"{self.rnd.uniform(0.2, 900):.3f}" if kind == "data" else "-"
        svc = SERVICE.get(port, "-") if kind == "data" else "-"
        uid = "C" + "".join(self.rnd.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789") for _ in range(17))
        sport = self.rnd.randint(1024, 65535) if kind != "backscatter" else port
        dport = port if kind != "backscatter" else self.rnd.randint(1024, 65535)
        return (f"{ts:.6f}\t{uid}\t{src}\t{sport}\t{dst}\t{dport}\ttcp\t{svc}\t{dur}\t{out}\t{back}\t{state}\t{hist}\t"
                f"{max(1, out // 1400)}\t{pb}")

    def pa_line(self, r) -> str | None:
        ts, src, dst, port, kind, out, back = r
        if kind == "backscatter":
            return None
        action, app, pb = {"failed": ("deny", "incomplete", 0), "reject": ("reset-both", "incomplete", 0),
                           "empty": ("allow", "incomplete", 1),
                           "data": ("allow", PA_APP.get(port, "unknown-tcp"), max(1, back // 1400))}[kind]
        t = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y/%m/%d %H:%M:%S")
        end = datetime.datetime.fromtimestamp(ts + (self.rnd.uniform(1, 600) if kind == "data" else 0),
                                              datetime.timezone.utc).strftime("%Y/%m/%d %H:%M:%S")
        return (f"{end},016401009999,TRAFFIC,end,{src},{dst},inbound-web,{app},untrust,trust,"
                f"{self.rnd.randint(1024, 65535)},{port},tcp,{action},{60 + out + back},{60 + out},{back},{pb},{t}")

    def write_zeek(self, folder, per_day=False):
        os.makedirs(folder, exist_ok=True)
        rows = sorted(self.rows)
        groups: dict[str, list] = {}
        for r in rows:
            day = datetime.datetime.fromtimestamp(r[0], datetime.timezone.utc).strftime("%Y-%m-%d")
            groups.setdefault(day if per_day else "", []).append(r)
        for day, rs in groups.items():
            sub = os.path.join(folder, day) if day else folder
            os.makedirs(sub, exist_ok=True)
            with open(os.path.join(sub, "conn.log"), "w", newline="\n") as fh:
                fh.write("\n".join(ZEEK_HEAD + [self.zeek_line(r) for r in rs]) + "\n")

    def write_pa(self, folder):
        os.makedirs(folder, exist_ok=True)
        lines = [x for x in (self.pa_line(r) for r in sorted(self.rows)) if x]
        with open(os.path.join(folder, "traffic.csv"), "w", newline="\n") as fh:
            fh.write("\n".join([PA_HEAD] + lines) + "\n")


    def write_vpc(self, folder):
        """AWS VPC flow logs, default version 2 format: one record per direction."""
        os.makedirs(folder, exist_ok=True)
        lines = []
        for ts, src, dst, port, kind, out, back in sorted(self.rows):
            if kind == "backscatter":
                continue
            sport, t = self.rnd.randint(1024, 65535), int(ts)
            eni = "eni-0a1b2c3d4e5f60718"

            def rec(a, b, ap, bp, pkts, byts, action, t=t):
                return f"2 123456789012 {eni} {a} {b} {ap} {bp} 6 {pkts} {byts} {t} {t + 58} {action} OK"
            if kind in ("failed", "reject"):
                lines.append((t, rec(src, dst, sport, port, 1, 44, "REJECT")))
            elif kind == "empty":
                lines.append((t, rec(src, dst, sport, port, 2, 84, "ACCEPT")))
                lines.append((t, rec(dst, src, port, sport, 1, 44, "ACCEPT")))
            else:
                po, pi = max(4, out // 1400 + 3), max(4, back // 1400 + 3)
                lines.append((t, rec(src, dst, sport, port, po, out + po * 40, "ACCEPT")))
                lines.append((t, rec(dst, src, port, sport, pi, back + pi * 40, "ACCEPT")))
        with open(os.path.join(folder, "vpc-flow.log"), "w", newline="\n") as fh:
            fh.write("version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes "
                     "start end action log-status\n" + "\n".join(x for _, x in sorted(lines)) + "\n")

    def write_azure(self, folder):
        """Azure virtual network flow logs: one PT1H.json per hour, as Network Watcher writes them."""
        import json
        hours: dict[int, list[str]] = {}
        for ts, src, dst, port, kind, out, back in sorted(self.rows):
            if kind == "backscatter":
                continue
            sport, ms = self.rnd.randint(1024, 65535), int(ts * 1000)
            if kind in ("failed", "reject"):
                tup = [f"{ms},{src},{dst},{sport},{port},6,I,D,NX,0,0,0,0"]
            elif kind == "empty":
                tup = [f"{ms},{src},{dst},{sport},{port},6,I,B,NX,0,0,0,0",
                       f"{ms + 900},{src},{dst},{sport},{port},6,I,E,NX,2,120,1,60"]
            else:
                po, pi = max(4, out // 1400 + 3), max(4, back // 1400 + 3)
                tup = [f"{ms},{src},{dst},{sport},{port},6,I,B,NX,0,0,0,0",
                       f"{ms + 20000},{src},{dst},{sport},{port},6,I,E,NX,{po},{out + po * 40},{pi},{back + pi * 40}"]
            hours.setdefault(int(ts // 3600), []).extend(tup)
        for h, tuples in hours.items():
            t = datetime.datetime.fromtimestamp(h * 3600, datetime.timezone.utc)
            sub = os.path.join(folder, t.strftime("y=%Y"), t.strftime("m=%m"), t.strftime("d=%d"), t.strftime("h=%H"))
            os.makedirs(sub, exist_ok=True)
            doc = {"records": [{"time": t.strftime("%Y-%m-%dT%H:00:00.0000000Z"), "flowLogVersion": 4,
                                "flowLogGUID": "00000000-0000-0000-0000-000000000000",
                                "macAddress": "000D3AF87856", "category": "FlowLogFlowEvent",
                                "flowLogResourceID": "/SUBSCRIPTIONS/EXAMPLE/RESOURCEGROUPS/NETWORKWATCHERRG/"
                                                     "PROVIDERS/MICROSOFT.NETWORK/NETWORKWATCHERS/NW/FLOWLOGS/VNET-FLOWLOG",
                                "targetResourceID": "/subscriptions/example/resourceGroups/rg/providers/"
                                                    "Microsoft.Network/virtualNetworks/vnet-prod",
                                "operationName": "FlowLogFlowEvent",
                                "flowRecords": {"flows": [{"aclID": "example-nsg", "flowGroups": [
                                    {"rule": "DefaultRule_DenyAllInBound", "flowTuples": tuples}]}]}}]}
            with open(os.path.join(sub, "PT1H.json"), "w", newline="\n") as fh:
                json.dump(doc, fh, separators=(",", ":"))


# ---- what happens on the wire --------------------------------------------------------------

def background(L: Log, start, days, n, servers):
    """Ordinary clients using our public servers, plus one-off knocks from many sources."""
    r = L.rnd
    for _ in range(n):
        port = r.choice([443, 443, 443, 80, 25, 8443])
        L.add(start + r.random() * days * DAY, f"198.18.{r.randint(0, 255)}.{r.randint(1, 254)}", r.choice(servers),
              port, "data", out=r.randint(300, 4000), back=r.randint(800, 120000))


def noise(L: Log, start, days, n, nets):
    r = L.rnd
    for _ in range(n):
        L.add(start + r.random() * days * DAY, f"198.19.{r.randint(0, 255)}.{r.randint(1, 254)}",
              f"{r.choice(nets)}.{r.randint(1, 254)}", r.choice(NOISE_PORTS), r.choice(["failed", "failed", "reject"]))


def horizontal(L: Log, src, t, net, hosts, ports=(443,), gap=3.0):
    for i in range(1, hosts + 1):
        for p in ports:
            L.add(t + i * gap + L.rnd.random(), src, f"{net}.{i}", p, L.rnd.choice(["failed", "failed", "reject"]))


def vertical(L: Log, src, t, host, ports, gap=0.5):
    for k, p in enumerate(ports):
        L.add(t + k * gap, src, host, p, "reject")


def admin_probe(L: Log, src, t, hosts):
    for j, h in enumerate(hosts):
        for k, p in enumerate([22, 23, 445, 3389, 5985, 5900]):
            L.add(t + j * 20 + k * 2, src, h, p, "failed")


def sweep(L: Log, src, t, net, n, port, gap):
    for i in range(1, n + 1):
        L.add(t + i * gap, src, f"{net}.{i}", port, "failed")


def reach(L: Log, src, t, host, port, sessions=1, back=500_000):
    for k in range(sessions):
        L.add(t + k * 120, src, host, port, "data", out=L.rnd.randint(500, 5000), back=back // sessions)


def research(L: Log, src, t, net, hosts, port=443, banners=(15, 16)):
    for i in range(1, hosts + 1):
        if i in banners:
            L.add(t + i * 0.5, src, f"{net}.{i}", port, "data", out=300, back=1500)
        else:
            L.add(t + i * 0.5, src, f"{net}.{i}", port, "failed")


def authorized(L: Log, src, t, net, hosts, ports=(22, 80, 443, 445)):
    for i in range(1, hosts + 1):
        for p in ports:
            L.add(t + i * 3 + p / 1000, src, f"{net}.{i}", p, "failed")


def backscatter(L: Log, src, t, net, n):
    for i in range(1, n + 1):
        L.add(t + i, src, f"{net}.{i % 254 + 1}", 80, "backscatter")


def known(folder, rows):
    with open(os.path.join(folder, "known_scanners.csv"), "w", newline="\n") as fh:
        fh.write("address,name,owner,expires,scope\n" + "".join(",".join(r) + "\n" for r in rows))


def expected(folder, title, about, rows, misses=()):
    lines = [f"# {title}", "", about, "", "What Garita should flag:", "", "| Tier | Source | What happens |",
             "|---|---|---|"] + [f"| {a} | {b} | {c} |" for a, b, c in rows]
    if misses:
        lines += ["", "Planted on purpose and NOT flagged by Garita today:", ""] + [f"- {m}" for m in misses]
    lines += ["", "Everything else is ordinary traffic and one-off knocks from many sources.", ""]
    with open(os.path.join(folder, "EXPECTED.md"), "w", newline="\n") as fh:
        fh.write("\n".join(lines))


H = lambda h: f"10.20.1.{h}"  # noqa: E731
H3 = lambda h: f"10.20.3.{h}"  # noqa: E731


def small():
    out = os.path.join(ROOT, "small")
    L = Log(11)
    t = T0
    background(L, t, 1, 1300, [H(15), H(16)])
    noise(L, t, 1, 300, ["10.20.1", "10.20.2"])
    horizontal(L, "203.0.113.77", t + 3 * 3600, "10.20.1", 70, ports=(22, 443))
    reach(L, "203.0.113.77", t + 3 * 3600 + 900, H(16), 443, back=1_800_000)
    vertical(L, "198.51.100.88", t + 8 * 3600, H(30), range(1, 200))
    research(L, "167.94.138.120", t + 600, "10.20.1", 120)
    authorized(L, "198.51.100.200", t + 22 * 3600, "10.20.1", 80)
    L.write_zeek(out)
    known(out, [["198.51.100.200", "Weekly vulnerability scan", "SOC", "2027-06-30", "10.20.0.0/16"]])
    expected(out, "Small sample: one day, Zeek", "One day of Zeek conn.log at the edge of 10.20.0.0/16.", [
        ("Alert", "203.0.113.77", "Horizontal scan of 70 hosts on 22 and 443, then 1.8 MB back from 10.20.1.16:443"),
        ("Lead", "198.51.100.88", "Vertical scan of 199 ports on 10.20.1.30, nothing answered"),
        ("Context", "167.94.138.120", "Censys (published research range) grabbing banners on 443"),
        ("Authorized", "198.51.100.200", "Your weekly scanner, listed in known_scanners.csv"),
    ])
    return out, len(L.rows)


def _cloud(L: Log):
    t = T0
    background(L, t, 1, 1300, [H(15), H(16)])
    noise(L, t, 1, 300, ["10.20.1", "10.20.2"])
    horizontal(L, "203.0.113.77", t + 3 * 3600, "10.20.1", 70, ports=(22, 443))
    reach(L, "203.0.113.77", t + 3 * 3600 + 900, H(16), 443, back=1_800_000)
    vertical(L, "198.51.100.88", t + 8 * 3600, H(30), range(1, 200))
    sweep(L, "192.0.2.140", t + 13 * 3600, "10.20.2", 30, 3389, 20)
    research(L, "167.94.138.120", t + 600, "10.20.1", 120)
    authorized(L, "198.51.100.200", t + 22 * 3600, "10.20.1", 80)


_CLOUD_ROWS = [
    ("Alert", "203.0.113.77", "Horizontal scan of 70 hosts on 22 and 443, then 1.8 MB back from 10.20.1.16:443"),
    ("Lead", "198.51.100.88", "Vertical scan of 199 ports on 10.20.1.30, nothing answered"),
    ("Lead", "192.0.2.140", "RDP service sweep of 30 hosts, one every 20 seconds"),
    ("Context", "167.94.138.120", "Censys (published research range) grabbing banners on 443"),
    ("Authorized", "198.51.100.200", "Your weekly scanner, listed in known_scanners.csv"),
]


def aws_vpc():
    out = os.path.join(ROOT, "aws_vpc")
    L = Log(44)
    _cloud(L)
    L.write_vpc(out)
    known(out, [["198.51.100.200", "Weekly vulnerability scan", "SOC", "2027-06-30", "10.20.0.0/16"]])
    expected(out, "AWS VPC flow logs sample: one day", "One day of AWS VPC flow logs (default format, one record "
             "per direction) for a VPC using 10.20.0.0/16. Garita joins the two directions of each session.", _CLOUD_ROWS)
    return out, len(L.rows)


def azure_flow():
    out = os.path.join(ROOT, "azure_flow")
    L = Log(55)
    _cloud(L)
    L.write_azure(out)
    known(out, [["198.51.100.200", "Weekly vulnerability scan", "SOC", "2027-06-30", "10.20.0.0/16"]])
    expected(out, "Azure flow logs sample: one day", "One day of Azure virtual network flow logs (PT1H.json, one "
             "folder per hour, as Network Watcher writes them) for a network using 10.20.0.0/16.", _CLOUD_ROWS)
    return out, len(L.rows)


def medium():
    out = os.path.join(ROOT, "medium")
    L = Log(22)
    t = T0
    background(L, t, 2, 9000, [H(15), H(16), H(17), H(25)])
    noise(L, t, 2, 3500, ["10.20.1", "10.20.2", "10.20.3"])
    # Day 1
    horizontal(L, "203.0.113.45", t + 2 * 3600, "10.20.1", 90, ports=(443, 8443))
    reach(L, "203.0.113.45", t + 2 * 3600 + 1500, H(17), 8443, sessions=3, back=4_200_000)
    vertical(L, "198.51.100.23", t + 9 * 3600, H(25), [p for p in range(1, 600) if p != 25] + [25])
    reach(L, "198.51.100.23", t + 9 * 3600 + 1800, H(25), 25, back=95_000)
    admin_probe(L, "192.0.2.61", t + 13 * 3600, [H(40), H(41), H(42)])
    research(L, "162.142.125.40", t + 5 * 3600, "10.20.1", 200)
    # Day 2
    sweep(L, "192.0.2.140", t + DAY + 4 * 3600, "10.20.3", 30, 3389, 20)
    sweep(L, "203.0.113.190", t + DAY + 11 * 3600, "10.20.2", 60, 22, 14)
    research(L, "35.203.211.9", t + DAY + 7 * 3600, "10.20.2", 150, port=80, banners=(5,))
    authorized(L, "198.51.100.200", t + DAY + 21 * 3600, "10.20.1", 120)
    L.write_pa(out)
    known(out, [["198.51.100.200", "Weekly vulnerability scan", "SOC", "2027-06-30", "10.20.0.0/16"]])
    expected(out, "Medium sample: two days, Palo Alto", "Two days of Palo Alto TRAFFIC logs (CSV export) for "
             "10.20.0.0/16. Probes show as deny or reset-both, real sessions as allow with bytes back.", [
                 ("Alert", "203.0.113.45", "Horizontal scan of 90 hosts on 443 and 8443, then 4.2 MB back from 10.20.1.17:8443"),
                 ("Alert", "198.51.100.23", "Vertical scan of 599 ports on 10.20.1.25, then a mail session with data on 25"),
                 ("Lead", "192.0.2.61", "Admin ports (SSH, Telnet, SMB, RDP, WinRM, VNC) on 3 hosts"),
                 ("Lead", "192.0.2.140", "RDP service sweep of 30 hosts, one every 20 seconds"),
                 ("Lead", "203.0.113.190", "Slow SSH sweep, one host every 14 seconds: too slow for 5 minutes, "
                  "caught by the 15-minute service sweep"),
                 ("Context", "162.142.125.40", "Censys grabbing banners on 443"),
                 ("Context", "35.203.211.9", "Palo Alto Cortex Xpanse on 80"),
                 ("Authorized", "198.51.100.200", "Your weekly scanner, listed in known_scanners.csv"),
             ])
    return out, len(L.rows)


def large():
    out = os.path.join(ROOT, "large")
    L = Log(33)
    t = T0
    servers = [H(15), H(16), H(17), H(25), "10.30.0.10", "10.30.0.11"]
    background(L, t, 7, 52000, servers)
    noise(L, t, 7, 16000, ["10.20.1", "10.20.2", "10.20.3", "10.30.0", "10.30.1"])
    rows = []
    # Day 1: the opening sweep of a campaign, then a foothold.
    horizontal(L, "203.0.113.77", t + 3 * 3600, "10.20.1", 120, ports=(22, 443, 3389))
    reach(L, "203.0.113.77", t + 3 * 3600 + 2400, H(16), 443, sessions=4, back=6_000_000)
    rows.append(("Alert", "203.0.113.77", "Day 1: horizontal scan of 120 hosts on 22, 443 and 3389, then 6 MB back "
                 "from 10.20.1.16:443"))
    research(L, "167.94.146.77", t + 3600, "10.20.1", 254)
    rows.append(("Context", "167.94.146.77", "Day 1: Censys on 443"))
    # Day 2: a full port walk of the mail server, which answers on 25 an hour later.
    vertical(L, "198.51.100.23", t + DAY + 10 * 3600, H(25), [p for p in range(1, 1200) if p != 25] + [25], gap=0.3)
    reach(L, "198.51.100.23", t + DAY + 11 * 3600, H(25), 25, sessions=2, back=140_000)
    rows.append(("Alert", "198.51.100.23", "Day 2: vertical scan of 1,199 ports on 10.20.1.25, then mail sessions "
                 "with data on 25"))
    horizontal(L, "192.0.2.201", t + DAY + 15 * 3600, "10.30.0", 200, ports=(80,), gap=1.2)
    rows.append(("Lead", "192.0.2.201", "Day 2: horizontal scan of 200 hosts in 10.30.0.0/24 on 80"))
    # Day 3: RDP hunting across two networks.
    sweep(L, "192.0.2.140", t + 2 * DAY + 19 * 3600, "10.20.3", 40, 3389, 15)
    reach(L, "192.0.2.140", t + 2 * DAY + 20 * 3600, H3(22), 3389, sessions=30, back=12_000_000)
    rows.append(("Alert", "192.0.2.140", "Day 3: RDP sweep of 40 hosts, then 30 RDP sessions with 10.20.3.22"))
    sweep(L, "192.0.2.141", t + 2 * DAY + 2 * 3600, "10.30.1", 35, 3389, 18)
    rows.append(("Lead", "192.0.2.141", "Day 3: RDP sweep of 35 hosts in 10.30.1.0/24, nothing answered"))
    research(L, "35.203.210.44", t + 2 * DAY + 6 * 3600, "10.30.0", 254, port=80, banners=(10, 11))
    rows.append(("Context", "35.203.210.44", "Day 3: Palo Alto Cortex Xpanse on 80"))
    # Day 4: admin ports and a database sweep.
    admin_probe(L, "198.51.100.61", t + 3 * DAY + 9 * 3600, [H(40), H(41), H(42), "10.30.0.10"])
    rows.append(("Lead", "198.51.100.61", "Day 4: admin ports (SSH, Telnet, SMB, RDP, WinRM, VNC) on 4 hosts"))
    for i, p in enumerate([1433, 3306, 5432, 6379]):
        sweep(L, "203.0.113.12", t + 3 * DAY + 16 * 3600 + i * 600, "10.20.2", 25, p, 6)
    rows.append(("Lead", "203.0.113.12", "Day 4: sweeps of 25 hosts each on 1433, 3306, 5432 and 6379"))
    backscatter(L, "198.51.100.150", t + 3 * DAY + 12 * 3600, "10.20.1", 400)
    # Day 5: a vertical scan that finds a forgotten admin page.
    vertical(L, "203.0.113.99", t + 4 * DAY + 14 * 3600, "10.30.0.11", list(range(8000, 8100)) + [10000, 10443], gap=1)
    reach(L, "203.0.113.99", t + 4 * DAY + 14 * 3600 + 400, "10.30.0.11", 10443, sessions=6, back=2_400_000)
    rows.append(("Alert", "203.0.113.99", "Day 5: vertical scan of 102 ports on 10.30.0.11, then 2.4 MB back on 10443"))
    vertical(L, "198.51.100.88", t + 4 * DAY + 3 * 3600, H(30), range(1, 1025), gap=0.2)
    rows.append(("Lead", "198.51.100.88", "Day 5: vertical scan of 1,024 ports on 10.20.1.30, nothing answered"))
    # Day 6: slow SSH sweep and a research scanner that gets more than banners.
    sweep(L, "203.0.113.190", t + 5 * DAY + 14 * 3600, "10.20.1", 80, 22, 11)
    rows.append(("Lead", "203.0.113.190", "Day 6: SSH sweep, one host every 11 seconds (15-minute service sweep)"))
    research(L, "199.45.154.80", t + 5 * DAY + 4 * 3600, "10.20.1", 254)
    reach(L, "199.45.154.80", t + 5 * DAY + 6 * 3600, H(17), 443, sessions=5, back=300_000)
    rows.append(("Alert", "199.45.154.80", "Day 6: Censys range, but after its scan it pulled 300 KB from 10.20.1.17 "
                 "(more than the 10 KB banner allowance for research scanners)"))
    # Day 7: the weekly authorized scan, plus an expired listing.
    authorized(L, "198.51.100.200", t + 6 * DAY + 21 * 3600, "10.20.1", 254)
    rows.append(("Authorized", "198.51.100.200", "Day 7: your weekly scanner, listed in known_scanners.csv"))
    authorized(L, "198.51.100.201", t + 6 * DAY + 2 * 3600, "10.20.2", 150)
    rows.append(("Lead", "198.51.100.201", "Day 7: a scanner whose known_scanners.csv entry expired on 2026-11-01, "
                 "so it is treated as unknown (with a note)"))
    # Not flagged: slower than every window, and one spread over many sources.
    for i in range(1, 19):
        L.add(t + 4 * DAY + i * 1200, "203.0.113.150", H(100 + i), 445, "failed")
    for i in range(1, 101):
        L.add(t + 5 * DAY + 20 * 3600 + i * 5, f"192.0.2.{(i % 25) + 100}", f"10.20.2.{i}", 23, "failed")
    L.write_zeek(out, per_day=True)
    known(out, [["198.51.100.200", "Weekly vulnerability scan", "SOC", "2027-06-30", "10.20.0.0/16"],
                ["198.51.100.201", "Old pen test vendor", "IT", "2026-11-01", "10.20.0.0/16"]])
    expected(out, "Large sample: seven days, Zeek", "Seven days of Zeek conn.log, one folder per day, for two "
             "networks: 10.20.0.0/16 and 10.30.0.0/16. About 70,000 sessions.", rows, misses=[
                 "203.0.113.150: SMB knocks on 18 hosts, one every 20 minutes over 6 hours (a slow scan; the "
                 "24-hour and 7-day rules are not built yet).",
                 "192.0.2.100 to 192.0.2.124: 25 sources sharing one Telnet sweep of 100 hosts, 4 hosts each "
                 "(a distributed scan; campaign grouping is not built yet).",
                 "198.51.100.150: backscatter (replies to someone else's spoofed traffic), which Garita never counts.",
             ])
    return out, len(L.rows)


def main():
    for make in (small, medium, large, aws_vpc, azure_flow):
        name = make.__name__
        path = os.path.join(ROOT, name)
        if os.path.isdir(path):
            shutil.rmtree(path)
        folder, n = make()
        size = sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(folder) for f in fs)
        print(f"{name:7} {n:>7,} sessions  {size / 1e6:5.1f} MB  {folder}")


if __name__ == "__main__":
    main()
