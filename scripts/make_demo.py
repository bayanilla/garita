"""Writes samples/demo_perimeter/conn.log: one day of made-up perimeter traffic with every case
Garita should handle. Documentation addresses only (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24, 198.18.0.0/15), except two published research scanner addresses.

    python scripts/make_demo.py
"""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.synth import conn, write_zeek  # noqa: E402

T0 = 1796083200.0  # 2026-12-01 00:00:00 UTC
rnd = random.Random(7)
rows = []
H = lambda i: f"10.20.1.{i}"  # noqa: E731

# Normal clients using the public web servers all day.
for i in range(6000):
    rows.append(conn(T0 + rnd.random() * 86400, f"198.18.{rnd.randint(100, 250)}.{rnd.randint(1, 254)}",
                     H(rnd.choice([15, 16])), 443, "SF", out=rnd.randint(400, 3000), back=rnd.randint(2000, 90000)))
# Background noise: one-off knocks from many sources.
for i in range(1500):
    rows.append(conn(T0 + rnd.random() * 86400, f"198.19.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}",
                     H(rnd.randint(1, 254)), rnd.choice([22, 23, 80, 445, 3389, 8080]), "S0"))
# 1. Horizontal scan, then real data from a host it probed: ALERT.
s = "203.0.113.77"
t = T0 + 3 * 3600 + 12 * 60
for i in range(1, 65):
    for p in (22, 23, 445, 3389, 5985, 5986):
        rows.append(conn(t + i * 4 + rnd.random(), s, H(i), p, rnd.choice(["S0", "S0", "S0", "REJ"])))
    rows.append(conn(t + i * 4 + 2, s, H(i), 443, "RSTO" if i in (15, 16, 40) else "S0"))
rows.append(conn(t + 7 * 60 + 300, s, H(15), 443, "SF", out=1800, back=2_300_000))
rows.append(conn(t + 20 * 60 + 300, s, H(22), 22, "SF", out=900, back=3100))
# 2. Vertical scan of one host, then data on 8443: ALERT.
s = "198.51.100.23"
t = T0 + 11 * 3600 + 42 * 60
for p in range(1, 400):
    rows.append(conn(t + p * 0.6, s, H(15), p if p != 380 else 8443, "REJ"))
rows.append(conn(t + 18 * 60, s, H(15), 8443, "SF", out=2000, back=880_000))
# 3. RDP service sweep, then a long run of RDP sessions: ALERT.
s = "192.0.2.140"
t = T0 + 19 * 3600 + 5 * 60
for i in range(1, 28):
    rows.append(conn(t + i * 25, s, f"10.20.3.{i}", 3389, "S0" if i != 22 else "RSTO"))
for k in range(40):
    rows.append(conn(t + 96 * 60 + k * 90, s, "10.20.3.22", 3389, "SF", out=4000, back=250_000))
# 4. Plain leads.
for i in range(1, 119):
    rows.append(conn(T0 + 6 * 3600 + i * 2, "192.0.2.201", H(i + 100) if i + 100 < 255 else H(i), 80, "S0"))
for p in range(1, 1025):
    rows.append(conn(T0 + 8 * 3600 + p * 0.2, "198.51.100.88", H(30), p, "S0"))
# 5. A research scanner taking banners only: CONTEXT. (Published Censys range.)
s = "167.94.138.120"
for i in range(1, 255):
    rows.append(conn(T0 + 600 + i * 0.5, s, H(i), 443, "S0" if i not in (15, 16) else "SF", out=0 if i not in (15, 16) else 300,
                     back=0 if i not in (15, 16) else 1500))
# 6. Your own vulnerability scanner, listed in known_scanners.csv: AUTHORIZED.
s = "198.51.100.200"
for i in range(1, 255):
    for p in (22, 80, 443, 445):
        rows.append(conn(T0 + 22 * 3600 + i * 3 + p / 1000, s, H(i), p, "S0"))
# 7. Slow SSH sweep, one host a minute: too slow for the 5-minute rules, caught by the 15-minute service sweep.
for i in range(1, 61):
    rows.append(conn(T0 + 14 * 3600 + i * 60, "203.0.113.190", H(i), 22, "S0"))
# 8. Backscatter: replies to someone else's spoofed SYNs. Never counted.
for i in range(1, 200):
    rows.append(conn(T0 + 16 * 3600 + i, "198.51.100.150", H(i % 254 + 1), 80, rnd.choice(["SHR", "RSTRH"])))

rows.sort(key=lambda r: float(r.split("\t")[0]))
out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", "demo_perimeter")
write_zeek(out, rows)
with open(os.path.join(out, "known_scanners.csv"), "w") as fh:
    fh.write("address,name,owner,expires,scope\n198.51.100.200,Quarterly vulnerability scan,SOC,2027-01-31,10.20.0.0/16\n")
print(f"{len(rows):,} sessions written to {out}")
