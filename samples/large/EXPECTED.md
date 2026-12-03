# Large sample: seven days, Zeek

Seven days of Zeek conn.log, one folder per day, for two networks: 10.20.0.0/16 and 10.30.0.0/16. About 70,000 sessions.

What Garita should flag:

| Tier | Source | What happens |
|---|---|---|
| Alert | 203.0.113.77 | Day 1: horizontal scan of 120 hosts on 22, 443 and 3389, then 6 MB back from 10.20.1.16:443 |
| Context | 167.94.146.77 | Day 1: Censys on 443 |
| Alert | 198.51.100.23 | Day 2: vertical scan of 1,199 ports on 10.20.1.25, then mail sessions with data on 25 |
| Lead | 192.0.2.201 | Day 2: horizontal scan of 200 hosts in 10.30.0.0/24 on 80 |
| Alert | 192.0.2.140 | Day 3: RDP sweep of 40 hosts, then 30 RDP sessions with 10.20.3.22 |
| Lead | 192.0.2.141 | Day 3: RDP sweep of 35 hosts in 10.30.1.0/24, nothing answered |
| Context | 35.203.210.44 | Day 3: Palo Alto Cortex Xpanse on 80 |
| Lead | 198.51.100.61 | Day 4: admin ports (SSH, Telnet, SMB, RDP, WinRM, VNC) on 4 hosts |
| Lead | 203.0.113.12 | Day 4: sweeps of 25 hosts each on 1433, 3306, 5432 and 6379 |
| Alert | 203.0.113.99 | Day 5: vertical scan of 102 ports on 10.30.0.11, then 2.4 MB back on 10443 |
| Lead | 198.51.100.88 | Day 5: vertical scan of 1,024 ports on 10.20.1.30, nothing answered |
| Lead | 203.0.113.190 | Day 6: SSH sweep, one host every 11 seconds (15-minute service sweep) |
| Alert | 199.45.154.80 | Day 6: Censys range, but after its scan it pulled 300 KB from 10.20.1.17 (more than the 10 KB banner allowance for research scanners) |
| Authorized | 198.51.100.200 | Day 7: your weekly scanner, listed in known_scanners.csv |
| Lead | 198.51.100.201 | Day 7: a scanner whose known_scanners.csv entry expired on 2026-11-01, so it is treated as unknown (with a note) |

Planted on purpose and NOT flagged by Garita today:

- 203.0.113.150: SMB knocks on 18 hosts, one every 20 minutes over 6 hours (a slow scan; the 24-hour and 7-day rules are not built yet).
- 192.0.2.100 to 192.0.2.124: 25 sources sharing one Telnet sweep of 100 hosts, 4 hosts each (a distributed scan; campaign grouping is not built yet).
- 198.51.100.150: backscatter (replies to someone else's spoofed traffic), which Garita never counts.

Everything else is ordinary traffic and one-off knocks from many sources.
