# Medium sample: two days, Palo Alto

Two days of Palo Alto TRAFFIC logs (CSV export) for 10.20.0.0/16. Probes show as deny or reset-both, real sessions as allow with bytes back.

What Garita should flag:

| Tier | Source | What happens |
|---|---|---|
| Alert | 203.0.113.45 | Horizontal scan of 90 hosts on 443 and 8443, then 4.2 MB back from 10.20.1.17:8443 |
| Alert | 198.51.100.23 | Vertical scan of 599 ports on 10.20.1.25, then a mail session with data on 25 |
| Lead | 192.0.2.61 | Admin ports (SSH, Telnet, SMB, RDP, WinRM, VNC) on 3 hosts |
| Lead | 192.0.2.140 | RDP service sweep of 30 hosts, one every 20 seconds |
| Lead | 203.0.113.190 | Slow SSH sweep, one host every 14 seconds: too slow for 5 minutes, caught by the 15-minute service sweep |
| Context | 162.142.125.40 | Censys grabbing banners on 443 |
| Context | 35.203.211.9 | Palo Alto Cortex Xpanse on 80 |
| Authorized | 198.51.100.200 | Your weekly scanner, listed in known_scanners.csv |

Everything else is ordinary traffic and one-off knocks from many sources.
