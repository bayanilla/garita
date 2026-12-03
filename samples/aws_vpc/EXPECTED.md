# AWS VPC flow logs sample: one day

One day of AWS VPC flow logs (default format, one record per direction) for a VPC using 10.20.0.0/16. Garita joins the two directions of each session.

What Garita should flag:

| Tier | Source | What happens |
|---|---|---|
| Alert | 203.0.113.77 | Horizontal scan of 70 hosts on 22 and 443, then 1.8 MB back from 10.20.1.16:443 |
| Lead | 198.51.100.88 | Vertical scan of 199 ports on 10.20.1.30, nothing answered |
| Lead | 192.0.2.140 | RDP service sweep of 30 hosts, one every 20 seconds |
| Context | 167.94.138.120 | Censys (published research range) grabbing banners on 443 |
| Authorized | 198.51.100.200 | Your weekly scanner, listed in known_scanners.csv |

Everything else is ordinary traffic and one-off knocks from many sources.
