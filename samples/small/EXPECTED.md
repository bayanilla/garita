# Small sample: one day, Zeek

One day of Zeek conn.log at the edge of 10.20.0.0/16.

What Garita should flag:

| Tier | Source | What happens |
|---|---|---|
| Alert | 203.0.113.77 | Horizontal scan of 70 hosts on 22 and 443, then 1.8 MB back from 10.20.1.16:443 |
| Lead | 198.51.100.88 | Vertical scan of 199 ports on 10.20.1.30, nothing answered |
| Context | 167.94.138.120 | Censys (published research range) grabbing banners on 443 |
| Authorized | 198.51.100.200 | Your weekly scanner, listed in known_scanners.csv |

Everything else is ordinary traffic and one-off knocks from many sources.
