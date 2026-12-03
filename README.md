# Garita

Garita finds outside sources scanning your network, in Zeek `conn.log`, Palo Alto TRAFFIC logs,
AWS VPC flow logs, Azure flow logs, and any other
network log that has a time, two addresses and a destination port.
It runs offline on one machine and never contacts anything on the network. It is named after the
stone sentry boxes on the walls of Old San Juan.

It starts from two Splunk searches an analyst runs by hand and makes them sharper:

| Rule | Fires when | Default |
|---|---|---|
| Horizontal | one outside source probes **more than 50** of our hosts | 5-minute window |
| Vertical | one outside source probes **more than 20** ports on one host | 5-minute window |
| Admin ports | **5 or more** remote-access ports (22, 23, 445, 3389, 5985 …) on one host | 5-minute window |
| Service sweep | one port across **20** hosts, or **10** for an admin port | 15-minute window |

Every rule:

* counts **distinct targets among probes**. A probe is a session that failed (Zeek S0, REJ,
  RSTOS0, SH; a firewall deny or reset; an allow with no packets back) or that hit an open port
  but got no data back. Retries never inflate a count.
* uses a **sliding** window (the N seconds before every probe), so a burst that crosses a clock
  boundary is counted whole.
* ignores **backscatter**: replies to someone else's spoofed traffic (Zeek SHR, RSTRH, empty OTH).

## Tiers

| Tier | Meaning |
|---|---|
| **Alert** | a rule fired, and afterwards one of our hosts sent real data back to that source |
| **Lead** | a rule fired, nothing reached |
| **Context** | a known research scanner (Censys, Palo Alto Xpanse, your plain `known_scanners.csv` rows) that got no more than a banner |
| **Authorized** | your own scanner, listed with an owner, expiry or scope that is still valid |

A labelled source is never hidden. A research scanner that gets more than 10 KB back in one
session is an Alert, and an authorization that expired, or a scanner probing outside its scope,
falls back to Lead with a note.

## Start it

You need Python 3.9 or newer ([python.org](https://www.python.org/downloads/)). Nothing else:
the first start makes its own environment in `.venv` and installs DuckDB there.

| Where | How |
|---|---|
| Mac | double-click **Start Garita.command**, or `python3 start_garita.py` |
| Windows | double-click **Start Garita.bat**, or `py start_garita.py` |
| VS Code (Mac or Windows) | open the folder, press **Ctrl+Shift+B** (Cmd+Shift+B on a Mac): task "Start Garita" |
| Linux | `python3 start_garita.py` |

The start page opens in your browser at `http://127.0.0.1:8795/` (the next free port if that one
is busy). Click **Choose folder…** to pick the logs folder in Finder or File Explorer (or paste a path), add your public
ranges, press **Analyze**, and the report opens when it is done. Reports are kept in
`~/Garita-runs` (set `GARITA_RUNS` to change it) and listed on the start page, each with
**Open** and **Download report**.

In the report, **New analysis** goes back to the start page, **Download report** saves the
self-contained `report.html`, and **Export IPs** saves the alert IPs, the alert and lead IPs, or the
IPs in the table as you filtered it, one per line (`.txt`, ready for a block list), or the table as
CSV with tier, rules and what each source reached. Export works in a saved copy of the report too.

## Detection rules for your SIEM

Garita looks back at a folder of logs; a SIEM watches all the time. The **Detections** tab turns
the same rules into queries you can schedule, written from the traffic it just read:

| Platform | Rules |
|---|---|
| Splunk (SPL), Elastic (ES\|QL), Microsoft Sentinel (KQL) | horizontal, vertical, admin ports, service sweep, scan then connect |
| Sigma (correlation rules) | horizontal, vertical, admin ports, service sweep |

- **Thresholds from your data.** Each rule has a table of how often it would have fired on these
  logs at several thresholds. Pick a row and the number in the query changes.
- **Your field names.** Zeek queries use the names in your files (`id.orig_h` or `id_orig_h`).
  Palo Alto queries use each platform's usual names, because a SIEM does not keep the export's
  column titles; the tab says which to check. AWS and Azure queries use each platform's usual
  names too (Splunk Add-on for AWS, Elastic integrations, `AWSVPCFlow`, `NTANetAnalytics`). The
  Azure names are the least certain: check each one.
- **Your network and your scanners.** Only the internal ranges that received traffic, and the
  research and authorized scanners that really showed up (expired authorizations are not excluded).

The same queries are written to `detections/<platform>/` next to the report, with the report's
thresholds. They were **not run against a live SIEM**: test each one before you schedule it. SIEM
queries count in fixed, overlapping blocks of time, so counts can differ slightly from the report.

## Cloud flow logs

- **AWS VPC flow logs**: the text files AWS delivers to S3, or CloudWatch exports (plain lines,
  CSV, or JSON with a `message`). The default format and custom formats with a header line both
  work. AWS writes one record per direction, so Garita joins the two into one session. With
  `tcp-flags` in a custom format it knows who opened the session; without it, it takes the side
  with the higher port as the client.
- **Azure flow logs**: the `PT1H.json` files Network Watcher writes, for NSG flow logs (versions 1
  and 2) and virtual network flow logs. Give it the top folder. Version 1 has no byte counts, so
  only denied flows count as probes there.

A flow log has no connection state, so "failed" means rejected or denied, or a TCP session with
no reply. Give `--internal-net` your VPC or virtual network range.

## Odd exports and other logs

Exports do not always come out clean, and not every log is one of the four above. Garita still
reads a file when it can find a time, a source address, a destination address and a destination
port in it:

- **Palo Alto exports that came out wrong**: title lines above the header, extra columns, the
  header repeated where files were joined, and rows with a field too many or too few (Garita finds
  the addresses and lines the row up again).
- **Any other log**: CSV, tab, semicolon or pipe separated tables, JSON lines, and `key=value`
  syslog (FortiGate, CEF). Columns are matched by name first (`src_ip`, `Source address`,
  `srcaddr`, `source.ip`, `c-ip` and many more), then by what the values look like, so a file with
  no header row still loads.

The report opens with a **How these logs were read** card: which column was used for what, how
many rows were lined up again, and how many were left out. Check it. The Detections tab writes
its queries with the column names from the file. If the log has no action column and no bytes-back
column, every session counts as a probe, and the card says so.

## Sample data

Three made-up sets, each with an `EXPECTED.md` answer key. The start page has a button for each.

| Sample | What | Size | Finds |
|---|---|---|---|
| `samples/small` | 1 day, Zeek `conn.log` | 0.3 MB | 1 alert, 1 lead, 1 context, 1 authorized |
| `samples/medium` | 2 days, Palo Alto traffic CSV | 2.3 MB | 2 alerts, 3 leads, 2 context, 1 authorized |
| `samples/aws_vpc` | 1 day, AWS VPC flow logs | 0.4 MB | 1 alert, 2 leads, 1 context, 1 authorized |
| `samples/azure_flow` | 1 day, Azure virtual network flow logs | 0.3 MB | 1 alert, 2 leads, 1 context, 1 authorized |
| `samples/large` | 7 days, Zeek, one folder per day, two networks | 8.1 MB | 5 alerts, 7 leads, 2 context, 1 authorized |

The large set also plants a slow scan, a distributed scan and backscatter that Garita does not flag
today; its answer key says why. `samples/demo_perimeter` is the original one-day demo.

**No internet on the analysis machine?** On a connected machine of the same kind run
`pip download -r requirements.txt -d wheels`, copy the `wheels` folder next to `start_garita.py`,
and the first start installs from it.

The page answers only on 127.0.0.1, refuses other host names and needs the token written into
the page for every action.

## Command line

```sh
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/garita analyze samples/demo_perimeter -o out
```

Give it log files or folders (plain or `.gz`). Add your **public** ranges, or scans of your
public addresses look like outside-to-outside traffic and are skipped:

```sh
garita analyze /data/zeek /data/paloalto --internal-net 203.0.113.0/24 -o out
```

Output in the folder:

* `report.html`: Scanners, Source detail (host × port grid, probe timeline) and Scan then connect. One self-contained file.
* `scans.json`: everything, including the settings used.
* `scanners.csv`: one row per flagged source.

## Lists

Put any of these in an input folder (they are read, never parsed as logs):

* `known_scanners.csv` — `address,name,owner,expires,scope`. With an owner, expiry
  (`2027-01-31`) or scope (space-separated ranges) the row is an authorization.
* `research_scanners.csv` — `address,name,reference`, added to the bundled Censys and Xpanse ranges.
* `known_bad.csv` — `address,name,confidence,reference`, added to the bundled list of published
  attacker addresses (shared with PentAIWatch).

## Settings

Every threshold can be changed in a `garita.json` passed with `-c`. Unknown names stop the run.

```json
{"internal_nets": ["10.0.0.0/8", "203.0.113.0/24"],
 "horizontal": {"window_seconds": 300, "more_than_hosts": 50},
 "vertical": {"more_than_ports": 20, "min_admin_ports": 5},
 "service_sweep": {"window_seconds": 900, "min_hosts": 20, "min_hosts_admin_port": 10},
 "escalation": {"days_after": 7, "min_bytes_back": 1, "research_min_bytes_back": 10240}}
```

## Tests

```sh
python3 -m unittest discover -s tests -t .
python3 scripts/make_demo.py      # rebuilds samples/demo_perimeter
python3 scripts/make_samples.py   # rebuilds samples/small, medium and large (same bytes every time)
```

GitHub runs the tests on Windows, Mac and Linux, with Python 3.9 and 3.13, for every pull request.

## Not built yet

Slow scans (24 hours, 7 days), distributed scans and campaigns, internal ranges nothing should
reach, the sequential test that flags a scanner in 4 to 5 probes, ICMP and UDP sweeps, and the
offline list bundle script.
