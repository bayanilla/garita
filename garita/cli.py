"""Command line: python -m garita analyze <logs folder or files> [-o out] [--internal-net CIDR]"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time

import duckdb

from . import __version__, detect, detections, report, store
from .config import load
from .errors import UserError
from .lists import Lists


def analyze(paths: list[str], out: str, cfg_path: str | None = None, internal_nets: list[str] | None = None,
            quiet: bool = False) -> dict:
    cfg = load(cfg_path)
    if internal_nets:
        cfg.internal_nets = list(cfg.internal_nets) + list(internal_nets)
    started = time.time()
    con = duckdb.connect()
    loaded = store.load(con, paths, cfg)
    lists = Lists.load(paths, cfg.bundled_lists)
    result = detect.run(con, cfg, lists)
    result["detections"] = detections.build(con, cfg, lists, loaded["files"])
    result.update({"tool": "garita", "version": __version__, "settings": cfg.settings(),
                   "inputs": loaded, "seconds": round(time.time() - started, 2)})
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "scans.json"), "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, default=str)
    with open(os.path.join(out, "scanners.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["tier", "source", "labels", "rules", "peak_hosts", "peak_ports", "probes", "hosts", "ports",
                    "failed_pct", "reached", "bytes_back", "first_seen", "last_seen"])
        for s in result["sources"]:
            w.writerow([s["tier"], s["source"], "; ".join(lab["name"] for lab in s["labels"]),
                        " ".join(r["rule"] for r in s["rules"]), s["peak_hosts"], s["peak_ports"], s["probes"],
                        s["hosts"], s["ports"], s["failed_pct"],
                        " ".join(f"{h['host']}:{h['service']}" for h in s["reached"]),
                        sum(h["bytes_back"] for h in s["reached"]), s["first_seen"], s["last_seen"]])
    report.write(result, os.path.join(out, "report.html"))
    detections.write_files(result["detections"], os.path.join(out, "detections"))
    if not quiet:
        c = result["counts"]
        print(f"Garita {__version__}: {loaded['sessions']:,} sessions from {len(loaded['files'])} file(s) "
              f"in {result['seconds']} s")
        print(f"  {c['alert']} alert, {c['lead']} lead, {c['context']} context, {c['authorized']} authorized")
        print(f"  Open {os.path.join(out, 'report.html')}")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="garita", description="Find outside sources scanning your network.")
    ap.add_argument("--version", action="version", version=f"garita {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="read Zeek conn.log and Palo Alto traffic logs, write a report")
    a.add_argument("paths", nargs="+", help="log files or folders (plain or .gz)")
    a.add_argument("-o", "--out", default="garita_out", help="output folder (default garita_out)")
    a.add_argument("-c", "--config", help="garita.json with settings to change")
    a.add_argument("--internal-net", action="append", default=[], metavar="CIDR",
                   help="one of YOUR ranges, e.g. your public /24 (repeatable)")
    args = ap.parse_args(argv)
    try:
        analyze(args.paths, args.out, args.config, args.internal_net)
    except UserError as exc:
        print(f"garita: {exc}", file=sys.stderr)
        return 2
    return 0
