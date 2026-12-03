"""Palo Alto TRAFFIC reader: a CSV export with a header row, or syslog lines, plain or gzip.

Column names and syslog positions follow PentAIWatch (taken from vulnScope MAX), so the same
exports load in all three tools. Each session is timed by its start time when the log has one.
"""
from __future__ import annotations

import csv
import re

from . import outcome
from .common import clean_ip, clean_proto, open_text, parse_ts, to_int

FIELDS = {
    "type": ["Type"], "subtype": ["Threat/Content Type"], "start": ["Start Time"],
    "end": ["Generate Time", "Generated Time", "Receive Time", "Time Logged"],
    "source": ["Source address", "Source IP", "src_ip"],
    "destination": ["Destination address", "Destination IP", "dst_ip"],
    "source_port": ["Source Port", "src_port"], "destination_port": ["Destination Port", "dst_port"],
    "protocol": ["IP Protocol", "Protocol"], "action": ["Action"],
    "bytes_sent": ["Bytes Sent"], "bytes_received": ["Bytes Received"],
    "packets_received": ["Packets Received", "pkts_received"], "application": ["Application"],
    "source_zone": ["Source Zone", "From Zone"], "destination_zone": ["Destination Zone", "To Zone"],
}
# Syslog: positions counted from the Type column (the one holding TRAFFIC).
OFFSETS = {"subtype": 1, "end": 3, "source": 4, "destination": 5, "application": 11, "source_zone": 13,
           "destination_zone": 14, "source_port": 21, "destination_port": 22, "protocol": 26, "action": 27,
           "bytes_sent": 29, "bytes_received": 30, "start": 32, "packets_received": 42}


def canon(name) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def sniff(first_lines: list[str]) -> bool:
    for line in first_lines:
        c = canon(line)
        if "sourceaddress" in c and "destinationaddress" in c:
            return True
        if ",TRAFFIC," in line:
            return True
    return False


def read(path: str, stats: dict, opt):
    deny = tuple(a.strip().lower() for a in opt.deny_actions)
    skip = {s.strip().lower() for s in opt.skip_subtypes}
    empty_apps = {a.strip().lower() for a in opt.empty_apps}
    with open_text(path) as fh:
        reader = csv.reader(fh)
        index: dict[str, int] | None = None
        for cells in reader:
            if not cells or not any(c.strip() for c in cells):
                continue
            if index is None:
                heads = {canon(c): i for i, c in enumerate(cells)}
                if "sourceaddress" in heads or "sourceip" in heads or "srcip" in heads:
                    index = {}
                    for key, names in FIELDS.items():
                        for n in names:
                            if canon(n) in heads:
                                index[key] = heads[canon(n)]
                                stats.setdefault("fields", {})[key] = cells[heads[canon(n)]].strip()
                                break
                    continue
            if index:
                def get(k, cells=cells):
                    i = index.get(k)
                    return cells[i] if i is not None and i < len(cells) else None
                kind = (get("type") or "TRAFFIC").strip().upper()
            else:
                try:
                    base = next(i for i, c in enumerate(cells) if c.strip().upper() == "TRAFFIC")
                except StopIteration:
                    stats["skipped"] = stats.get("skipped", 0) + 1
                    continue

                def get(k, cells=cells, base=base):
                    off = OFFSETS.get(k)
                    i = base + off if off is not None else None
                    return cells[i] if i is not None and i < len(cells) else None
                kind = "TRAFFIC"
            if kind != "TRAFFIC":
                continue
            if (get("subtype") or "").strip().lower() in skip:
                continue
            src, dst = clean_ip(get("source")), clean_ip(get("destination"))
            ts = parse_ts(get("start")) or parse_ts(get("end"))
            action = (get("action") or "").strip().lower()
            if not src or not dst or ts is None or not action:
                stats["skipped"] = stats.get("skipped", 0) + 1
                continue
            back, pin = to_int(get("bytes_received")), to_int(get("packets_received"))
            app = (get("application") or "").strip().lower()
            result = outcome.paloalto(action, deny, back, pin, app, empty_apps)
            stats["sessions"] = stats.get("sessions", 0) + 1
            yield (ts, src, to_int(get("source_port")), dst, to_int(get("destination_port")),
                   clean_proto(get("protocol")), action, "", to_int(get("bytes_sent")), back, pin, app,
                   (get("source_zone") or "").strip().lower() or None,
                   (get("destination_zone") or "").strip().lower() or None, result, "paloalto")
