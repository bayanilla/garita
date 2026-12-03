"""AWS VPC Flow Logs reader: space-separated records with or without a header line, CloudWatch
exports (a line that starts with an ISO time, CSV with a message column, or JSON lines with a
message field), plain or gzip. Only local files are read; nothing is fetched from AWS.

AWS writes one record per direction, so the two directions are joined back into one session
(see flowjoin.py). Without that, every reply looks like our server calling the scanner.
"""
from __future__ import annotations

import json
import re

from .common import clean_ip, clean_proto, open_text, to_int
from .flowjoin import Joiner

DEFAULT = ["version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport", "dstport", "protocol",
           "packets", "bytes", "start", "end", "action", "log-status"]
_ISO = re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]+Z?\s+")
_ACTIONS = {"ACCEPT", "REJECT"}


def _norm(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def _is_header(cells: list[str]) -> bool:
    n = {_norm(c) for c in cells}
    return "srcaddr" in n and "dstaddr" in n


def _is_default(cells: list[str]) -> bool:
    return (len(cells) == 14 and cells[0] in ("2", "3", "4", "5") and cells[12] in _ACTIONS | {"-"}
            and cells[13] in ("OK", "NODATA", "SKIPDATA"))


def _message(line: str) -> str:
    s = line.strip()
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            return str(obj.get("message") or obj.get("@message") or "")
        except ValueError:
            return ""
    s = _ISO.sub("", s)
    if "," in s and " " in s:  # CloudWatch CSV: timestamp,message
        s = s.split(",", 1)[1].strip().strip('"')
    return s


def sniff(first_lines: list[str]) -> bool:
    for line in first_lines:
        cells = _message(line).split()
        if _is_header(cells) or _is_default(cells):
            return True
    return False


def read(path: str, stats: dict):
    join = Joiner("aws_vpc")
    names = list(DEFAULT)
    with open_text(path) as fh:
        for line in fh:
            cells = _message(line).split()
            if not cells:
                continue
            if _is_header(cells):
                names = [_norm(c) for c in cells]
                stats["fields"] = {k: v for k, v in zip(names, cells)}
                continue
            if len(cells) != len(names):
                stats["skipped"] = stats.get("skipped", 0) + 1
                continue
            rec = dict(zip(names, cells))
            action = rec.get("action", "")
            src = clean_ip(rec.get("pkt-srcaddr")) or clean_ip(rec.get("srcaddr"))
            dst = clean_ip(rec.get("pkt-dstaddr")) or clean_ip(rec.get("dstaddr"))
            ts = to_int(rec.get("start"))
            if action not in _ACTIONS or not src or not dst or ts is None:
                stats["skipped"] = stats.get("skipped", 0) + 1   # NODATA, SKIPDATA and broken lines
                continue
            stats["records"] = stats.get("records", 0) + 1
            join.add(float(ts), src, to_int(rec.get("srcport")), dst, to_int(rec.get("dstport")),
                     clean_proto(rec.get("protocol")), action.lower(), to_int(rec.get("packets")),
                     to_int(rec.get("bytes")), to_int(rec.get("tcp-flags")))
            if join.full():
                for row in join.rows():
                    stats["sessions"] = stats.get("sessions", 0) + 1
                    yield row
    stats.setdefault("fields", {k: k for k in DEFAULT})
    for row in join.rows():
        stats["sessions"] = stats.get("sessions", 0) + 1
        yield row
