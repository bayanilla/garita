"""Fallback reader: any network log the named readers do not recognise, and exports that came
out the wrong shape (a title line above the header, renamed or extra columns, no header at all).

It works out which column holds what, in this order:

1. by name: a header row, JSON keys or ``key=value`` pairs, matched against the names products
   really use (``src_ip``, ``Source address``, ``srcaddr``, ``id.orig_h``, ``c-ip``, ...);
2. by shape, for whatever is still missing: the first two columns of IP addresses are source
   and destination, the port-like columns next to them are the ports, and so on.

A file is taken only when a time, a source address, a destination address and a destination
port are found and most sample rows read cleanly. What was used for what is kept in ``stats``
so the report can show it and the detection queries can use the same names.
"""
from __future__ import annotations

import csv
import json
import re
from collections import Counter
from datetime import datetime, timezone

from .common import clean_ip, clean_proto, open_text, parse_ts, to_int

SENSOR = "generic"
SAMPLE = 400

# Most specific names first: the first one present wins.
ALIASES = {
    "ts": ["starttime", "start", "flowstart", "firstseen", "timestamp", "ts", "time", "eventtime", "datetime",
           "timegenerated", "generatetime", "generatedtime", "receivetime", "timelogged", "logtime", "date", "rt",
           "end", "endtime"],
    "src": ["sourceaddress", "sourceip", "srcip", "srcaddr", "src", "saddr", "sip", "ipsrc", "srcaddress",
            "sourceipaddress", "clientip", "cip", "idorigh", "origh", "source", "client"],
    "dst": ["destinationaddress", "destinationip", "dstip", "destip", "dstaddr", "dst", "daddr", "dip", "ipdst",
            "destaddr", "dstaddress", "destinationipaddress", "serverip", "idresph", "resph", "destination",
            "dest", "server"],
    "sport": ["sourceport", "srcport", "sport", "spt", "srcpt", "clientport", "idorigp", "origp"],
    "dport": ["destinationport", "dstport", "destport", "dport", "dpt", "dstpt", "serverport", "idrespp", "respp",
              "serviceport", "port"],
    "proto": ["ipprotocol", "protocol", "proto", "transport", "networktransport", "l4protocol", "protocolid"],
    "action": ["action", "act", "deviceaction", "eventaction", "ruleaction", "policyaction", "disposition",
               "decision", "verdict", "flowstatus", "connstate", "state", "status", "result"],
    "bytes_in": ["bytesreceived", "receivedbytes", "rcvdbyte", "rcvdbytes", "bytesin", "inbytes", "respbytes",
                 "destinationbytes", "dstbytes", "bytesdesttosrc", "bytesback"],
    "bytes_out": ["bytessent", "sentbytes", "sentbyte", "bytesout", "outbytes", "origbytes", "sourcebytes",
                  "srcbytes", "bytessrctodest"],
    "pkts_in": ["packetsreceived", "pktsreceived", "rcvdpkt", "packetsin", "resppkts", "destinationpackets"],
    "app": ["application", "app", "appname", "service", "networkapplication"],
    "src_zone": ["sourcezone", "fromzone", "srczone", "srcintf"],
    "dst_zone": ["destinationzone", "tozone", "dstzone", "dstintf"],
}
NEEDED = ("ts", "src", "dst", "dport")
LABELS = {"ts": "time", "src": "source address", "dst": "destination address", "sport": "source port",
          "dport": "destination port", "proto": "protocol", "action": "action", "bytes_in": "bytes back",
          "bytes_out": "bytes sent", "pkts_in": "packets back", "app": "application",
          "src_zone": "source zone", "dst_zone": "destination zone"}
DENY = ("deny", "denied", "drop", "reject", "block", "reset", "refuse", "fail", "timeout", "discard")
DENY_EXACT = {"d", "s0", "sh", "rej", "rstos0"}
ALLOW = ("allow", "accept", "permit", "pass", "success", "close", "built", "start", "end")
PROTOS = {"tcp", "udp", "icmp", "icmpv6", "sctp", "gre", "6", "17", "1", "58"}
_KV = re.compile(r'([A-Za-z_][\w.\-]*)=("(?:[^"\\]|\\.)*"|\S*)')
_STAMPS = ("%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%d/%b/%Y:%H:%M:%S", "%b %d %Y %H:%M:%S",
           "%Y%m%d %H:%M:%S", "%Y%m%d%H%M%S", "%d-%b-%Y %H:%M:%S")


def canon(name) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def stamp(value) -> float | None:
    """Epoch seconds from the time formats logs really use, or None when it is not a believable time."""
    t = parse_ts(value)
    if t is None:
        text = str(value or "").strip().strip("[]")
        for fmt in _STAMPS:
            for cut in (None, 20, 19, 14):
                try:
                    t = datetime.strptime(text[:cut], fmt).replace(tzinfo=timezone.utc).timestamp()
                    break
                except ValueError:
                    continue
            if t is not None:
                break
    if t is None:
        return None
    for scale in (1, 1e3, 1e6, 1e9):  # seconds, then milli, micro and nanoseconds
        if 9.4e8 <= t / scale <= 4.2e9:
            return t / scale
    return None


def denied(action: str) -> bool:
    a = action.strip().lower()
    return a in DENY_EXACT or a.startswith(DENY)


def _is_port(value) -> bool:
    text = str(value or "").strip()
    return text.isdigit() and int(text) <= 65535


def _strip(line: str) -> str:
    return line.lstrip("﻿").rstrip("\r\n")


# ---- reading one line as a record -----------------------------------------------------------

def _flat(obj, prefix="", out=None) -> dict:
    out = {} if out is None else out
    for k, v in obj.items():
        name = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            _flat(v, name, out)
        elif not isinstance(v, list):
            out[name] = v
    return out


def _json(line: str) -> dict | None:
    i = line.find("{")
    if i < 0:
        return None
    try:
        obj = json.loads(line[i:])
    except ValueError:
        return None
    return _flat(obj) if isinstance(obj, dict) else None


def _kv(line: str) -> dict | None:
    pairs = _KV.findall(line)
    if len(pairs) < 4:
        return None
    rec = {k: v[1:-1] if len(v) > 1 and v[0] == '"' == v[-1] else v for k, v in pairs}
    if "date" in rec and "time" in rec and stamp(rec["time"]) is None:  # FortiGate: date=... time=...
        rec["time"] = f'{rec["date"]} {rec["time"]}'
    return rec


def _names(records: list[dict]) -> dict[str, str]:
    """field -> the key that holds it, from the keys the records really have."""
    seen = Counter(k for r in records for k in r)
    by_canon: dict[str, str] = {}
    for key, n in seen.most_common():
        if n >= len(records) * 0.5:
            by_canon.setdefault(canon(key), key)
    found = {}
    for field, names in ALIASES.items():
        for n in names:
            if n in by_canon and by_canon[n] not in found.values():
                found[field] = by_canon[n]
                break
    return found


# ---- tables ---------------------------------------------------------------------------------

def _delimiter(lines: list[str]) -> tuple[str, int] | None:
    best = None
    for d in (",", "\t", "|", ";"):
        counts = Counter(len(next(csv.reader([ln], delimiter=d), [])) for ln in lines)
        width, n = counts.most_common(1)[0]
        near = sum(c for w, c in counts.items() if abs(w - width) <= 3)
        if width >= 4 and near >= len(lines) * 0.6 and (best is None or n > best[2]):
            best = (d, width, n)
    return (best[0], best[1]) if best else None


def _header(rows: list[list[str]]) -> int | None:
    known = {n for names in ALIASES.values() for n in names}
    for i, cells in enumerate(rows[:40]):
        if any(clean_ip(c) for c in cells):
            return None  # data has started: there is no header
        if sum(1 for c in cells if canon(c) in known) >= 3:
            return i
    return None


def _by_shape(rows: list[list[str]], width: int, index: dict[str, int]) -> None:
    """Fill in what the header did not give, from what the values look like."""
    rows = [r for r in rows if len(r) == width][:200]
    if not rows:
        return
    used = set(index.values())

    def share(col, test):
        return sum(1 for r in rows if test(r[col])) / len(rows)
    free = [c for c in range(width) if c not in used]
    ips = [c for c in free if share(c, clean_ip) >= 0.8]
    for field in ("src", "dst"):
        if field not in index and ips:
            index[field] = ips.pop(0)
    taken = set(index.values())
    free = [c for c in free if c not in taken]
    if "ts" not in index:
        for c in free:
            if share(c, lambda v: stamp(v) is not None) >= 0.8:
                index["ts"] = c
                break
    if "proto" not in index:
        for c in free:
            if c != index.get("ts") and share(c, lambda v: str(v).strip().lower() in PROTOS) >= 0.8:
                index["proto"] = c
                break
    if "action" not in index:
        for c in free:
            if share(c, lambda v: denied(str(v)) or str(v).strip().lower().startswith(ALLOW)) >= 0.8:
                index["action"] = c
                break
    taken = set(index.values())
    ports = [c for c in free if c not in taken and share(c, _is_port) >= 0.95]
    if "dport" not in index and "src" in index and "dst" in index:
        s, d = index["src"], index["dst"]
        if d + 1 in ports and ("sport" in index or s + 1 in ports):  # src, sport, dst, dport
            index.setdefault("sport", s + 1)
            index["dport"] = d + 1
        else:  # src, dst, sport, dport: the first port-like columns after the addresses
            after = [c for c in ports if c > max(s, d)]
            if "sport" in index:
                after = [c for c in after if c != index["sport"]]
                if after:
                    index["dport"] = after[0]
            elif len(after) >= 2:
                index["sport"], index["dport"] = after[0], after[1]
            elif after:
                index["dport"] = after[0]


def _shift(cells: list[str], index: dict[str, int], width: int) -> int | None:
    """Rows with a field too many or too few: how far the addresses have moved, if they can be found."""
    first = len(cells) - width
    for d in ([first] if first else []) + [x for x in (1, -1, 2, -2, 3, -3) if x != first]:
        s, t, p = index["src"] + d, index["dst"] + d, index["dport"] + d
        if min(s, t, p) >= 0 and max(s, t, p) < len(cells) and clean_ip(cells[s]) and clean_ip(cells[t]) \
                and _is_port(cells[p]):
            return d
    return None


# ---- the plan for one file ------------------------------------------------------------------

def plan(path: str) -> dict | None:
    """How to read this file, or None when it does not look like network traffic."""
    try:
        with open_text(path) as fh:
            lines = []
            for line in fh:
                line = _strip(line)
                if line.strip():
                    lines.append(line)
                if len(lines) >= SAMPLE:
                    break
    except (OSError, UnicodeError, EOFError):
        return None
    if len(lines) < 2:
        return None
    for mode, parse in (("json", _json), ("key=value", _kv)):
        recs = [r for r in map(parse, lines) if r]
        if len(recs) >= len(lines) * 0.6:
            names = _names(recs)
            if all(k in names for k in NEEDED):
                p = {"mode": mode, "names": names, "fields": dict(names)}
                return p if _works(p, recs) else None
    found = _delimiter(lines)
    if not found:
        return None
    delim, width = found
    rows = [next(csv.reader([ln], delimiter=delim), []) for ln in lines]
    head = _header(rows)
    index: dict[str, int] = {}
    titles: list[str] = []
    if head is not None:
        titles = [c.strip() for c in rows[head]]
        width = len(titles)
        by_canon: dict[str, int] = {}
        for i, c in enumerate(titles):
            by_canon.setdefault(canon(c), i)
        for field, names in ALIASES.items():
            for n in names:
                if n in by_canon and by_canon[n] not in index.values():
                    index[field] = by_canon[n]
                    break
    named = set(index)
    data = rows[head + 1:] if head is not None else rows
    _by_shape(data, width, index)
    if not all(k in index for k in NEEDED):
        return None
    fields = {k: (titles[i] if i < len(titles) and titles[i] else f"column {i + 1}") for k, i in index.items()}
    p = {"mode": "table", "delimiter": delim, "width": width, "index": index, "fields": fields,
         "header": head is not None, "guessed": sorted(set(index) - named), "titles": titles}
    recs = [_row(r, p) for r in data]
    return p if _works(p, [r for r in recs if r]) and len([r for r in recs if r]) >= len(data) * 0.5 else None


def _row(cells: list[str], p: dict, stats: dict | None = None) -> dict | None:
    index, d = p["index"], 0
    s, t = index["src"], index["dst"]
    if max(s, t) >= len(cells) or not clean_ip(cells[s]) or not clean_ip(cells[t]) or len(cells) != p["width"]:
        if p["titles"] and [c.strip() for c in cells] == p["titles"]:
            return None  # the header again, from files joined together
        q = index["dport"]
        ok = max(s, t, q) < len(cells) and clean_ip(cells[s]) and clean_ip(cells[t]) and _is_port(cells[q])
        if not ok:
            found = _shift(cells, index, p["width"])
            if found is None:
                return None
            d = found
            if stats is not None:
                stats["realigned"] = stats.get("realigned", 0) + 1
    rec = {}
    for k, i in index.items():
        j = i + d
        rec[k] = cells[j] if 0 <= j < len(cells) else None
    if d and stamp(rec.get("ts")) is None and index["ts"] < len(cells):
        rec["ts"] = cells[index["ts"]]  # the extra field came after the time
    return rec


def _works(p: dict, recs: list[dict]) -> bool:
    names = p.get("names")
    good = 0
    for r in recs:
        g = (lambda k: r.get(names[k])) if names else r.get  # noqa: E731
        if clean_ip(g("src")) and clean_ip(g("dst")) and stamp(g("ts")) is not None and _is_port(g("dport")):
            good += 1
    return good >= max(2, len(recs) * 0.5)


def sniff(path: str) -> bool:
    return plan(path) is not None


# ---- reading --------------------------------------------------------------------------------

def _outcome(action: str, has_action: bool, back: int | None, proto: str) -> str:
    if has_action and denied(action):
        return "failed"
    if back is not None:
        return "answered" if back > 0 else "failed"
    if has_action:
        return "other"
    return "failed"  # nothing says how the session ended: every session counts as a probe


def read(path: str, stats: dict):
    p = plan(path)
    if p is None:
        return
    names = p.get("names")
    fields = p["fields"]
    stats["fields"] = fields
    stats["read_as"] = (p["mode"] if p["mode"] != "table" else "header" if p["header"] and not p["guessed"]
                        else "header and values" if p["header"] else "values only")
    if p.get("guessed"):
        stats["guessed"] = p["guessed"]
    has_action = "action" in fields
    has_back = "bytes_in" in fields
    if not has_action and not has_back:
        stats["note"] = ("No action or bytes-back column was found, so every session counts as a probe. "
                         "Expect more false alarms from this file.")
    elif not has_action:
        stats["note"] = "No action column was found: a probe is a session with no bytes back."
    elif not has_back:
        stats["note"] = "No bytes-back column was found: only denied sessions count as probes."
    actions: Counter = Counter()
    with open_text(path) as fh:
        reader = csv.reader(fh, delimiter=p["delimiter"]) if p["mode"] == "table" else fh
        parse = _json if p["mode"] == "json" else _kv
        first = True
        for item in reader:
            if p["mode"] == "table":
                if not item or not any(c.strip() for c in item):
                    continue
                if first:
                    item[0] = item[0].lstrip("﻿")
                    first = False
                rec = _row(item, p, stats)
                if rec is None and [c.strip() for c in item] == p["titles"]:
                    continue
            else:
                if not item.strip():
                    continue
                raw = parse(_strip(item))
                rec = {k: raw.get(n) for k, n in names.items()} if raw else None
            src = clean_ip(rec.get("src")) if rec else None
            dst = clean_ip(rec.get("dst")) if rec else None
            ts = stamp(rec.get("ts")) if rec else None
            if not src or not dst or ts is None:
                stats["skipped"] = stats.get("skipped", 0) + 1
                continue
            action = str(rec.get("action") or "").strip()
            if has_action and action and len(actions) < 200:
                actions[action] += 1
            proto = clean_proto(rec.get("proto")) or "tcp"
            back = to_int(rec.get("bytes_in"))
            stats["sessions"] = stats.get("sessions", 0) + 1
            yield (ts, src, to_int(rec.get("sport")), dst, to_int(rec.get("dport")), proto, action.lower(), "",
                   to_int(rec.get("bytes_out")), back, to_int(rec.get("pkts_in")),
                   str(rec.get("app") or "").strip().lower() or None,
                   str(rec.get("src_zone") or "").strip().lower() or None,
                   str(rec.get("dst_zone") or "").strip().lower() or None,
                   _outcome(action, has_action, back if has_back else None, proto), SENSOR)
    if actions:
        stats["actions"] = [a for a, _ in actions.most_common(12)]
