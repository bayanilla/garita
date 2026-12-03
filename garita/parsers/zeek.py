"""Zeek conn.log reader: tab-separated (with its #fields header) or JSON lines, plain or gzip.

conn_state is kept as it is: telling S0 from REJ from backscatter is the whole point. A conn.log
without conn_state still loads, and its sessions are judged by bytes and packets alone.
"""
from __future__ import annotations

import json

from . import outcome
from .common import clean_ip, clean_proto, open_text, parse_ts, to_int

_KEYS = {  # JSON key spellings: Zeek's own, and the underscore form some shippers write
    "ts": ("ts", "@timestamp"), "src": ("id.orig_h", "id_orig_h"), "sport": ("id.orig_p", "id_orig_p"),
    "dst": ("id.resp_h", "id_resp_h"), "dport": ("id.resp_p", "id_resp_p"), "proto": ("proto",),
    "state": ("conn_state",), "history": ("history",), "out": ("orig_bytes",), "in": ("resp_bytes",),
    "pin": ("resp_pkts",),
}


def _seen(names) -> dict:
    """The field names this file really uses, so generated SIEM queries can use the same ones."""
    return {k: next((n for n in alts if n in names), None) for k, alts in _KEYS.items()}


def sniff(first_lines: list[str]) -> bool:
    for line in first_lines:
        s = line.strip()
        if s.startswith("#path") and "conn" in s:
            return True
        if s.startswith("#fields") and "id.orig_h" in s and "conn_state" in s:
            return True
        if s.startswith("{") and ('"id.orig_h"' in s or '"id_orig_h"' in s) and '"proto"' in s:
            return True
    return False


def _row(get, stats) -> tuple | None:
    src, dst = clean_ip(get("src")), clean_ip(get("dst"))
    ts = parse_ts(get("ts"))
    if not src or not dst or ts is None:
        stats["skipped"] = stats.get("skipped", 0) + 1
        return None
    proto = clean_proto(get("proto"))
    state = (get("state") or "").strip()
    state = "" if state == "-" else state
    history = (get("history") or "").strip()
    history = "" if history == "-" else history
    out, back, pin = to_int(get("out")), to_int(get("in")), to_int(get("pin"))
    result = outcome.zeek(proto, state, history, out, back, pin)
    return (ts, src, to_int(get("sport")), dst, to_int(get("dport")), proto, state, history,
            out, back, pin, None, None, None, result, "zeek")


def read(path: str, stats: dict):
    with open_text(path) as fh:
        names: list[str] | None = None
        sep = "\t"
        for line in fh:
            if not line.strip():
                continue
            if line.startswith("#"):
                if line.startswith("#separator"):
                    raw = line.split(" ", 1)[1].strip() if " " in line else "\\x09"
                    sep = bytes(raw, "utf-8").decode("unicode_escape") if raw.startswith("\\x") else raw
                elif line.startswith("#fields"):
                    names = line.rstrip("\r\n").split(sep)[1:]
                continue
            if line.lstrip().startswith("{"):
                try:
                    obj = json.loads(line)
                except ValueError:
                    stats["skipped"] = stats.get("skipped", 0) + 1
                    continue
                if "fields" not in stats:
                    stats["fields"] = _seen(obj)

                def get(k, obj=obj):
                    for key in _KEYS[k]:
                        if key in obj:
                            return obj[key]
                    return None
            else:
                if names is None:
                    stats["skipped"] = stats.get("skipped", 0) + 1
                    continue
                cells = dict(zip(names, line.rstrip("\r\n").split(sep)))
                if "fields" not in stats:
                    stats["fields"] = _seen(names)

                def get(k, cells=cells):
                    for key in _KEYS[k]:
                        if key in cells:
                            return cells[key]
                    return None
            row = _row(get, stats)
            if row:
                stats["sessions"] = stats.get("sessions", 0) + 1
                if not row[6] and row[5] == "tcp":
                    stats["no_conn_state"] = stats.get("no_conn_state", 0) + 1
                yield row
