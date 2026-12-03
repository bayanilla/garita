"""Azure flow logs reader: NSG flow logs (version 1 and 2) and virtual network flow logs, the
PT1H.json files Network Watcher writes to a storage account, plain or gzip. Only local files.

Each record holds flow tuples. NSG:  time,src,dst,sport,dport,T|U,I|O,A|D[,B|C|E,pkts>,bytes>,pkts<,bytes<]
VNet: time_ms,src,dst,sport,dport,6|17,I|O,B|C|E|D,encryption,pkts>,bytes>,pkts<,bytes<
Version 2 and VNet tuples carry both directions, so no joining is needed: the tuples of one
session are summed. Version 1 has no byte counts: allowed sessions cannot be judged ("other").
"""
from __future__ import annotations

import json

from .common import clean_ip, open_text, to_int

_PROTO = {"T": "tcp", "U": "udp", "6": "tcp", "17": "udp", "1": "icmp"}


def sniff(first_lines: list[str]) -> bool:
    head = "".join(first_lines)[:4000]
    return '"flowTuples"' in head or ('"records"' in head and ("NetworkSecurityGroupFlowEvent" in head
                                                               or "FlowLogFlowEvent" in head
                                                               or '"flowRecords"' in head))


def _tuples(node):
    """Every flowTuples list anywhere in the document, whatever the nesting (NSG and VNet differ)."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "flowTuples" and isinstance(v, list):
                yield from (t for t in v if isinstance(t, str))
            else:
                yield from _tuples(v)
    elif isinstance(node, list):
        for v in node:
            yield from _tuples(v)


def _docs(path: str):
    with open_text(path) as fh:
        text = fh.read()
    try:
        yield json.loads(text)
        return
    except ValueError:
        pass
    for line in text.splitlines():          # one JSON record per line
        line = line.strip().rstrip(",")
        if line.startswith("{"):
            try:
                yield json.loads(line)
            except ValueError:
                continue


def read(path: str, stats: dict):
    agg: dict[tuple, list] = {}
    for doc in _docs(path):
        for t in _tuples(doc):
            c = t.split(",")
            if len(c) < 8:
                stats["skipped"] = stats.get("skipped", 0) + 1
                continue
            ts = to_int(c[0])
            src, dst = clean_ip(c[1]), clean_ip(c[2])
            if ts is None or not src or not dst:
                stats["skipped"] = stats.get("skipped", 0) + 1
                continue
            if ts > 10_000_000_000:          # VNet flow logs use milliseconds
                ts = ts / 1000
            vnet = c[5] in ("6", "17", "1")
            if vnet:
                denied, counts = c[7] == "D", c[9:13]
            else:
                denied, counts = c[7] == "D", c[9:13] if len(c) >= 13 else []
            n = [to_int(x) or 0 for x in counts] + [0, 0, 0, 0]
            has_counts = any(x.strip() for x in counts)
            stats["records"] = stats.get("records", 0) + 1
            key = (src, to_int(c[3]), dst, to_int(c[4]), _PROTO.get(c[5], c[5].lower()))
            a = agg.get(key)
            if a is None:
                agg[key] = [float(ts), denied, n[0], n[1], n[2], n[3], has_counts]
            else:
                a[0] = min(a[0], float(ts))
                a[1] = a[1] or denied
                a[2] += n[0]; a[3] += n[1]; a[4] += n[2]; a[5] += n[3]  # noqa: E702
                a[6] = a[6] or has_counts
    stats["fields"] = {"source": "src ip (flow tuple)", "destination": "dest ip (flow tuple)"}
    for (src, sport, dst, dport, proto), (ts, denied, _po, bo, pi, bi, has) in agg.items():
        if denied:
            result = "failed"
        elif not has:
            result = "other"
        elif pi <= 0:
            result = "failed"
        elif proto == "tcp" and bi <= pi * 64:
            result = "empty"
        else:
            result = "answered"
        stats["sessions"] = stats.get("sessions", 0) + 1
        yield (ts, src, sport, dst, dport, proto, "deny" if denied else "allow", "", bo if has else None,
               bi if has else None, pi if has else None, None, None, None, result, "azure_flow")
