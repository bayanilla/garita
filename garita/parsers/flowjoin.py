"""Joins the two directions of a session, for cloud flow logs that write one record per direction.

Records are summed per (source, destination, ports, protocol). The client is the side that sent a
SYN without ACK when TCP flags are logged, else the side talking to the lower port, else the side
seen first. One row comes out per session, from the client's point of view, with the reply's bytes
as the bytes that came back.
"""
from __future__ import annotations

from . import outcome

SYN, RST, ACK = 2, 4, 16
MAX_KEYS = 2_000_000  # about 300 bytes each; past this the file is read in parts


class Joiner:
    def __init__(self, sensor: str):
        self.sensor = sensor
        self.agg: dict[tuple, list] = {}

    def add(self, ts, src, sport, dst, dport, proto, action, pkts, byts, flags=None):
        key = (src, sport, dst, dport, proto)
        a = self.agg.get(key)
        if a is None:
            self.agg[key] = [ts, pkts or 0, byts or 0, action, flags or 0, len(self.agg)]
        else:
            a[0] = min(a[0], ts)
            a[1] += pkts or 0
            a[2] += byts or 0
            a[4] |= flags or 0
            if action == "reject":
                a[3] = "reject"

    def full(self) -> bool:
        return len(self.agg) >= MAX_KEYS

    def rows(self):
        agg, done = self.agg, set()
        for key, a in agg.items():
            if key in done:
                continue
            src, sport, dst, dport, proto = key
            rkey = (dst, dport, src, sport, proto)
            r = agg.get(rkey)
            if r is not None:
                done.add(rkey)
                a_client = _client(a, r, sport, dport)
                if not a_client:
                    key, a, r = rkey, r, a
                    src, sport, dst, dport, proto = key
            yield (a[0], src, sport, dst, dport, proto, a[3], "", a[2], r[2] if r else None,
                   r[1] if r else None, None, None, None, _outcome(proto, a, r), self.sensor)
        self.agg = {}


def _client(a, r, sport, dport) -> bool:
    a_syn, r_syn = a[4] & SYN and not a[4] & ACK, r[4] & SYN and not r[4] & ACK
    if a_syn != r_syn:
        return bool(a_syn)
    if sport is not None and dport is not None and sport != dport:
        return dport < sport
    return a[5] < r[5]


def _outcome(proto, a, r) -> str:
    """failed / empty / answered / other, in the same words as the other readers."""
    if a[3] == "reject":
        return "failed"
    if r is None:
        # Only one direction logged. A TCP client that sent one or two packets got no further.
        if proto == "tcp" and a[1] <= 2:
            return "failed"
        return "other"
    if r[3] == "reject":
        return "failed"
    if proto == "tcp":
        if r[4] and r[4] & RST and not r[4] & SYN:
            return "failed"                      # the host refused with a reset
        if r[1] <= 1:
            return "failed" if not r[4] & SYN else "empty"
        if r[2] <= r[1] * 64:
            return "empty"                       # headers only: the port was open, no data came back
        return "answered"
    return "answered" if r[1] > 0 else "failed"


__all__ = ["Joiner", "outcome"]
