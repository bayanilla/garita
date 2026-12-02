"""Small helpers shared by the readers."""
from __future__ import annotations

import gzip
import ipaddress
import io
from datetime import datetime, timezone

FLOW_COLUMNS = ["ts", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "state", "history",
                "bytes_out", "bytes_in", "pkts_in", "app", "src_zone", "dst_zone", "outcome", "sensor"]
PROTO_NUMBERS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmp"}


def open_text(path: str) -> io.TextIOBase:
    with open(path, "rb") as fh:
        magic = fh.read(2)
    if magic == b"\x1f\x8b":
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace", newline="")
    return open(path, encoding="utf-8", errors="replace", newline="")


def clean_ip(value) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text in ("-", "(empty)"):
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def to_int(value) -> int | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text in ("-", "(empty)"):
        return None
    try:
        return int(float(text))
    except ValueError:
        return None


def clean_proto(value) -> str:
    text = str(value or "").strip().lower()
    return PROTO_NUMBERS.get(text, text)


_FORMATS = ("%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y/%m/%dT%H:%M:%S")


def parse_ts(value) -> float | None:
    """Epoch seconds from a Zeek epoch, an ISO time, or a Palo Alto time. Times without a zone are UTC."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text == "-":
        return None
    try:
        return float(text)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        pass
    for fmt in _FORMATS:
        try:
            return datetime.strptime(text[:19], fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None
