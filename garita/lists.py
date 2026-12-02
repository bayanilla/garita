"""Who a source is: lists read from disk only. Garita never goes online.

* ``research_scanners.csv``  address,name,reference         Censys, Xpanse and the like
* ``known_bad.csv``          address,name,confidence,reference  published attacker addresses
* ``known_scanners.csv``     address,name,owner,expires,scope   YOUR scanners

The first two ship in garita/data and can be extended with your own file of the same name in an
input folder. In known_scanners.csv a row with an owner, an expiry date or a scope is an
authorization: that source is shown as Authorized while the date has not passed and it stays
inside its scope (space-separated ranges). A row with only an address and name is a known
scanner, treated like a research scanner. Nothing on any list is ever hidden: a labelled source
that reaches data is still an alert.
"""
from __future__ import annotations

import csv
import ipaddress
import os
from datetime import date

from .errors import UserError

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
NAMES = ("research_scanners.csv", "known_bad.csv", "known_scanners.csv")
_HEAD = {"address", "ip", "cidr", "range", "indicator"}


def _nets(text: str, where: str) -> list:
    try:
        if "-" in text and "/" not in text:
            a, b = (ipaddress.ip_address(p.strip()) for p in text.split("-", 1))
            return list(ipaddress.summarize_address_range(a, b))
        return [ipaddress.ip_network(text.strip(), strict=False)]
    except (ValueError, TypeError):
        raise UserError(f"{where}: '{text}' is not an address or address range") from None


def read(path: str, kind: str) -> list[dict]:
    out = []
    with open(path, encoding="utf-8-sig", newline="") as fh:
        for line, row in enumerate(csv.reader(fh), 1):
            cells = [c.strip() for c in row]
            if not any(cells) or cells[0].startswith("#") or cells[0].lower() in _HEAD:
                continue
            cells += [""] * (5 - len(cells))
            where = f"{os.path.basename(path)} line {line}"
            entry = {"kind": kind, "name": cells[1][:160] or kind, "file": os.path.basename(path)}
            if kind == "known_scanners" and any(cells[2:5]):
                entry["kind"] = "authorized"
                entry["owner"] = cells[2]
                if cells[3]:
                    try:
                        entry["expires"] = date.fromisoformat(cells[3]).isoformat()
                    except ValueError:
                        raise UserError(f"{where}: expiry '{cells[3]}' is not a date like 2027-01-31") from None
                entry["scope"] = [str(n) for s in cells[4].split() for n in _nets(s, where)]
            elif kind == "known_scanners":
                entry["kind"] = "research"
            for net in _nets(cells[0], where):
                out.append({**entry, "net": net})
    return out


class Lists:
    def __init__(self, entries: list[dict]):
        self.entries = entries

    @classmethod
    def load(cls, inputs: list[str], bundled: bool = True) -> "Lists":
        entries = []
        if bundled:
            entries += read(os.path.join(DATA, "research_scanners.csv"), "research")
            entries += read(os.path.join(DATA, "known_bad.csv"), "known_bad")
        for p in inputs:
            folder = p if os.path.isdir(p) else os.path.dirname(p)
            for name in NAMES:
                f = os.path.join(folder, name)
                if os.path.isfile(f):
                    entries += read(f, name[:-4].replace("research_scanners", "research"))
        return cls(entries)

    def match(self, ip: str) -> list[dict]:
        a = ipaddress.ip_address(ip)
        out = []
        for e in self.entries:
            if a.version == e["net"].version and a in e["net"]:
                out.append({k: v for k, v in e.items() if k != "net"})
        return out
