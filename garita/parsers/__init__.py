"""Finds log files and hands each to its reader."""
from __future__ import annotations

import os

from . import azureflow, generic, paloalto, vpcflow, zeek
from .common import open_text

LIST_FILES = {"known_scanners.csv", "known_bad.csv", "research_scanners.csv", "garita.json"}


def files(paths: list[str]) -> list[str]:
    out = []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                out += [os.path.join(root, n) for n in sorted(names) if not n.startswith(".")]
        elif os.path.isfile(p):
            out.append(p)
    return out


def kind(path: str) -> str | None:
    if os.path.basename(path).lower() in LIST_FILES:
        return None
    try:
        with open_text(path) as fh:
            head = [fh.readline() for _ in range(12)]
    except (OSError, UnicodeError, EOFError):
        return None
    if zeek.sniff(head):
        return "zeek"
    if paloalto.sniff(head) and paloalto.readable(path):
        return "paloalto"
    if azureflow.sniff(head):
        return "azure_flow"
    if vpcflow.sniff(head):
        return "aws_vpc"
    if generic.sniff(path):
        return "generic"
    return None
