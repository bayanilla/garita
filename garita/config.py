"""Settings. Every threshold lives here, with the default and the reason for it.

A ``garita.json`` file can change any of them. Unknown names stop the run, so a typo never
silently leaves a default in place:

    {"internal_nets": ["10.0.0.0/8", "203.0.113.0/24"],
     "horizontal": {"more_than_hosts": 40}}
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, fields, is_dataclass

from .errors import UserError

# Private and special ranges. Add your own public ranges with --internal-net or internal_nets,
# otherwise scans of your public addresses look like outside-to-outside traffic and are skipped.
DEFAULT_INTERNAL_NETS = [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128",
]
# Palo Alto zones that mean "outside". A source in one of these zones is external even when its
# address is private, and a destination in one of these zones is never ours.
DEFAULT_EXTERNAL_ZONES = ["untrust", "outside", "internet", "external", "wan"]
# Remote access and admin services. Probing several of these is more telling than walking 1-1024.
DEFAULT_ADMIN_PORTS = [21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986, 6379]


@dataclass
class Horizontal:
    """One outside source reaching many of our hosts (bay's Splunk search)."""
    window_seconds: int = 300
    more_than_hosts: int = 50


@dataclass
class Vertical:
    """One outside source trying many ports on one of our hosts (bay's Splunk search)."""
    window_seconds: int = 300
    more_than_ports: int = 20
    # The admin-port variant: this many distinct admin ports on one host fires on its own.
    min_admin_ports: int = 5


@dataclass
class ServiceSweep:
    """One port across many hosts: Zeek Simple Scan's "knock-knock" rule."""
    window_seconds: int = 900
    min_hosts: int = 20
    min_hosts_admin_port: int = 10


@dataclass
class Escalation:
    """Scan then connect: a flagged source later gets real data back from one of our hosts."""
    days_after: float = 7
    # Bytes our host must send back in one session for it to count as "reached".
    min_bytes_back: int = 1
    # Research scanners grab banners, so for them the bar is higher before an alert is raised.
    research_min_bytes_back: int = 10240


@dataclass
class PaloAlto:
    """How Palo Alto sessions count as failed. Defaults follow PentAIWatch."""
    deny_actions: list[str] = field(default_factory=lambda: ["deny", "drop", "reset", "block"])
    skip_subtypes: list[str] = field(default_factory=lambda: ["start"])
    # Allowed sessions whose application is one of these and got bytes back hit an open port
    # but carried no data (Zeek's equivalent is RSTO with nothing sent back).
    empty_apps: list[str] = field(default_factory=lambda: ["incomplete", "insufficient-data"])


@dataclass
class Config:
    internal_nets: list[str] = field(default_factory=lambda: list(DEFAULT_INTERNAL_NETS))
    external_zones: list[str] = field(default_factory=lambda: list(DEFAULT_EXTERNAL_ZONES))
    admin_ports: list[int] = field(default_factory=lambda: list(DEFAULT_ADMIN_PORTS))
    # Use the lists that ship with Garita (data/research_scanners.csv, data/known_bad.csv).
    bundled_lists: bool = True
    horizontal: Horizontal = field(default_factory=Horizontal)
    vertical: Vertical = field(default_factory=Vertical)
    service_sweep: ServiceSweep = field(default_factory=ServiceSweep)
    escalation: Escalation = field(default_factory=Escalation)
    paloalto: PaloAlto = field(default_factory=PaloAlto)

    def settings(self) -> dict:
        return _plain(self)


def _plain(obj):
    if is_dataclass(obj):
        return {f.name: _plain(getattr(obj, f.name)) for f in fields(obj)}
    if isinstance(obj, list):
        return list(obj)
    return obj


def _apply(obj, data: dict, where: str) -> None:
    names = {f.name: f for f in fields(obj)}
    for key, value in data.items():
        if key not in names:
            hint = ", ".join(sorted(names))
            raise UserError(f"{where}: unknown setting '{key}'. Known settings: {hint}")
        current = getattr(obj, key)
        if is_dataclass(current):
            if not isinstance(value, dict):
                raise UserError(f"{where}.{key}: expected a group of settings")
            _apply(current, value, f"{where}.{key}")
        elif isinstance(current, bool):
            if not isinstance(value, bool):
                raise UserError(f"{where}.{key}: expected true or false")
            setattr(obj, key, value)
        elif isinstance(current, (int, float)):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
                raise UserError(f"{where}.{key}: expected a number of 0 or more")
            setattr(obj, key, type(current)(value) if isinstance(current, float) else int(value))
        elif isinstance(current, list):
            if not isinstance(value, list):
                raise UserError(f"{where}.{key}: expected a list")
            setattr(obj, key, list(value))
        else:
            setattr(obj, key, value)


def load(path: str | None = None, overrides: dict | None = None) -> Config:
    cfg = Config()
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            raise UserError(f"cannot read settings file {path}: {exc}") from None
        if not isinstance(data, dict):
            raise UserError(f"{path}: expected a JSON object")
        _apply(cfg, data, "settings")
    if overrides:
        _apply(cfg, overrides, "settings")
    return cfg
