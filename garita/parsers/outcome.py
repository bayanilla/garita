"""What happened to one session, in words every rule shares.

``failed``      the probe got nothing: no answer, a reset from a closed port, or a firewall deny
``empty``       an open port answered but no data came back (a SYN scan hitting a listening port)
``answered``    real data came back
``backscatter`` replies to traffic someone else sent with a spoofed address: never a probe
``other``       not enough to tell

A probe is ``failed`` or ``empty``. Zeek states follow Zeek's conn.log documentation and the
old policy/misc/scan.zeek; Palo Alto follows PentAIWatch's reading of actions and packets.
"""
from __future__ import annotations

FAILED_STATES = {"S0", "REJ", "RSTOS0", "SH"}
BACKSCATTER_STATES = {"SHR", "RSTRH"}
OPENED_STATES = {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}


def zeek(proto: str, state: str, history: str, bytes_out: int | None, bytes_in: int | None,
         pkts_in: int | None) -> str:
    back = bytes_in or 0
    if proto == "tcp":
        if state in FAILED_STATES:
            return "failed"
        if state in BACKSCATTER_STATES:
            return "backscatter"
        if state == "OTH":
            if not back and not bytes_out and "S" not in (history or ""):
                return "backscatter"
            return "answered" if back else "other"
        if state in OPENED_STATES:
            return "answered" if back > 0 else "empty"
        if not state:
            return "answered" if back > 0 else "other"
        return "answered" if back > 0 else "other"
    # UDP and ICMP: did anything come back at all?
    if pkts_in is not None:
        return "answered" if pkts_in > 0 else "failed"
    return "answered" if back > 0 else "failed"


def paloalto(action: str, deny_actions: tuple[str, ...], bytes_in: int | None, pkts_in: int | None,
             app: str, empty_apps: set[str]) -> str:
    if action.startswith(deny_actions):
        return "failed"
    if pkts_in is not None and pkts_in <= 0:
        return "failed"
    if not bytes_in:
        return "failed"
    if app in empty_apps:
        return "empty"
    return "answered"
