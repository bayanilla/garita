"""Loads every session into one DuckDB table, ``flows``, and marks which side is ours.

Readers write rows to a temporary CSV, which DuckDB reads in one go: simple, and fast enough for
the first version. Sessions seen by both Zeek and the firewall are both kept; the rules count
distinct hosts and ports, so a session counted twice does not move any number.
"""
from __future__ import annotations

import csv
import ipaddress
import os
import tempfile

import duckdb

from . import parsers
from .errors import UserError
from .parsers import azureflow, generic, paloalto, vpcflow, zeek
from .parsers.common import FLOW_COLUMNS

TYPES = {"ts": "DOUBLE", "src_ip": "VARCHAR", "src_port": "INTEGER", "dst_ip": "VARCHAR",
         "dst_port": "INTEGER", "proto": "VARCHAR", "state": "VARCHAR", "history": "VARCHAR",
         "bytes_out": "BIGINT", "bytes_in": "BIGINT", "pkts_in": "BIGINT", "app": "VARCHAR",
         "src_zone": "VARCHAR", "dst_zone": "VARCHAR", "outcome": "VARCHAR", "sensor": "VARCHAR"}


def load(con: duckdb.DuckDBPyConnection, paths: list[str], cfg) -> dict:
    found = parsers.files(paths)
    if not found:
        raise UserError("no files found at " + ", ".join(paths))
    report = {"files": [], "ignored": [], "sessions": 0}
    # Every time in Garita is UTC. Without this DuckDB converts to the computer's own time zone,
    # and the report would label local times as UTC.
    con.execute("SET TimeZone = 'UTC'")
    fd, tmp = tempfile.mkstemp(prefix="garita_", suffix=".csv")
    try:
        with os.fdopen(fd, "w", newline="", encoding="utf-8") as out:
            w = csv.writer(out)
            for path in found:
                k = parsers.kind(path)
                if k is None:
                    report["ignored"].append(path)
                    continue
                stats: dict = {}
                rows = (zeek.read(path, stats) if k == "zeek" else vpcflow.read(path, stats) if k == "aws_vpc"
                        else azureflow.read(path, stats) if k == "azure_flow"
                        else generic.read(path, stats) if k == "generic"
                        else paloalto.read(path, stats, cfg.paloalto))
                for row in rows:
                    w.writerow(["" if v is None else v for v in row])
                report["files"].append({"path": path, "kind": k, **stats})
                report["sessions"] += stats.get("sessions", 0)
        if not report["files"]:
            raise UserError("none of the files could be read as network traffic. Garita needs a time, a source "
                            "address, a destination address and a destination port in each record")
        cols = ", ".join(f"'{c}': '{TYPES[c]}'" for c in FLOW_COLUMNS)
        con.execute(f"""CREATE OR REPLACE TABLE flows AS
            SELECT to_timestamp(ts)::TIMESTAMP AS t, * FROM read_csv('{tmp.replace("'", "''")}',
              header=false, columns={{{cols}}}, nullstr='', quote='"', escape='"')""")
    finally:
        os.unlink(tmp)
    _sides(con, cfg)
    return report


def _sides(con, cfg) -> None:
    """Table ipnet(ip, internal): our addresses vs everyone else's, decided once per address."""
    try:
        nets = [ipaddress.ip_network(n, strict=False) for n in cfg.internal_nets]
    except ValueError as exc:
        raise UserError(f"internal_nets: {exc}") from None
    ips = [r[0] for r in con.execute(
        "SELECT DISTINCT src_ip FROM flows UNION SELECT DISTINCT dst_ip FROM flows").fetchall()]
    rows = []
    for ip in ips:
        a = ipaddress.ip_address(ip)
        rows.append((ip, any(a.version == n.version and a in n for n in nets)))
    con.execute("CREATE OR REPLACE TABLE ipnet (ip VARCHAR PRIMARY KEY, internal BOOLEAN)")
    if rows:
        con.executemany("INSERT INTO ipnet VALUES (?, ?)", rows)
    zones = [z.lower() for z in cfg.external_zones]
    con.execute("CREATE OR REPLACE TEMP TABLE ext_zones AS SELECT unnest(?::VARCHAR[]) AS z", [zones])
    # inbound: an outside source talking to one of our hosts.
    con.execute("""CREATE OR REPLACE VIEW inbound AS
        SELECT f.* FROM flows f
        JOIN ipnet s ON s.ip = f.src_ip JOIN ipnet d ON d.ip = f.dst_ip
        WHERE (NOT s.internal OR f.src_zone IN (SELECT z FROM ext_zones))
          AND (d.internal OR (f.dst_zone IS NOT NULL AND f.dst_zone NOT IN (SELECT z FROM ext_zones)))""")
    con.execute("""CREATE OR REPLACE VIEW probes AS
        SELECT * FROM inbound WHERE outcome IN ('failed', 'empty')""")
