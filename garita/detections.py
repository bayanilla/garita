"""Detection queries for a SIEM, written from the traffic Garita just read.

Garita looks back at a folder of logs. A SIEM watches all the time. This module turns the same
rules into queries for Splunk (SPL), Elastic (ES|QL), Microsoft Sentinel (KQL) and Sigma, using:

* the field names found in the files (Zeek), or the platform's usual names for the product
  (Palo Alto, whose export headers are not what a SIEM stores);
* the internal ranges that really received traffic;
* the listed scanners that really showed up, as exclusions;
* thresholds the analyst picks from a table of how often each rule would have fired on this data.

SIEM queries count in fixed blocks of time, so every event is put into two overlapping windows
(the window length, stepped by half of it). The tuning table is computed the same way, so its
numbers describe the query, not Garita's own sliding window.

Nothing here was run against a live SIEM. Each query says which names to check.
"""
from __future__ import annotations

import ipaddress
import math
import re
import uuid

from .parsers.outcome import FAILED_STATES, OPENED_STATES

TOKEN = "__N__"  # replaced by the chosen threshold
PLATFORMS = [
    {"id": "splunk", "name": "Splunk (SPL)", "ext": "spl"},
    {"id": "esql", "name": "Elastic (ES|QL)", "ext": "esql"},
    {"id": "kusto", "name": "Sentinel (KQL)", "ext": "kql"},
    {"id": "sigma", "name": "Sigma", "ext": "yml"},
]
SENSOR_NAMES = {"zeek": "Zeek conn", "paloalto": "Palo Alto traffic", "aws_vpc": "AWS VPC flow logs",
                "azure_flow": "Azure flow logs", "generic": "Other logs"}
CANDIDATES = {"horizontal": [10, 25, 50, 100, 250], "vertical": [10, 20, 50, 100, 500],
              "admin_ports": [3, 5, 8, 10], "service_sweep": [10, 20, 50, 100]}
ATTACK = {"horizontal": ["T1595.001", "T1046"], "vertical": ["T1595.002", "T1046"],
          "admin_ports": ["T1595.002", "T1046"], "service_sweep": ["T1595.001", "T1046"],
          "scan_then_connect": ["T1595", "T1190", "T1133"]}


# ---- what the traffic showed -----------------------------------------------------------------

def _peaks(con, rule: str, cfg) -> tuple[list[tuple], int]:
    """Per source and day: its peak distinct count in two-way overlapping windows."""
    admin = sorted({int(p) for p in cfg.admin_ports}) or [0]
    if rule == "horizontal":
        w, what, grp, where = cfg.horizontal.window_seconds, "dst_ip", "", ""
    elif rule == "vertical":
        w, what, grp, where = cfg.vertical.window_seconds, "proto || '/' || dst_port", ", dst_ip", ""
    elif rule == "admin_ports":
        w, what, grp = cfg.vertical.window_seconds, "dst_port", ", dst_ip"
        where = f"WHERE proto = 'tcp' AND dst_port IN ({', '.join(map(str, admin))})"
    else:
        w, what, grp, where = cfg.service_sweep.window_seconds, "dst_ip", ", proto, dst_port", "WHERE dst_port IS NOT NULL"
    half = max(1, int(w) // 2)
    rows = con.execute(f"""
        WITH e AS (SELECT src_ip, {what} AS item {grp}, t,
                          unnest([floor(epoch(t) / {half}), floor(epoch(t) / {half}) - 1]) AS win
                   FROM probes {where}),
        c AS (SELECT src_ip {grp}, win, count(DISTINCT item) n, min(t) t FROM e GROUP BY ALL)
        SELECT src_ip, CAST(date_trunc('day', t) AS DATE), max(n) FROM c GROUP BY 1, 2""").fetchall()
    return rows, int(w)


def _valid(entry: dict, today: str) -> bool:
    """A research scanner, or an authorization that has not expired."""
    if entry["kind"] == "research":
        return True
    return entry["kind"] == "authorized" and not (entry.get("expires") and entry["expires"] < today)


def _today(con) -> str:
    end = con.execute("SELECT max(t) FROM flows").fetchone()[0]
    return end.date().isoformat() if end else "0000-00-00"


def _tuning(con, cfg, lists) -> dict:
    today = _today(con)
    span = con.execute("SELECT min(t), max(t) FROM flows").fetchone()
    days = max(1, math.ceil((span[1] - span[0]).total_seconds() / 86400)) if span[0] else 1
    defaults = {"horizontal": cfg.horizontal.more_than_hosts, "vertical": cfg.vertical.more_than_ports,
                "admin_ports": cfg.vertical.min_admin_ports, "service_sweep": cfg.service_sweep.min_hosts}
    known_cache: dict[str, bool] = {}

    def known(ip: str) -> bool:
        if ip not in known_cache:
            known_cache[ip] = any(_valid(lab, today) for lab in lists.match(ip))
        return known_cache[ip]

    out = {}
    for rule, cands in CANDIDATES.items():
        peaks, window = _peaks(con, rule, cfg)
        at_least = rule in ("admin_ports", "service_sweep")  # these two fire at N or more
        values = sorted(set(cands) | {int(defaults[rule])})
        low = min(values)
        peaks = [(s, d, n) for s, d, n in peaks if n >= low]
        rows = []
        for n in values:
            hit = [(s, d) for s, d, p in peaks if (p >= n if at_least else p > n)]
            srcs = {s for s, _ in hit}
            listed = {s for s in srcs if known(s)}
            unlisted_days = sum(1 for s, _ in hit if s not in listed)
            rows.append({"threshold": n, "sources": len(srcs - listed), "listed": len(listed),
                         "alerts": unlisted_days, "per_day": round(unlisted_days / days, 1)})
        out[rule] = {"window_seconds": window, "default": int(defaults[rule]), "at_least": at_least,
                     "unit": "ports" if rule in ("vertical", "admin_ports") else "hosts", "rows": rows}
    out["days"] = days
    return out


def _internal_seen(con, cfg) -> list[str]:
    """The internal ranges that really received inbound traffic, in the order they were given."""
    nets = [ipaddress.ip_network(n, strict=False) for n in cfg.internal_nets]
    used = []
    ips = [ipaddress.ip_address(r[0]) for r in con.execute("SELECT DISTINCT dst_ip FROM inbound").fetchall()]
    for n in nets:
        if any(a.version == n.version and a in n for a in ips):
            used.append(str(n))
    return used or [str(n) for n in nets if n.version == 4][:4]


def _excluded(con, lists) -> list[dict]:
    """Research and authorized scanner ranges that probed us in this data."""
    srcs = [ipaddress.ip_address(r[0]) for r in con.execute("SELECT DISTINCT src_ip FROM probes").fetchall()]
    seen: dict[str, dict] = {}
    today = _today(con)
    for e in lists.entries:
        if not _valid(e, today):
            continue
        net = e["net"]
        if str(net) in seen:
            continue
        if any(a.version == net.version and a in net for a in srcs):
            seen[str(net)] = {"range": str(net), "name": e["name"], "kind": e["kind"],
                              "expires": e.get("expires")}
    return sorted(seen.values(), key=lambda x: x["range"])


# ---- field names per platform and product --------------------------------------------------

def _zeek_names(files: list[dict]) -> dict:
    for f in files:
        if f.get("kind") == "zeek" and f.get("fields"):
            return {k: v for k, v in f["fields"].items() if v}
    return {}


def _fields(platform: str, sensor: str, files: list[dict]) -> dict:
    """src, dst, dport, proto, state/action, back (bytes back), pkts (packets back), app, time, source."""
    z = {"src": "id.orig_h", "dst": "id.resp_h", "dport": "id.resp_p", "proto": "proto", "state": "conn_state",
         "in": "resp_bytes", "pin": "resp_pkts"}
    z.update(_zeek_names(files))
    if sensor == "zeek":
        if platform == "splunk":
            return {"source": "index=<your_zeek_index> sourcetype=<your_zeek_conn_sourcetype>", "src": z["src"],
                    "dst": z["dst"], "dport": z["dport"], "proto": z["proto"], "state": z["state"],
                    "back": z["in"], "pkts": z["pin"], "time": "_time", "from_files": True}
        if platform == "esql":
            return {"source": "logs-zeek.connection-*", "src": "source.ip", "dst": "destination.ip",
                    "dport": "destination.port", "proto": "network.transport", "state": "zeek.connection.state",
                    "back": "destination.bytes", "pkts": "destination.packets", "time": "@timestamp"}
        if platform == "kusto":
            k = {n: v.replace(".", "_") for n, v in z.items()}
            return {"source": "<YourZeekConnTable>", "src": k["src"], "dst": k["dst"], "dport": k["dport"],
                    "proto": k["proto"], "state": k["state"], "back": k["in"], "pkts": k["pin"],
                    "time": "TimeGenerated", "from_files": True}
        return {"src": z["src"], "dst": z["dst"], "dport": z["dport"], "proto": z["proto"], "state": z["state"],
                "from_files": True}
    if sensor == "aws_vpc":
        # One record per direction in a SIEM, so "data" is what the source itself sent in an accepted flow.
        if platform == "splunk":
            return {"source": "index=<your_aws_index> sourcetype=aws:cloudwatchlogs:vpcflow", "src": "src_ip",
                    "dst": "dest_ip", "dport": "dest_port", "proto": "protocol", "state": "vpcflow_action",
                    "back": "bytes", "back_expr": "if(packets>3, bytes, 0)", "allow": ["accept", "allowed"],
                    "time": "_time"}
        if platform == "esql":
            return {"source": "logs-aws.vpcflow-*", "src": "source.ip", "dst": "destination.ip",
                    "dport": "destination.port", "proto": "network.transport", "state": "aws.vpcflow.action",
                    "back": "network.bytes", "back_expr": "CASE(network.packets > 3, network.bytes, 0)",
                    "allow": ["accept", "allowed"], "time": "@timestamp"}
        if platform == "kusto":
            return {"source": "AWSVPCFlow", "src": "SrcAddr", "dst": "DstAddr", "dport": "DstPort",
                    "proto": "Protocol", "state": "Action", "back": "Bytes",
                    "proto_expr": 'case(Protocol == 6, "tcp", Protocol == 17, "udp", tostring(Protocol))',
                    "back_expr": "iff(Packets > 3, tolong(Bytes), 0)", "allow": ["accept", "allowed"],
                    "time": "TimeGenerated"}
        return {"src": "srcaddr", "dst": "dstaddr", "dport": "dstport", "proto": "protocol", "state": "action",
                "deny": ["REJECT"], "logsource": "    product: aws\n    service: vpcflow"}
    if sensor == "azure_flow":
        if platform == "splunk":
            return {"source": "index=<your_azure_index> sourcetype=mscs:nsg:flow", "src": "src_ip", "dst": "dest_ip",
                    "dport": "dest_port", "proto": "transport", "state": "action", "back": "bytes_in",
                    "allow": ["a", "allow", "allowed"], "time": "_time"}
        if platform == "esql":
            return {"source": "logs-azure_network_watcher_vnet.log-*, logs-azure_network_watcher_nsg.log-*",
                    "src": "source.ip", "dst": "destination.ip", "dport": "destination.port",
                    "proto": "network.transport", "state": "event.type", "back": "destination.bytes",
                    "allow": ["allowed", "allow"], "time": "@timestamp"}
        if platform == "kusto":
            return {"source": "NTANetAnalytics", "src": "SrcIp", "dst": "DestIp", "dport": "DestPort",
                    "proto": "L4Protocol", "state": "FlowStatus", "back": "BytesDestToSrc",
                    "src_expr": 'iff(isnotempty(SrcIp), SrcIp, tostring(split(SrcPublicIps, "|")[0]))',
                    "proto_expr": 'case(L4Protocol == "T", "tcp", L4Protocol == "U", "udp", tolower(L4Protocol))',
                    "pre": '| where SubType == "FlowLog"', "allow": ["a", "allowed"], "time": "TimeGenerated"}
        return {"src": "src_ip", "dst": "dst_ip", "dport": "dst_port", "proto": "protocol", "state": "action",
                "deny": ["D", "Denied"], "logsource": "    product: azure\n    service: networkwatcher"}
    if sensor == "generic":
        return _generic_fields(platform, files)
    if platform == "splunk":
        return {"source": "index=<your_firewall_index> sourcetype=pan:traffic", "src": "src_ip", "dst": "dest_ip",
                "dport": "dest_port", "proto": "transport", "state": "action", "back": "bytes_in",
                "pkts": "packets_in", "app": "app", "time": "_time"}
    if platform == "esql":
        return {"source": "logs-panw.panos-*", "src": "source.ip", "dst": "destination.ip",
                "dport": "destination.port", "proto": "network.transport", "state": "event.action",
                "back": "destination.bytes", "pkts": "destination.packets", "app": "network.application",
                "time": "@timestamp"}
    if platform == "kusto":
        return {"source": "CommonSecurityLog", "src": "SourceIP", "dst": "DestinationIP", "dport": "DestinationPort",
                "proto": "Protocol", "state": "DeviceAction", "back": "ReceivedBytes", "app": "ApplicationProtocol",
                "time": "TimeGenerated"}
    return {"src": "src_ip", "dst": "dst_ip", "dport": "dst_port", "proto": "protocol", "state": "action"}


def _generic_fields(platform: str, files: list[dict]) -> dict:
    """For logs read by the general reader: the column names found in the file itself."""
    from .parsers.generic import denied
    seen = next((x for x in files if x.get("kind") == "generic" and x.get("fields")), {})
    cols = seen.get("fields") or {}

    def name(k, placeholder):
        v = cols.get(k)
        return placeholder if not v or v.startswith("column ") else v
    actions = seen.get("actions") or []
    f = {"src": name("src", "<source_ip_field>"), "dst": name("dst", "<destination_ip_field>"),
         "dport": name("dport", "<destination_port_field>"), "generic": True,
         "state": name("action", "<action_field>") if "action" in cols else None,
         "back": name("bytes_in", "<bytes_back_field>") if "bytes_in" in cols else None,
         "allow": sorted({a.lower() for a in actions if not denied(a)}) or ["allow", "allowed", "accept", "permit"],
         "deny": sorted({a for a in actions if denied(a)}) or ["deny", "drop", "reject", "block"],
         "logsource": "    category: firewall"}
    proto = name("proto", "<protocol_field>") if "proto" in cols else None
    f["proto"] = proto or "proto"
    if platform == "splunk":
        f.update(source="index=<your_index> sourcetype=<your_sourcetype>", time="_time")
        if not proto:
            f["proto_expr"] = '"tcp"'
        if not f["back"]:
            f["back_expr"] = "0"
    elif platform == "esql":
        f.update(source="<your-index-pattern>", time="@timestamp")
        if not proto:
            f["pre"] = '| EVAL proto = "tcp"'
        if not f["back"]:
            f["back_expr"] = "0"
    elif platform == "kusto":
        f.update(source="<YourTable>", time="TimeGenerated")
        if not proto:
            f["proto_expr"] = '"tcp"'
        if not f["back"]:
            f["back_expr"] = "tolong(0)"
    return f


def _generic_probe(f: dict, state: str, style: str) -> str:
    """A probe, from whichever of the action and bytes-back columns the log has."""
    allow = _q(f["allow"])
    parts = []
    if f.get("state"):
        parts.append({"spl": f"NOT in(lower({state}), {allow})", "esql": f"TO_LOWER({state}) NOT IN ({allow})",
                      "kql": f"state !in~ ({allow})"}[style])
    if f.get("back"):
        parts.append({"spl": "back=0", "esql": "back == 0", "kql": "back == 0"}[style])
    joiner = " or " if style == "kql" else " OR "
    return joiner.join(parts) or {"spl": "true()", "esql": "true", "kql": "true"}[style]


def _check_note(platform: str, sensor: str, f: dict, files: list[dict]) -> str:
    if sensor == "generic":
        seen = next((x for x in files if x.get("kind") == "generic" and x.get("fields")), {})
        got = seen.get("fields") or {}
        if any(v.startswith("column ") for v in got.values()):
            return ("This log has no column names, so the query has placeholders in angle brackets. Put in the "
                    "field names your SIEM gives this log. Set the index, sourcetype or table too.")
        used = ", ".join(str(got[k]) for k in ("src", "dst", "dport", "action", "bytes_in") if got.get(k))
        missing = [n for k, n in (("action", "an action"), ("bytes_in", "a bytes-back")) if k not in got]
        tail = (" The log has no " + " or ".join(missing) + " column, so the probe test is looser." if missing else "")
        return (f"Field names are the ones in your file ({used}); a SIEM may rename them when it parses this log. "
                f"Set the index, sourcetype or table.{tail}")
    if sensor == "zeek" and f.get("from_files"):
        where = {"splunk": "Set your index and sourcetype.", "kusto": "Set your table name; Sentinel custom "
                 "tables often add a suffix such as _s or _d to each column.", "sigma": ""}[platform]
        return ("Field names are the ones in your Zeek files " + f"({f['src']}, {f['dst']}, {f['dport']}, "
                f"{f['state']}). {where}").strip()
    if sensor == "zeek":
        return ("Field names are Elastic's (ECS) for the Zeek integration; your files call them "
                f"{_zeek_names(files).get('src', 'id.orig_h')} and so on. Check the index pattern.")
    if sensor == "aws_vpc":
        usual = {"splunk": "the Splunk Add-on for AWS", "esql": "Elastic's AWS integration",
                 "kusto": "Sentinel's AWSVPCFlow table", "sigma": "the flow log's own field names"}[platform]
        return (f"Field names are {usual if platform == 'sigma' else 'the usual ones for ' + usual}. A SIEM holds one "
                "record per direction, so a probe is a rejected record or one of 3 packets or fewer, and \"data\" is "
                "what the source itself sent in an accepted flow. Check the names.")
    if sensor == "azure_flow":
        usual = {"splunk": "the Splunk Add-on for Microsoft Cloud Services",
                 "esql": "Elastic's Azure Network Watcher integrations",
                 "kusto": "Traffic Analytics (the NTANetAnalytics table)", "sigma": "placeholders"}[platform]
        return (f"Azure flow tuples carry no field names, so these are {'' if platform == 'sigma' else 'the usual ones for '}"
                f"{usual}. This is the least certain mapping here: check every name before use.")
    seen = next((x["fields"] for x in files if x.get("kind") == "paloalto" and x.get("fields")), None)
    usual = {"splunk": "the Splunk Add-on for Palo Alto Networks", "esql": "Elastic's Palo Alto integration",
             "kusto": "Sentinel's CommonSecurityLog table", "sigma": "Sigma's firewall category"}[platform]
    tail = (f" Your export calls them '{seen.get('source')}', '{seen.get('destination')}' and "
            f"'{seen.get('action')}'." if seen else "")
    return f"Field names are the usual ones for {usual}; a SIEM does not keep the export's column titles.{tail} Check them."


# ---- small helpers -------------------------------------------------------------------------

def _q(values) -> str:
    return ", ".join(f'"{v}"' for v in values)


def _v4(nets: list[str]) -> list[str]:
    return [n for n in nets if ":" not in n]


def _mins(seconds: int) -> str:
    return f"{seconds // 60} min" if seconds % 60 == 0 else f"{seconds} s"


# ---- Splunk ---------------------------------------------------------------------------------

def _spl_field(name: str) -> str:
    return f"'{name}'" if any(c in name for c in ".-: ") else name


def _spl_base(f: dict, sensor: str, internal, excluded, lookback: str) -> list[str]:
    proto = f.get("proto_expr") if f.get("generic") and f.get("proto_expr") else f"lower({_spl_field(f['proto'])})"
    lines = [f"{f['source']} earliest=-{lookback} latest=now",
             f"| eval src={_spl_field(f['src'])}, dst={_spl_field(f['dst'])}, dport={_spl_field(f['dport'])}, "
             f"proto={proto}, back=coalesce({f.get('back_expr') or _spl_field(f['back'])}, 0)"]
    ours = " OR ".join(f'cidrmatch("{n}", dst)' for n in internal)
    theirs = " OR ".join(f'cidrmatch("{n}", src)' for n in internal)
    lines.append(f"| where ({ours}) AND NOT ({theirs})")
    if excluded:
        lines.append("| where NOT (" + " OR ".join(f'cidrmatch("{e["range"]}", src)' for e in excluded) + ")")
    return lines


def _spl_probe(f: dict, sensor: str) -> str:
    if sensor == "zeek":
        st = _spl_field(f["state"])
        return (f"in({st}, {_q(sorted(FAILED_STATES))}) OR (in({st}, {_q(sorted(OPENED_STATES))}) AND back=0)")
    if f.get("generic"):
        return _generic_probe(f, _spl_field(f["state"] or ""), "spl")
    st = _spl_field(f["state"])
    allow = f.get("allow") or ["allow", "allowed"]
    app = f' OR in({_spl_field(f["app"])}, "incomplete", "insufficient-data")' if f.get("app") else ""
    return f'NOT in(lower({st}), {_q(allow)}) OR back=0{app}'


def _spl(rule: str, f: dict, sensor: str, ctx: dict) -> str | None:
    if rule == "scan_then_connect" and f.get("generic") and not f.get("back"):
        return None  # nothing in this log says data came back
    w = ctx["tuning"].get(rule, {}).get("window_seconds", 300)
    half = max(1, w // 2)
    base = _spl_base(f, sensor, ctx["internal"], ctx["excluded"], f"{max(15, 3 * w // 60)}m")
    probe = _spl_probe(f, sensor)
    win = [f"| eval slot=floor(_time/{half})", "| eval win=mvappend(slot, slot-1)", "| mvexpand win"]
    tail = "| convert ctime(first_seen) ctime(last_seen)"
    if rule == "horizontal":
        body = [f"| where {probe}", *win,
                "| stats dc(dst) AS hosts min(_time) AS first_seen max(_time) AS last_seen BY src win",
                f"| where hosts > {TOKEN}",
                "| stats max(hosts) AS peak_hosts min(first_seen) AS first_seen max(last_seen) AS last_seen BY src"]
    elif rule == "vertical":
        body = [f"| where {probe}", '| eval svc=proto."/".dport', *win,
                "| stats dc(svc) AS ports min(_time) AS first_seen max(_time) AS last_seen BY src dst win",
                f"| where ports > {TOKEN}",
                "| stats max(ports) AS peak_ports min(first_seen) AS first_seen max(last_seen) AS last_seen BY src dst"]
    elif rule == "admin_ports":
        body = [f"| where ({probe}) AND proto=\"tcp\" AND in(dport, {', '.join(map(str, ctx['admin']))})", *win,
                "| stats dc(dport) AS admin_ports values(dport) AS ports min(_time) AS first_seen "
                "max(_time) AS last_seen BY src dst win",
                f"| where admin_ports >= {TOKEN}",
                "| stats max(admin_ports) AS peak_admin_ports values(ports) AS ports min(first_seen) AS first_seen "
                "max(last_seen) AS last_seen BY src dst"]
    elif rule == "service_sweep":
        body = [f"| where {probe}", *win,
                "| stats dc(dst) AS hosts min(_time) AS first_seen max(_time) AS last_seen BY src proto dport win",
                f"| where hosts >= {TOKEN}",
                "| stats max(hosts) AS peak_hosts min(first_seen) AS first_seen max(last_seen) AS last_seen "
                "BY src proto dport"]
    else:
        base = _spl_base(f, sensor, ctx["internal"], ctx["excluded"], "24h")
        body = [f"| eval probe=if({probe}, 1, 0)",
                f"| eval hit=if(probe=0 AND back>={ctx['min_back']}, 1, 0)",
                "| stats min(eval(if(probe=1, _time, null()))) AS first_probe "
                "dc(eval(if(probe=1, dst, null()))) AS hosts_probed dc(eval(if(probe=1, dport, null()))) AS ports_probed "
                "max(eval(if(hit=1, _time, null()))) AS last_data sum(eval(if(hit=1, back, 0))) AS bytes_back "
                "values(eval(if(hit=1, dst, null()))) AS reached BY src",
                f"| where (hosts_probed > {ctx['h']} OR ports_probed > {ctx['p']}) AND last_data > first_probe",
                "| convert ctime(first_probe) ctime(last_data)"]
        tail = "| sort - bytes_back"
    return "\n".join(base + body + [tail])


# ---- Elastic ES|QL --------------------------------------------------------------------------

def _esql_col(name: str) -> str:
    return name if re.fullmatch(r"[A-Za-z_@][\w.@]*", name) or name.startswith("<") else "`" + name + "`"


def _esql_probe(f: dict, sensor: str) -> str:
    if sensor == "zeek":
        return (f"{f['state']} IN ({_q(sorted(FAILED_STATES))}) OR ({f['state']} IN ({_q(sorted(OPENED_STATES))}) "
                f"AND back == 0)")
    if f.get("generic"):
        return _generic_probe(f, _esql_col(f["state"] or ""), "esql")
    allow = f.get("allow") or ["allow", "allowed"]
    app = f' OR {f["app"]} IN ("incomplete", "insufficient-data")' if f.get("app") else ""
    return f'TO_LOWER({f["state"]}) NOT IN ({_q(allow)}) OR back == 0{app}'


def _esql(rule: str, f: dict, sensor: str, ctx: dict) -> str | None:
    if f.get("generic"):
        if rule == "scan_then_connect" and not f.get("back"):
            return None
        f = {**f, **{k: _esql_col(f[k]) for k in ("src", "dst", "dport", "proto") if f.get(k)}}
        if f.get("back"):
            f["back"] = _esql_col(f["back"])
    w = ctx["tuning"].get(rule, {}).get("window_seconds", 300)
    half_ms = max(1, w // 2) * 1000
    look = "24 hours" if rule == "scan_then_connect" else f"{max(15, 3 * w // 60)} minutes"
    lines = [f"FROM {f['source']}", f"| WHERE @timestamp > NOW() - {look}",
             f"| WHERE CIDR_MATCH({f['dst']}, {_q(ctx['internal'])}) AND NOT CIDR_MATCH({f['src']}, {_q(ctx['internal'])})"]
    if ctx["excluded"]:
        lines.append(f"| WHERE NOT CIDR_MATCH({f['src']}, {_q(e['range'] for e in ctx['excluded'])})")
    if f.get("generic") and f.get("pre"):
        lines.append(f["pre"])
    lines.append(f"| EVAL back = COALESCE({f.get('back_expr') or f['back']}, 0)")
    probe = _esql_probe(f, sensor)
    win = [f"| EVAL slot = TO_LONG(@timestamp) / {half_ms}", "| EVAL win = MV_APPEND(slot, slot - 1)", "| MV_EXPAND win"]
    src, dst, dport, proto = f["src"], f["dst"], f["dport"], f["proto"]
    if rule == "horizontal":
        lines += [f"| WHERE {probe}", *win,
                  f"| STATS hosts = COUNT_DISTINCT({dst}), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) "
                  f"BY {src}, win",
                  f"| WHERE hosts > {TOKEN}",
                  f"| STATS peak_hosts = MAX(hosts), first_seen = MIN(first_seen), last_seen = MAX(last_seen) BY {src}",
                  "| SORT peak_hosts DESC"]
    elif rule == "vertical":
        lines += [f"| WHERE {probe}", f'| EVAL svc = CONCAT({proto}, "/", TO_STRING({dport}))', *win,
                  f"| STATS ports = COUNT_DISTINCT(svc), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) "
                  f"BY {src}, {dst}, win",
                  f"| WHERE ports > {TOKEN}",
                  f"| STATS peak_ports = MAX(ports), first_seen = MIN(first_seen), last_seen = MAX(last_seen) "
                  f"BY {src}, {dst}",
                  "| SORT peak_ports DESC"]
    elif rule == "admin_ports":
        lines += [f'| WHERE ({probe}) AND {proto} == "tcp" AND {dport} IN ({", ".join(map(str, ctx["admin"]))})', *win,
                  f"| STATS admin_ports = COUNT_DISTINCT({dport}), ports = VALUES({dport}), first_seen = MIN(@timestamp), "
                  f"last_seen = MAX(@timestamp) BY {src}, {dst}, win",
                  f"| WHERE admin_ports >= {TOKEN}",
                  f"| STATS peak_admin_ports = MAX(admin_ports), first_seen = MIN(first_seen), "
                  f"last_seen = MAX(last_seen) BY {src}, {dst}",
                  "| SORT peak_admin_ports DESC"]
    elif rule == "service_sweep":
        lines += [f"| WHERE {probe}", *win,
                  f"| STATS hosts = COUNT_DISTINCT({dst}), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) "
                  f"BY {src}, {proto}, {dport}, win",
                  f"| WHERE hosts >= {TOKEN}",
                  f"| STATS peak_hosts = MAX(hosts), first_seen = MIN(first_seen), last_seen = MAX(last_seen) "
                  f"BY {src}, {proto}, {dport}",
                  "| SORT peak_hosts DESC"]
    else:
        lines += [f"| EVAL is_probe = {probe}",
                  f"| EVAL is_hit = NOT is_probe AND back >= {ctx['min_back']}",
                  f"| EVAL probe_time = CASE(is_probe, @timestamp), probe_host = CASE(is_probe, {dst}), "
                  f"probe_port = CASE(is_probe, {dport})",
                  f"| EVAL hit_time = CASE(is_hit, @timestamp), hit_bytes = CASE(is_hit, back, 0), "
                  f"hit_host = CASE(is_hit, {dst})",
                  "| STATS first_probe = MIN(probe_time), hosts_probed = COUNT_DISTINCT(probe_host), "
                  "ports_probed = COUNT_DISTINCT(probe_port), last_data = MAX(hit_time), bytes_back = SUM(hit_bytes), "
                  f"reached = VALUES(hit_host) BY {src}",
                  f"| WHERE (hosts_probed > {ctx['h']} OR ports_probed > {ctx['p']}) AND last_data > first_probe",
                  "| SORT bytes_back DESC"]
    return "\n".join(lines)


# ---- Sentinel KQL ---------------------------------------------------------------------------

def _kql_col(name: str) -> str:
    return f"['{name}']" if any(c in name for c in ".-: ") else name


def _kql_probe(f: dict, sensor: str) -> str:
    if sensor == "zeek":
        return (f"state in ({_q(sorted(FAILED_STATES))}) or (state in ({_q(sorted(OPENED_STATES))}) and back == 0)")
    if f.get("generic"):
        return _generic_probe(f, "state", "kql")
    allow = f.get("allow") or ["allow", "allowed"]
    app = ' or app in~ ("incomplete", "insufficient-data")' if f.get("app") else ""
    return f'state !in~ ({_q(allow)}) or back == 0{app}'


def _kql(rule: str, f: dict, sensor: str, ctx: dict) -> str | None:
    if rule == "scan_then_connect" and f.get("generic") and not f.get("back"):
        return None
    w = ctx["tuning"].get(rule, {}).get("window_seconds", 300)
    half = max(1, w // 2)
    look = "24h" if rule == "scan_then_connect" else f"{max(15, 3 * w // 60)}m"
    lines = [f"let internal = dynamic([{_q(_v4(ctx['internal']))}]);"]
    if ctx["excluded"]:
        lines.append(f"let listed_scanners = dynamic([{_q(_v4([e['range'] for e in ctx['excluded']]))}]);")
    lines += [f["source"], f"| where TimeGenerated > ago({look})"]
    if sensor == "paloalto":
        lines.append('| where DeviceVendor == "Palo Alto Networks" and Activity == "TRAFFIC"')
    if f.get("pre") and not f.get("generic"):
        lines.append(f["pre"])
    src = f.get("src_expr") or f"tostring({_kql_col(f['src'])})"
    proto = f.get("proto_expr") or f"tolower(tostring({_kql_col(f['proto'])}))"
    back = f.get("back_expr") or f"tolong(coalesce({_kql_col(f['back'])}, 0))"
    ext = (f"| extend src = {src}, dst = tostring({_kql_col(f['dst'])}), "
           f"dport = toint({_kql_col(f['dport'])}), proto = {proto}, "
           + (f"state = tostring({_kql_col(f['state'])}), " if f.get("state") else "") + f"back = {back}")
    if f.get("app"):
        ext += f", app = tostring({_kql_col(f['app'])})"
    lines += [ext, "| where ipv4_is_in_any_range(dst, internal) and not(ipv4_is_in_any_range(src, internal))"]
    if ctx["excluded"]:
        lines.append("| where not(ipv4_is_in_any_range(src, listed_scanners))")
    probe = _kql_probe(f, sensor)
    win = [f"| extend slot = bin(TimeGenerated, {half}s)", f"| extend win = pack_array(slot, slot - {half}s)",
           "| mv-expand win to typeof(datetime)"]
    if rule == "horizontal":
        lines += [f"| where {probe}", *win,
                  "| summarize hosts = count_distinct(dst), first_seen = min(TimeGenerated), "
                  "last_seen = max(TimeGenerated) by src, win",
                  f"| where hosts > {TOKEN}",
                  "| summarize peak_hosts = max(hosts), first_seen = min(first_seen), last_seen = max(last_seen) by src",
                  "| order by peak_hosts desc"]
    elif rule == "vertical":
        lines += [f"| where {probe}", '| extend svc = strcat(proto, "/", dport)', *win,
                  "| summarize ports = count_distinct(svc), first_seen = min(TimeGenerated), "
                  "last_seen = max(TimeGenerated) by src, dst, win",
                  f"| where ports > {TOKEN}",
                  "| summarize peak_ports = max(ports), first_seen = min(first_seen), last_seen = max(last_seen) "
                  "by src, dst",
                  "| order by peak_ports desc"]
    elif rule == "admin_ports":
        lines += [f'| where ({probe}) and proto == "tcp" and dport in ({", ".join(map(str, ctx["admin"]))})', *win,
                  "| summarize admin_ports = count_distinct(dport), ports = make_set(dport), "
                  "first_seen = min(TimeGenerated), last_seen = max(TimeGenerated) by src, dst, win",
                  f"| where admin_ports >= {TOKEN}",
                  "| summarize peak_admin_ports = max(admin_ports), first_seen = min(first_seen), "
                  "last_seen = max(last_seen) by src, dst",
                  "| order by peak_admin_ports desc"]
    elif rule == "service_sweep":
        lines += [f"| where {probe}", *win,
                  "| summarize hosts = count_distinct(dst), first_seen = min(TimeGenerated), "
                  "last_seen = max(TimeGenerated) by src, proto, dport, win",
                  f"| where hosts >= {TOKEN}",
                  "| summarize peak_hosts = max(hosts), first_seen = min(first_seen), last_seen = max(last_seen) "
                  "by src, proto, dport",
                  "| order by peak_hosts desc"]
    else:
        lines += [f"| extend is_probe = ({probe})",
                  f"| extend is_hit = not(is_probe) and back >= {ctx['min_back']}",
                  "| summarize first_probe = minif(TimeGenerated, is_probe), hosts_probed = dcountif(dst, is_probe), "
                  "ports_probed = dcountif(dport, is_probe), last_data = maxif(TimeGenerated, is_hit), "
                  "bytes_back = sumif(back, is_hit), reached = make_set_if(dst, is_hit) by src",
                  f"| where (hosts_probed > {ctx['h']} or ports_probed > {ctx['p']}) and last_data > first_probe",
                  "| order by bytes_back desc"]
    return "\n".join(lines)


# ---- Sigma ----------------------------------------------------------------------------------

def _yaml_list(values, indent: int) -> str:
    pad = " " * indent
    return "\n".join(f"{pad}- '{v}'" if isinstance(v, str) else f"{pad}- {v}" for v in values)


def _sigma(rule: str, f: dict, sensor: str, ctx: dict) -> str | None:
    if rule == "scan_then_connect" or (f.get("generic") and not f.get("state")):
        return None
    t = ctx["tuning"][rule]
    name = f"garita_{sensor}_{rule}_probe"
    uid = lambda s: str(uuid.uuid5(uuid.NAMESPACE_URL, "garita/" + s))  # noqa: E731
    logsource = ("    product: zeek\n    service: conn" if sensor == "zeek"
                 else f.get("logsource") or "    category: firewall\n    product: paloalto")
    if sensor == "zeek":
        sel = f"        {f['state']}:\n{_yaml_list(sorted(FAILED_STATES), 12)}"
    else:
        deny = f.get("deny") or ["deny", "drop", "reset-both", "reset-client", "reset-server"]
        sel = f"        {f['state']}:\n{_yaml_list(deny, 12)}"
    extra, cond_extra = "", ""
    if rule == "admin_ports":
        extra = f"    admin:\n        {f['dport']}:\n{_yaml_list(ctx['admin'], 12)}\n"
        cond_extra = " and admin"
    excl, cond_excl = "", ""
    if ctx["excluded"]:
        excl = f"    listed_scanners:\n        {f['src']}|cidr:\n{_yaml_list([e['range'] for e in ctx['excluded']], 12)}\n"
        cond_excl = " and not listed_scanners"
    group = {"horizontal": [f["src"]], "vertical": [f["src"], f["dst"]], "admin_ports": [f["src"], f["dst"]],
             "service_sweep": [f["src"], f["dport"]]}[rule]
    field = f["dst"] if rule in ("horizontal", "service_sweep") else f["dport"]
    op = "gte" if t["at_least"] else "gt"
    titles = {"horizontal": "Horizontal scan", "vertical": "Vertical scan", "admin_ports": "Admin port probe",
              "service_sweep": "Service sweep"}
    tags = "\n".join(f"    - attack.{x.lower()}" for x in ATTACK[rule])
    return f"""title: Garita {titles[rule]} probe from outside ({SENSOR_NAMES[sensor]})
id: {uid(name)}
name: {name}
status: experimental
description: A failed inbound probe from an outside address. Base rule for the correlation below.
author: Garita
logsource:
{logsource}
detection:
    probe:
{sel}
    to_internal:
        {f['dst']}|cidr:
{_yaml_list(ctx['internal'], 12)}
    from_internal:
        {f['src']}|cidr:
{_yaml_list(ctx['internal'], 12)}
{extra}{excl}    condition: probe and to_internal and not from_internal{cond_extra}{cond_excl}
level: informational
---
title: Garita {titles[rule]} from outside ({SENSOR_NAMES[sensor]})
id: {uid(name + '/correlation')}
status: experimental
description: One outside address probing many distinct {t['unit']} within {_mins(t['window_seconds'])}.
author: Garita
tags:
{tags}
correlation:
    type: value_count
    rules:
        - {name}
    group-by:
{_yaml_list(group, 8).replace("'", "")}
    timespan: {t['window_seconds']}s
    condition:
        field: {field}
        {op}: {TOKEN}
level: medium
"""


# ---- putting it together ---------------------------------------------------------------------

RULES = [
    ("horizontal", "Horizontal scan", "One outside address probing many of your hosts."),
    ("vertical", "Vertical scan", "One outside address probing many ports on one host."),
    ("admin_ports", "Admin port probe", "One outside address trying several remote-access or admin ports on one host."),
    ("service_sweep", "Service sweep", "One outside address trying the same port across many hosts, slower than a horizontal scan."),
    ("scan_then_connect", "Scan then connect", "An outside address that probed widely and afterwards got real data back from one of your hosts."),
]
_WRITERS = {"splunk": _spl, "esql": _esql, "kusto": _kql, "sigma": _sigma}


def build(con, cfg, lists, files: list[dict]) -> dict:
    sensors = sorted({f["kind"] for f in files if f.get("kind") in SENSOR_NAMES})
    tuning = _tuning(con, cfg, lists)
    ctx = {"internal": _internal_seen(con, cfg), "excluded": _excluded(con, lists), "tuning": tuning,
           "admin": sorted({int(p) for p in cfg.admin_ports}), "min_back": int(cfg.escalation.min_bytes_back),
           "h": int(cfg.horizontal.more_than_hosts), "p": int(cfg.vertical.more_than_ports)}
    rules = []
    for rid, title, what in RULES:
        queries: dict[str, dict] = {}
        for p in PLATFORMS:
            for s in sensors:
                text = _WRITERS[p["id"]](rid, _fields(p["id"], s, files), s, ctx)
                if text:
                    queries.setdefault(p["id"], {})[s] = text
        rules.append({"id": rid, "title": title, "what": what, "attack": ATTACK[rid], "queries": queries,
                      "tunable": rid in tuning})
    notes = {p["id"]: {s: _check_note(p["id"], s, _fields(p["id"], s, files), files) for s in sensors}
             for p in PLATFORMS}
    return {"platforms": PLATFORMS, "sensors": [{"id": s, "name": SENSOR_NAMES[s]} for s in sensors],
            "internal": ctx["internal"], "excluded": ctx["excluded"], "tuning": tuning, "rules": rules,
            "notes": notes, "token": TOKEN,
            "caveats": [
                "Not run against a live SIEM: test each query before you schedule it.",
                "SIEM queries count in fixed, overlapping time blocks, so counts can differ slightly from this report.",
                "Scan then connect is a simpler test here than in the report: it looks at the whole search period.",
                "Sigma covers the four counting rules only, and counts refused or dropped probes only.",
                "Sentinel queries match IPv4 ranges only.",
            ]}


_COMMENT = {"spl": ("```", "```"), "esql": ("// ", ""), "kql": ("// ", ""), "yml": ("# ", "")}


def write_files(det: dict, folder: str) -> list[str]:
    """One file per platform, product and rule, with the default thresholds filled in."""
    import os
    written = []
    for p in det["platforms"]:
        for rule in det["rules"]:
            for sensor, text in rule["queries"].get(p["id"], {}).items():
                n = det["tuning"].get(rule["id"], {}).get("default", "")
                a, b = _COMMENT[p["ext"]]
                head = [f"Garita: {rule['title']} ({SENSOR_NAMES[sensor]}). {rule['what']}",
                        det["notes"][p["id"]][sensor], det["caveats"][0]]
                if p["ext"] == "spl":
                    header = "\n".join(f"{a}{h}{b}" for h in head)
                    body = text.split("\n", 1)
                    out = body[0] + "\n" + header + ("\n" + body[1] if len(body) > 1 else "")
                else:
                    out = "\n".join(f"{a}{h}" for h in head) + "\n" + text
                d = os.path.join(folder, p["id"])
                os.makedirs(d, exist_ok=True)
                path = os.path.join(d, f"{sensor}_{rule['id']}.{p['ext']}")
                with open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(out.replace(TOKEN, str(n)).rstrip("\n") + "\n")
                written.append(path)
    return written
