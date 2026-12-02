"""The scan rules, the scan-then-connect check, and the tiers.

Every rule counts DISTINCT targets among PROBES (failed or empty sessions from an outside source
to one of our hosts), in a SLIDING window: for each probe, the window is the N seconds before it.
A burst that straddles a clock boundary is therefore counted whole, and retries never inflate a
count. Backscatter is never a probe (see parsers/outcome.py).

Tiers, highest first:
  alert       a rule fired, and afterwards one of our hosts sent real data back to that source
  lead        a rule fired, nothing reached (yet)
  context     a known research scanner (Censys, Xpanse, your own plain known_scanners rows)
              that reached nothing more than a banner
  authorized  on known_scanners.csv with an owner, expiry or scope, still valid and in scope
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

TIER_ORDER = {"alert": 0, "lead": 1, "context": 2, "authorized": 3}
MAX_GRID_CELLS = 6000
MAX_TIMELINE = 2500


def _window(seconds: int) -> str:
    return f"INTERVAL '{int(seconds)} seconds'"


def _rules(con, cfg) -> list[dict]:
    h, v, s = cfg.horizontal, cfg.vertical, cfg.service_sweep
    admin = sorted({int(p) for p in cfg.admin_ports})
    out: list[dict] = []

    def run(rule, sql, params=()):
        for row in con.execute(sql, list(params)).fetchall():
            src, peak, end, detail = row
            out.append({"source": src, "rule": rule, "peak": int(peak), "window_end": end, "detail": detail})

    run("horizontal", f"""
        WITH c AS (SELECT src_ip FROM probes GROUP BY 1 HAVING count(DISTINCT dst_ip) > ?),
        w AS (SELECT src_ip, t, count(DISTINCT dst_ip) OVER (PARTITION BY src_ip ORDER BY t
                RANGE BETWEEN {_window(h.window_seconds)} PRECEDING AND CURRENT ROW) n
              FROM probes WHERE src_ip IN (SELECT src_ip FROM c))
        SELECT src_ip, max(n), arg_max(t, n), NULL FROM w GROUP BY 1 HAVING max(n) > ?""",
        (h.more_than_hosts, h.more_than_hosts))

    run("vertical", f"""
        WITH p AS (SELECT src_ip, dst_ip, t, proto || '/' || dst_port AS svc FROM probes),
        c AS (SELECT src_ip, dst_ip FROM p GROUP BY 1, 2 HAVING count(DISTINCT svc) > ?),
        w AS (SELECT p.src_ip, p.dst_ip, t, count(DISTINCT svc) OVER (PARTITION BY p.src_ip, p.dst_ip
                ORDER BY t RANGE BETWEEN {_window(v.window_seconds)} PRECEDING AND CURRENT ROW) n
              FROM p JOIN c USING (src_ip, dst_ip)),
        best AS (SELECT src_ip, dst_ip, max(n) n, arg_max(t, n) t FROM w GROUP BY 1, 2 HAVING max(n) > ?)
        SELECT src_ip, max(n), arg_max(t, n), arg_max(dst_ip, n) FROM best GROUP BY 1""",
        (v.more_than_ports, v.more_than_ports))

    if admin and v.min_admin_ports:
        run("admin_ports", f"""
            WITH p AS (SELECT src_ip, dst_ip, t, dst_port FROM probes
                       WHERE proto = 'tcp' AND dst_port IN (SELECT unnest(?::INTEGER[]))),
            c AS (SELECT src_ip, dst_ip FROM p GROUP BY 1, 2 HAVING count(DISTINCT dst_port) >= ?),
            w AS (SELECT p.src_ip, p.dst_ip, t, count(DISTINCT dst_port) OVER (PARTITION BY p.src_ip, p.dst_ip
                    ORDER BY t RANGE BETWEEN {_window(v.window_seconds)} PRECEDING AND CURRENT ROW) n
                  FROM p JOIN c USING (src_ip, dst_ip)),
            best AS (SELECT src_ip, dst_ip, max(n) n, arg_max(t, n) t FROM w GROUP BY 1, 2 HAVING max(n) >= ?)
            SELECT src_ip, max(n), arg_max(t, n), arg_max(dst_ip, n) FROM best GROUP BY 1""",
            (admin, v.min_admin_ports, v.min_admin_ports))

    run("service_sweep", f"""
        WITH p AS (SELECT src_ip, dst_ip, t, proto, dst_port,
                          CASE WHEN proto = 'tcp' AND dst_port IN (SELECT unnest(?::INTEGER[])) THEN ? ELSE ? END AS need
                   FROM probes WHERE dst_port IS NOT NULL),
        c AS (SELECT src_ip, proto, dst_port FROM p GROUP BY 1, 2, 3 HAVING count(DISTINCT dst_ip) >= min(need)),
        w AS (SELECT p.src_ip, p.proto, p.dst_port, need, t, count(DISTINCT dst_ip) OVER (
                PARTITION BY p.src_ip, p.proto, p.dst_port ORDER BY t
                RANGE BETWEEN {_window(s.window_seconds)} PRECEDING AND CURRENT ROW) n
              FROM p JOIN c USING (src_ip, proto, dst_port)),
        best AS (SELECT src_ip, proto, dst_port, max(n) n, arg_max(t, n) t FROM w
                 GROUP BY 1, 2, 3 HAVING max(n) >= min(need))
        SELECT src_ip, max(n), arg_max(t, n), arg_max(proto || '/' || dst_port, n) FROM best GROUP BY 1""",
        (admin or [0], s.min_hosts_admin_port, s.min_hosts))
    return out


def _iso(t) -> str | None:
    if t is None:
        return None
    if isinstance(t, datetime):
        return t.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
    return str(t)


def run(con, cfg, lists) -> dict:
    fired = _rules(con, cfg)
    windows = {"horizontal": cfg.horizontal.window_seconds, "vertical": cfg.vertical.window_seconds,
               "admin_ports": cfg.vertical.window_seconds, "service_sweep": cfg.service_sweep.window_seconds}
    by_src: dict[str, list[dict]] = {}
    for f in fired:
        f["window_seconds"] = windows[f["rule"]]
        by_src.setdefault(f["source"], []).append(f)
    srcs = sorted(by_src)
    run_end = con.execute("SELECT max(t) FROM flows").fetchone()[0]
    con.execute("CREATE OR REPLACE TEMP TABLE flagged AS SELECT unnest(?::VARCHAR[]) AS src_ip", [srcs])

    stats = {r[0]: r[1:] for r in con.execute("""
        SELECT src_ip, count(*) FILTER (WHERE outcome IN ('failed','empty')),
               count(DISTINCT dst_ip) FILTER (WHERE outcome IN ('failed','empty')),
               count(DISTINCT proto || '/' || dst_port) FILTER (WHERE outcome IN ('failed','empty')),
               count(*) FILTER (WHERE outcome = 'failed'), count(*) FILTER (WHERE outcome = 'empty'),
               count(*) FILTER (WHERE outcome = 'answered'), count(*), min(t), max(t),
               list(DISTINCT sensor)
        FROM inbound WHERE src_ip IN (SELECT src_ip FROM flagged) GROUP BY 1""").fetchall()}

    e = cfg.escalation
    reached: dict[str, list[dict]] = {}
    for r in con.execute(f"""
        WITH first AS (SELECT src_ip, min(t) t0 FROM probes WHERE src_ip IN (SELECT src_ip FROM flagged) GROUP BY 1),
        hits AS (SELECT i.src_ip, i.dst_ip, i.proto, i.dst_port, i.t, i.bytes_in, i.state, f.t0
                 FROM inbound i JOIN first f USING (src_ip)
                 WHERE i.outcome = 'answered' AND coalesce(i.bytes_in, 0) >= ?
                   AND i.t >= f.t0 AND i.t <= f.t0 + INTERVAL '{float(e.days_after) * 86400:.0f} seconds')
        SELECT h.src_ip, h.dst_ip, h.proto, h.dst_port, count(*), sum(h.bytes_in), max(h.bytes_in), min(h.t),
               min(h.t0), mode(h.state),
               EXISTS (SELECT 1 FROM probes p WHERE p.src_ip = h.src_ip AND p.dst_ip = h.dst_ip AND p.t < min(h.t))
        FROM hits h GROUP BY 1, 2, 3, 4 ORDER BY 1, 8""", [e.min_bytes_back]).fetchall():
        reached.setdefault(r[0], []).append({
            "host": r[1], "service": f"{r[2]}/{r[3]}", "sessions": r[4], "bytes_back": int(r[5] or 0),
            "max_session_bytes": int(r[6] or 0), "first": _iso(r[7]),
            "minutes_after_first_probe": round((r[7] - r[8]).total_seconds() / 60, 1),
            "state": r[9], "probed_first": bool(r[10])})

    sources = []
    for src in srcs:
        st = stats.get(src)
        if not st:
            continue
        probes, hosts, ports, failed, empty, answered, total, first, last, sensors = st
        labels = lists.match(src)
        kinds = {lab["kind"] for lab in labels}
        hits = reached.get(src, [])
        notes = []
        authorized = False
        for lab in labels:
            if lab["kind"] != "authorized":
                continue
            expired = lab.get("expires") and run_end and lab["expires"] < run_end.date().isoformat()
            outside = []
            if lab.get("scope"):
                outside = con.execute("""
                    SELECT DISTINCT dst_ip FROM probes WHERE src_ip = ? LIMIT 50""", [src]).fetchall()
                scope = [ipaddress.ip_network(s) for s in lab["scope"]]
                outside = [d for (d,) in outside if not any(
                    ipaddress.ip_address(d) in n for n in scope if ipaddress.ip_address(d).version == n.version)]
            if expired:
                notes.append(f"authorization for {lab['name']} expired {lab['expires']}")
            elif outside:
                notes.append(f"{lab['name']} probed {len(outside)} host(s) outside its authorized scope")
            else:
                authorized = True
        research = "research" in kinds
        big = max((h["max_session_bytes"] for h in hits), default=0)
        if authorized:
            tier = "authorized"
        elif hits and (not research or big >= e.research_min_bytes_back):
            tier = "alert"
        elif research:
            tier = "context"
        else:
            tier = "lead"
        rules = sorted(by_src[src], key=lambda f: f["rule"])
        sources.append({
            "source": src, "tier": tier,
            "labels": [{k: v for k, v in lab.items() if k in ("kind", "name", "owner", "expires", "reference", "confidence")}
                       for lab in labels],
            "rules": [{**f, "window_end": _iso(f["window_end"])} for f in rules],
            "peak_hosts": max((f["peak"] for f in rules if f["rule"] in ("horizontal", "service_sweep")), default=0),
            "peak_ports": max((f["peak"] for f in rules if f["rule"] in ("vertical", "admin_ports")), default=0),
            "probes": probes, "hosts": hosts, "ports": ports,
            "failed_pct": round(100 * (failed + empty) / total, 1) if total else 0,
            "outcomes": {"failed": failed, "empty": empty, "answered": answered},
            "first_seen": _iso(first), "last_seen": _iso(last), "sensors": sorted(sensors or []),
            "reached": hits, "notes": notes,
        })
    sources.sort(key=lambda s: (TIER_ORDER[s["tier"]], -max(s["peak_hosts"], s["peak_ports"]), s["source"]))
    _evidence(con, sources)
    hours = [{"hour": _iso(h), "tier": tier, "sources": n} for h, tier, n in con.execute("""
        SELECT date_trunc('hour', p.t) h, s.tier, count(DISTINCT p.src_ip)
        FROM probes p JOIN (SELECT unnest(?::VARCHAR[]) src, unnest(?::VARCHAR[]) tier) s ON s.src = p.src_ip
        GROUP BY 1, 2 ORDER BY 1""", [[s["source"] for s in sources], [s["tier"] for s in sources]]).fetchall()]
    counts = {t: sum(1 for s in sources if s["tier"] == t) for t in TIER_ORDER}
    span = con.execute("SELECT min(t), max(t), count(*) FROM flows").fetchone()
    inbound_srcs = con.execute("SELECT count(DISTINCT src_ip) FROM probes").fetchone()[0]
    return {"counts": counts, "sources": sources, "hours": hours,
            "span": {"first": _iso(span[0]), "last": _iso(span[1]), "sessions": span[2]},
            "probing_sources": inbound_srcs}


def _evidence(con, sources) -> None:
    """Per source: the host x port cells it touched (best outcome per cell) and a probe timeline."""
    rank = {"answered": 3, "empty": 2, "failed": 1}
    for s in sources:
        cells = con.execute(f"""
            SELECT dst_ip, proto || '/' || dst_port, max(CASE outcome WHEN 'answered' THEN 3 WHEN 'empty' THEN 2
                   WHEN 'failed' THEN 1 ELSE 0 END)
            FROM inbound WHERE src_ip = ? AND outcome IN ('failed','empty','answered')
            GROUP BY 1, 2 ORDER BY 1, 2 LIMIT {MAX_GRID_CELLS}""", [s["source"]]).fetchall()
        inv = {v: k for k, v in rank.items()}
        s["cells"] = [[h, p, inv.get(o, "failed")] for h, p, o in cells]
        n = s["probes"]
        step = max(1, n // MAX_TIMELINE)
        s["timeline"] = [[_iso(t), d, p] for t, d, p in con.execute(f"""
            SELECT t, dst_ip, proto || '/' || dst_port FROM (
              SELECT t, dst_ip, proto, dst_port, row_number() OVER (ORDER BY t) rn FROM probes WHERE src_ip = ?)
            WHERE rn % {step} = 0 OR rn = 1 ORDER BY t""", [s["source"]]).fetchall()]
