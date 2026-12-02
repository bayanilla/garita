"""Writes small, exact Zeek and Palo Alto logs for the tests."""
from __future__ import annotations

import gzip
import os

T0 = 1795000000.0  # 2026-11-17T10:13:20Z: a fixed start, so tests never depend on the clock
ZEEK_HEAD = ["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", "#path\tconn",
             "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\t"
             "orig_bytes\tresp_bytes\tconn_state\thistory\torig_pkts\tresp_pkts",
             "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tstring\tcount\tcount"]


def conn(ts, src, dst, port, state="S0", proto="tcp", out=0, back=0, history=None, pkts_back=None):
    hist = history if history is not None else {"S0": "S", "REJ": "Sr", "SF": "ShADadFf", "RSTO": "ShR",
                                               "SHR": "Hr", "RSTRH": "Hr", "OTH": "H"}.get(state, "S")
    pb = pkts_back if pkts_back is not None else (0 if state in ("S0",) else 1)
    return (f"{ts:.6f}\tC{abs(hash((ts, src, dst, port))) % 10**9}\t{src}\t{40000 + port % 20000}\t{dst}\t{port}\t"
            f"{proto}\t-\t0.1\t{out}\t{back}\t{state}\t{hist}\t1\t{pb}")


def write_zeek(folder, rows, name="conn.log", gz=False):
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, name + (".gz" if gz else ""))
    text = "\n".join(ZEEK_HEAD + list(rows)) + "\n"
    if gz:
        with gzip.open(path, "wt") as fh:
            fh.write(text)
    else:
        with open(path, "w") as fh:
            fh.write(text)
    return path


PA_HEAD = ("Receive Time,Serial #,Type,Threat/Content Type,Source address,Destination address,Rule,Application,"
           "Source Zone,Destination Zone,Source Port,Destination Port,IP Protocol,Action,Bytes,Bytes Sent,"
           "Bytes Received,Packets Received,Start Time")


def pa_time(ts):
    import datetime
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y/%m/%d %H:%M:%S")


def pa(ts, src, dst, port, action="deny", app="incomplete", back=0, pkts_back=0, src_zone="untrust",
       dst_zone="trust"):
    t = pa_time(ts)
    return (f"{t},0164,TRAFFIC,end,{src},{dst},r1,{app},{src_zone},{dst_zone},5555,{port},tcp,{action},"
            f"{60 + back},60,{back},{pkts_back},{t}")


def write_pa(folder, rows, name="traffic.csv"):
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, name)
    with open(path, "w") as fh:
        fh.write("\n".join([PA_HEAD] + list(rows)) + "\n")
    return path


def sweep(src, n_hosts, port=443, start=T0, gap=1.0, net="10.20.1", state="S0"):
    return [conn(start + i * gap, src, f"{net}.{i + 1}", port, state) for i in range(n_hosts)]
