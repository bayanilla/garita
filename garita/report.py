"""report.html: a plain list for now; the full page comes next."""
from __future__ import annotations

import html


def write(result: dict, path: str) -> None:
    rows = "".join(f"<tr><td>{html.escape(s['tier'])}</td><td>{html.escape(s['source'])}</td>"
                   f"<td>{html.escape(' '.join(r['rule'] for r in s['rules']))}</td></tr>" for s in result["sources"])
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"<!doctype html><meta charset=utf-8><title>Garita</title><table>{rows}</table>")
