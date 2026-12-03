"""The start page: pick a folder of logs, press Analyze, read the report.

Runs only on 127.0.0.1. Requests whose Host header is not this machine are refused (so a web
page elsewhere cannot reach it through DNS rebinding), and every action needs the token that is
written into the page.
"""
from __future__ import annotations

import html
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import traceback
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse

from . import __version__
from .errors import UserError

FIRST_PORT = 8795  # vulnScope 8765, PentAIWatch 8770, Incident 8785, LoopHound 8790
TOKEN = secrets.token_urlsafe(24)
STATE: dict = {"job": None}
LOCK = threading.Lock()

CSS = """:root{color-scheme:dark;--bg:#111214;--bar:#0c0d0e;--panel:#17181b;--line:#2b2d31;--line2:#3a3c41;
--line-hi:#505358;--hover:#24262a;--fg:#e6e6e3;--muted:#a0a19d;--accent:#45b0c2;--accent2:#62c1d1;--accent-text:#0c0d0e;--red:#e5534b;
--ctl:#1e2024}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}.bar{display:flex;align-items:center;gap:10px;padding:12px 24px;
background:var(--bar);border-bottom:1px solid var(--line);font-weight:700;font-size:17px}.bar svg{width:26px;height:26px}
.bar span{font-weight:400;color:var(--muted);font-size:13px}main{max-width:820px;margin:32px auto;padding:0 20px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:4px;padding:20px 22px;margin-bottom:18px}
h1{font-size:24px;margin:0 0 6px}h2{font-size:16px;margin:0 0 12px}p{color:var(--muted);margin:0 0 14px}
label{display:block;font-weight:600;margin:14px 0 6px}.row{display:flex;gap:8px}input[type=text]{flex:1;min-width:0;
background:var(--ctl);border:1px solid var(--line2);border-radius:4px;color:var(--fg);padding:9px 11px;font:14px ui-monospace,Menlo,monospace}
button,.btn{background:var(--ctl);color:var(--fg);border:1px solid var(--line2);border-radius:4px;padding:9px 16px;font:600 14px system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;cursor:pointer;text-decoration:none;white-space:nowrap}
button:hover,.btn:hover{background:var(--hover);border-color:var(--line-hi)}.btn{padding:5px 11px;font-weight:500;font-size:13px}
button.go{background:var(--accent);border-color:var(--accent);color:var(--accent-text);margin-top:18px}button.go:hover{background:var(--accent2);border-color:var(--accent2)}
a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid var(--accent);outline-offset:1px}button:disabled{opacity:.5}
.hint{font-size:13px;color:var(--muted);margin-top:5px}.err{color:#f08a83;white-space:pre-wrap}a{color:var(--accent)}
table{width:100%;border-collapse:collapse;font-size:14px}td{padding:7px 4px;border-bottom:1px solid var(--line)}td.a{text-align:right;white-space:nowrap}
td.a .btn{margin-left:6px}.samples{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:16px;
padding-top:14px;border-top:1px solid var(--line);font-size:13px;color:var(--muted)}.samples .btn span{color:var(--muted);font-weight:400}
.spin{display:inline-block;width:14px;height:14px;border:2px solid var(--line2);border-top-color:var(--accent);border-radius:50%;
animation:r 1s linear infinite;vertical-align:-2px;margin-right:8px}@keyframes r{to{transform:rotate(360deg)}}"""
LOGO = ('<svg viewBox="0 0 32 32"><path d="M6 30V14l10-8 10 8v16z" fill="#2a2c30" stroke="#45b0c2" stroke-width="1.6"/>'
        '<path d="M4 15 16 5l12 10" fill="none" stroke="#62c1d1" stroke-width="2"/>'
        '<rect x="13" y="17" width="6" height="4" rx="1" fill="#45b0c2"/></svg>')


def runs_dir() -> str:
    d = os.environ.get("GARITA_RUNS") or os.path.join(os.path.expanduser("~"), "Garita-runs")
    os.makedirs(d, exist_ok=True)
    return d


def _page(body: str, refresh: bool = False) -> bytes:
    meta = '<meta http-equiv="refresh" content="2">' if refresh else ""
    return (f"<!doctype html><html lang=en data-theme=graphite><head><meta charset=utf-8><title>Garita</title>{meta}"
            f"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; "
            f"script-src 'unsafe-inline'; form-action 'self'\"><style>{CSS}</style></head><body>"
            f"<div class=bar>{LOGO}Garita <span>{__version__} · runs on this computer only</span></div><main>{body}</main>"
            f"</body></html>").encode()


def _runs() -> list[tuple[str, str]]:
    out = []
    for name in sorted(os.listdir(runs_dir()), reverse=True):
        if os.path.isfile(os.path.join(runs_dir(), name, "report.html")):
            out.append((name, f"/runs/{quote(name)}/report.html"))
    return out[:20]


_WIN_PICKER = ("Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.FolderBrowserDialog; "
               "$f.Description = 'Folder of Zeek or Palo Alto logs'; "
               "$o = New-Object System.Windows.Forms.Form -Property @{TopMost = $true}; "
               "if ($f.ShowDialog($o) -eq [System.Windows.Forms.DialogResult]::OK) { $f.SelectedPath }")


def _picker() -> list[str] | None:
    system = platform.system()
    if system == "Darwin" and shutil.which("osascript"):
        # Ask through Finder so the picker comes to the front instead of opening behind the browser.
        return ["osascript", "-e", 'tell application "Finder"', "-e", "activate",
                "-e", 'set f to POSIX path of (choose folder with prompt "Folder of Zeek or Palo Alto logs")',
                "-e", "end tell", "-e", "return f"]
    if system == "Windows":
        ps = shutil.which("powershell") or shutil.which("pwsh")
        if ps:
            return [ps, "-NoProfile", "-STA", "-Command", _WIN_PICKER]
    return None


def can_browse() -> bool:
    return _picker() is not None


def pick_folder() -> str:
    """The computer's own folder picker (Mac or Windows). Returns '' when cancelled."""
    cmd = _picker()
    if not cmd:
        return ""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout.strip() if r.returncode == 0 else ""


def home(folder: str = "", nets: str = "", error: str = "") -> bytes:
    runs = "".join(f"<tr><td><a href=\"{u}\">{html.escape(n)}</a></td><td class=a><a class=btn href=\"{u}\">Open</a>"
                   f"<a class=btn href=\"{u}?download=1\">Download report</a></td></tr>" for n, u in _runs())
    browse = (f"<button type=submit formaction=\"/browse\" formnovalidate name=t value=\"{TOKEN}\">Choose folder…</button>"
              if can_browse() else "")
    err = f"<p class=err>{html.escape(error)}</p>" if error else ""
    return _page(f"""<div class=card><h1>New analysis</h1>
<p>Click <b>Choose folder…</b> (or paste a path) to pick a folder of network logs: Zeek <code>conn.log</code>, Palo Alto traffic, AWS VPC or Azure flow logs, or any other log with addresses and ports (plain or .gz). Garita reads every file in it, including subfolders, and opens the report when it is done.</p>
{err}<form method=post action="/analyze"><input type=hidden name=t value="{TOKEN}">
<label for=folder>Logs folder</label><div class=row><input type=text id=folder name=folder value="{html.escape(folder)}" placeholder="{html.escape(_example())}">{browse}</div>
<label for=nets>Your public ranges <span style="font-weight:400;color:var(--muted)">(optional)</span></label>
<input type=text id=nets name=nets value="{html.escape(nets)}" placeholder="203.0.113.0/24 198.51.100.0/25" style="width:100%">
<div class=hint>Private ranges are always yours. Add your public ones so scans of them count. Separate with spaces or commas.</div>
<button class=go type=submit>Analyze</button></form>
{_samples_html()}</div>
<div class=card><h2>Earlier runs</h2>{"<table>" + runs + "</table>" if runs else "<p>None yet. Reports are kept in " + html.escape(runs_dir()) + "</p>"}</div>""")


def _example() -> str:
    return "C:\\logs\\perimeter" if platform.system() == "Windows" else "/Users/you/logs/perimeter"


def _sample(name: str) -> str:
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", name)


SAMPLES = [("small", "Small", "1 day, Zeek, 0.3 MB"), ("medium", "Medium", "2 days, Palo Alto, 2 MB"),
           ("large", "Large", "7 days, Zeek, 8 MB"), ("aws_vpc", "AWS VPC", "1 day of flow logs"),
           ("azure_flow", "Azure", "1 day of flow logs")]


def _samples_html() -> str:
    btns = "".join(f"<button type=button class=btn data-p=\"{html.escape(_sample(k))}\" title=\"{html.escape(t)}\">"
                   f"{n} <span>{html.escape(t)}</span></button>" for k, n, t in SAMPLES if os.path.isdir(_sample(k)))
    if not btns:
        return ""
    return (f"<div class=samples><span>Try a sample:</span>{btns}</div>"
            "<script>document.querySelectorAll('.samples button').forEach(b=>b.addEventListener('click',()=>{"
            "const f=document.getElementById('folder');f.value=b.dataset.p;f.focus()}))</script>")


def _job(folder: str, nets: list[str], out: str) -> None:
    from .cli import analyze
    try:
        analyze([folder], out, internal_nets=nets, quiet=True)
        STATE["job"].update(done=True, url=f"/runs/{quote(os.path.basename(out))}/report.html")
    except UserError as exc:
        STATE["job"].update(done=True, error=str(exc))
    except Exception:  # shown to the person instead of a dead page
        STATE["job"].update(done=True, error=traceback.format_exc(limit=3))


class Handler(BaseHTTPRequestHandler):
    server_version = "Garita"

    def log_message(self, fmt, *args):
        pass

    def _ok_host(self) -> bool:
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        return host in ("127.0.0.1", "localhost", "::1")

    def _send(self, body: bytes, status: int = 200, ctype: str = "text/html; charset=utf-8",
              download: str = "") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        if download:
            safe = re.sub(r"[^A-Za-z0-9._-]+", "_", download)
            self.send_header("Content-Disposition", f'attachment; filename="{safe}"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, where: str) -> None:
        self.send_response(303)
        self.send_header("Location", where)
        self.end_headers()

    def do_GET(self):
        if not self._ok_host():
            return self._send(b"Forbidden", 403, "text/plain")
        path = urlparse(self.path).path
        if path == "/":
            return self._send(home())
        if path == "/status":
            job = STATE["job"]
            if not job:
                return self._redirect("/")
            if job.get("error"):
                return self._send(home(job["folder"], job["nets"], job["error"]))
            if job.get("done"):
                return self._redirect(job["url"])
            secs = int(time.time() - job["started"])
            return self._send(_page(f"<div class=card><h1><span class=spin></span>Analyzing</h1>"
                                    f"<p>{html.escape(job['folder'])}</p><p>{secs} s so far. This page opens the report "
                                    f"when it is done.</p></div>", refresh=True))
        m = re.fullmatch(r"/runs/([^/]+)/(report\.html|scans\.json|scanners\.csv)", path)
        if m:
            name = unquote(m.group(1))
            if "/" in name or "\\" in name or name.startswith("."):
                return self._send(b"Not found", 404, "text/plain")
            f = os.path.join(runs_dir(), name, m.group(2))
            if os.path.isfile(f):
                ctype = {"html": "text/html; charset=utf-8", "json": "application/json", "csv": "text/csv"}[f.rsplit(".", 1)[1]]
                with open(f, "rb") as fh:
                    body = fh.read()
                if "download=1" in (urlparse(self.path).query or ""):
                    return self._send(body, 200, ctype, f"garita-{name}.{f.rsplit('.', 1)[1]}")
                return self._send(body, 200, ctype)
        return self._send(b"Not found", 404, "text/plain")

    def do_POST(self):
        if not self._ok_host():
            return self._send(b"Forbidden", 403, "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(min(n, 65536)).decode("utf-8", "replace")).items()}
        if not secrets.compare_digest(form.get("t", ""), TOKEN):
            return self._send(b"Reload the page and try again.", 403, "text/plain")
        path = urlparse(self.path).path
        folder = os.path.expanduser(form.get("folder", "").strip().strip('"'))
        nets_text = form.get("nets", "").strip()
        if path == "/browse":
            picked = pick_folder()
            return self._send(home(picked or folder, nets_text))
        if path != "/analyze":
            return self._send(b"Not found", 404, "text/plain")
        if not folder or not os.path.exists(folder):
            return self._send(home(folder, nets_text, f"No folder or file at {folder or '(empty)'}"))
        nets = [x for x in re.split(r"[\s,;]+", nets_text) if x]
        with LOCK:
            job = STATE["job"]
            if job and not job.get("done"):
                return self._redirect("/status")
            base = os.path.basename(os.path.normpath(folder)) or "logs"
            name = re.sub(r"[^A-Za-z0-9._-]+", "_", base)[:60] + "_" + datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            STATE["job"] = {"folder": folder, "nets": nets_text, "started": time.time(), "done": False}
            threading.Thread(target=_job, args=(folder, nets, os.path.join(runs_dir(), name)), daemon=True).start()
        return self._redirect("/status")


def serve(port: int | None = None, open_browser: bool = True) -> None:
    server = None
    for p in ([port] if port else range(FIRST_PORT, FIRST_PORT + 20)):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", p), Handler)
            break
        except OSError:
            continue
    if server is None:
        raise UserError(f"no free port from {FIRST_PORT} to {FIRST_PORT + 19}")
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"Garita is running at {url}  (press Ctrl+C to stop)")
    print(f"Reports are kept in {runs_dir()}")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    serve()
    sys.exit(0)
