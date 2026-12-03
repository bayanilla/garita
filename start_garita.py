"""Start Garita with one command, on Mac, Windows or Linux:

    python3 start_garita.py        (Mac, Linux)
    py start_garita.py             (Windows)

or double-click "Start Garita.command" (Mac) or "Start Garita.bat" (Windows).

The first run makes a private Python environment in .venv next to this file and installs
DuckDB into it; later runs start straight away. Then the start page opens in your browser.

No internet on this machine? Put DuckDB's wheel files in a folder named "wheels" next to this
file (on a connected machine: pip download duckdb -d wheels) and they are used instead.

Only the Python standard library is used here, so this file runs before anything is installed.
"""
from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VENV = os.path.join(HERE, ".venv")
WIN = os.name == "nt"
VPY = os.path.join(VENV, "Scripts", "python.exe") if WIN else os.path.join(VENV, "bin", "python")
MIN = (3, 9)


def say(msg: str) -> None:
    print(msg, flush=True)


def stop(msg: str) -> None:
    say("\n" + msg)
    if WIN or not sys.stdin.isatty():
        try:
            input("\nPress Enter to close this window.")
        except EOFError:
            pass
    sys.exit(1)


def in_venv() -> bool:
    return os.path.abspath(sys.prefix) == os.path.abspath(VENV)


def has_duckdb(python: str) -> bool:
    return subprocess.run([python, "-c", "import duckdb"], capture_output=True).returncode == 0


def setup() -> None:
    if sys.version_info < MIN:
        stop(f"Garita needs Python {MIN[0]}.{MIN[1]} or newer; this is {sys.version.split()[0]}.\n"
             "Install it from https://www.python.org/downloads/ and run this again.")
    if not os.path.isfile(VPY):
        say("First start: making a private Python environment in .venv (once only)...")
        r = subprocess.run([sys.executable, "-m", "venv", VENV])
        if r.returncode != 0 or not os.path.isfile(VPY):
            stop("Could not make the environment. On Debian or Ubuntu run: sudo apt install python3-venv")
    if not has_duckdb(VPY):
        wheels = os.path.join(HERE, "wheels")
        cmd = [VPY, "-m", "pip", "install", "--disable-pip-version-check", "-q", "-r", os.path.join(HERE, "requirements.txt")]
        if os.path.isdir(wheels):
            say(f"Installing DuckDB from {wheels} (no internet needed)...")
            cmd += ["--no-index", "--find-links", wheels]
        else:
            say("Installing DuckDB (once only, about 20 MB)...")
        if subprocess.run(cmd).returncode != 0 or not has_duckdb(VPY):
            stop("Could not install DuckDB. If this machine has no internet, on a connected machine with the same\n"
                 "system run:  pip download -r requirements.txt -d wheels\n"
                 "then copy the wheels folder next to start_garita.py and run this again.")


def main() -> None:
    if not in_venv():
        setup()
        args = [VPY, os.path.abspath(__file__)] + sys.argv[1:]
        if WIN:  # os.execv on Windows detaches from the console window; wait for the child instead
            sys.exit(subprocess.run(args).returncode)
        os.execv(VPY, args)
    sys.path.insert(0, HERE)
    from garita.errors import UserError
    from garita.web import serve
    port = None
    if "--port" in sys.argv:
        port = int(sys.argv[sys.argv.index("--port") + 1])
    try:
        serve(port, open_browser="--no-browser" not in sys.argv)
    except UserError as exc:
        stop(str(exc))


if __name__ == "__main__":
    main()
