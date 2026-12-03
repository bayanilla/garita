#!/bin/bash
# Double-click to start Garita on a Mac.
cd "$(dirname "$0")" || exit 1
exec python3 start_garita.py
