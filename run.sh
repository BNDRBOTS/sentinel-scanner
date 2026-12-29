#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
python3 -c "import psutil" 2>/dev/null || pip3 install --user psutil || true
exec python3 app.py
