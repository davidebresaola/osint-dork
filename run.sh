#!/usr/bin/env bash
# osint-dork — one-command launcher for the web UI.
#
#   ./run.sh
#
# Creates a local virtualenv on first run, installs dependencies, and opens the
# interface at http://127.0.0.1:8000 — everything is used from the browser.
set -euo pipefail
cd "$(dirname "$0")"

VENV=".venv"
PY="$VENV/bin/python"

# 1) Create venv + install deps on first run.
if [ ! -x "$PY" ]; then
  echo "[setup] creating virtualenv in $VENV ..."
  python3 -m venv "$VENV"
  "$VENV/bin/pip" install --quiet --upgrade pip
  echo "[setup] installing dependencies (first run only) ..."
  "$VENV/bin/pip" install --quiet -r requirements.txt
fi

# 2) Chromium check (needed only for live browser search / deep scan). Non-fatal.
if ! command -v chromium >/dev/null 2>&1 && ! command -v chromium-browser >/dev/null 2>&1; then
  echo "[note] system Chromium not found — live browser search & deep scan will be disabled."
  echo "       Install it to enable them (Debian/Kali: sudo apt install chromium)."
fi

# 3) Launch the web UI.
echo ""
echo "  ┌─────────────────────────────────────────────┐"
echo "  │  osint-dork  →  http://127.0.0.1:8000        │"
echo "  │  Open it in your browser. Ctrl-C to stop.    │"
echo "  └─────────────────────────────────────────────┘"
echo ""
exec "$PY" webapp.py
