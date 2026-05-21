#!/usr/bin/env bash
# ==========================================================
#  Hokage Intel - bootstrap + start (Linux / macOS)
# ==========================================================
set -e

cd "$(dirname "$0")/.."

# ---- Find Python ------------------------------------------
PYCMD=""
if command -v python3.13 >/dev/null 2>&1; then PYCMD=python3.13
elif command -v python3.12 >/dev/null 2>&1; then PYCMD=python3.12
elif command -v python3.11 >/dev/null 2>&1; then PYCMD=python3.11
elif command -v python3 >/dev/null 2>&1; then PYCMD=python3
elif command -v python >/dev/null 2>&1; then PYCMD=python
fi

if [ -z "$PYCMD" ]; then
  echo
  echo "[!] Python is not installed or not on PATH."
  echo "    Install Python 3.11+ from https://www.python.org/downloads/"
  echo "    On macOS:  brew install python@3.11"
  echo "    On Ubuntu: sudo apt install python3.11 python3.11-venv"
  echo
  exit 1
fi

# ---- Show version + verify >= 3.11 -----------------------
PYVER=$($PYCMD --version 2>&1 | awk '{print $2}')
echo "[+] Python $PYVER detected"

if ! $PYCMD -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"; then
  echo
  echo "[!] Python $PYVER is too old. Need 3.11 or newer."
  echo
  exit 1
fi

# ---- Create venv if missing ------------------------------
if [ ! -f ".venv/bin/python" ]; then
  echo "[+] Creating virtualenv (.venv)..."
  $PYCMD -m venv .venv || {
    echo "[!] Failed to create virtualenv."
    exit 1
  }
fi

# ---- Activate venv ---------------------------------------
# shellcheck source=/dev/null
. ".venv/bin/activate" || {
  echo "[!] Failed to activate virtualenv."
  exit 1
}

# ---- Install dependencies --------------------------------
echo "[+] Upgrading pip..."
python -m pip install --upgrade pip --quiet --disable-pip-version-check

echo "[+] Installing dependencies (1-3 minutes first time)..."
if ! python -m pip install -r requirements.txt --disable-pip-version-check; then
  echo
  echo "[!] Dependency installation FAILED. Scroll up to see which package broke."
  echo
  exit 1
fi

# ---- Initialize DB ---------------------------------------
echo "[+] Initializing database + seed data..."
if ! python -m hokage_intel.db.bootstrap; then
  echo "[!] Database bootstrap failed."
  exit 1
fi

# ---- Start server ----------------------------------------
echo
echo "=================================================="
echo "  HOKAGE INTEL  -  http://127.0.0.1:8080"
echo "  Press Ctrl+C to stop the server."
echo "=================================================="
echo
exec python server.py
