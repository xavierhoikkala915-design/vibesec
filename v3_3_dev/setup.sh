#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
PYTHON="${PYTHON:-python3}"
VENV="$ROOT/.venv"

if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "Python 3 was not found. Install Python 3.10+ and try again."
  exit 1
fi

if ! "$PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)'; then
  echo "VibeSec v3.3 preview requires Python 3.10 or newer."
  exit 1
fi

if [ ! -d "$VENV" ]; then
  echo "Creating a local virtual environment..."
  "$PYTHON" -m venv "$VENV" || {
    echo "Could not create the virtual environment. On Debian/Chromebook Linux, install python3-venv and retry."
    exit 1
  }
fi

echo "Installing Python requirements..."
"$VENV/bin/python" -m pip install --upgrade pip
"$VENV/bin/python" -m pip install -r "$ROOT/requirements.txt"

echo "Installing Playwright Chromium..."
"$VENV/bin/python" -m playwright install chromium

echo "Running unit tests..."
"$VENV/bin/python" -m unittest discover -s "$ROOT/tests" -v

echo
echo "Setup complete!"
echo "Start VibeSec v3.3 with: cd "$ROOT" && ./start.sh"
