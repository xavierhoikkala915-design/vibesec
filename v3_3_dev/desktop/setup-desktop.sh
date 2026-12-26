#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="$ROOT/.venv/bin/python"

if [ ! -x "$PYTHON" ]; then
  echo "VibeSec v3.3 environment not found. Run: cd $ROOT && bash setup.sh"
  exit 1
fi

echo "Installing the optional VibeSec Desktop dependency into the v3.3 virtual environment..."
"$PYTHON" -m pip install -r "$ROOT/desktop/requirements.txt"
echo "Desktop dependency installed."
echo "Launch with: bash $ROOT/desktop/start-desktop.sh"
