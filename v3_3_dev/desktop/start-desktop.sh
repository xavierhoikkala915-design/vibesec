#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="$ROOT/.venv/bin/python"

if [ ! -x "$PYTHON" ]; then
  echo "VibeSec v3.3 environment not found. Run: cd $ROOT && bash setup.sh"
  exit 1
fi

if ! "$PYTHON" -c 'import PySide6' >/dev/null 2>&1; then
  echo "PySide6 is not installed. Run: bash desktop/setup-desktop.sh"
  exit 1
fi

cd "$ROOT"
exec "$PYTHON" desktop/app.py
