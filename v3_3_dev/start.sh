#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
PYTHON="$ROOT/.venv/bin/python"

if [ ! -x "$PYTHON" ]; then
  echo "VibeSec v3.3 is not set up yet. Run bash setup.sh first."
  exit 1
fi

export VIBESEC_V33_HOST="127.0.0.1"
export VIBESEC_V33_PORT="8890"
exec "$PYTHON" -m vibesec_v33
