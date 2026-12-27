#!/usr/bin/env bash
set -euo pipefail

STATE_HOME="${XDG_STATE_HOME:-$HOME/.local/state}"
LOG_DIR="$STATE_HOME/vibesec"
LOG_FILE="$LOG_DIR/v4-launcher.log"

umask 077
mkdir -p "$LOG_DIR"
touch "$LOG_FILE"
chmod 600 "$LOG_FILE"

printf 'VibeSec 4.1 live launcher logs\n'
printf 'Log file: %s\n' "$LOG_FILE"
printf 'Press Ctrl+C to close this log viewer.\n\n'
exec tail -n 120 -F "$LOG_FILE"
