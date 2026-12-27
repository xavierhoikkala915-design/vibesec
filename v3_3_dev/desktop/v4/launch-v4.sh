#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
STATE_HOME="${XDG_STATE_HOME:-$HOME/.local/state}"
LOG_DIR="$STATE_HOME/vibesec"
LOG_FILE="$LOG_DIR/v4-launcher.log"

# Keep diagnostic output private to this Linux user. The desktop app itself
# starts without opening an otherwise-empty terminal window.
umask 077
mkdir -p "$LOG_DIR"
touch "$LOG_FILE"
chmod 600 "$LOG_FILE"

printf '\n[%s] VibeSec 4.1 desktop icon launch requested.\n' "$(date '+%Y-%m-%d %H:%M:%S')" >> "$LOG_FILE"

# Keep this process attached to the desktop launcher so the app stays alive,
# while redirecting stdout/stderr to the dedicated log file.
exec "$HERE/start-v4.sh" >> "$LOG_FILE" 2>&1
