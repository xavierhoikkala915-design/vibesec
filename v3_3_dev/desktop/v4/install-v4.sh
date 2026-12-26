#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
STARTER="$HERE/start-v4.sh"
SOURCE_ICON="$HERE/vibesec.svg"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
APP_DIR="$DATA_HOME/applications"
ICON_DIR="$DATA_HOME/icons/hicolor/scalable/apps"
DESKTOP_FILE="$APP_DIR/vibesec-ai-studio.desktop"
ICON_FILE="$ICON_DIR/vibesec-ai-studio.svg"
DESKTOP_DIR="$HOME/Desktop"
SHORTCUT="$DESKTOP_DIR/VibeSec AI Studio 4.0.desktop"

for required in "$STARTER" "$SOURCE_ICON"; do
  if [[ ! -f "$required" ]]; then
    echo "Required launcher file is missing: $required" >&2
    exit 1
  fi
done

if [[ ! -x "$STARTER" ]]; then
  chmod 755 "$STARTER"
fi

mkdir -p "$APP_DIR" "$ICON_DIR"
cp "$SOURCE_ICON" "$ICON_FILE"
chmod 644 "$ICON_FILE"

# Desktop Entry Icon accepts an icon theme name or an absolute path.
# Use the theme name so desktop-menu icon lookup works with hicolor caches.
cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=VibeSec AI Studio 4.0
GenericName=AI Security Workstation
Comment=Launch VibeSec Desktop or Web Studio
Exec="$STARTER"
TryExec=$STARTER
Icon=vibesec-ai-studio
Terminal=false
Categories=Development;Utility;
Keywords=VibeSec;Security;Pentest;AI;Development;
StartupNotify=true
EOF
chmod 644 "$DESKTOP_FILE"

# A desktop shortcut is optional; the application menu entry is the primary
# launcher on ChromeOS Linux.
if [[ -d "$DESKTOP_DIR" ]] || mkdir -p "$DESKTOP_DIR" 2>/dev/null; then
  cp "$DESKTOP_FILE" "$SHORTCUT"
  chmod 755 "$SHORTCUT"
  if command -v gio >/dev/null 2>&1; then
    gio set "$SHORTCUT" metadata::trusted true 2>/dev/null || true
  fi
  echo "Desktop shortcut installed: $SHORTCUT"
else
  echo "Desktop folder unavailable; keeping the application-menu launcher."
fi

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "$DATA_HOME/icons/hicolor" >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi

echo "VibeSec 4.0 launcher installed."
echo "Application-menu entry: $DESKTOP_FILE"
echo "Icon theme name: vibesec-ai-studio"
echo "Open your Chromebook app launcher and look under Linux apps."
