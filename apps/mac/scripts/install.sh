#!/bin/bash
# Builds Shrug.app, installs it into ~/Applications and links shrug into ~/.local/bin.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)

# bash, in case a zip download lost the executable bits.
bash "$HERE/scripts/build-app.sh"
mkdir -p "$HOME/Applications" "$HOME/.local/bin"
# A Shrug still running when its app is replaced keeps running from the old one. So it's
# asked to quit and waited for. One from before `shrug quit` refuses it: it's asked the old way.
running() { pgrep -xq -u "$UID" Shrug; }
if running; then
  echo "Quitting Shrug…"
  "$HERE/build/Shrug.app/Contents/Helpers/shrug" quit >/dev/null 2>&1 || osascript -e 'quit app "Shrug"' || true
  for _ in $(seq 1 30); do running || break; sleep 1; done
  if running; then
    echo "Shrug is still running. Quit it from its menu, then run ./setup again."
    exit 1
  fi
fi
rm -rf "$HOME/Applications/Shrug.app"
cp -R "$HERE/build/Shrug.app" "$HOME/Applications/"
ln -sf "$HOME/Applications/Shrug.app/Contents/Helpers/shrug" "$HOME/.local/bin/shrug"
echo "Installed ~/Applications/Shrug.app and ~/.local/bin/shrug"
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo "Add ~/.local/bin to your PATH to use shrug." ;; esac
