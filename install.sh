#!/bin/sh
# Builds clipguard, installs it to ~/.local/bin and starts the watcher at login.
set -eu
cd "$(dirname "$0")"
sh build.sh

label=local.clipguard.watch
bin="$HOME/.local/bin/clipguard"
plist="$HOME/Library/LaunchAgents/$label.plist"
log="$HOME/Library/Logs/clipguard.log"

mkdir -p "$HOME/.local/bin" "$HOME/Library/LaunchAgents"
launchctl bootout "gui/$(id -u)/$label" 2>/dev/null || true
install -m 755 build/clipguard "$bin"

cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key><array><string>$bin</string><string>watch</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>$log</string>
  <key>StandardErrorPath</key><string>$log</string>
</dict>
</plist>
PLIST

# bootout returns before the old agent is gone, so bootstrap can need a second try.
launchctl bootstrap "gui/$(id -u)" "$plist" 2>/dev/null || { sleep 2; launchctl bootstrap "gui/$(id -u)" "$plist"; }
echo "clipguard installed and running"
