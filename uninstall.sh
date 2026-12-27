#!/bin/sh
# Removes the watcher and binary. Settings in ~/.config/clipguard stay.
set -eu
label=local.clipguard.watch
launchctl bootout "gui/$(id -u)/$label" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/$label.plist" "$HOME/.local/bin/clipguard" "$HOME/Library/Logs/clipguard.log"
echo "clipguard removed"
