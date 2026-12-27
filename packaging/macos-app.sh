#!/bin/sh
# Builds Clipboard Guard.app for both processors, the .dmg to install it from, and the archive
# the app updates itself with: packaging/macos-app.sh <version> <arm64 binary> <x86_64 binary> <out dir>
#
# The app has an ad-hoc signature only. It is not notarized, so macOS asks before the first start.
set -eu
[ $# -eq 4 ] || { echo "usage: $0 <version> <arm64 binary> <x86_64 binary> <out dir>" >&2; exit 2; }
version=$1 arm=$2 intel=$3 out=$4
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/dmg/Clipboard Guard.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$out"

lipo -create "$arm" "$intel" -output "$app/Contents/MacOS/clipboard-guard"
chmod 755 "$app/Contents/MacOS/clipboard-guard"
swift "$here/render-icon.swift" "$work/AppIcon.iconset"
iconutil -c icns "$work/AppIcon.iconset" -o "$app/Contents/Resources/AppIcon.icns"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>io.github.sagarmarthandan.clipboard-guard</string>
  <key>CFBundleName</key><string>Clipboard Guard</string>
  <key>CFBundleExecutable</key><string>clipboard-guard</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>LSUIElement</key><true/>
</dict>
</plist>
PLIST
codesign --force --sign - "$app"
codesign --verify --strict "$app"

# Without this, macOS tar adds "._" files that the updater would unpack into the app.
COPYFILE_DISABLE=1 tar -czf "$out/Clipboard-Guard-macos-app.tar.gz" -C "$work/dmg" "Clipboard Guard.app"
ln -s /Applications "$work/dmg/Applications"
hdiutil create -quiet -ov -volname "Clipboard Guard" -srcfolder "$work/dmg" -format UDZO "$out/Clipboard-Guard.dmg"
(cd "$out" && for f in Clipboard-Guard.dmg Clipboard-Guard-macos-app.tar.gz; do shasum -a 256 "$f" > "$f.sha256"; done)
echo "built $out/Clipboard-Guard.dmg"
