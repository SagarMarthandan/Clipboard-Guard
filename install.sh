#!/bin/sh
# Downloads the latest release binary, checks its checksum and puts it in ~/.local/bin.
# On Linux it also adds Clipboard Guard to your application menu and starts the tray icon.
# It changes no harness settings; run `clipboard-guard install` for that.
# With the argument `hooks` (curl ... | sh -s -- hooks) it instead installs the program and
# sets up the harness hooks only: no icon and no clipboard warning.
set -eu
mode="${1:-}"
[ -z "$mode" ] || [ "$mode" = hooks ] || { echo "usage: install.sh [hooks]" >&2; exit 1; }

case "$(uname -s)" in
  Darwin) os=apple-darwin ;;
  Linux) os=unknown-linux-musl ;;
  *) echo "clipboard-guard supports macOS and Linux only" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  arm64 | aarch64) arch=aarch64 ;;
  x86_64 | amd64) arch=x86_64 ;;
  *) echo "unsupported processor: $(uname -m)" >&2; exit 1 ;;
esac

name="clipboard-guard-$arch-$os.tar.gz"
base="https://github.com/SagarMarthandan/Clipboard-Guard/releases/latest/download"
dir="${CLIPBOARD_GUARD_BIN_DIR:-$HOME/.local/bin}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl --proto '=https' -fsSL "$base/$name" -o "$tmp/$name"
curl --proto '=https' -fsSL "$base/$name.sha256" -o "$tmp/$name.sha256"
if command -v sha256sum >/dev/null; then check="sha256sum -c"; else check="shasum -a 256 -c"; fi
(cd "$tmp" && $check "$name.sha256" >/dev/null) || { echo "checksum mismatch; nothing installed" >&2; exit 1; }

tar -xzf "$tmp/$name" -C "$tmp"
mkdir -p "$dir"
install -m 755 "$tmp/clipboard-guard" "$dir/clipboard-guard"
echo "installed $dir/clipboard-guard"
if [ "$mode" = hooks ]; then
  "$dir/clipboard-guard" install --hooks-only
  exit
fi
if [ "$os" = unknown-linux-musl ]; then
  # A failure here leaves a working program, so it only warns.
  "$dir/clipboard-guard" install watcher || echo "could not add the application menu entry" >&2
fi
echo "next: $dir/clipboard-guard install"
