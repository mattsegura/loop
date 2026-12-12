#!/bin/sh
# Invoke from a trusted directory containing the installer and release assets.
set -eu
dist=$PWD
tmp=$(mktemp -d /tmp/lp-check.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/home" TMPDIR="$tmp"
mkdir "$HOME"
unset LOOP_BIN_DIR LOOP_RELEASE LOOP_REPO
if command -v sha256sum >/dev/null; then
  sha256sum -c SHA256SUMS.txt
else
  shasum -a 256 -c SHA256SUMS.txt
fi
cd "$tmp"
LOOP_ARTIFACT_DIR="$dist" sh "$dist/install.sh"
export PATH="$HOME/.local/bin:$PATH"
test "$(command -v loop)" = "$HOME/.local/bin/loop"
loop-ui --demo --once >/dev/null
loop-mcp --help >/dev/null
tar -xzf "$dist/loop-check.tar.gz"
python3 -I loop-check/check.py --loop "$HOME/.local/bin/loop"
python3 -I loop-check/smoke.py --loop "$HOME/.local/bin/loop" "$@"
