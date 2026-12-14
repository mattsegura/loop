#!/bin/sh
# Installs an isolated test build. Never replaces the stable command or its agent skill.
set -eu
umask 077
base=https://staging.useloop.sh/core/v6.0.0
bin_dir="$HOME/.local/bin"
root="$HOME/.local/share/loop-staging"
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) artifact=loop-darwin-arm64 ;;
    Darwin-x86_64) artifact=loop-darwin-x64 ;;
    Linux-x86_64) artifact=loop-linux-x64 ;;
    Linux-aarch64|Linux-arm64) artifact=loop-linux-arm64 ;;
    *) echo 'Loop staging supports macOS and Linux on x64 and ARM64.' >&2; exit 1 ;;
esac
mkdir -p "$bin_dir" "$root"
tmp=$(mktemp -d "$root/build.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
curl -q --proto '=https' -fsS --max-time 30 "$base/SHA256SUMS.txt" -o "$tmp/checks"
for file in "$artifact" SKILL.md; do
  curl -q --proto '=https' -fsS --max-time 120 "$base/$file" -o "$tmp/$file"
  expected=$(awk -v f="$file" '$2==f {print $1}' "$tmp/checks")
  if command -v sha256sum >/dev/null; then actual=$(sha256sum "$tmp/$file"); else actual=$(shasum -a 256 "$tmp/$file"); fi
  [ -n "$expected" ] && [ "$expected" = "${actual%% *}" ] || { echo 'Checksum mismatch.' >&2; exit 1; }
done
chmod 700 "$tmp/$artifact"
"$tmp/$artifact" --version
mv -f "$tmp/$artifact" "$root/loop"
mv -f "$tmp/SKILL.md" "$root/SKILL.md"
cat >"$tmp/loop-staging" <<'SH'
#!/bin/sh
export LOOP_ORIGIN=https://staging.useloop.sh
export LOOP_DIR="$HOME/.local/share/loop-staging/data"
exec "$HOME/.local/share/loop-staging/loop" "$@"
SH
chmod 700 "$tmp/loop-staging"
mv -f "$tmp/loop-staging" "$bin_dir/loop-staging"
printf 'Installed %s\nSign in with %s login\n' "$bin_dir/loop-staging" "$bin_dir/loop-staging"
if [ "$#" -gt 0 ]; then "$bin_dir/loop-staging" "$@"; fi

