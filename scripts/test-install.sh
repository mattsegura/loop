#!/bin/sh
# No network or real installation. The curl fixture serves the public API shape.
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; trap 'exit 1' HUP INT TERM
export LOOP_BIN_DIR="$tmp/bin" FIXTURES="$tmp/files" LOG="$tmp/requests"
mkdir -p "$tmp/tools" "$FIXTURES"; export PATH="$tmp/tools:$PATH"
case $(uname -s) in Darwin) os=darwin;; Linux) os=linux;; *) exit 1;; esac
case $(uname -m) in x86_64|amd64) arch=x64;; aarch64|arm64) arch=arm64;; *) exit 1;; esac
name=loop-$os-$arch; export name
cat > "$tmp/tools/curl" <<'CURL'
#!/bin/sh
set -eu
out=;url=;while [ "$#" -gt 0 ];do case $1 in -o) out=$2;shift;; -w) shift;; https://*) url=$1;; esac;shift;done
printf '%s\n' "$url" >>"$LOG"
case "$url" in
  https://github.com/mattsegura/loop/releases/latest) printf '%s' https://github.com/mattsegura/loop/releases/tag/v4.0.0;;
  https://github.com/mattsegura/loop/releases/download/v4.0.0/*) cp "$FIXTURES/${url##*/}" "$out";;
  *) exit 22;;
esac
CURL
chmod +x "$tmp/tools/curl"
binary() { printf '#!/bin/sh\ncase "$1" in --version) echo "loop %s";; *) printf "%%s\\n" "$*";; esac\n' "$1" >"$FIXTURES/$name"; }
manifest() { (cd "$FIXTURES"; if command -v sha256sum >/dev/null; then sha256sum "$name"; else shasum -a 256 "$name"; fi) > "$FIXTURES/SHA256SUMS.txt"; }
install_loop() { sh "$root/install.sh" "$@"; }
binary 4.0.0; manifest; export LOOP_RELEASE=latest; install_loop >/dev/null; test "$("$LOOP_BIN_DIR/loop" --version)" = 'loop 4.0.0'; test "$(grep -c '/releases/latest$' "$LOG")" -eq 1; test "$(grep -c '/download/v4.0.0/' "$LOG")" -eq 2
export LOOP_RELEASE=v4.0.0; : >"$LOG"; install_loop status --json >"$tmp/result"; grep -qx 'status --json' "$tmp/result"; ! grep -q '/latest' "$LOG"; cp "$LOOP_BIN_DIR/loop" "$tmp/old"
fail_without_replacing() { if install_loop >"$tmp/out" 2>&1; then echo "unexpected installer success" >&2; exit 1; fi; cmp "$tmp/old" "$LOOP_BIN_DIR/loop"; test -z "$(find "$LOOP_BIN_DIR" -name '.loop-install.*' -print)"; }
printf 'corrupt\n' >>"$FIXTURES/$name"; fail_without_replacing
binary 4.9.9; manifest; fail_without_replacing
printf '#!/bin/sh\nexit 2\n' >"$FIXTURES/$name"; manifest; fail_without_replacing
rm "$FIXTURES/SHA256SUMS.txt"; fail_without_replacing
export LOOP_RELEASE=main; fail_without_replacing
printf 'PASS: latest pinned once; explicit tag; forwarded argv; corrupt, wrong-version, broken, missing, and invalid releases preserve the old binary.\n'
