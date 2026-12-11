#!/bin/sh
# Loop installer for macOS and Linux.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/mattsegura/loop/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/mattsegura/loop/main/install.sh | sh -s -- join <loop1_ticket>
#   curl -fsSL https://raw.githubusercontent.com/mattsegura/loop/main/install.sh | sh -s -- join <https://host> --code <LOOP-XXXX-XXXX>
#
# Environment variables:
#   LOOP_REPO       GitHub repository (default: mattsegura/loop)
#   LOOP_RELEASE    Release tag or "latest" (default: latest)
#   LOOP_HOME       Install base directory (default: $HOME/.loop)
#   LOOP_BIN_DIR    CLI shim directory (default: $HOME/.local/bin)
#   LOOP_NO_BINARY  Set to 1 to skip downloading the prebuilt loop-net (iroh) QUIC binary
set -eu

TMP=''
STAGE_DIR=''

cleanup() {
  if [ -n "${TMP:-}" ]; then rm -rf "$TMP"; fi
  if [ -n "${STAGE_DIR:-}" ]; then rm -rf "$STAGE_DIR"; fi
}

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf 'Error: %s is required to install Loop.\n' "$1" >&2
    exit 1
  fi
}

main() {
  LOOP_REPO="${LOOP_REPO:-mattsegura/loop}"
  LOOP_RELEASE="${LOOP_RELEASE:-latest}"
  LOOP_HOME="${LOOP_HOME:-$HOME/.loop}"
  LOOP_BIN_DIR="${LOOP_BIN_DIR:-$HOME/.local/bin}"

  need_cmd curl
  need_cmd tar
  need_cmd node
  need_cmd npm

  # Verify Node.js >= 22.13.0
  node -e '
    const [maj, min] = process.versions.node.split(".").map(Number);
    if (maj < 22 || (maj === 22 && min < 13)) {
      console.error(`Error: Loop requires Node.js 22.13.0 or newer (found ${process.versions.node}).`);
      process.exit(1);
    }
  ' </dev/null

  # Validate repo and release values before forming URLs.
  node -e '
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(process.argv[1])) {
      console.error("Error: invalid LOOP_REPO.");
      process.exit(1);
    }
    if (process.argv[2] !== "latest" && !/^[A-Za-z0-9._-]+$/.test(process.argv[2])) {
      console.error("Error: invalid LOOP_RELEASE.");
      process.exit(1);
    }
  ' "$LOOP_REPO" "$LOOP_RELEASE" </dev/null

  if [ "$LOOP_RELEASE" = "latest" ]; then
    BASE_URL="https://github.com/${LOOP_REPO}/releases/latest/download"
  else
    BASE_URL="https://github.com/${LOOP_REPO}/releases/download/${LOOP_RELEASE}"
  fi

  TMP=$(mktemp -d "${TMPDIR:-/tmp}/loop-install.XXXXXX")
  trap 'cleanup' EXIT
  trap 'cleanup; exit 130' INT
  trap 'cleanup; exit 143' TERM
  trap 'cleanup; exit 129' HUP

  SUMS_FILE="$TMP/loop-SHA256SUMS.txt"
  ARCHIVE="$TMP/loop.tar.gz"

  printf 'Downloading Loop (%s) from %s...\n' "$LOOP_RELEASE" "$LOOP_REPO"
  curl -fsSL "$BASE_URL/loop-SHA256SUMS.txt" -o "$SUMS_FILE" </dev/null
  curl -fsSL "$BASE_URL/loop.tar.gz" -o "$ARCHIVE" </dev/null

  EXPECTED_SHA=$(node -e '
    const fs = require("node:fs");
    const lines = fs.readFileSync(process.argv[1], "utf8").split(/\r?\n/);
    for (const line of lines) {
      const m = /^([0-9a-fA-F]{64})\s+\*?\.?\/?loop\.tar\.gz$/.exec(line.trim());
      if (m) { process.stdout.write(m[1].toLowerCase()); process.exit(0); }
    }
    console.error("Error: loop.tar.gz entry missing from loop-SHA256SUMS.txt.");
    process.exit(1);
  ' "$SUMS_FILE" </dev/null)

  node -e '
    const fs = require("node:fs");
    const crypto = require("node:crypto");
    const actual = crypto.createHash("sha256").update(fs.readFileSync(process.argv[1])).digest("hex");
    const expected = process.argv[2];
    if (actual.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(actual), Buffer.from(expected))) {
      console.error(`Error: SHA-256 mismatch for loop.tar.gz (expected ${expected}, got ${actual}).`);
      process.exit(1);
    }
    console.log(`Verified SHA-256 (${actual}).`);
  ' "$ARCHIVE" "$EXPECTED_SHA" </dev/null

  APP_ROOT="$LOOP_HOME/core"
  RELEASES_DIR="$APP_ROOT/releases"
  STAGE_DIR="$RELEASES_DIR/.staging-$$"
  mkdir -p "$STAGE_DIR"
  tar -xzf "$ARCHIVE" -C "$STAGE_DIR" </dev/null

  if [ ! -f "$STAGE_DIR/scripts/loop.mjs" ]; then
    printf 'Error: release archive is missing scripts/loop.mjs.\n' >&2
    exit 1
  fi

  PKG_VER=$(node -e '
    const fs = require("node:fs");
    const p = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const v = String(p.version || "2.0.0").replace(/[^A-Za-z0-9._-]/g, "");
    process.stdout.write(v || "2.0.0");
  ' "$STAGE_DIR/package.json" </dev/null)

  printf 'Installing dependencies...\n'
  ( cd "$STAGE_DIR" && LOOP_NO_BINARY=1 npm ci --omit=dev --no-audit --no-fund </dev/null >/dev/null )

  printf 'Verifying Loop loads cleanly...\n'
  (
    cd "$STAGE_DIR"
    node --check ./scripts/loop.mjs </dev/null
    node --input-type=module -e 'await import("./scripts/loop-connect.mjs")' </dev/null
  )

  DEST_DIR="$RELEASES_DIR/v$PKG_VER"
  if [ -e "$DEST_DIR" ]; then
    DEST_DIR="$RELEASES_DIR/v${PKG_VER}-$(date +%s)"
  fi
  mv "$STAGE_DIR" "$DEST_DIR"
  STAGE_DIR=''

  CURRENT_LINK="$APP_ROOT/current"
  PREV_LINK="$APP_ROOT/previous"
  if [ -L "$CURRENT_LINK" ]; then
    OLD_TARGET=$(node -e 'const fs = require("node:fs"); console.log(fs.realpathSync(process.argv[1]));' "$CURRENT_LINK" </dev/null 2>/dev/null || true)
    if [ -n "$OLD_TARGET" ] && [ "$OLD_TARGET" != "$DEST_DIR" ]; then
      ln -sfn "$OLD_TARGET" "$PREV_LINK.tmp.$$"
      node -e 'require("node:fs").renameSync(process.argv[1], process.argv[2])' "$PREV_LINK.tmp.$$" "$PREV_LINK" </dev/null
    fi
  fi
  ln -sfn "$DEST_DIR" "$CURRENT_LINK.tmp.$$"
  node -e 'require("node:fs").renameSync(process.argv[1], process.argv[2])' "$CURRENT_LINK.tmp.$$" "$CURRENT_LINK" </dev/null

  mkdir -p "$LOOP_BIN_DIR"
  SHIM="$LOOP_BIN_DIR/loop"
  CLI_ENTRY="$CURRENT_LINK/scripts/loop.mjs"
  CLI_ENTRY_QUOTED=$(printf '%s' "$CLI_ENTRY" | sed "s/'/'\\\\''/g")
  printf '#!/bin/sh\nexec node '\''%s'\'' "$@"\n' "$CLI_ENTRY_QUOTED" > "$SHIM.tmp.$$"
  chmod 755 "$SHIM.tmp.$$"
  mv -f "$SHIM.tmp.$$" "$SHIM"

  if [ "${LOOP_NO_BINARY:-0}" != "1" ]; then
    printf 'Installing prebuilt loop-net (iroh QUIC) binary...\n'
    if ! node "$CLI_ENTRY" install-binary --release "$LOOP_RELEASE" </dev/null; then
      printf 'Note: prebuilt loop-net binary was not installed (direct LAN and relay still work; run `loop install-binary` later).\n' >&2
    fi
  fi

  printf '\nInstalled Loop v%s at %s\n' "$PKG_VER" "$SHIM"
  case ":${PATH:-}:" in
    *":$LOOP_BIN_DIR:"*) ;;
    *) printf 'Add %s to your PATH: export PATH="%s:$PATH"\n' "$LOOP_BIN_DIR" "$LOOP_BIN_DIR" ;;
  esac

  if [ "${1:-}" = "join" ]; then
    shift
    printf '\nConnecting this machine...\n'
    node "$CLI_ENTRY" join "$@" </dev/null
  else
    printf '\nQuick start:\n'
    printf '  loop up                             Start Loop on this machine and link local agents\n'
    printf '  loop expose <url-or-command>        Share an MCP server, A2A agent, or CLI tool\n'
    printf '  loop invite                         Generate a one-line connect command for another machine\n'
    printf '  loop join <loop1_ticket>            Connect to another machine\n'
    printf '  loop map                            List connected machines and capabilities\n'
    printf '  loop doctor                         Check health and transport readiness\n'
  fi
}

main "$@"
