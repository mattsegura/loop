#!/bin/sh
# Loop installer and updater for macOS and Linux.
#
# Usage:
#   curl -fsSL https://useloop.sh/install.sh | sh
#   curl -fsSL https://useloop.sh/install.sh | sh -s -- pair <CODE>
#   LOOP_AGENTS_ONLY=1 curl -fsSL https://useloop.sh/install.sh | sh
#
# With "pair <CODE>" (the code from "Add a computer" in Loop) the script also puts this computer in your Loop:
# it starts the Loop relay (a small background program: no port, no password and no second dashboard), pairs
# it with your Loop, and points the agents of this computer at your Loop. You have one Loop: the one in your
# browser. The relay starts again at each login (launchd on macOS, systemd of the user on Linux). Without
# "pair", an update starts a relay that runs, or that has a login service, again with the new release.
#
# Environment variables:
#   LOOP_ORIGIN       Release server origin (default: https://useloop.sh)
#   LOOP_HOME         Install base directory (default: $HOME/.loop)
#   LOOP_BIN_DIR      CLI shim directory (default: $HOME/.local/bin)
#   LOOP_AGENTS_ONLY  Set to 1 to refresh only the hosted agent skill
#   LOOP_NO_RELAY_SERVICE  Set to 1 to never install the login service of the relay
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
  DEFAULT_ORIGIN='__DEFAULT_LOOP_ORIGIN__'
  case "$DEFAULT_ORIGIN" in
    http://*|https://*) ;;
    *) DEFAULT_ORIGIN='https://useloop.sh' ;;
  esac

  LOOP_ORIGIN="${LOOP_ORIGIN:-$DEFAULT_ORIGIN}"
  while [ "${LOOP_ORIGIN%/}" != "$LOOP_ORIGIN" ]; do
    LOOP_ORIGIN="${LOOP_ORIGIN%/}"
  done
  LOOP_HOME="${LOOP_HOME:-$HOME/.loop}"
  LOOP_BIN_DIR="${LOOP_BIN_DIR:-$HOME/.local/bin}"

  need_cmd curl
  need_cmd node

  # Verify LOOP_ORIGIN uses https:// (or loopback http:// for local testing).
  node -e '
    const u = new URL(process.argv[1]);
    const loopback = ["127.0.0.1", "localhost", "::1", "[::1]"].includes(u.hostname);
    if (u.username || u.password || (u.protocol !== "https:" && !(u.protocol === "http:" && loopback))) {
      console.error("Error: LOOP_ORIGIN must use https:// (or loopback http://).");
      process.exit(1);
    }
  ' "$LOOP_ORIGIN" </dev/null

  # "pair <CODE>": install, then start the Loop relay of this computer and pair it. The code starts with
  # a letter or digit and contains only letters, digits and hyphens.
  PAIR_CODE=''
  if [ "${1:-}" = "pair" ]; then
    PAIR_CODE="${2:-}"
    case "$PAIR_CODE" in
      [A-Za-z0-9]*)
        case "$PAIR_CODE" in
          *[!A-Za-z0-9-]*)
            printf 'Error: give the code from "Add a computer" in Loop: ... | sh -s -- pair <CODE>\n' >&2
            exit 2
            ;;
        esac
        ;;
      *)
        printf 'Error: give the code from "Add a computer" in Loop: ... | sh -s -- pair <CODE>\n' >&2
        exit 2
        ;;
    esac
  fi

  TMP=$(mktemp -d "${TMPDIR:-/tmp}/loop-install.XXXXXX")
  trap 'cleanup' EXIT
  trap 'cleanup; exit 130' INT
  trap 'cleanup; exit 143' TERM
  trap 'cleanup; exit 129' HUP

  if [ "${LOOP_AGENTS_ONLY:-0}" = "1" ]; then
    CONNECT_SCRIPT="$TMP/connect.mjs"
    MANIFEST="$TMP/release.json"
    curl -fsS "$LOOP_ORIGIN/connect.mjs" -o "$CONNECT_SCRIPT" </dev/null
    if curl -fsS "$LOOP_ORIGIN/release.json" -o "$MANIFEST" </dev/null 2>/dev/null; then
      node -e '
        const fs = require("node:fs");
        const crypto = require("node:crypto");
        const m = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
        const expected = String(m?.agentFiles?.connect?.sha256 || "").toLowerCase();
        if (expected) {
          if (!/^[0-9a-f]{64}$/.test(expected)) {
            console.error("Error: release.json has an invalid connect.mjs SHA-256.");
            process.exit(1);
          }
          const actual = crypto.createHash("sha256").update(fs.readFileSync(process.argv[2])).digest("hex");
          if (actual !== expected) {
            console.error(`Error: connect.mjs SHA-256 mismatch (expected ${expected}, got ${actual}).`);
            process.exit(1);
          }
        }
      ' "$MANIFEST" "$CONNECT_SCRIPT" </dev/null
    fi
    node "$CONNECT_SCRIPT" --url "$LOOP_ORIGIN" --update </dev/null
    return $?
  fi

  need_cmd tar
  need_cmd npm

  # Verify Node.js >= 22.13.0
  node -e '
    const [maj, min] = process.versions.node.split(".").map(Number);
    if (maj < 22 || (maj === 22 && min < 13)) {
      console.error(`Error: Loop requires Node.js 22.13.0 or newer (found ${process.versions.node}).`);
      process.exit(1);
    }
  ' </dev/null

  MANIFEST="$TMP/release.json"
  printf 'Fetching release manifest from %s...\n' "$LOOP_ORIGIN"
  curl -fsS "$LOOP_ORIGIN/release.json" -o "$MANIFEST" </dev/null

  META=$(node -e '
    const fs = require("node:fs");
    const origin = new URL(process.argv[1]).origin;
    const m = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
    const rawUrl = m.tarball && (m.tarball.versionedUrl || m.tarball.url);
    if (!rawUrl || !/^[0-9a-f]{64}$/i.test(String(m.tarball.sha256 || ""))) {
      console.error("Error: release.json does not include a verifiable release archive.");
      process.exit(1);
    }
    const u = new URL(rawUrl, origin);
    const loopback = ["127.0.0.1", "localhost", "::1", "[::1]"].includes(u.hostname);
    if (u.username || u.password) {
      console.error("Error: release archive URL must not contain credentials.");
      process.exit(1);
    }
    if (u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) {
      console.error("Error: release archive URL must use https://.");
      process.exit(1);
    }
    if (u.origin !== origin) {
      console.error("Error: release archive origin does not match LOOP_ORIGIN.");
      process.exit(1);
    }
    const tag = String(m.release || m.version || "latest")
      .replace(/\//g, "-")
      .replace(/[^a-zA-Z0-9._-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 80) || "latest";
    process.stdout.write(`${u.href}\n${m.tarball.sha256.toLowerCase()}\n${tag}\n${m.release || m.version || tag}\n`);
  ' "$LOOP_ORIGIN" "$MANIFEST" </dev/null)

  TARBALL_URL=$(printf '%s\n' "$META" | sed -n '1p')
  EXPECTED_SHA=$(printf '%s\n' "$META" | sed -n '2p')
  SAFE_TAG=$(printf '%s\n' "$META" | sed -n '3p')
  RELEASE_LABEL=$(printf '%s\n' "$META" | sed -n '4p')

  ARCHIVE="$TMP/loop.tar.gz"
  printf 'Downloading Loop %s...\n' "$RELEASE_LABEL"
  curl -fsS "$TARBALL_URL" -o "$ARCHIVE" </dev/null

  ACTUAL_SHA=$(node -e '
    const fs = require("node:fs");
    const crypto = require("node:crypto");
    const h = crypto.createHash("sha256");
    h.update(fs.readFileSync(process.argv[1]));
    process.stdout.write(h.digest("hex"));
  ' "$ARCHIVE" </dev/null)

  if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    printf 'Error: SHA-256 mismatch (expected %s, got %s).\n' "$EXPECTED_SHA" "$ACTUAL_SHA" >&2
    exit 1
  fi
  printf 'Verified SHA-256 (%s).\n' "$ACTUAL_SHA"

  APP_ROOT="$LOOP_HOME/app"
  RELEASES_DIR="$APP_ROOT/releases"
  STAGE_DIR="$RELEASES_DIR/.staging-$$"
  mkdir -p "$STAGE_DIR"
  tar -xzf "$ARCHIVE" -C "$STAGE_DIR" </dev/null

  if [ ! -f "$STAGE_DIR/scripts/loop-relay.mjs" ]; then
    printf 'Error: release archive is missing scripts/loop-relay.mjs.\n' >&2
    exit 1
  fi

  printf 'Installing production dependencies...\n'
  ( cd "$STAGE_DIR" && npm ci --omit=dev --no-audit --no-fund </dev/null >/dev/null )

  printf 'Verifying release loads cleanly...\n'
  (
    cd "$STAGE_DIR"
    node --check ./scripts/loop-relay.mjs </dev/null
    LOOP_NO_SKILL_STUBS=1 node --input-type=module -e 'await import("./server.mjs"); process.exit(0);' </dev/null
  )

  DEST_DIR="$RELEASES_DIR/$SAFE_TAG"
  if [ -e "$DEST_DIR" ]; then
    DEST_DIR="$RELEASES_DIR/${SAFE_TAG}-$(date +%s)"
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
  printf '%s\n' "$LOOP_ORIGIN" > "$APP_ROOT/origin.tmp.$$"
  mv -f "$APP_ROOT/origin.tmp.$$" "$APP_ROOT/origin"

  mkdir -p "$LOOP_BIN_DIR"
  SHIM="$LOOP_BIN_DIR/loop"
  # scripts/loop.mjs checks the Node.js version before it loads the CLI.
  CLI_ENTRY="$CURRENT_LINK/scripts/loop-cli.mjs"
  if [ -f "$CURRENT_LINK/scripts/loop.mjs" ]; then CLI_ENTRY="$CURRENT_LINK/scripts/loop.mjs"; fi
  CLI_ENTRY_QUOTED=$(printf '%s' "$CLI_ENTRY" | sed "s/'/'\\\\''/g")
  printf '#!/bin/sh\nexec node '\''%s'\'' "$@"\n' "$CLI_ENTRY_QUOTED" > "$SHIM.tmp.$$"
  chmod 755 "$SHIM.tmp.$$"
  mv -f "$SHIM.tmp.$$" "$SHIM"

  # Check status cleanly after updating the binary.
  node "$CLI_ENTRY" status </dev/null >/dev/null 2>&1 || true
  # The relay of a paired computer: when it runs, it still has the code of the release before. Start it again
  # from this release; "relay restart" also writes its login service again. A relay that does not run at this
  # moment but has a login service gets the same. ("relay status" of loop-cli.mjs ends with code 1 when no
  # relay runs.)
  RELAY_CLI="$CURRENT_LINK/scripts/loop-cli.mjs"
  if node "$RELAY_CLI" relay status --json </dev/null 2>/dev/null | node -e '
    try {
      const status = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
      process.exitCode = status.running === true || status.autoStart === true ? 0 : 1;
    } catch { process.exitCode = 1; }
  '; then
    printf 'Restarting the Loop relay of this computer...\n'
    node "$RELAY_CLI" relay restart </dev/null >/dev/null 2>&1 \
      || printf 'The Loop relay did not start again. Run: loop relay restart\n' >&2
  fi

  printf '\nInstalled Loop %s into %s\n' "$RELEASE_LABEL" "$CURRENT_LINK"
  printf 'CLI installed at: %s\n' "$SHIM"
  case ":${PATH:-}:" in
    *":$LOOP_BIN_DIR:"*) ;;
    *) printf 'Add %s to your PATH: export PATH="%s:$PATH"\n' "$LOOP_BIN_DIR" "$LOOP_BIN_DIR" ;;
  esac
  if [ -n "$PAIR_CODE" ]; then
    printf '\nPairing this computer with %s...\n' "$LOOP_ORIGIN"
    # Starts the relay (no port 8799) and its login service, pairs it, and points the agents of this computer
    # at $LOOP_ORIGIN. "loop pair" itself says if the relay starts again at each login.
    node "$RELAY_CLI" pair "$PAIR_CODE" --cloud "$LOOP_ORIGIN" </dev/null
    printf '\nGo back to Loop in your browser (%s). This computer is there now.\n' "$LOOP_ORIGIN"
    printf 'Your agents ask you to sign in one time when they use Loop.\n'
  else
    printf '\nNext steps:\n'
    printf '  loop pair <CODE>      Put this computer in your Loop (the code is in Loop: Add a computer)\n'
    printf '  loop share <program>  Share a command-line program of this computer with your Loop\n'
    printf '  loop add              Connect the agents of this computer to your Loop\n'
    printf '  loop status           See what works\n'
    printf '  loop update | loop rollback\n'
    printf 'For a Loop that runs only on this computer, with no account: loop start --local\n'
  fi
}

main "$@"
