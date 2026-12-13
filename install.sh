#!/bin/sh
# Loop installer for macOS and Linux.
#
# Usage:
#   curl -fsSL https://useloop.sh/install | sh
#   curl -fsSL https://useloop.sh/install | sh -s -- login
#   curl -fsSL https://useloop.sh/install | sh -s -- join <loop1_ticket>
#
# Environment variables:
#   LOOP_REPO          GitHub repository (default: mattsegura/loop)
#   LOOP_RELEASE       Release tag or "latest" (default: latest)
#   LOOP_ORIGIN        Account server origin for loop login companion (default: https://useloop.sh)
#   LOOP_BIN_DIR       Install directory (default: $HOME/.local/bin)
#   LOOP_NO_SKILL      Set to 1 to skip installing the Loop agent skill (~/.agents/skills/loop)
#   LOOP_NO_COMPANION  Set to 1 to skip installing the loop-cloud sign-in companion
set -eu

TMP=""
STAGED=""

cleanup() {
  if [ -n "${TMP:-}" ] && [ -d "$TMP" ]; then
    rm -rf "$TMP"
  fi
  if [ -n "${STAGED:-}" ] && [ -e "$STAGED" ]; then
    rm -f "$STAGED"
  fi
}

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf 'Error: %s is required to install Loop.\n' "$1" >&2
    exit 1
  fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    printf 'Error: sha256sum or shasum is required to verify the download.\n' >&2
    exit 1
  fi
}

detect_artifact() {
  os_raw="$(uname -s)"
  arch_raw="$(uname -m)"

  case "$os_raw" in
    Darwin) os="darwin" ;;
    Linux)  os="linux" ;;
    *)
      printf 'Error: unsupported OS "%s" (Loop supports macOS and Linux).\n' "$os_raw" >&2
      exit 1
      ;;
  esac

  case "$arch_raw" in
    arm64|aarch64) arch="arm64" ;;
    x86_64|amd64)  arch="x64" ;;
    *)
      printf 'Error: unsupported architecture "%s".\n' "$arch_raw" >&2
      exit 1
      ;;
  esac

  printf 'loop-%s-%s' "$os" "$arch"
}

link_skill_for_agent() {
  base_dir="$1"
  skills_dir="$2"
  skill_src="$3"
  if [ -d "$base_dir" ]; then
    target="${skills_dir}/loop"
    if [ ! -e "$target" ] && [ ! -L "$target" ]; then
      mkdir -p "$skills_dir"
      ln -s "$skill_src" "$target"
    fi
  fi
}

install_skill() {
  base_url="$1"
  skill_file="${TMP}/SKILL.md"
  skill_expected="$(awk '$2 == "SKILL.md" { print $1; exit }' "${TMP}/SHA256SUMS.txt")"
  downloaded=0

  if [ -n "$skill_expected" ]; then
    if curl --proto '=https' --tlsv1.2 -fsSL "${base_url}/SKILL.md" -o "$skill_file" </dev/null 2>/dev/null; then
      skill_actual="$(sha256_file "$skill_file")"
      if [ "$skill_actual" = "$skill_expected" ]; then
        downloaded=1
      fi
    fi
  else
    raw_ref="$LOOP_RELEASE"
    if [ "$raw_ref" = "latest" ]; then
      raw_ref="main"
    fi
    if curl --proto '=https' --tlsv1.2 -fsSL "https://raw.githubusercontent.com/${LOOP_REPO}/${raw_ref}/skills/loop/SKILL.md" -o "$skill_file" </dev/null 2>/dev/null; then
      downloaded=1
    elif [ "$raw_ref" != "main" ] && curl --proto '=https' --tlsv1.2 -fsSL "https://raw.githubusercontent.com/${LOOP_REPO}/main/skills/loop/SKILL.md" -o "$skill_file" </dev/null 2>/dev/null; then
      downloaded=1
    fi
  fi

  if [ "$downloaded" != "1" ] || ! grep -q '^name:[[:space:]]*loop$' "$skill_file" 2>/dev/null; then
    printf 'Note: could not install the Loop agent skill right now. The loop CLI works fine without it.\n' >&2
    return 0
  fi

  skill_dir="${HOME}/.agents/skills/loop"
  if [ -L "$skill_dir" ]; then
    printf 'Kept existing agent skill symlink at %s\n' "$skill_dir"
  else
    mkdir -p "$skill_dir"
    STAGED="${skill_dir}/.SKILL.md.tmp.$$"
    rm -f "$STAGED"
    cp "$skill_file" "$STAGED"
    chmod 0644 "$STAGED"
    mv -f "$STAGED" "${skill_dir}/SKILL.md"
    STAGED=""
    printf 'Installed Loop agent skill (%s/SKILL.md)\n' "$skill_dir"
  fi

  claude_dir="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
  codex_dir="${CODEX_HOME:-$HOME/.codex}"
  gemini_dir="${GEMINI_CONFIG_DIR:-$HOME/.gemini}"
  xdg_cfg="${XDG_CONFIG_HOME:-$HOME/.config}"
  hermes_dir="${HERMES_HOME:-$HOME/.hermes}"

  link_skill_for_agent "$claude_dir" "${claude_dir}/skills" "$skill_dir"
  link_skill_for_agent "$codex_dir" "${codex_dir}/skills" "$skill_dir"
  link_skill_for_agent "${gemini_dir}/config" "${gemini_dir}/config/skills" "$skill_dir"
  link_skill_for_agent "$gemini_dir" "${gemini_dir}/skills" "$skill_dir"
  link_skill_for_agent "$HOME/.cursor" "$HOME/.cursor/skills" "$skill_dir"
  link_skill_for_agent "${xdg_cfg}/opencode" "${xdg_cfg}/opencode/skills" "$skill_dir"
  link_skill_for_agent "$HOME/.codeium/windsurf" "$HOME/.codeium/windsurf/skills" "$skill_dir"
  link_skill_for_agent "${xdg_cfg}/goose" "${xdg_cfg}/goose/skills" "$skill_dir"
  link_skill_for_agent "$hermes_dir" "${hermes_dir}/skills" "$skill_dir"
  link_skill_for_agent "$HOME/.copilot" "$HOME/.copilot/skills" "$skill_dir"
  link_skill_for_agent "$HOME/.openclaw" "$HOME/.openclaw/skills" "$skill_dir"
}

main() {
  LOOP_REPO="${LOOP_REPO:-mattsegura/loop}"
  LOOP_RELEASE="${LOOP_RELEASE:-latest}"
  LOOP_ORIGIN="${LOOP_ORIGIN:-https://useloop.sh}"
  while [ "${LOOP_ORIGIN%/}" != "$LOOP_ORIGIN" ]; do
    LOOP_ORIGIN="${LOOP_ORIGIN%/}"
  done
  LOOP_BIN_DIR="${LOOP_BIN_DIR:-$HOME/.local/bin}"

  need_cmd curl
  artifact="$(detect_artifact)"

  case "$LOOP_REPO" in
    *[!A-Za-z0-9_./-]*)
      printf 'Error: invalid LOOP_REPO.\n' >&2
      exit 1
      ;;
  esac

  if [ "$LOOP_RELEASE" = "latest" ]; then
    base_url="https://github.com/${LOOP_REPO}/releases/latest/download"
  else
    base_url="https://github.com/${LOOP_REPO}/releases/download/${LOOP_RELEASE}"
  fi

  TMP="$(mktemp -d)"
  trap cleanup EXIT INT TERM

  printf 'Downloading %s from %s...\n' "$artifact" "$LOOP_REPO"
  curl --proto '=https' --tlsv1.2 -fsSL "${base_url}/${artifact}" -o "${TMP}/${artifact}"
  curl --proto '=https' --tlsv1.2 -fsSL "${base_url}/SHA256SUMS.txt" -o "${TMP}/SHA256SUMS.txt"

  expected="$(awk -v name="$artifact" '$2 == name { print $1; exit }' "${TMP}/SHA256SUMS.txt")"
  if [ -z "$expected" ]; then
    printf 'Error: checksum for %s not found in SHA256SUMS.txt.\n' "$artifact" >&2
    exit 1
  fi

  actual="$(sha256_file "${TMP}/${artifact}")"
  if [ "$actual" != "$expected" ]; then
    printf 'Error: SHA-256 mismatch for %s (expected %s, got %s).\n' "$artifact" "$expected" "$actual" >&2
    exit 1
  fi

  mkdir -p "$LOOP_BIN_DIR"
  STAGED="${LOOP_BIN_DIR}/.loop.tmp.$$"
  rm -f "$STAGED"
  cp "${TMP}/${artifact}" "$STAGED"
  chmod 0755 "$STAGED"
  mv -f "$STAGED" "${LOOP_BIN_DIR}/loop"
  STAGED=""

  printf 'Installed %s (%s)\n' "${LOOP_BIN_DIR}/loop" "$("${LOOP_BIN_DIR}/loop" --version)"

  if [ "${LOOP_NO_SKILL:-0}" != "1" ]; then
    install_skill "$base_url"
  fi

  # Install the Loop sign-in companion (loop-cloud) alongside loop when Node.js >= 22.13 is available.
  # Never fails the standalone Loop install if Node.js is absent or offline.
  COMPANION_READY=0
  if [ "${LOOP_NO_COMPANION:-0}" != "1" ]; then
    if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
      if node -e 'const [a,b]=process.versions.node.split(".").map(Number); process.exit(a>22||(a===22&&b>=13)?0:1);' </dev/null 2>/dev/null; then
        printf 'Installing Loop sign-in companion...\n'
        if curl --proto '=https' --tlsv1.2 -fsSL "${LOOP_ORIGIN}/install.sh" -o "${TMP}/install-companion.sh" </dev/null 2>/dev/null \
          && LOOP_ORIGIN="$LOOP_ORIGIN" LOOP_BIN_DIR="$LOOP_BIN_DIR" LOOP_COMPANION_ONLY=1 sh "${TMP}/install-companion.sh" </dev/null; then
          COMPANION_READY=1
        else
          printf 'Note: could not install the Loop sign-in companion right now. Local Loop works now; retry with:\n  curl -fsSL %s/install.sh | LOOP_COMPANION_ONLY=1 sh\n' "$LOOP_ORIGIN" >&2
        fi
      else
        printf 'Note: Node.js 22.13+ is needed for "loop login" account sign-in (found %s). Local Loop works now.\n' "$(node -v 2>/dev/null || printf 'older')" >&2
      fi
    else
      printf 'Note: install Node.js 22.13+ to enable "loop login" account sign-in. Local Loop works now.\n' >&2
    fi
  fi
  case ":${PATH}:" in
    *":${LOOP_BIN_DIR}:"*) ;;
    *)
      printf 'Add %s to your PATH:\n  export PATH="%s:$PATH"\n' "$LOOP_BIN_DIR" "$LOOP_BIN_DIR"
      ;;
  esac

  if [ "$#" -gt 0 ]; then
    exec "${LOOP_BIN_DIR}/loop" "$@"
  fi

  if [ "$COMPANION_READY" = "1" ]; then
    printf '\nNext: run "loop login" to sign in and connect this computer and your agents.\n'
  fi
}

main "$@"
