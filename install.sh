#!/bin/sh
# Loop Core installer for macOS and Linux (zero Node.js dependency).
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/mattsegura/loop/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/mattsegura/loop/main/install.sh | sh -s -- join <loop1_ticket>
#
# Environment variables:
#   LOOP_REPO       GitHub repository (default: mattsegura/loop)
#   LOOP_RELEASE    Release tag or "latest" (default: latest)
#   LOOP_ARTIFACT_DIR  Optional trusted local release directory for offline installation
#   LOOP_BIN_DIR    Install directory (default: $HOME/.local/bin)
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

main() {
  LOOP_REPO="${LOOP_REPO:-mattsegura/loop}"
  LOOP_RELEASE="${LOOP_RELEASE:-latest}"
  LOOP_BIN_DIR="${LOOP_BIN_DIR:-$HOME/.local/bin}"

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

  if [ -n "${LOOP_ARTIFACT_DIR:-}" ]; then
    cp "$LOOP_ARTIFACT_DIR/$artifact" "$TMP/$artifact"
    cp "$LOOP_ARTIFACT_DIR/SHA256SUMS.txt" "$TMP/SHA256SUMS.txt"
  else
    need_cmd curl
    printf 'Downloading %s from %s...\n' "$artifact" "$LOOP_REPO"
    curl --proto '=https' --tlsv1.2 -fsSL "${base_url}/${artifact}" -o "${TMP}/${artifact}"
    curl --proto '=https' --tlsv1.2 -fsSL "${base_url}/SHA256SUMS.txt" -o "${TMP}/SHA256SUMS.txt"
  fi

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

  # Only add shortcuts supported by this release. Keep existing user commands.
  for shortcut in ui mcp; do
    alias_path="$LOOP_BIN_DIR/loop-$shortcut"
    if [ ! -e "$alias_path" ] && [ ! -L "$alias_path" ] && "$LOOP_BIN_DIR/loop" "$shortcut" --help >/dev/null 2>&1; then
      ln -s loop "$alias_path"
    fi
  done

  case ":${PATH}:" in
    *":${LOOP_BIN_DIR}:"*) ;;
    *)
      printf 'Add %s to your PATH:\n  export PATH="%s:$PATH"\n' "$LOOP_BIN_DIR" "$LOOP_BIN_DIR"
      ;;
  esac

  if [ "$#" -gt 0 ]; then
    exec "${LOOP_BIN_DIR}/loop" "$@"
  fi
}

main "$@"
