#!/bin/sh
# Loop Core installer for macOS and Linux (zero Node.js dependency).
#
# Usage:
#   curl -fsSL https://github.com/mattsegura/loop/releases/latest/download/install.sh | sh
#   curl -fsSL https://github.com/mattsegura/loop/releases/latest/download/install.sh | sh -s -- join <loop1_ticket>
#
# Environment variables:
#   LOOP_REPO       GitHub repository (default: mattsegura/loop)
#   LOOP_RELEASE    Release tag or "latest" (default: latest)
#   LOOP_BIN_DIR    Install directory (default: $HOME/.local/bin)
set -eu

TMP=""

cleanup() {
  if [ -n "${TMP:-}" ] && [ -d "$TMP" ]; then
    rm -rf "$TMP"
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

  need_cmd curl
  artifact="$(detect_artifact)"

  if ! printf '%s\n' "$LOOP_REPO" | grep -Eq '^[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+$'; then
    printf 'Error: invalid LOOP_REPO.\n' >&2; exit 1
  fi
  if [ "$LOOP_RELEASE" = latest ]; then
    release_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$LOOP_REPO/releases/latest")"
    prefix="https://github.com/$LOOP_REPO/releases/tag/"
    case "$release_url" in "$prefix"*) LOOP_RELEASE=${release_url#"$prefix"} ;; *) printf 'Error: latest release did not resolve to a tag.\n' >&2; exit 1 ;; esac
  fi
  if ! printf '%s\n' "$LOOP_RELEASE" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
    printf 'Error: expected a stable release tag such as v4.0.0.\n' >&2; exit 1
  fi
  base_url="https://github.com/$LOOP_REPO/releases/download/$LOOP_RELEASE"
  mkdir -p "$LOOP_BIN_DIR"
  [ ! -d "$LOOP_BIN_DIR/loop" ] || { printf 'Error: install target is a directory.\n' >&2; exit 1; }
  TMP="$(mktemp -d "$LOOP_BIN_DIR/.loop-install.XXXXXX")"
  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM

  printf 'Downloading %s from %s...\n' "$artifact" "$LOOP_REPO"
  curl -fsSL "${base_url}/${artifact}" -o "${TMP}/${artifact}"
  curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${TMP}/SHA256SUMS.txt"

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

  chmod 0755 "${TMP}/${artifact}"
  reported="$("${TMP}/${artifact}" --version)" || { printf 'Error: downloaded binary did not run.\n' >&2; exit 1; }
  if [ "$reported" != "loop ${LOOP_RELEASE#v}" ]; then
    printf 'Error: downloaded binary did not report the requested version.\n' >&2; exit 1
  fi
  mv "${TMP}/${artifact}" "${LOOP_BIN_DIR}/loop"

  printf 'Installed %s (%s)\n' "${LOOP_BIN_DIR}/loop" "$reported"

  case ":${PATH}:" in
    *":${LOOP_BIN_DIR}:"*) ;;
    *)
      printf 'Add %s to your PATH:\n  export PATH="%s:$PATH"\n' "$LOOP_BIN_DIR" "$LOOP_BIN_DIR"
      ;;
  esac

  cleanup
  TMP=""
  if [ "$#" -gt 0 ]; then
    exec "${LOOP_BIN_DIR}/loop" "$@"
  fi
}

main "$@"
