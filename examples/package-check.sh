#!/bin/sh
# Stage only the reviewed, self-contained client and provider fixtures.
set -eu
dest=${1:?Supply an output archive path}
case "$dest" in /*) ;; *) dest="$PWD/$dest" ;; esac
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/loop-check"
cp extension-check/README.md extension-check/check.py extension-check/loop.json \
  extension-check/station.py extension-check/station.json clients/smoke.py "$tmp/loop-check/"
COPYFILE_DISABLE=1 tar --format=ustar -czf "$dest" -C "$tmp" loop-check
