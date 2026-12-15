#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
compiler="${1:-k}"
case "$compiler" in /*) ;; */*) compiler="$PWD/$compiler" ;; esac
output="${2:-$root/build/kgateway-wire}"
case "$output" in /*) ;; *) output="$PWD/$output" ;; esac
mkdir -p "$(dirname "$output")"
source "$root/scripts/wire-link.sh"

# The K compiler caches CMake configuration by source path. An isolated source
# tree keeps the optional link configuration distinct from the default build.
stage="$(mktemp -d "${TMPDIR:-/tmp}/kgateway-wire-source.XXXXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
tar -C "$root" --exclude='./build' --exclude='./.git' -cf - . | tar -C "$stage" -xf -
(
    cd "$stage"
    "$compiler" build cmd/main.k -o "$output"
)
