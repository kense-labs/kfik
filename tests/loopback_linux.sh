#!/usr/bin/env bash
# Resolve the dual-stack fixture inside a private mount namespace only.
set -euo pipefail
unset PYTHONOPTIMIZE
hosts=$(mktemp)
trap 'unlink "$hosts"' EXIT
cat /etc/hosts > "$hosts"
printf '\n::1 dual-loopback.test\n127.0.0.1 dual-loopback.test\n' >> "$hosts"
unshare --user --map-root-user --mount --propagation private bash -ec '
  mount --bind "$1" /etc/hosts
  exec python3 -B "$2/dial_addresses_loopback.py" "$3"
' _ "$hosts" "$(dirname "$0")" "${1:?gateway binary required}"
