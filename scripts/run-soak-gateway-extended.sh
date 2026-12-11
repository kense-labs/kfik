#!/usr/bin/env bash
# Lab-extended soak (default 120s). Not a dedicated-hardware published envelope.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BIN="${1:-./target/debug/kfik}"
if [[ ! -x "$BIN" && ! -f "$BIN" ]]; then
  echo "building kfik..."
  cargo build --bin kfik
  BIN=./target/debug/kfik
fi

DUR="${KFIK_SOAK_DURATION:-120}"
C="${KFIK_SOAK_CONCURRENCY:-8}"

for profile in http-json sse-finite openai-json openai-sse; do
  python3 scripts/soak-gateway.py \
    --bin "$BIN" \
    --profile "$profile" \
    --duration "$DUR" \
    --concurrency "$C" \
    --envelope-status lab-extended
done
echo "soak-gateway lab-extended: OK"
