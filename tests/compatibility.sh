#!/usr/bin/env bash
# Run inside Linux with the SDK virtual environment active.
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1 RUST_REPO="${RUST_REPO:-$PWD}"
unset PYTHONOPTIMIZE
K=$(realpath "${KFIK_BINARY:-${KGATEWAY_BINARY:-build/kfik}}")
R=$(realpath "${RUST_BIN:?provide a dynamically linked Rust reference}")
kube_ref=$(realpath "${RUST_KUBE_BIN:-$R}")
out=$(mktemp -d "${1:-/tmp}/kfik-compat.XXXXXXXX")
echo "Evidence $out"
for bin in "$K" "$R" "$kube_ref"; do test -x "$bin"; done
test "$K" != "$R"
sha256sum "$K" "$R" "$kube_ref" > "$out/binaries"
fail=0
run() {
  local label=$1
  shift
  if timeout 180 python3 "$@" > "$out/$label.log" 2>&1; then
    echo "PASS $label" | tee -a "$out/results"
  else
    echo "FAIL $label" | tee -a "$out/results"
    fail=1
  fi
}
run dns tests/dns_deadline.py "$K"
run witness-k tests/witness_schemas.py "$K"
run witness-r tests/witness_schemas.py "$R"
run snapshot-k tests/managed_snapshot_e2e.py "$K"
run snapshot-r tests/managed_snapshot_e2e.py "$R"
for dir in kr rk; do
 if [ "$dir" = kr ]; then w=$K; r=$R; else w=$R; r=$K; fi
 run snapshot-$dir tests/managed_snapshot_e2e.py "$w" "$r"
 run admission-$dir tests/platform_admission_e2e.py "$w" "$r"
 run control-$dir tests/managed_control_state_e2e.py "$w" "$r"
 for mode in normal upload recover-staging; do
  opt=(); if [ "$mode" != normal ]; then opt+=("--$mode"); fi
  run usage-$dir-$mode tests/usage_exchange_e2e.py "${opt[@]}" --rust-repo "$RUST_REPO" "$w" "$r"
 done
done
run acme tests/acme_e2e.py "$K" --rust "$R"
run metered tests/h2_metered_relay.py "$K"
run mcp tests/h2_platform_mcp.py "$K"
run mcp-h1 tests/h2_platform_mcp.py "$K" --http1
run inference tests/h2_managed_inference.py "$K" --rust-repo "$RUST_REPO"
run power tests/managed_power_e2e.py "$K" --rust-repo "$RUST_REPO"
for impl in k r; do
 if [ "$impl" = k ]; then gw=$K; else gw=$R; fi
 kube=$gw; if [ "$impl" = r ]; then kube=$kube_ref; fi
 run kube-$impl tests/kubernetes_credentials.py "$kube"
 run dial-$impl tests/dial_addresses.py "$gw" --check-close
 run box-$impl tests/box_downscale_e2e.py "$gw"
 run fallback-$impl tests/managed_fallback_e2e.py "$gw" --rust-repo "$RUST_REPO"
done
export KFIK_BINARY="$K" KGATEWAY_BINARY="$K"
run sdk "$RUST_REPO/tests/openai_sdk/test_conformance.py"
exit "$fail"
