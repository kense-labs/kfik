#!/usr/bin/env bash
# Run from macOS with OrbStack or from Linux with Docker and Linux ARM64 artifacts.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
: "${RUST_REPO:?Set RUST_REPO to the reference checkout containing benchmark fixtures}"
: "${RUST_RELEASE:?Set RUST_RELEASE to a Linux release directory containing kfik and examples/}"
: "${BENCH_TOOLS:?Set BENCH_TOOLS to the directory containing traefik and oha}"
: "${K_BINARY:=$root/build/kfik}"
: "${BENCH_IMAGE:=kfik-klang-tests:0.6.0}"
: "${LAYOUT:=split}"
case "$LAYOUT" in split|shared) ;; *) exit 2 ;; esac
for fixture in benchmarks/proxy-comparison/gateway.acl scripts/traefik-benchmark-config.py; do
    if [[ ! -s "$RUST_REPO/$fixture" ]]; then
        printf 'Missing reference fixture %s/%s\n' "$RUST_REPO" "$fixture" >&2
        exit 1
    fi
done
for binary in "$K_BINARY" "$RUST_RELEASE/kfik" "$RUST_RELEASE"/examples/protocol_benchmark_{load,upstream} "$BENCH_TOOLS"/{oha,traefik}; do
    if [[ ! -x $binary ]]; then printf 'Missing executable %s\n' "$binary" >&2; exit 1; fi
done
mkdir -p "$root/build"
output=$(mktemp -d "$root/build/compare.XXXXXXXX")
printf 'Results in %s\n' "$output"
cp "$root/tests/compare_linux.py" "$output"
cp "$K_BINARY" "$output/kfik-final"
docker run --rm --network none --cpuset-cpus 0-7 \
    -v "$RUST_RELEASE:/baseline/final:ro" -v "$BENCH_TOOLS:/tools:ro" \
    -v "$RUST_REPO:/repo:ro" -v "$output:/results" \
    -e ROUNDS -e SECONDS_PER_TRIAL -e PROFILES "$BENCH_IMAGE" \
    python3 /results/compare_linux.py "$LAYOUT" | tee "$output/run.log"
python3 "$root/scripts/compare-results.py" "$output/$LAYOUT"
