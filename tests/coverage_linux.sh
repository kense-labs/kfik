#!/usr/bin/env bash
# Use an isolated copy so profile data cannot mix with a release build.
set -euo pipefail
unset PYTHONOPTIMIZE
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(realpath -m "${1:?new output directory}")
mkdir "$out"
mkdir "$out/src" "$out/profiles"
cd "$root"
cp -r gateway domain control_plane cmd tests scripts native deploy k.kcl k.lock kgateway.build kgateway.k Makefile CMakeLists.txt "$out/src/"
export RUST_REPO="${RUST_REPO:-$root}"
cd "$out/src"
if [[ -n "${K_HOME:-}" && -d "$K_HOME/pkg" ]]; then
    mkdir -p "$out/cache"
    cp -R "$K_HOME/pkg" "$out/cache/"
fi
export K_HOME="$out/cache"
CC="$(command -v "${CC:-clang-19}")"
export CC
# The debug + coverage image can exceed the updater's package size limit.
# Install an ordinary build from the same source into the instrumented client.
export KFIK_UPDATE_FIXTURE="$out/update-fixture"
# Keep the fixture's CMake cache separate so native sources also get coverage.
mkdir "$out/fixture-cache"
if [[ -d "$K_HOME/pkg" ]]; then cp -R "$K_HOME/pkg" "$out/fixture-cache/"; fi
K_HOME="$out/fixture-cache" "${K:-k}" build cmd/main.k --cc "$CC" -o "$KFIK_UPDATE_FIXTURE"
export CFLAGS="-fprofile-instr-generate -fcoverage-mapping"
export LLVM_PROFILE_FILE="$out/profiles/%m.profraw"
mkdir -p build
"${K:-k}" build cmd/main.k --cc "$CC" --coverage -o build/kfik
sha256sum build/kfik > "$out/binary.sha256"
status=0
make -o build e2e > "$out/e2e.log" 2>&1 || status=1
if [[ -n ${RUST_BIN:-} ]]; then
    KFIK_BINARY="$PWD/build/kfik" bash tests/compatibility.sh "$out" > "$out/compatibility.log" 2>&1 || status=1
fi
"${PROFDATA:-llvm-profdata-19}" merge -sparse "$out"/profiles/*.profraw -o "$out/merged.profdata"
"${COV:-llvm-cov-19}" report build/kfik -instr-profile="$out/merged.profdata" >"$out/summary.txt"
"${COV:-llvm-cov-19}" export -format=lcov build/kfik -instr-profile="$out/merged.profdata" >"$out/coverage.lcov"
python3 "$root/verification/coverage.py" "$out"
tail -3 "$out/summary.txt"
exit "$status"
