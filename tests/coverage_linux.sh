#!/usr/bin/env bash
# Use an isolated copy so profile data cannot mix with a release build.
set -euo pipefail
unset PYTHONOPTIMIZE
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(realpath -m "${1:?new output directory}")
mkdir "$out"
mkdir "$out/src" "$out/profiles"
cd "$root"
cp -r gateway domain control_plane cmd tests scripts native deploy kgateway.build kgateway.k Makefile CMakeLists.txt "$out/src/"
export RUST_REPO="${RUST_REPO:-$root}"
cd "$out/src"
export K_HOME="$out/cache"
export CC="$(command -v "${CC:-clang-19}")" CFLAGS="-fprofile-instr-generate -fcoverage-mapping"
export LLVM_PROFILE_FILE="$out/profiles/%m.profraw"
mkdir -p build
"${K:-k}" build cmd/main.k --cc "$CC" --coverage -o build/kgateway
sha256sum build/kgateway > "$out/binary.sha256"
status=0
make -o build e2e > "$out/e2e.log" 2>&1 || status=1
if [[ -n ${RUST_BIN:-} ]]; then
    bash tests/compatibility.sh "$out" > "$out/compatibility.log" 2>&1 || status=1
fi
"${PROFDATA:-llvm-profdata-19}" merge -sparse "$out"/profiles/*.profraw -o "$out/merged.profdata"
"${COV:-llvm-cov-19}" report build/kgateway -instr-profile="$out/merged.profdata" >"$out/summary.txt"
"${COV:-llvm-cov-19}" export -format=lcov build/kgateway -instr-profile="$out/merged.profdata" >"$out/coverage.lcov"
python3 "$root/verification/coverage.py" "$out"
tail -3 "$out/summary.txt"
exit "$status"
