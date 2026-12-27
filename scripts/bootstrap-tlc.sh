#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TLC_VERSION="1.8.0"
TLC_SHA256="660e7b331afbf57249801377f8352d12d953c838bf94e1dedd6b4c42bc6766c8"
# Homebrew's currently installed OpenJDK build is pinned here. Hosts with a
# different, deliberately selected Java 17 build can override this explicitly.
JAVA_VERSION="${KFI_JAVA_VERSION:-17.0.21.1}"
TLC_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/kfik/tlc"
TLC_JAR="$TLC_DIR/tla2tools-${TLC_VERSION}.jar"

resolve_java_home() {
    if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/java" ]]; then
        printf '%s\n' "$JAVA_HOME"
        return
    fi
    if command -v java >/dev/null 2>&1 && java -version >/dev/null 2>&1; then
        dirname "$(dirname "$(command -v java)")"
        return
    fi
    if command -v brew >/dev/null 2>&1; then
        brew install openjdk@17 >/dev/null
        brew --prefix openjdk@17
        return
    fi
    printf '%s\n' 'Java 17 is required. Install openjdk@17 or set JAVA_HOME.' >&2
    return 1
}

verify_sha256() {
    local expected="$1" path="$2"
    if command -v shasum >/dev/null 2>&1; then
        printf '%s  %s\n' "$expected" "$path" | shasum -a 256 -c -
    elif command -v sha256sum >/dev/null 2>&1; then
        printf '%s  %s\n' "$expected" "$path" | sha256sum -c -
    else
        printf '%s\n' 'shasum or sha256sum is required.' >&2
        return 1
    fi
}

JAVA_HOME="$(resolve_java_home)"
export JAVA_HOME
export PATH="$JAVA_HOME/bin:$PATH"
actual_java_version="$(java -version 2>&1 | awk -F '"' '/version/ { print $2; exit }')"
if [[ "$actual_java_version" != "$JAVA_VERSION" ]]; then
    printf 'Java %s is required for reproducible TLC runs, found %s. Set KFI_JAVA_VERSION to an explicitly selected Java 17 build to override.\n' \
        "$JAVA_VERSION" "${actual_java_version:-unavailable}" >&2
    exit 1
fi
java -version

mkdir -p "$TLC_DIR"
if [[ ! -f "$TLC_JAR" ]] || ! verify_sha256 "$TLC_SHA256" "$TLC_JAR" >/dev/null 2>&1; then
    temporary_jar="$(mktemp "$TLC_DIR/tla2tools.XXXXXX.jar")"
    trap 'rm -f "$temporary_jar"' EXIT
    curl --fail --location --retry 3 --silent --show-error \
        "https://github.com/tlaplus/tlaplus/releases/download/v${TLC_VERSION}/tla2tools.jar" \
        --output "$temporary_jar"
    verify_sha256 "$TLC_SHA256" "$temporary_jar"
    mv "$temporary_jar" "$TLC_JAR"
    trap - EXIT
fi

verify_sha256 "$TLC_SHA256" "$TLC_JAR"
export TLA2TOOLS_JAR="$TLC_JAR"
export KFI_TLC_REQUIRED=1
exec make -C "$ROOT_DIR" formal "$@"
