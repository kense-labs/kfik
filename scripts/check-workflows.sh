#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ACTIONLINT_VERSION="1.7.12"
TRIVY_VERSION="0.77.0"
TOOLS_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/kfik/ci-tools"
TRIVY_OUTPUT="${KFI_TRIVY_OUTPUT:-$ROOT_DIR/reports/trivy-workspace-local.json}"

verify_sha256() {
    local expected="$1" path="$2"
    if command -v shasum >/dev/null 2>&1; then
        printf '%s  %s\n' "$expected" "$path" | shasum -a 256 -c -
    elif command -v sha256sum >/dev/null 2>&1; then
        printf '%s  %s\n' "$expected" "$path" | sha256sum -c -
    else
        echo 'shasum or sha256sum is required.' >&2
        return 1
    fi
}

case "$(uname -s):$(uname -m)" in
    Darwin:arm64)
        actionlint_asset="actionlint_${ACTIONLINT_VERSION}_darwin_arm64.tar.gz"
        actionlint_sha256="aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f"
        trivy_asset="trivy_${TRIVY_VERSION}_macOS-ARM64.tar.gz"
        trivy_sha256="83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5"
        ;;
    Linux:x86_64|Linux:amd64)
        actionlint_asset="actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz"
        actionlint_sha256="8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"
        trivy_asset="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
        trivy_sha256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"
        ;;
    Linux:aarch64|Linux:arm64)
        actionlint_asset="actionlint_${ACTIONLINT_VERSION}_linux_arm64.tar.gz"
        actionlint_sha256="325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6"
        trivy_asset="trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz"
        trivy_sha256="fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595"
        ;;
    *)
        echo "Unsupported host: $(uname -s):$(uname -m)" >&2
        exit 1
        ;;
esac

download_verified() {
    local asset="$1" expected="$2" url="$3"
    local archive="$TOOLS_DIR/$asset"
    mkdir -p "$TOOLS_DIR"
    if [[ ! -f "$archive" ]] || ! verify_sha256 "$expected" "$archive" >/dev/null 2>&1; then
        local temporary_archive
        temporary_archive="$(mktemp "$TOOLS_DIR/.${asset}.XXXXXX")"
        trap 'rm -f "$temporary_archive"' RETURN
        curl --fail --location --retry 3 --silent --show-error "$url" --output "$temporary_archive"
        verify_sha256 "$expected" "$temporary_archive" >/dev/null
        mv "$temporary_archive" "$archive"
        trap - RETURN
    fi
    verify_sha256 "$expected" "$archive" >/dev/null
    printf '%s\n' "$archive"
}

actionlint_archive="$(download_verified \
    "$actionlint_asset" "$actionlint_sha256" \
    "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/${actionlint_asset}")"
trivy_archive="$(download_verified \
    "$trivy_asset" "$trivy_sha256" \
    "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${trivy_asset}")"

actionlint_dir="$TOOLS_DIR/actionlint-v${ACTIONLINT_VERSION}-$(uname -s)-$(uname -m)"
trivy_dir="$TOOLS_DIR/trivy-v${TRIVY_VERSION}-$(uname -s)-$(uname -m)"
if [[ ! -x "$actionlint_dir/actionlint" ]]; then
    mkdir -p "$actionlint_dir"
    tar -xzf "$actionlint_archive" --strip-components=0 --no-same-owner -C "$actionlint_dir"
fi
if [[ ! -x "$trivy_dir/trivy" ]]; then
    mkdir -p "$trivy_dir"
    tar -xzf "$trivy_archive" --strip-components=0 --no-same-owner -C "$trivy_dir"
fi

"$actionlint_dir/actionlint" "$ROOT_DIR/.github/workflows"/*.yml
mkdir -p "$(dirname "$TRIVY_OUTPUT")"
"$trivy_dir/trivy" fs \
    --scanners vuln,secret,misconfig \
    --pkg-types library \
    --severity CRITICAL,HIGH \
    --ignore-unfixed \
    --exit-code 1 \
    --format json \
    --output "$TRIVY_OUTPUT" \
    --skip-dirs .git \
    --skip-dirs build \
    --skip-dirs reports \
    "$ROOT_DIR"

"$trivy_dir/trivy" version
printf 'Workflow and Trivy gates passed. Evidence at %s\n' "$TRIVY_OUTPUT"
