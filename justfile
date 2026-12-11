# kgateway - Justfile

default:
    @just --list

# ============================================================================
# Build
# ============================================================================

# Debug build
build:
    cargo build

# Optimised release build (LTO + strip — matches CI profile)
release:
    cargo build --release

# Build with all optional features (redis, kube)
build-all:
    cargo build --all-features

# ============================================================================
# Test
# ============================================================================

# Run all unit tests with a clean summary
test:
    #!/usr/bin/env bash
    set -euo pipefail
    BOLD='\033[1m'; GREEN='\033[0;32m'; RED='\033[0;31m'
    YELLOW='\033[0;33m'; DIM='\033[2m'; RESET='\033[0m'

    echo ""
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo -e "${BOLD}  kgateway — Test Suite${RESET}"
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo ""

    set +e
    output=$(cargo test --locked --lib 2>&1)
    status=$?
    set -e
    echo "$output"

    results=$(echo "$output" | grep -E "^test result:" || true)
    passed=$(echo "$results" | grep -oE '[0-9]+ passed' | awk '{s+=$1} END {print s+0}')
    failed=$(echo "$results" | grep -oE '[0-9]+ failed' | awk '{s+=$1} END {print s+0}')
    ignored=$(echo "$results" | grep -oE '[0-9]+ ignored' | awk '{s+=$1} END {print s+0}')

    echo ""
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    if [ "$status" -ne 0 ] || [ "$failed" -gt 0 ]; then
        echo -e "  ${RED}${BOLD}✗ FAILED${RESET}  ${GREEN}$passed passed${RESET}  ${RED}$failed failed${RESET}  ${YELLOW}$ignored ignored${RESET}"
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
        echo ""
        exit 1
    else
        echo -e "  ${GREEN}${BOLD}✓ PASSED${RESET}  ${GREEN}$passed passed${RESET}  ${YELLOW}$ignored ignored${RESET}"
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    fi
    echo ""

# Run tests with all optional features
test-all:
    cargo test --all-features --lib

# Control plane unit + integration tests
test-control:
    cargo test --locked --lib control_plane
    cargo test --locked \
      --test control_plane_delegation_flow \
      --test control_plane_http_api \
      --test control_plane_maas_releases \
      --test control_plane_registry_artifacts \
      --test control_plane_state_flows \
      --test control_plane_witness_archive

# Run a specific test by name
test-one TEST:
    cargo test {{TEST}} -- --nocapture

# Run tests for a specific module (e.g. `just test-mod proxy::acme_dns`)
test-mod MOD:
    cargo test --lib -- {{MOD}}

# ============================================================================
# Code Quality
# ============================================================================

# Format code
fmt:
    cargo fmt --all

# Check formatting (non-destructive)
fmt-check:
    cargo fmt --all -- --check

# Lint (clippy)
lint:
    cargo clippy --locked --lib --bins --examples --tests -- -D warnings

# Lint with all features
lint-all:
    cargo clippy --all-features --locked --lib --bins --examples --tests -- -D warnings

# Full CI gate (fmt + lint + test) — must pass before tagging a release
ci: fmt-check lint test

# ============================================================================
# Versioning
# ============================================================================

# Show current version
version:
    @grep '^version' Cargo.toml | head -1 | sed 's/.*"\(.*\)".*/\1/'

# ============================================================================
# Benchmarks
# ============================================================================

# Run all benchmarks
bench:
    cargo bench --all-features

# Compile benchmarks without running (CI smoke test)
bench-check:
    cargo bench --no-run --all-features

# ============================================================================
# Release
# ============================================================================

# Full pre-release gate — must pass before tagging
release-check: fmt-check lint-all test-all test-control bench-check
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --all-features --no-deps
    cargo publish --locked --dry-run

# ============================================================================
# Utilities
# ============================================================================

# Fast compile check (no codegen)
check:
    cargo check --all-features

# Clean build artefacts
clean:
    cargo clean

# Generate and open docs
doc:
    cargo doc --no-deps --open

# Update all dependencies
update:
    cargo update
