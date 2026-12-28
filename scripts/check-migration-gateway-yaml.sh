#!/usr/bin/env bash
# Build representative migration outputs and validate every Gateway API document
# against the pinned Gateway API schemas. This remains separate from `make test`
# so local runs can opt into the network-backed schema gate without duplicating it.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

K_BIN="${K:-k}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"; rm -f /tmp/kfik-migration-http.yaml /tmp/kfik-migration-tcp.yaml /tmp/kfik-migration-tls.yaml /tmp/kfik-migration-grpc.yaml /tmp/kfik-traefik-http.yaml /tmp/kfik-traefik-tcp.yaml /tmp/kfik-traefik-tls.yaml /tmp/kfik-traefik-grpc.yaml' EXIT

build_if_needed() {
    local source="$1" output="$2"
    if [[ -x "$output" && "$output" -nt "$source" ]]; then
        return
    fi
    "$K_BIN" build "$source" -o "$output"
}

migration_test_bin="$TMP_DIR/migration_test"
traefik_migration_test_bin="$TMP_DIR/traefik_migration_test"
if [[ "${KFI_USE_EXISTING_MIGRATION_TESTS:-0}" == 1 && -x build/migration_test && -x build/traefik_migration_test ]]; then
    migration_test_bin="$ROOT_DIR/build/migration_test"
    traefik_migration_test_bin="$ROOT_DIR/build/traefik_migration_test"
else
    build_if_needed tests/migration_test.k "$migration_test_bin"
    build_if_needed tests/traefik_migration_test.k "$traefik_migration_test_bin"
fi
rm -f /tmp/kfik-migration-http.yaml /tmp/kfik-migration-tcp.yaml /tmp/kfik-migration-tls.yaml /tmp/kfik-migration-grpc.yaml \
    /tmp/kfik-traefik-http.yaml /tmp/kfik-traefik-tcp.yaml /tmp/kfik-traefik-tls.yaml /tmp/kfik-traefik-grpc.yaml
"$migration_test_bin"
"$traefik_migration_test_bin"

verify_sha256() {
    local expected="$1" path="$2"
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s  %s\n' "$expected" "$path" | sha256sum -c -
    else
        printf '%s  %s\n' "$expected" "$path" | shasum -a 256 -c -
    fi
}

schemas="$TMP_DIR/schemas"
mkdir -p "$schemas"
gateway_revision=b2fda0af6c83ddb67f0f3190d0170c5daac622e6
while read -r expected file source; do
    [[ $expected =~ ^[a-f0-9]{64}$ && $file =~ ^(HTTPRoute|GRPCRoute|TCPRoute|TLSRoute)\.json$ && $source =~ ^[a-z]+route_(v1|v1alpha2)\.json$ ]]
    curl -fsSL --connect-timeout 10 --max-time 40 --retry 2 --retry-all-errors \
        "https://raw.githubusercontent.com/datreeio/CRDs-catalog/$gateway_revision/gateway.networking.k8s.io/$source" \
        -o "$schemas/$file"
    verify_sha256 "$expected" "$schemas/$file"
    lower_file="$(printf '%s' "$file" | tr '[:upper:]' '[:lower:]')"
    if [[ ! -e "$schemas/$lower_file" ]]; then
        cp "$schemas/$file" "$schemas/$lower_file"
    fi
done < tests/k3d/gateway_schemas.sha256

kubeconform_bin="${KFI_KUBECONFORM_BIN:-}"
if [[ -z "$kubeconform_bin" ]]; then
    case "$(uname -s):$(uname -m)" in
        Darwin:arm64)
            kubeconform_asset='kubeconform-darwin-arm64.tar.gz'
            kubeconform_sha256='cbb47d938a8d18eb5f79cb33663b2cecdee0c8ac0bf562ebcfca903df5f0802f'
            ;;
        Darwin:x86_64)
            kubeconform_asset='kubeconform-darwin-amd64.tar.gz'
            kubeconform_sha256='3b5324ac4fd38ac60a49823b4051ff42ff7eb70144f1e9741fed1d14bc4fdb4e'
            ;;
        Linux:x86_64|Linux:amd64)
            kubeconform_asset='kubeconform-linux-amd64.tar.gz'
            kubeconform_sha256='95f14e87aa28c09d5941f11bd024c1d02fdc0303ccaa23f61cef67bc92619d73'
            ;;
        Linux:aarch64|Linux:arm64)
            kubeconform_asset='kubeconform-linux-arm64.tar.gz'
            kubeconform_sha256='dc82f79bb03c5479b1ae5fd4af221e4b5a3111f62bf01a2795d9c5c20fa96644'
            ;;
        *)
            echo "Unsupported kubeconform host: $(uname -s):$(uname -m)" >&2
            exit 1
            ;;
    esac
    kubeconform_archive="$TMP_DIR/$kubeconform_asset"
    curl -fsSL --connect-timeout 10 --max-time 40 --retry 2 --retry-all-errors \
        "https://github.com/yannh/kubeconform/releases/download/v0.6.7/$kubeconform_asset" \
        -o "$kubeconform_archive"
    verify_sha256 "$kubeconform_sha256" "$kubeconform_archive"
    tar -xzf "$kubeconform_archive" -C "$TMP_DIR"
    kubeconform_bin="$TMP_DIR/kubeconform"
fi
[[ -x "$kubeconform_bin" ]]
"$kubeconform_bin" -v

for fixture in \
    /tmp/kfik-migration-http.yaml /tmp/kfik-migration-tcp.yaml /tmp/kfik-migration-tls.yaml /tmp/kfik-migration-grpc.yaml \
    /tmp/kfik-traefik-http.yaml /tmp/kfik-traefik-tcp.yaml /tmp/kfik-traefik-tls.yaml /tmp/kfik-traefik-grpc.yaml; do
    [[ -s "$fixture" ]]
    "$kubeconform_bin" -strict -summary \
        -schema-location "$schemas/{{.ResourceKind}}.json" \
        -schema-location "$schemas/{{.ResourceKind}}{{.KindSuffix}}.json" \
        "$fixture"
done
printf 'Gateway API migration YAML schema gate passed.\n'
