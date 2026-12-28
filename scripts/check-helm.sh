#!/usr/bin/env bash
# Use a fixed strict schema set for all renders, including the PVC used by recovery CI.
set -euo pipefail
cd "$(dirname "$0")/.."
revision=d1c4696e4196b30341bd6831f1eaead0585ce936
schemas=$(mktemp -d)
trap 'rm -rf "$schemas"' EXIT
while read -r expected file; do
    [[ $expected =~ ^[a-f0-9]{64}$ && $file =~ ^[a-z0-9-]+\.json$ ]]
    path=v1.36.0-standalone-strict/$file
    if ! curl -fsSL --connect-timeout 10 --max-time 40 --retry 2 --retry-all-errors \
        "https://raw.githubusercontent.com/yannh/kubernetes-json-schema/$revision/$path" -o "$schemas/$file"; then
        gh api -H 'Accept: application/vnd.github.raw+json' \
            "repos/yannh/kubernetes-json-schema/contents/$path?ref=$revision" > "$schemas/$file"
    fi
    printf '%s  %s\n' "$expected" "$schemas/$file" | shasum -a 256 -c -
done < tests/k3d/schemas.sha256

# Gateway API schemas are maintained separately from the core Kubernetes
# schema set. Pin the catalog revision and verify every downloaded schema.
gateway_revision=b2fda0af6c83ddb67f0f3190d0170c5daac622e6
while read -r expected file source; do
    [[ $expected =~ ^[a-f0-9]{64}$ && $file =~ ^(HTTPRoute|GRPCRoute|TCPRoute|TLSRoute)\.json$ && $source =~ ^[a-z]+route_(v1|v1alpha2)\.json$ ]]
    curl -fsSL --connect-timeout 10 --max-time 40 --retry 2 --retry-all-errors \
        "https://raw.githubusercontent.com/datreeio/CRDs-catalog/$gateway_revision/gateway.networking.k8s.io/$source" \
        -o "$schemas/$file"
    printf '%s  %s\n' "$expected" "$schemas/$file" | shasum -a 256 -c -
    # kubeconform normalizes CRD kinds to lowercase on Linux. Keep the
    # canonical filename for audit evidence and a lowercase lookup alias for
    # case-sensitive runners. macOS may hide this mismatch on its default FS.
    lower_file=$(printf '%s' "$file" | tr '[:upper:]' '[:lower:]')
    if [[ ! -e "$schemas/$lower_file" ]]; then
        cp "$schemas/$file" "$schemas/$lower_file"
    fi
done < tests/k3d/gateway_schemas.sha256

check_chart() {
    local name=$1
    shift
    helm lint deploy/helm/kfik "$@"
    helm template "$name" deploy/helm/kfik --namespace kfik "$@" |
        docker run --rm -i -v "$schemas:/schemas:ro" ghcr.io/yannh/kubeconform:v0.6.7@sha256:0925177fb05b44ce18574076141b5c3d83235e1904d3f952182ac99ddc45762c \
            -strict -summary -schema-location '/schemas/{{.ResourceKind}}.json' \
            -schema-location '/schemas/{{.ResourceKind}}{{.KindSuffix}}.json' -
}
check_chart kfik
check_chart kfik-dev --values deploy/helm/kfik/values-dev.yaml
check_chart kfik --set legacySelector=true,persistence.enabled=true
check_chart kfik --kube-version 1.36.0 --set service.preferSameNode=true
check_chart kfik-gateway-api --values deploy/helm/kfik/values-gateway-api.yaml
