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

check_chart() {
    local name=$1
    shift
    helm lint deploy/helm/kfik "$@"
    helm template "$name" deploy/helm/kfik --namespace kfik "$@" |
        docker run --rm -i -v "$schemas:/schemas:ro" ghcr.io/yannh/kubeconform:v0.6.7@sha256:0925177fb05b44ce18574076141b5c3d83235e1904d3f952182ac99ddc45762c \
            -strict -summary -schema-location '/schemas/{{.ResourceKind}}{{.KindSuffix}}.json' -
}
check_chart kfik
check_chart kfik-dev --values deploy/helm/kfik/values-dev.yaml
check_chart kfik --set legacySelector=true,persistence.enabled=true
check_chart kfik --kube-version 1.36.0 --set service.preferSameNode=true
