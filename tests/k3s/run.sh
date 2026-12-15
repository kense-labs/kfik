#!/usr/bin/env bash
# Disposable control plane. No ports, privileged mode or host kubeconfig.
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
k3s=$(realpath "${1:?path to K3s binary}")
gateway=$(realpath "${2:?path to Linux gateway}")
image=${TEST_IMAGE:-kfik-klang-tests:0.6.0}
instrument=()
if [[ -n ${COVERAGE_DIR:-} ]]; then
    mkdir -p "$COVERAGE_DIR"
    instrument=(-v "$(realpath "$COVERAGE_DIR"):/profiles" -e LLVM_PROFILE_FILE=/profiles/%m.profraw)
fi
cid=$(docker run --rm -d ${instrument[@]+"${instrument[@]}"} --add-host test-origin.default.svc.cluster.local:127.0.0.1 \
    -v "$k3s:/k3s:ro" -v "$gateway:/gateway:ro" -v "$dir:/fixture:ro" \
    --entrypoint /k3s "$image" server --disable-agent \
    --disable=traefik,servicelb,metrics-server,local-storage,coredns \
    --disable-network-policy --disable-cloud-controller --tls-san=127.0.0.1)
trap 'docker stop -t 5 "$cid" >/dev/null || true' EXIT
docker exec "$cid" bash /fixture/check.sh
