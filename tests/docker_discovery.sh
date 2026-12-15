#!/usr/bin/env bash
# Replay only the actual test network's Docker listing. No socket in the gateway.
set -euo pipefail
bin=$(realpath "${1:?Linux gateway binary required}")
image=${TEST_IMAGE:-kfik-klang-tests:0.6.0}
sock=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
[[ $sock = unix://* ]]
dir=$(mktemp -d)
net="discovery-$(basename "$dir" | tr '[:upper:]' '[:lower:]')"
proxy=''
backend=''
cleanup() {
    if [[ -n $proxy ]]; then docker stop -t 5 "$proxy" >/dev/null || true; fi
    if [[ -n $backend ]]; then docker stop -t 3 "$backend" >/dev/null || true; fi
    docker network rm "$net" >/dev/null || true
    python3 -c 'import shutil,sys; shutil.rmtree(sys.argv[1])' "$dir"
}
docker network create --internal "$net" >/dev/null
trap cleanup EXIT
mkdir -p "$dir/v1.41/containers"
curl --unix-socket "${sock#unix://}" -fsS http://localhost/v1.41/_ping > "$dir/v1.41/_ping"
snapshot() {
    curl --unix-socket "${sock#unix://}" -fsSG --data-urlencode "filters={\"label\":[\"fixture=$net\"]}" \
        http://localhost/v1.41/containers/json > "$dir/new"
    python3 -c 'import json,sys; assert len(json.load(open(sys.argv[1])))==int(sys.argv[2])' "$dir/new" "$1"
    mv "$dir/new" "$dir/v1.41/containers/json"
}
snapshot 0
cat > "$dir/gateway.acl" <<'ACL'
mode { kind = "standalone" }
entrypoints "web" { address = "127.0.0.1:18080" }
providers { docker { host = "http://127.0.0.1:19080" label_prefix = "audit" poll_interval_secs = 1 } }
ACL
profile=()
if [[ -n ${COVERAGE_DIR:-} ]]; then
    mkdir -p "$COVERAGE_DIR"
    profile=(-v "$(realpath "$COVERAGE_DIR"):/profiles" -e LLVM_PROFILE_FILE=/profiles/%m.profraw)
fi
proxy=$(docker run --rm -d --network "$net" ${profile[@]+"${profile[@]}"} -v "$dir:/test:ro" -v "$bin:/gateway:ro" \
    "$image" bash -ec 'python3 -m http.server 19080 --bind 127.0.0.1 --directory /test >/dev/null 2>&1 &
    for i in {1..80}; do curl -fsS http://127.0.0.1:19080/v1.41/_ping >/dev/null 2>&1 && break; sleep .1; done
    exec /gateway --config /test/gateway.acl')
expect() {
    docker exec "$proxy" bash -ec '
    for i in {1..60}; do
        code=$(curl -s -o /tmp/body -w "%{http_code}" --max-time 2 http://127.0.0.1:18080/fixture || true)
        if [[ $code = "$1" ]]; then
            if [[ $code = 200 ]]; then grep -qx backend-online /tmp/body; fi
            exit 0
        fi
        sleep .2
    done
    echo "Expected $1 but received $code" >&2; exit 1' _ "$1"
}
expect 404
backend=$(docker run --rm -d --network "$net" --label "fixture=$net" --label audit.enable=true \
    --label audit.service.port=19090 --label 'audit.router.rule=PathPrefix(`/fixture`)' \
    "$image" bash -ec 'echo backend-online >/tmp/fixture; exec python3 -m http.server 19090 --directory /tmp')
snapshot 1
expect 200
docker stop -t 2 "$backend" >/dev/null
backend=''
snapshot 0
expect 404
echo 'PASS Docker provider with filtered Engine snapshots, real backend add and removal'
