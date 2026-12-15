#!/usr/bin/env bash
set -euo pipefail
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
kube() { /k3s kubectl "$@"; }
replicas() { kube get deployment api -o jsonpath='{.spec.replicas}'; }
start() {
    /gateway --config /fixture/gateway.acl &
    pid=$!
}
request() {
    curl --noproxy '*' --max-time 3 -s -o /tmp/body -w '%{http_code}' -H 'Host: probe.test' "http://127.0.0.1:18080/$1"
}
expect() {
    for i in {1..80}; do
        kill -0 "$pid"
        if [[ $(request "$1") = "$2" ]]; then return; fi
        sleep .25
    done
    echo "unexpected status on $1, expected $2" >&2
    exit 1
}
for i in {1..90}; do
    kube get --raw=/readyz >/dev/null 2>&1 && break
    sleep 1
done
kube get --raw=/readyz
echo
sha256sum /gateway /k3s
kube create -f /fixture/deployment.yaml
test "$(replicas)" = 0
mkdir /tmp/origin
echo ingress-fixture > /tmp/origin/first
echo ingress-replaced > /tmp/origin/second
python3 -m http.server 19090 --directory /tmp/origin --bind 127.0.0.1 &
start
for i in {1..60}; do
    [[ $(replicas) = 1 ]] && break
    sleep .25
done
test "$(replicas)" = 1
echo 'PASS zero-to-one Deployment scale'
expect first 404
kube create ingress route --rule="probe.test/first=test-origin:19090"
expect first 200
grep -qx ingress-fixture /tmp/body
kube patch ingress route --type=json -p='[{"op":"replace","path":"/spec/rules/0/http/paths/0/path","value":"/second"}]'
expect second 200
grep -qx ingress-replaced /tmp/body
expect first 404
kill -TERM "$pid"
wait "$pid"
start
expect second 200
test "$(replicas)" = 1
kube delete ingress route --wait=true
expect second 404
kill -TERM "$pid"
wait "$pid"
echo 'PASS Ingress create, patch, restart and delete against the Kubernetes API'
