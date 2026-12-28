#!/usr/bin/env bash
# Run last in a disposable two-node k3d cluster. The agent will be frozen.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:?provide a new evidence directory}
cfg=${KUBECONFIG:?set an explicit isolated k3d kubeconfig}
[[ -f $cfg && $cfg != "$HOME/.kube/config" ]]
ctx=$(kubectl --kubeconfig "$cfg" config current-context)
[[ $ctx =~ ^k3d-kfik-[0-9]+$ ]] || { echo 'Require disposable k3d-kfik-<digits> context' >&2; exit 1; }
ns=kfik-failures
server=$ctx-server-0
agent=$ctx-agent-0
kc() { kubectl --kubeconfig "$cfg" --context "$ctx" -n "$ns" "$@"; }
client() { kc exec -i probe -- python - "$@" < tests/kubernetes_failure_probe.py; }
mkdir "$out"
kc get nodes -o json | jq -e --arg a "$agent" --arg s "$server" \
    '([.items[].metadata.name] | sort) == [$a,$s]' >/dev/null
[[ $(docker inspect -f '{{index .Config.Labels "k3d.cluster"}}/{{index .Config.Labels "k3d.role"}}/{{.State.Paused}}' "$agent") == "${ctx#k3d-}/agent/false" ]]
kc wait node --all --for=condition=Ready --timeout=120s
kc get nodes -o wide > "$out/nodes.txt"
digest=sha256:55d70af58067189ace2e724bba0499eaf177607700f3ef84402caa37e4b41762
image=ghcr.io/kense-labs/kfik@$digest
cosign verify --certificate-identity https://github.com/kense-labs/kfik/.github/workflows/release.yml@refs/tags/v1.5.2 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$image" > "$out/verify.json"
kc create namespace "$ns"
paused=no
cleanup() {
    if [[ "$paused" == yes ]]; then docker unpause "$agent"; fi
    kc get pods -o wide > "$out/pods.txt" || true
    kc get events --sort-by=.metadata.creationTimestamp > "$out/events.txt" || true
    kc logs probe > "$out/probe.log" || true
}
trap cleanup EXIT
kc run probe --restart=Never --image=docker.io/library/python@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f \
    --overrides="{\"spec\":{\"nodeName\":\"$server\",\"automountServiceAccountToken\":false}}" \
    --command -- python -u -c "$(cat tests/kubernetes_failure_probe.py)" serve
kc wait --for=condition=Ready pod/probe --timeout=180s
origin=$(kc get pod probe -o jsonpath='{.status.podIP}')
cat > "$out/gateway.acl" <<EOF
entrypoints "web" { address = "0.0.0.0:8080" }
shutdown_timeout_secs { shutdown_timeout_secs = 10 }
routers "origin" { rule = "PathPrefix(\`/\`)" service = "origin" }
services "origin" { load_balancer { servers = [{ url = "http://$origin:9000" }] } }
EOF
helm --kubeconfig "$cfg" --kube-context "$ctx" -n "$ns" install kfik deploy/helm/kfik \
    --set service.preferSameNode=true --set-string image.digest="$digest" --set-file config="$out/gateway.acl" --wait --timeout 3m
service=$(kc get svc kfik -o jsonpath='{.spec.clusterIP}')
# Only trafficDistribution differs. Both Services target the same Deployment.
kc get svc kfik -o json | jq -e '.spec.trafficDistribution == "PreferSameNode"'
kc get svc kfik -o json | jq '{apiVersion:"v1",kind:"Service",metadata:{name:"baseline"},
    spec:(.spec | {ports,selector,type})}' | kc create -f -
baseline=$(kc get svc baseline -o jsonpath='{.spec.clusterIP}')
wait_endpoints() {
    local file=$1 expected name=${SERVICE_NAME:-kfik}
    shift
    expected=$(printf '%s\n' "$@" | jq -R . | jq -sc 'sort')
    for _ in {1..30}; do
        kc get endpointslices -l kubernetes.io/service-name="$name" -o json |
            jq -c '[.items[].endpoints[] | select(.conditions.ready) | .addresses[]] | sort' > "$out/$file"
        if [[ $(cat "$out/$file") == "$expected" ]]; then return; fi
        sleep 1
    done
    echo "Expected ready endpoints $expected, got $(cat "$out/$file")" >&2
    return 1
}
snapshot() {
    local stage=$1
    kc rollout status deployment/kfik --timeout=120s
    kc get pods -l app.kubernetes.io/instance=kfik -o json | jq '[.items[] | select(.metadata.deletionTimestamp == null) |
        {name:.metadata.name,uid:.metadata.uid,ip:.status.podIP,node:.spec.nodeName,image:.spec.containers[0].image,
         status:.status.containerStatuses[0]}] | sort_by(.node)' > "$out/$stage.json"
    jq -e --arg a "$agent" --arg s "$server" --arg image "$image" '
        map(.node) == [$a,$s] and all(.image == $image and .status.imageID == $image and .status.ready)' "$out/$stage.json"
    victim=$(jq -r '.[0].name' "$out/$stage.json")
    target=$(jq -r '.[0].ip' "$out/$stage.json")
    survivor=$(jq -r '.[1].ip' "$out/$stage.json")
    wait_endpoints "$stage-endpoints.json" "$target" "$survivor"
    client check "$target" "$survivor" "$service"
}
snapshot initial

# Force the exact gateway task to exit without involving kubelet preStop or a normal Pod deletion.
cid=$(jq -r '.[0].status.containerID | sub("^containerd://"; "")' "$out/initial.json")
[[ $cid =~ ^[0-9a-f]{64}$ ]]
docker exec "$agent" ctr -n k8s.io tasks kill --signal SIGKILL "$cid"
for _ in {1..90}; do
    if kc get pod "$victim" -o json | jq -e '.status.containerStatuses[0] | .ready and .lastState.terminated.exitCode == 137' >/dev/null; then break; fi
    sleep 1
done
snapshot restarted
jq -se '.[0][0] as $old | .[1][0] as $new |
    $old.uid == $new.uid and $old.status.containerID != $new.status.containerID and
    $new.status.restartCount == ($old.status.restartCount + 1) and
    $new.status.lastState.terminated.exitCode == 137 and .[0][1].uid == .[1][1].uid' "$out/initial.json" "$out/restarted.json"

# The upstream only sends its final SSE event once the victim refuses new connections.
client drain "$target" > "$out/drain.log" &
stream=$!
for _ in {1..80}; do
    if grep -Fxq 'stream open' "$out/drain.log"; then break; fi
    kill -0 "$stream"
    sleep .2
done
grep -Fxq 'stream open' "$out/drain.log"
kc delete pod "$victim" --wait=false
wait "$stream"
kc wait --for=delete "pod/$victim" --timeout=60s
snapshot drained
jq -se '.[0][0].uid != .[1][0].uid and .[0][1].uid == .[1][1].uid' "$out/restarted.json" "$out/drained.json"

# Check that the intended routing hints exist before fault injection.
SERVICE_NAME=baseline wait_endpoints baseline.json "$target" "$survivor"
kc get endpointslices -l kubernetes.io/service-name=kfik -o json |
    jq '[.items[].endpoints[] | select(.conditions.ready) | {nodeName,addresses,hints}]' > "$out/hints.json"
jq -e 'length==2 and all(.nodeName as $node | any(.hints.forNodes[]?; .name == $node))' "$out/hints.json"
client check "$baseline" "$service"
mark() { client mark "$1" >> "$out/timeline.jsonl"; }
mark warmup
client monitor "$baseline" "$service" > "$out/requests.jsonl" &
traffic=$!
for _ in {1..50}; do
    if [[ $(wc -l < "$out/requests.jsonl") -ge 10 ]]; then break; fi
    kill -0 "$traffic"
    sleep .2
done
[[ $(wc -l < "$out/requests.jsonl") -ge 10 ]]
mark detecting
paused=yes
docker pause "$agent"
kc wait "node/$agent" --for=condition=Ready=Unknown --timeout=120s
kc get nodes -o wide > "$out/unavailable.txt"
wait_endpoints available.json "$survivor"
SERVICE_NAME=baseline wait_endpoints baseline-available.json "$survivor"
# Keep measuring both routes during kube-proxy convergence.
sleep 3
mark isolated
client check "$survivor" "$service" "$baseline"
sleep 3
docker unpause "$agent"
paused=no
kc wait "node/$agent" --for=condition=Ready --timeout=120s
kc wait --for=condition=Ready pod -l app.kubernetes.io/instance=kfik --timeout=120s
snapshot restored
SERVICE_NAME=baseline wait_endpoints baseline-restored.json "$target" "$survivor"
mark restored
sleep 3
kc exec probe -- touch /tmp/stop
wait "$traffic"
python3 -B tests/failure_metrics.py "$out"
echo 'PASS SIGKILL restart, SSE drain and paired node failure recovery'
