#!/usr/bin/env bash
# Run only against an isolated, disposable k3d cluster with its own kubeconfig.
# KUBECONFIG=/tmp/.../config scripts/drill-kubernetes.sh reports/k8s-v152
# The cluster owner deletes the cluster after collecting diagnostics.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:?provide a new evidence directory}
cfg=${KUBECONFIG:?set an explicit isolated k3d kubeconfig}
[[ -f $cfg && $cfg != "$HOME/.kube/config" ]]
ctx=$(kubectl --kubeconfig "$cfg" config current-context)
[[ $ctx =~ ^k3d-kfik-[0-9]+$ ]] || { echo 'Require disposable k3d-kfik-<digits> context' >&2; exit 1; }
ns=kfik-drill
kc() { kubectl --kubeconfig "$cfg" --context "$ctx" -n "$ns" "$@"; }
hc() { helm --kubeconfig "$cfg" --kube-context "$ctx" -n "$ns" "$@"; }
mkdir "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
repo=ghcr.io/kense-labs/kfik
digest=sha256:55d70af58067189ace2e724bba0499eaf177607700f3ef84402caa37e4b41762
image="$repo@$digest"
cosign verify --certificate-identity https://github.com/kense-labs/kfik/.github/workflows/release.yml@refs/tags/v1.5.2 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$image" > "$out/verify.json"
git archive v1.5.0 deploy/helm/kfik | tar -x -C "$tmp"
{
    date -u
    git rev-parse HEAD 'v1.5.0^{commit}'
    git diff HEAD -- deploy/helm/kfik
    hc version --short
    kc get nodes -L kubernetes.io/arch
} > "$out/environment.txt"
kc create namespace "$ns"
trap 'kc logs probe > "$out/traffic.log" || true; kc get events --sort-by=.metadata.creationTimestamp > "$out/events.txt" || true; rm -rf "$tmp"' EXIT
# The same Pod hosts the backend and sends fresh HTTP requests through the gateway Service.
kc run probe --restart=Never --image=docker.io/library/python@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f \
    --overrides='{"spec":{"automountServiceAccountToken":false}}' --command -- python -u -c '
import http.server, pathlib, threading, time, urllib.request
class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        body = self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
server = http.server.ThreadingHTTPServer(("0.0.0.0", 9000), Origin)
threading.Thread(target=server.serve_forever, daemon=True).start()
marker = pathlib.Path("/tmp/phase")
while True:
    time.sleep(.1)
    if not marker.exists(): continue
    phase = marker.read_text().strip()
    if phase == "end": break
    path = "/test/" + str(time.time_ns())
    try:
        with urllib.request.urlopen("http://kfik:8080"+path, timeout=2) as r:
            result = "ok" if r.status == 200 and r.read() == path.encode() else "bad"
    except Exception as e:
        result = repr(e)
    print(time.time(), phase, result)
'
kc wait --for=condition=Ready pod/probe --timeout=180s
origin=$(kc get pod probe -o jsonpath='{.status.podIP}')
sed -n '/^config: |/,$p' "$tmp/deploy/helm/kfik/values.yaml" | sed "1d;s/^  //;s/nginx:80/$origin:9000/" > "$tmp/test.acl"
phase() {
    printf '%s\n' "$1" | kc exec -i probe -- sh -c 'cat >/tmp/new && mv /tmp/new /tmp/phase'
}
# v1.5.0 Pods cannot gain a preStop hook in place. Before replacing them,
# route traffic to temporary copies that have no ReplicaSet owner.
wait_endpoints() {
    local stage=$1 selector=$2 expected actual
    expected=$(kc get pods -l "$selector" -o json | jq -c '[.items[] | select(.metadata.deletionTimestamp == null) | .metadata.name] | sort')
    jq -e 'length == 2' <<< "$expected" >/dev/null
    for _ in {1..30}; do
        actual=$(kc get endpointslices -l kubernetes.io/service-name=kfik -o json |
            jq -c '[.items[].endpoints[] | select(.conditions.ready) | .targetRef.name] | sort')
        if [[ "$actual" == "$expected" ]]; then
            printf '%s %s %s\n' "$(date -u +%FT%TZ)" "$stage" "$actual" >> "$out/endpoints.log"
            return
        fi
        sleep 1
    done
    echo "Unexpected endpoints $actual, expected $expected" >&2
    return 1
}
bridge_on() {
    for id in 1 2; do
        kc get deployment kfik -o json | jq --arg name "bridge-$id" '
            {apiVersion:"v1",kind:"Pod",metadata:{name:$name,labels:{app:"kfik",bridge:"yes"}},spec:.spec.template.spec}
            | .spec.automountServiceAccountToken=false
            | .spec.containers[0].lifecycle.preStop.exec.command=["/bin/sleep","5"]' | kc create -f -
    done
    kc wait --for=condition=Ready pod/bridge-1 pod/bridge-2 --timeout=90s
    kc patch svc kfik --type=merge -p '{"spec":{"selector":{"bridge":"yes"}}}'
    wait_endpoints bridge bridge=yes
    sleep 5
}
# Service selectors are atomic under server-side apply. Restore the exact
# selector before Helm runs. Roll the original Deployment behind the bridge
# once to install the drain hook on the Pods that Helm will replace.
prepare_drain() {
    kc apply --server-side --field-manager=drill-prep -f - <<'EOF'
{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"kfik"},"spec":{"template":{"spec":{"containers":[{"name":"gateway","lifecycle":{"preStop":{"sleep":{"seconds":5}}}}]}}}}
EOF
    kc rollout status deployment/kfik --timeout=180s
    wait_endpoints bridged_rollout bridge=yes
    kc patch svc kfik --type=merge -p '{"spec":{"selector":{"bridge":null}}}'
    kc get svc kfik -o json | jq -e '.spec.selector == {"app":"kfik"}'
    kc label pod bridge-1 bridge-2 app-
    wait_endpoints restored app=kfik
    sleep 5
    kc delete pod bridge-1 bridge-2 --timeout=90s
}
snapshot() {
    local stage=$1
    kc rollout status deployment/kfik --timeout=180s
    wait_endpoints "$stage" app=kfik
    kc get pods -l app=kfik -o json | jq '[.items[] | select(.metadata.deletionTimestamp == null) |
        {name:.metadata.name,uid:.metadata.uid,node:.spec.nodeName,image:.spec.containers[0].image,
         imageID:.status.containerStatuses[0].imageID,ready:.status.containerStatuses[0].ready}]' > "$out/$stage.json"
    jq -e --arg digest "$digest" 'length == 2 and all(.ready and (.image|endswith($digest)) and (.imageID|endswith($digest)))' "$out/$stage.json"
    kc get svc,deploy,rs,pdb,networkpolicy,endpointslices -o wide > "$out/$stage.txt"
    kc exec "$(jq -r '.[0].name' "$out/$stage.json")" -- /usr/local/bin/kfik --version | tee -a "$out/$stage.txt" | grep -F 'kfik 1.5.2 '
}
hc install kfik "$tmp/deploy/helm/kfik" --set replicaCount=2 --set image.repository="$repo" \
    --set-string image.tag="1.5.2@$digest" --set image.pullPolicy=IfNotPresent --set-file config="$tmp/test.acl" --wait --timeout 3m
snapshot baseline
phase baseline
sleep 2
kc logs probe | grep 'baseline ok' >/dev/null
phase upgrade
bridge_on
prepare_drain
snapshot drained
hc upgrade kfik deploy/helm/kfik --reset-values --set service.type=NodePort,service.nodePort=30080 --set-string image.digest="$digest" --set-file config="$tmp/test.acl" --wait --timeout 3m
# Relinquish our temporary hook after Helm has taken ownership.
kc apply --server-side --field-manager=drill-prep -f - <<'EOF'
{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"kfik"}}
EOF
wait_endpoints new_only app.kubernetes.io/instance=kfik
snapshot upgrade
phase recovery
victim=$(jq -r '.[0].name' "$out/upgrade.json")
kc delete pod "$victim" --timeout=90s
snapshot recovery
phase rollback
hc rollback kfik 1 --wait --timeout 3m
snapshot rollback
kc get deploy kfik -o json | jq -e '.spec.template.spec | .serviceAccountName == null and .containers[0].lifecycle == null'
sleep 2
phase end
kc wait --for=jsonpath='{.status.phase}'=Succeeded pod/probe --timeout=30s
hc history kfik -o json > "$out/history.json"
kc logs probe > "$out/traffic.log"
python3 - "$out" <<'PY'
from pathlib import Path
import json, sys
out = Path(sys.argv[1])
phases = ["baseline", "upgrade", "recovery", "rollback"]
stages = ["baseline", "drained", "upgrade", "recovery", "rollback"]
uids = [{p["uid"] for p in json.loads((out / (stage+".json")).read_text())} for stage in stages]
if [len(a & b) for a,b in zip(uids, uids[1:])] != [0,0,1,0]:
    sys.exit("unexpected Pod replacements")
history = json.loads((out / "history.json").read_text())
if [h["chart"] for h in history] != ["kfik-1.5.0", "kfik-1.5.2", "kfik-1.5.0"] or history[-1]["status"] != "deployed":
    sys.exit("unexpected release history")
traffic = [line.split(maxsplit=2) for line in (out/"traffic.log").read_text().splitlines()]
counts = {}
for phase in phases:
    samples = [r for _,p,r in traffic if p == phase]
    counts[phase] = {"total": len(samples), "failed": len(samples)-samples.count("ok")}
(out/"traffic.json").write_text(json.dumps(counts, indent=2)+"\n")
print(counts)
if any(not s["total"] or s["failed"] for s in counts.values()):
    sys.exit("missing or failed gateway requests")
PY
