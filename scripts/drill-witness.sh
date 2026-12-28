#!/usr/bin/env bash
# Run after drill-pvc.sh has imported its digest-checked fixture binaries.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:?provide a new evidence directory}
cfg=${KUBECONFIG:?set an explicit isolated k3d kubeconfig}
[[ -f $cfg && $cfg != "$HOME/.kube/config" ]]
ctx=$(kubectl --kubeconfig "$cfg" config current-context)
[[ $ctx =~ ^k3d-kfik-[0-9]+$ ]] || exit 1
ns=kfik-witness
kc() { kubectl --kubeconfig "$cfg" --context "$ctx" -n "$ns" "$@"; }
mkdir "$out"
kc create namespace "$ns"
trap 'kc get events --sort-by=.metadata.creationTimestamp > "$out/events.txt" || true' EXIT
python3 - <<'PY' | kc create -f -
import json, secrets
print(json.dumps({"apiVersion":"v1", "kind":"Secret", "metadata":{"name":"channels"},
                  "stringData":{key:secrets.token_urlsafe(32) for key in ("DRILL_WRITER","DRILL_READER")}}))
PY
for name in control witness; do
    helm template "$name" deploy/helm/kfik --set persistence.enabled=true \
        --show-only templates/pvc.yaml | kc create -f -
done
kc create service clusterip witness --tcp=9443:9443
ip=$(kc get svc witness -o jsonpath='{.spec.clusterIP}')
[[ $ip =~ ^[0-9.]+$ ]]

start() {
    local name=$1 node=$2 stage=$3 command='["sleep","900"]'
    if [[ $name == witness ]]; then command='["python","/tmp/tests/k3d/witness.py","serve"]'; fi
    kc create -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $name
  labels: {app: $name}
spec:
  nodeSelector: {kubernetes.io/hostname: "$node"}
  automountServiceAccountToken: false
  restartPolicy: Never
  terminationGracePeriodSeconds: 5
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001
    fsGroupChangePolicy: OnRootMismatch
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: fixture
      image: kfik-drill-tools:${ctx#k3d-}
      imagePullPolicy: Never
      command: $command
      resources:
        requests: {cpu: 50m, memory: 32Mi}
        limits: {cpu: "1", memory: 256Mi}
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: {drop: ["ALL"]}
      envFrom:
        - secretRef: {name: channels}
      env:
        - {name: WITNESS_IP, value: "$ip"}
      volumeMounts:
        - {name: state, mountPath: /data}
  volumes:
    - name: state
      persistentVolumeClaim: {claimName: $name-data}
EOF
    kc wait --for=condition=Ready "pod/$name" --timeout=120s
    kc get pod "$name" -o json | jq '{uid:.metadata.uid,node:.spec.nodeName,claim:.spec.volumes[0].persistentVolumeClaim.claimName}' > "$out/$stage.json"
}

start witness "$ctx-server-0" initial
start control "$ctx-agent-0" control
# Transfer only public trust material. The signing key stays on the witness volume.
for _ in {1..30}; do
    if kc exec witness -- test -s /data/witness.json; then break; fi
    sleep 1
done
for file in tls.crt verification.pem; do
    kc exec witness -- cat "/data/$file" | kc exec -i control -- tee "/data/$file" >/dev/null
done
kc exec control -- python /tmp/tests/k3d/witness.py initialize
kc delete pod witness --wait --timeout=60s
kc exec control -- python /tmp/tests/k3d/witness.py offline
start witness "$ctx-server-0" replacement
jq -se '.[0].node == .[1].node and .[0].node != .[2].node and .[0].uid != .[1].uid and
    .[0].claim == .[1].claim and .[0].claim != .[2].claim' "$out/initial.json" "$out/replacement.json" "$out/control.json"
kc get pvc -o json | jq '[.items[] | {name:.metadata.name,pv:.spec.volumeName,phase:.status.phase}]' > "$out/claims.json"
jq -e 'length==2 and all(.phase=="Bound") and (map(.pv)|unique|length)==2' "$out/claims.json"
kc exec control -- python /tmp/tests/k3d/witness.py resume > "$out/audit.json"
kc exec -i witness -- python /tmp/tests/k3d/witness.py verify < "$out/audit.json" > "$out/receipts.json"
kc delete pod control witness --wait --timeout=60s
echo "PASS independent witness outage, catch-up, rollback and stale checkpoint rejection"
