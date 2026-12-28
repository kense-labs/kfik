#!/usr/bin/env bash
# Destructive fault tests run only inside a fresh, disposable namespace.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:?provide a new evidence directory}
cfg=${KUBECONFIG:?set an explicit isolated k3d kubeconfig}
[[ -f $cfg && $cfg != "$HOME/.kube/config" ]]
ctx=$(kubectl --kubeconfig "$cfg" config current-context)
[[ $ctx =~ ^k3d-kfik-[0-9]+$ ]] || exit 1
ns=kfik-state
kc() { kubectl --kubeconfig "$cfg" --context "$ctx" -n "$ns" "$@"; }
mkdir "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
arch=$(kc get nodes -o json | jq -er '[.items[].status.nodeInfo.architecture] | unique | select(length==1) | .[0]')
case $arch in
    arm64)
        old=c5fab2eae953f086944c024a1a3bdafd8118a46fe9e3941926c469d27fcbee14
        new=811d89a2723f29ff863eb82f9ee9045549f8eb2518975a328b61a3408cfdb200 ;;
    amd64)
        arch=x86_64
        old=cf1292ad9bbb0e0eb98cd30f7fe7b5aafbcd72ef58f9fe2bcd5095b0d2a82bb6
        new=df0af4f2f7730130bfaf2f28f0516681c15c6d829e6d35dca428918bc4066c46 ;;
    *) exit 1 ;;
esac
fetch_binary() {
    local version=$1 expected=$2 archive="kfik-$1-linux-$arch-musl.tar.gz"
    gh release download "v$version" -R kense-labs/kfik -p "$archive" -D "$tmp"
    (cd "$tmp"; printf '%s  %s\n' "$expected" "$archive" | shasum -a 256 -c -)
    printf '%s  %s\n' "$expected" "$archive" >> "$out/SHA256SUMS"
    mkdir "$tmp/$version"
    tar xzf "$tmp/$archive" -C "$tmp/$version" kfik
}
fetch_binary 1.5.0 "$old"
fetch_binary 1.5.2 "$new"
# Freeze one copy of the test code and verified binaries for all three Pods.
image="kfik-drill-tools:${ctx#k3d-}"
mkdir -p "$tmp/tests/k3d" "$tmp/tests/openai_sdk"
cp tests/{state_upgrade,gateway_upgrade,epoch_upgrade,managed_control_state_e2e,managed_snapshot_e2e,usage_exchange_e2e}.py "$tmp/tests/"
cp tests/openai_sdk/{harness,fake_backend}.py "$tmp/tests/openai_sdk/"
cp tests/k3d/*.py "$tmp/tests/k3d/"
docker build -t "$image" -f tests/k3d/Dockerfile "$tmp"
k3d image import "$image" -c "${ctx#k3d-}"
kc create namespace "$ns"
trap 'kc get events --sort-by=.metadata.creationTimestamp > "$out/events.txt" || true; rm -rf "$tmp"' EXIT
for name in source restored; do
    helm template "$name" deploy/helm/kfik --set persistence.enabled=true \
        --show-only templates/pvc.yaml | kc create -f -
done
# Mount only one writable copy at a time. Local-path PV affinity places
# subsequent Pods on the original node even when the Pod object is gone.
mount_state() {
    local pod=$1 claim=$2
    {
        cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $pod
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  terminationGracePeriodSeconds: 2
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001
    # Match the production Chart. Recursing on every mount widens 0600 files.
    fsGroupChangePolicy: OnRootMismatch
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: fixture
      image: $image
      imagePullPolicy: Never
      command: ["sleep","1800"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: {drop: ["ALL"]}
      volumeMounts:
        - {name: state, mountPath: /data}
EOF
        if [[ $pod == copy ]]; then echo '        - {name: source, mountPath: /backup, readOnly: true}'; fi
        cat <<EOF
  volumes:
    - name: state
      persistentVolumeClaim: {claimName: $claim-data}
EOF
        if [[ $pod == copy ]]; then echo '    - {name: source, persistentVolumeClaim: {claimName: source-data, readOnly: true}}'; fi
    } | kc create -f -
    kc wait --for=condition=Ready "pod/$pod" --timeout=120s
    kc get pod "$pod" -o json | jq '{uid:.metadata.uid,node:.spec.nodeName,volumes:.spec.volumes,imageID:.status.containerStatuses[0].imageID}' > "$out/$pod.json"
}
run_cases() {
    local pod=$1
    local suite file
    shift
    for suite in state gateway epoch; do
        kc exec "$pod" -- python "/tmp/tests/${suite}_upgrade.py" \
            /tmp/1.5.0/kfik /tmp/1.5.2/kfik "/data/state/$suite" "$@"
        file=evidence.json
        if [[ $pod == reader && $suite != state ]]; then file=restored.json; fi
        kc exec "$pod" -- cat "/data/state/$suite/$file" | jq -e . > "$out/$pod-$suite.json"
    done
}
mount_state writer source
for version in 1.5.0 1.5.2; do
    kc exec writer -- "/tmp/$version/kfik" --version | tee -a "$out/versions.txt" | grep -F "kfik $version "
done
kc exec writer -- python /tmp/tests/k3d/test_restore.py
kc exec writer -- mkdir -m 700 /data/state
run_cases writer
hash=$(kc exec writer -- python /tmp/tests/k3d/restore.py /data/state)
[[ $hash =~ ^[0-9a-f]{64}$ ]]
printf '%s\n' "$hash" > "$out/state.sha256"
kc delete pod writer --wait --timeout=90s
mount_state copy restored
kc get pvc -o json | jq '[.items[] | {claim:.metadata.name,pv:.spec.volumeName,phase:.status.phase}]' > "$out/claims.json"
jq -e 'length==2 and all(.phase=="Bound") and (map(.pv)|unique|length)==2' "$out/claims.json"
kc exec copy -- python /tmp/tests/k3d/restore.py /backup/state --restore /data/state "$hash" | grep -Fx "$hash"
kc delete pod copy --wait --timeout=90s
mount_state reader restored
kc exec reader -- python /tmp/tests/k3d/restore.py /data/state | grep -Fx "$hash"
run_cases reader --verify-restored
kc delete pod reader --wait --timeout=90s
echo "PASS cross-version PVC cold restore"
