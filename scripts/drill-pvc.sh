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
kc() { timeout -k 10 165 kubectl --kubeconfig "$cfg" --context "$ctx" -n "$ns" "$@"; }
agent=$ctx-agent-0
server=$ctx-server-0
kc get nodes -o json | jq -e --arg a "$agent" --arg s "$server" \
    '([.items[].metadata.name] | sort) == [$a,$s]' >/dev/null
[[ $(docker inspect -f '{{index .Config.Labels "k3d.cluster"}}/{{index .Config.Labels "k3d.role"}}/{{.State.Paused}}' "$agent") == "${ctx#k3d-}/agent/false" ]]
kc wait node --all --for=condition=Ready --timeout=120s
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
    timeout -k 10 90 gh release download "v$version" -R kense-labs/kfik -p "$archive" -D "$tmp"
    (cd "$tmp"; printf '%s  %s\n' "$expected" "$archive" | shasum -a 256 -c -)
    printf '%s  %s\n' "$expected" "$archive" >> "$out/SHA256SUMS"
    mkdir "$tmp/$version"
    tar xzf "$tmp/$archive" -C "$tmp/$version" kfik
}
fetch_binary 1.5.0 "$old"
fetch_binary 1.5.2 "$new"
# Freeze one copy of the test code and verified binaries across all Pods.
image="kfik-drill-tools:${ctx#k3d-}"
mkdir -p "$tmp/tests/k3d" "$tmp/tests/openai_sdk"
cp tests/{state_upgrade,gateway_upgrade,epoch_upgrade,managed_control_state_e2e,managed_snapshot_e2e,usage_exchange_e2e}.py "$tmp/tests/"
cp tests/openai_sdk/{harness,fake_backend}.py "$tmp/tests/openai_sdk/"
cp tests/k3d/*.py "$tmp/tests/k3d/"
timeout -k 10 240 docker build -t "$image" -f tests/k3d/Dockerfile "$tmp"
timeout -k 10 150 k3d image import "$image" -c "${ctx#k3d-}"
kc create namespace "$ns"
paused=no
cleanup() {
    if [[ $paused == yes ]]; then timeout 30 docker unpause "$agent"; fi
    kc get events --sort-by=.metadata.creationTimestamp > "$out/events.txt" || true
    rm -rf "$tmp"
}
trap cleanup EXIT
for name in source backup restored; do
    helm template "$name" deploy/helm/kfik --set persistence.enabled=true \
        --show-only templates/pvc.yaml | kc create -f -
done
# Source volume never moves. The server stores an encrypted backup and restores
# to a different volume after the agent becomes unavailable.
mount_state() {
    local pod=$1 claim=$2 node=$3 readonly=false
    if [[ $pod == exporter ]]; then readonly=true; fi
    {
        cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $pod
spec:
  automountServiceAccountToken: false
  nodeSelector:
    kubernetes.io/hostname: $node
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
        - {name: state, mountPath: /data, readOnly: $readonly}
EOF
        # Pre-bind the target before the outage in case the local-path provisioner
        # runs on the agent. No state is written to this target by the vault.
        case $pod in
            vault) echo '        - {name: reserved, mountPath: /reserved, readOnly: true}' ;;
            copy) echo '        - {name: backup, mountPath: /backup, readOnly: true}' ;;
        esac
        cat <<EOF
  volumes:
    - name: state
      persistentVolumeClaim: {claimName: $claim-data, readOnly: $readonly}
EOF
        case $pod in
            vault) echo '    - {name: reserved, persistentVolumeClaim: {claimName: restored-data, readOnly: true}}' ;;
            copy) echo '    - {name: backup, persistentVolumeClaim: {claimName: backup-data, readOnly: true}}' ;;
        esac
    } | kc create -f -
    kc wait --for=condition=Ready "pod/$pod" --timeout=120s
    kc get pod "$pod" -o json | jq '{uid:.metadata.uid,node:.spec.nodeName,volumes:.spec.volumes,imageID:.status.containerStatuses[0].imageID}' > "$out/$pod.json"
    jq -e --arg node "$node" '.node == $node' "$out/$pod.json" >/dev/null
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
mount_state writer source "$agent"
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
mount_state exporter source "$agent"
mount_state vault backup "$server"
kc get pvc -o json | jq '[.items[] | {claim:.metadata.name,pv:.spec.volumeName,phase:.status.phase}]' > "$out/claims.json"
jq -e 'length==3 and all(.phase=="Bound") and (map(.pv)|unique|length)==3' "$out/claims.json"
kc exec vault -- test ! -e /reserved/state

# Keep the one-use recovery key off both persistent volumes. The stream
# crossing nodes and the stored backup are age ciphertext.
set +x
kc exec vault -- age-keygen -o /tmp/recovery.key
recipient=$(kc exec vault -- age-keygen -y /tmp/recovery.key)
identity=$(kc exec vault -- cat /tmp/recovery.key)
kc exec exporter -- python /tmp/tests/k3d/backup.py export /data/state "$hash" "$recipient" |
    kc exec -i vault -- sh -c 'umask 077; cat >/data/checkpoint.age'
kc exec vault -- test -s /data/checkpoint.age
kc exec vault -- sha256sum /data/checkpoint.age | cut -d' ' -f1 > "$out/archive.sha256"
kc delete pod exporter vault --wait --timeout=90s

clock_ms() { python3 -c 'import time; print(time.monotonic_ns() // 1000000)'; }
started=$(clock_ms)
paused=yes
timeout 30 docker pause "$agent"
kc wait "node/$agent" --for=condition=Ready=Unknown --timeout=120s
kc get nodes -o wide > "$out/unavailable.txt"
detected=$(clock_ms)
mount_state copy restored "$server"
kc exec copy -- test ! -e /data/state
kc exec copy -- sha256sum /backup/checkpoint.age | cut -d' ' -f1 | cmp "$out/archive.sha256" -
printf '%s\n' "$identity" |
    kc exec -i copy -- python /tmp/tests/k3d/backup.py recover /backup/checkpoint.age "$hash" /data/state |
    grep -Fx "$hash"
unset identity
kc delete pod copy --wait --timeout=90s
mount_state reader restored "$server"
kc exec reader -- python /tmp/tests/k3d/restore.py /data/state | grep -Fx "$hash"
run_cases reader --verify-restored
verified=$(clock_ms)
[[ $(docker inspect -f '{{.State.Paused}}' "$agent") == true ]]
kc wait "node/$agent" --for=condition=Ready=Unknown --timeout=10s
timeout 30 docker unpause "$agent"
paused=no
kc wait "node/$agent" --for=condition=Ready --timeout=120s
kc delete pod reader --wait --timeout=90s
jq -n --arg source "$agent" --arg target "$server" \
    --argjson detection "$((detected-started))" --argjson restore "$((verified-detected))" \
    '{source_node:$source,restore_node:$target,detection_ms:$detection,
      restore_and_verify_ms:$restore,freeze_to_verified_ms:($detection+$restore)}' |
    tee "$out/cross-node.json"
echo "PASS cross-version PVC cold restore during source node outage"
