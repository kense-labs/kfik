#!/usr/bin/env bash
# Destructive CSI/VolumeSnapshot recovery. Run only against an explicitly isolated cluster.
set -euo pipefail

out=${1:?provide a new evidence directory}
if [[ -e "$out" ]]; then
    echo "evidence directory already exists: $out" >&2
    exit 1
fi
if [[ ${KFI_CSI_RECOVERY:-0} != 1 ]]; then
    echo 'set KFI_CSI_RECOVERY=1 to authorize the CSI recovery drill' >&2
    exit 1
fi
cfg=${KUBECONFIG:?set KUBECONFIG to an explicit isolated kubeconfig}
ctx=${KFI_CSI_CONTEXT:?set KFI_CSI_CONTEXT to the intended isolated context}
storage_class=${KFI_CSI_STORAGE_CLASS:?set KFI_CSI_STORAGE_CLASS to a real CSI storage class}
snapshot_class=${KFI_CSI_SNAPSHOT_CLASS:?set KFI_CSI_SNAPSHOT_CLASS to a real VolumeSnapshotClass}
if [[ ! -f "$cfg" || "$cfg" == "$HOME/.kube/config" ]]; then
    echo 'KUBECONFIG must name an existing non-default kubeconfig file' >&2
    exit 1
fi
if [[ "$ctx" =~ ^(k3d-|kind-|minikube) ]]; then
    echo "refusing local development context: $ctx" >&2
    exit 1
fi
if [[ "$ctx" == *$'\n'* || "$ctx" == *$'\r'* ]]; then
    echo 'KFI_CSI_CONTEXT must be a single line' >&2
    exit 1
fi
if [[ ! "$storage_class" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ || ! "$snapshot_class" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]]; then
    echo 'storage and snapshot class names must be DNS labels' >&2
    exit 1
fi
for command_name in kubectl jq python3 timeout; do
    command -v "$command_name" >/dev/null || {
        echo "missing required command: $command_name" >&2
        exit 1
    }
done
timeout_seconds=${KFI_CSI_TIMEOUT_SECONDS:-300}
[[ "$timeout_seconds" =~ ^[1-9][0-9]*$ ]] || {
    echo 'KFI_CSI_TIMEOUT_SECONDS must be a positive integer' >&2
    exit 1
}
fixture_image=${KFI_CSI_FIXTURE_IMAGE:-busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662}
if [[ "$fixture_image" == *$'\n'* || "$fixture_image" == *$'\r'* ]]; then
    echo 'KFI_CSI_FIXTURE_IMAGE must be a single line' >&2
    exit 1
fi
if [[ ! "$fixture_image" =~ @sha256:[0-9a-fA-F]{64}$ ]]; then
    echo 'KFI_CSI_FIXTURE_IMAGE must use an immutable @sha256 digest' >&2
    exit 1
fi
mkdir -p "$out"
run_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
printf '%s\n' "$run_id" > "$out/run-id.txt"
quantity="$(dirname "$0")/csi_quantity.py"

namespace="kfik-csi-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$$"
namespace=${namespace:0:63}
base=(kubectl --kubeconfig "$cfg" --context "$ctx")
kc() { timeout -k 10 "$timeout_seconds" "${base[@]}" -n "$namespace" "$@"; }
kca() { timeout -k 10 "$timeout_seconds" "${base[@]}" "$@"; }
now_ms() { python3 -c 'import time; print(time.time_ns() // 1000000)'; }
ns_created=0
cleanup() {
    local status=$?
    if [[ "$ns_created" == 1 ]]; then
        kca get events -n "$namespace" --sort-by=.metadata.creationTimestamp -o json > "$out/events.json" 2>/dev/null || true
        if [[ ${KFI_CSI_KEEP_RESOURCES:-0} != 1 ]]; then
            kca delete namespace "$namespace" --wait=false >/dev/null 2>&1 || true
        fi
    fi
    exit "$status"
}
trap cleanup EXIT

resources=$(kca api-resources --api-group=snapshot.storage.k8s.io -o name)
grep -Fx 'volumesnapshots.snapshot.storage.k8s.io' <<<"$resources" >/dev/null
grep -Fx 'volumesnapshotcontents.snapshot.storage.k8s.io' <<<"$resources" >/dev/null
kca get storageclass "$storage_class" -o json > "$out/storage-class.json"
kca get volumesnapshotclass "$snapshot_class" -o json > "$out/volume-snapshot-class.json"
jq -e '.metadata.name == $name and (.driver | length > 0)' --arg name "$snapshot_class" \
    "$out/volume-snapshot-class.json" >/dev/null

kca create namespace "$namespace" >/dev/null
ns_created=1
started_ms=$(now_ms)
cat <<YAML | kc apply -f -
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: source-data
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: $storage_class
  resources:
    requests:
      storage: 1Gi
---
apiVersion: v1
kind: Pod
metadata:
  name: source-fixture
spec:
  automountServiceAccountToken: false
  restartPolicy: Always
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
      image: $fixture_image
      imagePullPolicy: IfNotPresent
      command: ["sh", "-ec"]
      args:
        - |
          mkdir -p /data/state /data/wal /data/audit /data/usage
          printf '%s\\n' '{"schema_version":5,"checkpoint":1}' > /data/state/checkpoint.json
          printf '%s\\n' '{"wal_version":5,"sequence":1}' > /data/wal/000001.wal
          printf '%s\\n' '{"prev":"GENESIS","event":"snapshot.created"}' > /data/audit/chain.jsonl
          printf '%s\\n' '{"epoch":1,"requests":17,"tokens":4096}' > /data/usage/epoch-0001.log
          cd /data
          printf '%s\\n' '$run_id' > run-id.txt
          sha256sum run-id.txt state/checkpoint.json wal/000001.wal audit/chain.jsonl usage/epoch-0001.log > expected.sha256
          sha256sum -c expected.sha256
          sleep 3600
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: {drop: [ALL]}
      volumeMounts:
        - name: data
          mountPath: /data
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: source-data
YAML
kc wait pvc/source-data --for=jsonpath='{.status.phase}'=Bound --timeout="${timeout_seconds}s"
kc wait pod/source-fixture --for=condition=Ready --timeout="${timeout_seconds}s"
kc exec source-fixture -- sh -ec 'cd /data && sha256sum -c expected.sha256' | tee "$out/source-checksum.txt"
kc get pvc source-data -o json > "$out/source-pvc.json"
kc get pod source-fixture -o json | jq '{metadata:.metadata,spec:.spec,status:.status}' > "$out/source-pod.json"
kc exec source-fixture -- cat /data/expected.sha256 > "$out/SHA256SUMS"

snapshot_started_ms=$(now_ms)
cat <<YAML | kc apply -f -
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata:
  name: source-snapshot
spec:
  volumeSnapshotClassName: $snapshot_class
  source:
    persistentVolumeClaimName: source-data
YAML
snapshot_ready=false
snapshot_json=''
for ((attempt = 0; attempt < timeout_seconds / 2; attempt++)); do
    if snapshot_json=$(kc get volumesnapshot source-snapshot -o json 2>/dev/null); then
        if jq -e '.status.error.message? // empty' <<<"$snapshot_json" >/dev/null; then
            jq -r '.status.error.message' <<<"$snapshot_json" >&2
            exit 1
        fi
        if jq -e '(.status.readyToUse == true) and (.status.boundVolumeSnapshotContentName | type == "string" and length > 0)' <<<"$snapshot_json" >/dev/null; then
            snapshot_ready=true
            break
        fi
    fi
    sleep 2
done
[[ "$snapshot_ready" == true ]] || {
    echo "VolumeSnapshot did not become ready within ${timeout_seconds}s" >&2
    exit 1
}
printf '%s\n' "$snapshot_json" | jq . > "$out/volume-snapshot.json"
content_name=$(jq -er '.status.boundVolumeSnapshotContentName' "$out/volume-snapshot.json")
# restoreSize is optional. Fall back to the original bound PVC capacity.
restore_size=$(python3 "$quantity" "$out/volume-snapshot.json" "$out/source-pvc.json")
kca get volumesnapshotcontent "$content_name" -o json | tee "$out/volume-snapshot-content.json" | jq -e \
    --arg name "$content_name" '.metadata.name == $name and .status.readyToUse == true' >/dev/null
snapshot_finished_ms=$(now_ms)
kc delete pod source-fixture --wait=true --timeout="${timeout_seconds}s"
kc delete pvc source-data --wait=true --timeout="${timeout_seconds}s"
restore_started_ms=$(now_ms)
cat <<YAML | kc apply -f -
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: restored-data
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: $storage_class
  dataSource:
    name: source-snapshot
    kind: VolumeSnapshot
    apiGroup: snapshot.storage.k8s.io
  resources:
    requests:
      storage: "$restore_size"
---
apiVersion: v1
kind: Pod
metadata:
  name: restored-fixture
spec:
  automountServiceAccountToken: false
  restartPolicy: Always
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
      image: $fixture_image
      imagePullPolicy: IfNotPresent
      command: ["sh", "-ec"]
      args: ["sleep 3600"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: {drop: [ALL]}
      volumeMounts:
        - name: data
          mountPath: /data
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: restored-data
YAML
kc wait pvc/restored-data --for=jsonpath='{.status.phase}'=Bound --timeout="${timeout_seconds}s"
kc wait pod/restored-fixture --for=condition=Ready --timeout="${timeout_seconds}s"
# Only the independently captured source manifest identifies this run.
kc exec -i restored-fixture -- sh -ec 'cd /data && sha256sum -c -' < "$out/SHA256SUMS" | tee "$out/restored-checksum.txt"
verified_ms=$(now_ms)
kc get pvc restored-data -o json > "$out/restored-pvc.json"
python3 "$quantity" "$out/volume-snapshot.json" "$out/source-pvc.json" "$out/restored-pvc.json" >/dev/null
kc get pod restored-fixture -o json | jq '{metadata:.metadata,spec:.spec,status:.status}' > "$out/restored-pod.json"

jq -n \
    --arg context "$ctx" \
    --arg storage_class "$storage_class" \
    --arg snapshot_class "$snapshot_class" \
    --arg snapshot "$namespace/source-snapshot" \
    --arg snapshot_content "$content_name" \
    --argjson restore_size_bytes "$restore_size" \
    --argjson snapshot_ready_ms "$((snapshot_finished_ms - snapshot_started_ms))" \
    --argjson restore_and_verify_ms "$((verified_ms - restore_started_ms))" \
    --argjson total_ms "$((verified_ms - started_ms))" \
    '{context:$context,storage_class:$storage_class,snapshot_class:$snapshot_class,
      snapshot:$snapshot,snapshot_content:$snapshot_content,
      restore_size_bytes:$restore_size_bytes,snapshot_ready_ms:$snapshot_ready_ms,
      restore_and_verify_ms:$restore_and_verify_ms,total_ms:$total_ms}' > "$out/timings.json"
printf 'PASS CSI VolumeSnapshot restore and checksum verification\n'
