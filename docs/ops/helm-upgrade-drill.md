# Rehearse the v1.5.0 Chart upgrade on k3d

Use a disposable two-node k3d cluster running Kubernetes 1.30 or newer with a dedicated kubeconfig and an unused
NodePort 30080. The drill creates the namespace `kfik-drill`. It deliberately
fails if that namespace already exists. Keep the cluster for diagnostics until
the evidence is collected, then delete only the disposable cluster.

The test uses the v1.5.0 Chart from Git and the Chart in the current working
tree. Both run the same v1.5.2 image. The script checks its index digest with
cosign against the GitHub Actions identity for the release tag and checks the
running image IDs. This tests a Chart rollout, Pod replacement and Helm rollback.
It does not test binary downgrade, production data recovery, node loss or a
forced container crash.

With the v1.5.0 Git tag available, install Helm 4, kubectl, cosign, jq and Python 3.
Set KUBECONFIG to the isolated file for a context named `k3d-kfik-<digits>`.
Choose an evidence directory that does not exist.

```sh
KUBECONFIG=/path/to/isolated-config scripts/drill-kubernetes.sh reports/kfik-drill-01
```

## Upgrade constraints

- Keep the existing Service type and port during migration. The drill explicitly
  retains NodePort 30080. New installations default to ClusterIP.
- Live Helm upgrades inspect the existing Deployment. For offline rendering
  of a legacy installation use `--set legacySelector=true`. Compare the rendered
  selector with the live Deployment before applying it.
- A direct rollout can drop requests as v1.5.0 Pods have no preStop hook.
  The drill starts two temporary gateway Pods, waits for readiness and routes the
  Service to them while rolling a five-second preStop delay onto the old
  Deployment. It restores the original Service selector, checks the ready
  EndpointSlice targets and drains the temporary Pods before deleting them.
  Only then does Helm upgrade the release. This order avoids a conflict over
  ownership of the Service selector with Helm 4 server-side apply.
  Allow capacity for both temporary Pods and a surge replica. This traffic
  switch is specific to the lab and is not automatic in Helm.
- Kubernetes 1.30 and newer use the native lifecycle sleep hook. Earlier versions
  require an image with /bin/sleep. The test exercises the signed Alpine image.
- The probe sends fresh HTTP requests through the Service and checks each echoed
  path. Inspect traffic.json, traffic.log, endpoints.log, history.json, the
  Pod snapshots and events.txt. Any failed request or empty phase fails the test.
  A passing sample does not establish an availability SLO.

## Independent recovery gate

The `Kubernetes recovery` workflow runs on Linux amd64 and arm64 on pull
requests, pushes to main and ci/recovery-* branches, and manual dispatch.
Each runner creates a fresh two-node k3d cluster and uploads its own evidence
even on failure. The regular Linux CI also runs on the validation branches.
The Kubernetes gate tests fixed releases. It does not build the current checkout
into a new release image.

Use the versions and checksums in `.github/workflows/recovery.yml` for k3d,
kubectl, Helm and cosign. The local run also needs Docker, Git, the GitHub CLI
with release read access, Python 3, jq, shasum, timeout and Bash. Use a fresh cluster,
not a shared kubeconfig. Run from the repository root with both Git tags present.

```bash
set -euo pipefail
cluster=kfik-$(date +%s)
work=$(mktemp -d)
export KUBECONFIG="$work/config"
mkdir "$work/evidence"
k3d cluster create "$cluster" --agents 1 --no-lb --wait \
  --image rancher/k3s:v1.36.4-k3s1 --k3s-arg '--disable=traefik@server:0' \
  --kubeconfig-update-default=false --kubeconfig-switch-context=false
trap 'docker unpause "k3d-$cluster-agent-0" 2>/dev/null || true; k3d cluster delete "$cluster"' EXIT
k3d kubeconfig get "$cluster" > "$KUBECONFIG"
scripts/drill-pvc.sh "$work/evidence/pvc"
scripts/drill-witness.sh "$work/evidence/witness"
scripts/drill-kubernetes.sh "$work/evidence/helm"
scripts/drill-failures.sh "$work/evidence/failures"
```

### Interpreting the artifacts

The PVC drill verifies both musl archives and renders three RWO claims. A
writer Pod on the agent stops all test processes before a second Pod mounts
the source read-only. It sends an age-encrypted archive to a vault Pod on
the server. The vault pre-binds the empty destination volume. The runner
holds a one-use recovery identity outside the volumes for this run.

The agent stays frozen from before the Kubernetes node controller reports
Ready=Unknown until both the copy Pod and the reader Pod on the server have
verified the restored state. Check pvc/cross-node.json for detection and
restore-plus-verification times. The copy Pod checks the encrypted archive
and verifies the tree contents and permissions before renaming the staged
directory on the destination. The reader checks them again after remount.

- Compare pvc/writer-state.json and pvc/reader-state.json for WAL replay,
  bidirectional handoff, audit sequence and digest continuity. This backup
  includes the original fixture witness. It is independent of the next test.
- The separate witness drill runs a control plane on the agent and a TLS
  witness on the server with different PVCs. It deletes the witness Pod,
  checks that a missing receipt blocks handoff, recreates it on its claim,
  and verifies catch-up, rollback and rejection of a stale checkpoint.
  Inspect witness/audit.json and witness/receipts.json.
- Check pvc/reader-gateway.json for restored routes and the final confirmed
  byte offset. Check pvc/reader-epoch.json for the retained managed events.
- Review failures/restarted.json for exit 137, and failures/drain.log for the
  SSE tail sent after the listener closed.

Keep raw test state and private keys inside the disposable environment.
These nodes share a single Docker host and control plane. The drill verifies
a pre-existing cold backup while the source is unavailable. It cannot measure
the production backup interval, regional disaster recovery or independent
custody of the witness signing key.

## Prefer a gateway on the calling node

Use `--set service.preferSameNode=true` with Kubernetes 1.34 or later and
a compatible Service proxy supporting
[PreferSameNode](https://v1-36.docs.kubernetes.io/docs/reference/networking/virtual-ips/#traffic-distribution).
The option defaults to false. Check EndpointSlice hints on the target cluster.
Budget capacity on every calling node. Load may be uneven. Without a ready
local replica, the proxy can fall back to remote endpoints. This setting does
not shorten the node controller timeout or protect an external load balancer.

The fault drill uses two ClusterIP Services selecting the same gateway Pods.
A client on the surviving node issues one fresh GET to each Service every
200 ms with the same two-second timeout and no retries. It keeps sampling
while other calls are pending. The preferred route must have matching node
hints. The default route must exercise both endpoints during the outage.

Inspect failures/requests.jsonl and failures/traffic.json. The report also
contains an `optimization` object with `loss_rate_before_pct`,
`loss_rate_after_pct`, `recovery_time_before_seconds` and
`recovery_time_after_seconds`. Detection starts
just before the worker freeze and includes the three-second propagation wait
after both endpoint lists converge. Loss is the fraction of failed requests
started in that window. Recovery is measured from the freeze marker to the
start of the first successful probe following the last loss, with at least
ten subsequent successful samples including that probe before unfreezing.
Zero means no interruption was observed at this sampling rate. Isolation
and restoration timestamps include the harness waits. The gate rejects
missing pairs, an overloaded probe, loss on the preferred route or any loss
after isolation. It does not retry application requests or replay writes.
