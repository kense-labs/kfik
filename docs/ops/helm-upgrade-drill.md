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
with release read access, Python 3, jq, shasum and Bash. Use a fresh cluster,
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
scripts/drill-kubernetes.sh "$work/evidence/helm"
scripts/drill-failures.sh "$work/evidence/failures"
```

### Interpreting the artifacts

The PVC drill verifies the SHA-256 of both musl release archives, builds a local
non-root test image, and renders two RWO claims from the Helm template. It runs
the real v1.5.0 and v1.5.2 executables against isolated state. The writer stops
before the copy Pod mounts the original claim read-only. A staged copy is
published by rename on the destination only after a matching tree checksum.
A third Pod mounts only the restored claim. The runner checks the checksum
again before opening any restored databases or queues.

- Compare writer-state.json and reader-state.json for WAL replay, checkpoint
  handoff in both directions, audit sequence and digest continuity. The test
  verifies three signed witness receipts and rejects stale, truncated and
  already claimed archives. The control plane and witness share a failure domain.
- Check reader-gateway.json for recovered routes, unacknowledged delivery
  and the final byte offset. A corrupt standalone snapshot falls back to
  bootstrap configuration. Check reader-epoch.json for retained managed events
  across five boots. A damaged managed queue must prevent startup.
- Check the failure drill's initial and restarted container IDs, restart count,
  exit 137 and drain.log. The SSE tail is withheld until the listener closes.
  During worker freeze, traffic.json reports failures while Kubernetes detects
  the outage. The gate requires the surviving endpoint to serve traffic after
  isolation and both endpoints to work after recovery, with no errors in either
  post-convergence window. Detection-window failures count against availability.

Keep raw database files, private keys, recovery archives and fixtures inside
the disposable cluster. Only export the report directories. Local-path storage
cannot demonstrate recovery after permanent volume loss. The lab does not
measure production RPO/RTO or replace an external witness or off-site backup.
