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
