# CSI VolumeSnapshot recovery drill

This drill exercises a real CSI-backed PVC snapshot and restore path. It is an independent, manually triggered workflow and does not replace the disposable k3d recovery drill.

## Preconditions

Use a disposable Kubernetes cluster with a CSI driver that exposes both `VolumeSnapshot` and `VolumeSnapshotContent` resources. The cluster must provide a usable `StorageClass` and `VolumeSnapshotClass`. The kubeconfig must be isolated to that cluster and must not be the developer's default kubeconfig.

The workflow requires the `KFI_CSI_KUBECONFIG_B64` repository or organization secret. The secret contains the base64-encoded kubeconfig. The workflow inputs select the context, storage class, snapshot class and an immutable fixture image reference. The fixture image must use an `@sha256` digest. Tag-only references are rejected before any cluster operation.

The local script requires these environment variables before it will perform a destructive operation.

- `KFI_CSI_RECOVERY=1`
- `KUBECONFIG`
- `KFI_CSI_CONTEXT`
- `KFI_CSI_STORAGE_CLASS`
- `KFI_CSI_SNAPSHOT_CLASS`

The script rejects the default kubeconfig and local k3d, kind and minikube contexts. It creates a unique namespace, writes representative state, WAL, audit and usage files, records SHA-256 checksums, creates a `VolumeSnapshot`, deletes the source PVC, restores a new PVC from the snapshot and verifies every checksum from a new Pod against the separately saved source manifest.
The fixture includes a per-run UUID. The restored volume must cover the source PVC
capacity and any reported snapshot restore size. The script creates the evidence
directory. Supply a new path for each run.

## Evidence

The artifact contains the source and restored PVC and Pod objects, the selected StorageClass and VolumeSnapshotClass, the VolumeSnapshot and bound VolumeSnapshotContent objects, source and restored checksum output, `SHA256SUMS`, event history and `timings.json`. The timing file records snapshot readiness, restore and verification latency and the total drill duration.

Resources are removed after evidence collection. Set `KFI_CSI_KEEP_RESOURCES=1` only when an operator has explicitly reserved the namespace for investigation.

## Gate scope

`.github/workflows/csi-recovery.yml` is `workflow_dispatch` only. It is intentionally independent from pull request checks and the default k3d Recovery workflow. A successful run provides production-like CSI evidence, but it does not close the `published-long-soak`, `independent-security-review` or `production-adoption` GA gates. `release.json` therefore remains `production-candidate`.
