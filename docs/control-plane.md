# Control Plane, Witness & Encrypted Recovery

`kfik` bundles its entire multi-worker **control plane**, **registry compiler**, **independent audit witness**, and **encrypted recovery tooling** inside the same single Linux binary (`control_plane/`).

![AI MaaS and Integrated Control Plane](diagrams/svg/maas-control-plane.svg)

## 1. Integrated Control Plane (`kfik control`)

- **SQLite multi-worker persistence** stores tenant identities, policies, budgets, usage ledgers, release rollouts and snapshots. On SQLite 3.51.3 or later the service requests WAL. Earlier versions request DELETE. Check the startup log or run `PRAGMA journal_mode;` to see the active mode.
- Legacy `/v1/usage` accepts a JSON envelope with `records_jsonl` and an optional `batch_id`. Gateways persist the ID and retry identical records until acknowledged. The control plane returns `accepted` and echoes the ID. Reusing an ID with different records returns 409. Upgrade the receiver first to enable deduplication. Requests without an ID retain legacy append semantics. Preserve `usage.jsonl`, `usage.offset` and `usage.pending` together during a restart or migration. A manual flush with pending records and no collector returns 503 and retains the records. Legacy external collectors can acknowledge a whole batch with an empty 2xx response.
- Legacy budgets enforce both a matching operation cap and the wildcard cap, at each configured tenant, project and environment tier. A failed reservation leaves every tier unchanged.
- **Argon2id Kense Key Admission**: Uses OpenSSL 3.2+ `EVP_KDF` Argon2id key verification with **fail-closed revocation freshness** — if a data-plane node's revocation snapshot expires, admission halts with `503` instead of accepting potentially revoked credentials.
- **3-Tier Budget Conservation** (`control_plane/budgets.k`): `/v1/budgets` tracks request units across `tenant` → `project` → `env`. Set `limit_requests` for each tier. Each operation reserves `units` against the applicable limits. Configure gateway TPM limits separately.
- **Monotonic Delegation Narrowing** (`control_plane/delegation.k`): Child delegated tokens can strictly narrow TTL, allowed models, and rate limits — never escalate beyond their parent scope (verified end-to-end by `tests/control_plane_budget_delegation_e2e.py`).

## 2. OpenAPI / ACL / SDK Registry Compiler (`kfik registry`)

```sh
kfik registry --config deploy/kstack/control.json --out ./dist/registry
```

Compiles control-plane service contracts into deterministic, checksummed artifacts:
- OpenAPI 3.1 specification (`openapi.json`)
- Generated edge ACL router bundles
- Typed Rust and Go client SDK stubs + manifest

## 3. Independent Audit Witness (`kfik witness`)

Every sensitive admission, key revocation, policy publication, and budget change is appended to an **Ed25519 hash-chained audit log** anchored to an independent `kfik witness` daemon (`control_plane/witness.k`). Tampering or truncating historical audit rows breaks the cryptographic chain and fails receipt verification.

## 4. `flock`-Fenced X25519 `age_v1` Recovery (`kfik recovery`)

Prepare the recipient public keys in `recipients.txt`. On the replacement host, configure an empty destination and the original witness in `replacement.json`. Supply the matching `key.txt` and set `RECOVERY_WITNESS_READER` to the witness reader credential.

```sh
# Create an encrypted disaster-recovery handoff bundle
kfik recovery handoff --config control.json --recipients recipients.txt --archive backup.age

# Restore atomically onto a replacement control-plane host
kfik recovery restore --config replacement.json --archive backup.age \
  --identity key.txt --witness-reader-env RECOVERY_WITNESS_READER
```

Recovery snapshots acquire exclusive `flock` fences on SQLite checkpoints and encrypt archives natively using X25519 `age_v1` (`control_plane/age_v1.k`, `control_plane/recovery.k`).

For legacy `recovery restore --db`, choose an unused database path on a filesystem that supports hard links. Stop the destination writer before recovery. Existing databases and journal files are preserved, and restore fails if the destination is occupied.

Try the [3-Tier Budget & Delegation Lab](interactive-labs.md).
