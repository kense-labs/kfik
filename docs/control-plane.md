# Control Plane, Witness & Encrypted Recovery

`kfik` bundles its entire multi-worker **control plane**, **registry compiler**, **independent audit witness**, and **encrypted recovery tooling** inside the same single Linux binary (`control_plane/`).

![AI MaaS and Integrated Control Plane](diagrams/svg/maas-control-plane.svg)

## 1. Integrated Control Plane (`kfik control`)

- **SQLite WAL Multi-Worker Persistence**: Stores tenant identities, policies, budgets, usage ledgers, release rollouts, and snapshots with zero external database cluster dependencies.
- **Argon2id Kense Key Admission**: Uses OpenSSL 3.2+ `EVP_KDF` Argon2id key verification with **fail-closed revocation freshness** — if a data-plane node's revocation snapshot expires, admission halts with `503` instead of accepting potentially revoked credentials.
- **3-Tier Budget Conservation** (`control_plane/budgets.k`): Enforces Organization → Team → Key TPM and spend caps atomically, formally proved against overdrafts in `domain/verified_kernel.k` and `verification/prove.py`.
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

```sh
# Create an encrypted disaster-recovery handoff bundle
kfik recovery handoff --config control.json --recipient age1... --out backup.age

# Restore atomically onto a replacement control-plane host
kfik recovery restore --config control.json --identity key.txt --in backup.age
```

Recovery snapshots acquire exclusive `flock` fences on SQLite WAL checkpoints and encrypt archives natively using X25519 `age_v1` (`control_plane/age_v1.k`, `control_plane/recovery.k`).

Try the [3-Tier Budget & Delegation Lab](interactive-labs.md).
