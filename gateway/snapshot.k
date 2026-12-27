namespace kgateway;

import std;
import os;
import json;

let SNAPSHOT_STATE_SCHEMA = "kgateway.snapshot-state.v1";
let SNAPSHOT_STATE_LEGACY_SCHEMA = "kfik.snapshot-state.v1";

root struct ManagedSnapshotStore {
    state_file: u8[>..] = [],
    generation: i64 = 0,
    checksum: u8[>..] = [],
    acl_text: u8[>..] = [],
    updated_at: u8[>..] = [],
    controller_managed: bool = false,
    recovery_required: bool = false,
    prepared_schema: u8[>..] = [],
    applied: ManagedSnapshotMetadata = ManagedSnapshotMetadata { .. },
    rejected: ManagedSnapshotMetadata = ManagedSnapshotMetadata { .. },
    rejection_reason: u8[>..] = [],
}

fn snapshot_save_atomic(
    path: const u8[:], generation: i64, acl: const u8[:], checksum: const u8[:], updated_at: const u8[:],
) -> bool {
    if path.len == 0 { return true; }
    var raw: u8[>..] = [];
    raw.append("{\"schema\":");
    write_json_string(raw, SNAPSHOT_STATE_SCHEMA);
    raw.append(",\"acl\":");
    write_json_string(raw, acl);
    raw.append(",\"checksum\":");
    write_json_string(raw, checksum);
    raw.append(",\"generation\":");
    format(raw, generation);
    raw.append(",\"updated_at\":");
    write_json_string(raw, updated_at);
    raw.push('}');
    var pretty: u8[>..] = [];
    if !pretty_json(raw, pretty) { return false; }
    if !write_file_atomic(path, pretty) { return false; }
    let _ = chmod_private(path);
    return true;
}

fn snapshot_load(store: ManagedSnapshotStore&, path: const u8[:], cfg: GatewayConfig&) -> bool {
    store.state_file.clear();
    store.state_file.append(path);
    if path.len == 0 || !file_exists(path) { return false; }
    var acl_copy: u8[>..] = [];
    var cksum_copy: u8[>..] = [];
    var ts_copy: u8[>..] = [];
    var gen: i64 = 0;
    block {
        var content: u8[>..] = [];
        if !read_file(path, content) { return false; }
        var doc: json::Node[>..] = [];
        var decoded: u8[>..] = [];
        let root, _ = json::parse(content, doc, decoded);
        if !root { return false; }
        let schema_node = json::member(root, "schema");
        if schema_node {
            let schema, schema_ok = json::as_string(schema_node);
            if !schema_ok || (!bytes_eq(schema, SNAPSHOT_STATE_SCHEMA) && !bytes_eq(schema, SNAPSHOT_STATE_LEGACY_SCHEMA)) {
                return false;
            }
        }
        let g, gok = json::as_i64(json::member(root, "generation"));
        let acl, aok = json::as_string(json::member(root, "acl"));
        let cksum, cok = json::as_string(json::member(root, "checksum"));
        let ts, _ = json::as_string(json::member(root, "updated_at"));
        if !gok || !aok || g < 0 { return false; }

        var candidate = GatewayConfig { .. };
        var err: u8[>..] = [];
        if !parse_and_validate_gateway_config(acl, candidate, err) { return false; }

        if cok {
            var expected_checksum: u8[>..] = [];
            if !sha256_hex(acl, expected_checksum) || !bytes_eq(expected_checksum, cksum) { return false; }
        }
        gen = g;
        acl_copy.append(acl);
        if cok { cksum_copy.append(cksum); }
        else { let _ = sha256_hex(acl, cksum_copy); }
        ts_copy.append(ts);
    }

    store.generation = gen;
    store.acl_text.clear();
    store.acl_text.append(acl_copy);
    store.checksum.clear();
    store.checksum.append(cksum_copy);
    store.updated_at.clear();
    store.updated_at.append(ts_copy);

    var perr: u8[>..] = [];
    cfg.buf.clear();
    cfg.entrypoints.clear();
    cfg.routers.clear();
    cfg.services.clear();
    cfg.middlewares.clear();
    return parse_and_validate_gateway_config(acl_copy, cfg, perr);
}

fn snapshot_validate_cas(
    store: ManagedSnapshotStore&,
    cfg: GatewayConfig&,
    expected_generation: i64,
    new_acl: const u8[:],
    candidate: GatewayConfig&,
    err: u8[>..]&,
) -> bool {
    if store.controller_managed {
        err.append("snapshot generation conflict: configuration is owned by the managed snapshot controller");
        return false;
    }
    if expected_generation >= 0 && expected_generation != store.generation {
        err.append("snapshot generation conflict");
        return false;
    }
    return parse_and_validate_gateway_config(new_acl, candidate, err) &&
        acme_validate_transition(cfg, candidate, err);
}

fn snapshot_commit_cas(
    store: ManagedSnapshotStore&, cfg: GatewayConfig&, candidate: GatewayConfig&,
    new_acl: const u8[:], err: u8[>..]&,
) -> bool {
    var digest: u8[>..] = [];
    if !sha256_hex(new_acl, digest) {
        err.append("failed to digest snapshot");
        return false;
    }
    var ts: u8[>..] = [];
    format_rfc3339(now_unix_us(), ts);

    if !snapshot_save_atomic(store.state_file, store.generation + 1, new_acl, digest, ts) {
        err.append("failed to persist snapshot atomically");
        return false;
    }
    store.generation += 1;
    store.acl_text.clear();
    store.acl_text.append(new_acl);
    store.checksum = copy(digest);
    store.updated_at = copy(ts);
    const for <Name, Field> in fields<GatewayConfig> {
        cfg.Field = copy(candidate.Field);
    }
    return true;
}

// An expected generation below zero skips the CAS check.
fn snapshot_apply_cas(
    store: ManagedSnapshotStore&,
    cfg: GatewayConfig&,
    expected_generation: i64,
    new_acl: const u8[:],
    err: u8[>..]&,
) -> bool {
    var candidate = GatewayConfig { .. };
    return snapshot_validate_cas(store, cfg, expected_generation, new_acl, candidate, err) &&
        snapshot_commit_cas(store, cfg, candidate, new_acl, err);
}

fn snapshot_status_json(store: ManagedSnapshotStore&, out: u8[>..]&) {
    out.append("{\"checksum\":");
    write_json_string(out, store.checksum);
    out.append(",\"generation\":");
    format(out, store.generation);
    out.append(",\"updated_at\":");
    write_json_string(out, store.updated_at);
    out.push('}');
}
