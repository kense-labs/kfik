namespace kgateway;

import std;
import os;
import json;

struct ManagedServiceBinding {
    id: Span = Span { .. },
    path_prefix: Span = Span { .. },
    upstream: Span = Span { .. },
    canary_upstream: Span = Span { .. },
    canary_weight: i64 = 0,
    strip_prefix: bool = true,
    active: bool = true,
}

root struct ManagedServiceStore {
    state_file: u8[>..] = [],
    buf: u8[>..] = [],
    items: ManagedServiceBinding[>..] = [],
}

fn managed_services_copy(store: ManagedServiceStore&, other: ManagedServiceStore&) {
    other.state_file = copy(store.state_file);
    other.buf = copy(store.buf);
    other.items = copy(store.items);
}

fn managed_services_publish(
    store: ManagedServiceStore&, staged: ManagedServiceStore&, snap: ManagedSnapshotStore&,
    cfg: GatewayConfig&, err: u8[>..]&,
) -> bool {
    var acl: u8[>..] = [];
    managed_services_render_acl(staged, snap.acl_text, acl);
    var candidate = GatewayConfig { .. };
    if !snapshot_validate_cas(snap, cfg, snap.generation, acl, candidate, err) { return false; }
    // A restart between the two atomic writes must still see the bindings
    // belonging to the durable snapshot. Keep exactly one rollback image.
    var previous: u8[>..] = [];
    if snap.state_file.len > 0 { managed_services_list_json(store, previous); }
    if !managed_services_save(staged, snap.generation + 1, previous) {
        err.append("could not save managed services"); return false;
    }
    if !snapshot_commit_cas(snap, cfg, candidate, acl, err) {
        if !managed_services_save(store) { err.append(" and failed to restore managed service state"); }
        return false;
    }
    managed_services_copy(staged, store);
    return true;
}

fn managed_services_save(store: ManagedServiceStore&, generation: i64 = 0, previous: const u8[:] = "") -> bool {
    if store.state_file.len == 0 { return true; }
    var raw: u8[>..] = [];
    managed_services_list_json(store, raw);
    if previous.len > 0 {
        raw.pop();
        raw.append(",\"snapshot_generation\":");
        format(raw, generation);
        raw.append(",\"previous\":");
        raw.append(previous);
        raw.push('}');
    }
    var pretty: u8[>..] = [];
    if !pretty_json(raw, pretty) { return false; }
    if !write_file_atomic(store.state_file, pretty) { return false; }
    let _ = chmod_private(store.state_file);
    return true;
}

fn managed_services_init(store: ManagedServiceStore&, state_path: const u8[:], generation: i64 = -1) -> bool {
    store.state_file.clear();
    store.state_file.append(state_path);
    store.buf.clear();
    store.items.clear();
    if state_path.len == 0 || !file_exists(state_path) { return true; }
    var content: u8[>..] = [];
    if !read_file(state_path, content) { return false; }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(content, doc, dec);
    if !root { return false; }
    let target, versioned = json::as_i64(json::member(root, "snapshot_generation"));
    let rollback = versioned && generation >= 0 && generation < target;
    let bindings = if rollback { json::member(root, "previous") } else { root };
    let arr = json::member(bindings, "bindings");
    if !arr || !platform_array(arr) { return false; }
    var ch = arr.first;
    while ch {
        let id, iok = json::as_string(json::member(ch, "id"));
        let pp, pok = json::as_string(json::member(ch, "path_prefix"));
        let up, uok = json::as_string(json::member(ch, "upstream"));
        let cup, cuok = json::as_string(json::member(ch, "canary_upstream"));
        let cw, cwok = json::as_i64(json::member(ch, "canary_weight"));
        let sp, sok = json::as_bool(json::member(ch, "strip_prefix"));
        if iok && pok && uok && id.len > 0 && pp.len > 0 && up.len > 0 {
            let eff_cw = if cwok && cw >= 0 && cw <= 100 && cuok && cup.len > 0 { cw } else { 0 };
            store.items.push(ManagedServiceBinding {
                id: arena_push(store.buf, id),
                path_prefix: arena_push(store.buf, pp),
                upstream: arena_push(store.buf, up),
                canary_upstream: if eff_cw > 0 { arena_push(store.buf, cup) } else { Span { .. } },
                canary_weight: eff_cw,
                strip_prefix: if sok { sp } else { true },
                active: true,
            });
        }
        ch .= ch.next;
    }
    // Remove an abandoned candidate before any unrelated revision can
    // advance the snapshot to its generation.
    return !rollback || managed_services_save(store);
}

fn managed_services_upsert_canary(
    store: ManagedServiceStore&,
    id: const u8[:],
    path_prefix: const u8[:],
    upstream: const u8[:],
    canary_upstream: const u8[:],
    canary_weight: i64,
    strip_prefix: bool,
    out_replayed: bool&,
    out_err: u8[>..]&,
) -> bool {
    out_replayed = false;
    out_err.clear();
    if !valid_id(id) || id.len > 64 {
        out_err.append("invalid managed service binding id");
        return false;
    }
    if path_prefix.len == 0 || path_prefix[0] != '/' || find_bytes(path_prefix, " ") >= 0 {
        out_err.append("invalid managed service path_prefix");
        return false;
    }
    let _, _, uport, _ = parse_url_parts(upstream);
    if uport <= 0 {
        out_err.append("invalid managed service upstream url");
        return false;
    }
    if canary_weight < 0 || canary_weight > 100 {
        out_err.append("invalid managed service canary_weight (expected 0..100)");
        return false;
    }
    let eff_cup = if canary_weight > 0 { canary_upstream } else { "" };
    if canary_weight > 0 {
        let _, _, cport, _ = parse_url_parts(eff_cup);
        if cport <= 0 {
            out_err.append("invalid managed service canary_upstream url");
            return false;
        }
    }

    for i in store.items.len {
        let b .= store.items[i];
        if b.active && bytes_eq(span_slice(store.buf, b.id), id) {
            if bytes_eq(span_slice(store.buf, b.path_prefix), path_prefix)
                && bytes_eq(span_slice(store.buf, b.upstream), upstream)
                && bytes_eq(span_slice(store.buf, b.canary_upstream), eff_cup)
                && b.canary_weight == canary_weight
                && b.strip_prefix == strip_prefix
            {
                out_replayed = true;
                return true;
            }
            b.path_prefix = arena_push(store.buf, path_prefix);
            b.upstream = arena_push(store.buf, upstream);
            b.canary_upstream = if canary_weight > 0 { arena_push(store.buf, eff_cup) } else { Span { .. } };
            b.canary_weight = canary_weight;
            b.strip_prefix = strip_prefix;
            return true;
        }
    }

    store.items.push(ManagedServiceBinding {
        id: arena_push(store.buf, id),
        path_prefix: arena_push(store.buf, path_prefix),
        upstream: arena_push(store.buf, upstream),
        canary_upstream: if canary_weight > 0 { arena_push(store.buf, eff_cup) } else { Span { .. } },
        canary_weight: canary_weight,
        strip_prefix: strip_prefix,
        active: true,
    });
    return true;
}

fn managed_services_upsert(
    store: ManagedServiceStore&,
    id: const u8[:],
    path_prefix: const u8[:],
    upstream: const u8[:],
    strip_prefix: bool,
    out_replayed: bool&,
    out_err: u8[>..]&,
) -> bool {
    return managed_services_upsert_canary(store, id, path_prefix, upstream, "", 0, strip_prefix, out_replayed, out_err);
}

fn managed_services_delete(store: ManagedServiceStore&, id: const u8[:]) -> bool {
    for i in store.items.len {
        if store.items[i].active && bytes_eq(span_slice(store.buf, store.items[i].id), id) {
            store.items[i].active = false;
            return true;
        }
    }
    return false;
}

fn managed_gcd(a0: i64, b0: i64) -> i64 {
    var a = if a0 < 0 { -a0 } else { a0 };
    var b = if b0 < 0 { -b0 } else { b0 };
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    return if a > 0 { a } else { 1 };
}

fn managed_services_render_acl(
    store: ManagedServiceStore&,
    base_acl: const u8[:],
    out_merged_acl: u8[>..]&,
) {
    out_merged_acl.clear();
    let begin_mark = "# BEGIN MANAGED SERVICES";
    let end_mark = "# END MANAGED SERVICES";
    let bpos = find_bytes(base_acl, begin_mark);
    if bpos >= 0 {
        out_merged_acl.append(base_acl[..bpos]);
        let epos = find_bytes(base_acl, end_mark, bpos + begin_mark.len);
        if epos >= 0 {
            var after = epos + end_mark.len;
            while after < base_acl.len && (base_acl[after] == '\r' || base_acl[after] == '\n') {
                after++;
            }
            out_merged_acl.append(base_acl[after..]);
        }
    } else {
        out_merged_acl.append(base_acl);
    }

    var active_cnt: i64 = 0;
    for i in store.items.len {
        if store.items[i].active { active_cnt++; }
    }
    if active_cnt == 0 { return; }

    if out_merged_acl.len > 0 && out_merged_acl[out_merged_acl.len - 1] != '\n' {
        out_merged_acl.push('\n');
    }
    out_merged_acl.append(begin_mark);
    out_merged_acl.push('\n');
    for i in store.items.len {
        let b .= store.items[i];
        if !b.active { continue; }
        let id = span_slice(store.buf, b.id);
        let pp = span_slice(store.buf, b.path_prefix);
        let up = span_slice(store.buf, b.upstream);
        let cup = span_slice(store.buf, b.canary_upstream);

        out_merged_acl.append("services \"managed-");
        out_merged_acl.append(id);
        out_merged_acl.append("\" {\n  load_balancer {\n");
        if b.canary_weight <= 0 || cup.len == 0 {
            out_merged_acl.append("    servers = [{ url = ");
            write_json_string(out_merged_acl, up);
            out_merged_acl.append(" }]\n");
        } else if b.canary_weight >= 100 {
            out_merged_acl.append("    servers = [{ url = ");
            write_json_string(out_merged_acl, cup);
            out_merged_acl.append(" }]\n");
        } else {
            let g = managed_gcd(100 - b.canary_weight, b.canary_weight);
            let primary_weight = (100 - b.canary_weight) / g;
            let canary_w = b.canary_weight / g;
            out_merged_acl.append("    strategy = \"weighted\"\n    servers = [{ url = ");
            write_json_string(out_merged_acl, up);
            out_merged_acl.append(", weight = ");
            format(out_merged_acl, primary_weight);
            out_merged_acl.append(" }, { url = ");
            write_json_string(out_merged_acl, cup);
            out_merged_acl.append(", weight = ");
            format(out_merged_acl, canary_w);
            out_merged_acl.append(" }]\n");
        }
        out_merged_acl.append("  }\n}\n");

        if b.strip_prefix {
            out_merged_acl.append("middlewares \"managed-strip-");
            out_merged_acl.append(id);
            out_merged_acl.append("\" {\n  kind = \"strip_prefix\"\n  prefix = ");
            write_json_string(out_merged_acl, pp);
            out_merged_acl.append("\n}\n");
        }

        out_merged_acl.append("routers \"managed-rt-");
        out_merged_acl.append(id);
        out_merged_acl.append("\" {\n  rule = \"PathPrefix(`");
        out_merged_acl.append(pp);
        out_merged_acl.append("`)\"\n  service = \"managed-");
        out_merged_acl.append(id);
        out_merged_acl.append("\"\n");
        if b.strip_prefix {
            out_merged_acl.append("  middlewares = [\"managed-strip-");
            out_merged_acl.append(id);
            out_merged_acl.append("\"]\n");
        }
        out_merged_acl.append("  priority = 200\n}\n");
    }
    out_merged_acl.append(end_mark);
    out_merged_acl.push('\n');
}

fn managed_services_list_json(store: ManagedServiceStore&, out: u8[>..]&) {
    out.append("{\"bindings\":[");
    var first = true;
    for i in store.items.len {
        let b .= store.items[i];
        if !b.active { continue; }
        if !first { out.push(','); }
        first = false;
        out.append("{\"id\":");
        write_json_string(out, span_slice(store.buf, b.id));
        out.append(",\"path_prefix\":");
        write_json_string(out, span_slice(store.buf, b.path_prefix));
        out.append(",\"upstream\":");
        write_json_string(out, span_slice(store.buf, b.upstream));
        if b.canary_weight > 0 {
            out.append(",\"canary_upstream\":");
            write_json_string(out, span_slice(store.buf, b.canary_upstream));
            out.append(",\"canary_weight\":");
            format(out, b.canary_weight);
        }
        out.append(",\"strip_prefix\":");
        out.append(if b.strip_prefix { "true" } else { "false" });
        out.push('}');
    }
    out.append("]}");
}
