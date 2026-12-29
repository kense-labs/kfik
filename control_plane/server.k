namespace kgateway;

import std;
import os;
import net;
import json;

root struct ControlPlaneRuntime {
    managed: bool = false,
    db: u64 = 0,
    priv_pem: u8[>..] = [],
    pub_pem: u8[>..] = [],
    admin_token: u8[>..] = [],
    audit_token: u8[>..] = [],
    usage_token: u8[>..] = [],
    openapi_cache: u8[>..] = [],
    config_json: u8[>..] = [],
    config_path: u8[>..] = [],
    release_token: u8[>..] = [],
    delegation_key: u8[>..] = [],
    witness_url: u8[>..] = [],
    witness_token: u8[>..] = [],
    witness_ca_file: u8[>..] = [],
}

fn control_init_schemas(db: u64) -> bool {
    return audit_init_schema(db)
        && identity_init_schema(db)
        && budgets_init_schema(db)
        && vault_init_schema(db)
        && releases_init_schema(db)
        && batch_init_schema(db)
        && usage_ingest_init_schema(db);
}

fn control_authorize(req: HttpMessage&, expected: const u8[:]) -> bool {
    if expected.len == 0 { return true; }
    let auth, ok = msg_header(req, "Authorization");
    if !ok || !starts_with(auth, "Bearer ") { return false; }
    return ct_eq(auth[7..], expected);
}

fn parse_query_i64(q: const u8[:], key: const u8[:], default_val: i64) -> i64 {
    if q.len == 0 { return default_val; }
    var pos: i64 = 0;
    while pos < q.len {
        var amp = find_byte(q, '&', pos);
        if amp < 0 { amp = q.len; }
        let pair = q[pos..amp];
        let eq = find_byte(pair, '=');
        if eq > 0 && bytes_eq(pair[..eq], key) {
            let v, ok = parse_i64_slice(pair[eq + 1..]);
            if ok { return v; }
        }
        pos = amp + 1;
    }
    return default_val;
}

fn handle_control_http_request(t: Transport, req: HttpMessage&, cp: ControlPlaneRuntime&) -> bool {
    if cp.managed { return managed_control_dispatch(t, req, cp); }
    let method = msg_str(req, req.method);
    let path = msg_str(req, req.path);
    let query_s = msg_str(req, req.query);
    let body_s = msg_str(req, req.body);

    if (bytes_eq(path, "/healthz") || bytes_eq(path, "/readyz")) && bytes_eq(method, "GET") {
        return http_send_json(t, 200, "{\"status\":\"ok\"}", req.keep_alive);
    }

    let is_auditor_path = starts_with(path, "/v1/audit") && !bytes_eq(path, "/v1/audit/admissions");
    let is_usage_path = bytes_eq(path, "/v1/usage") || bytes_eq(path, "/v1/maas-usage") || bytes_eq(path, "/v1/audit/admissions");
    let authed = if is_auditor_path && cp.audit_token.len > 0 {
        control_authorize(req, cp.audit_token) || control_authorize(req, cp.admin_token)
    } else if is_usage_path && cp.usage_token.len > 0 {
        control_authorize(req, cp.usage_token) || control_authorize(req, cp.admin_token)
    } else {
        control_authorize(req, cp.admin_token)
    };
    if !authed {
        return send_control_error(t, ControlErrCode.Unauthorized, "missing or invalid control plane bearer token", req.keep_alive);
    }

    if bytes_eq(path, "/v1/registry/openapi.json") && bytes_eq(method, "GET") {
        if cp.openapi_cache.len == 0 {
            return send_control_error(t, ControlErrCode.NotFound, "no openapi specification loaded", req.keep_alive);
        }
        return http_send_json(t, 200, cp.openapi_cache, req.keep_alive);
    }

    // ---- Usage & Admission Receipt Ingestion ----
    if (bytes_eq(path, "/v1/usage") || bytes_eq(path, "/v1/maas-usage") || bytes_eq(path, "/v1/audit/admissions")) {
        if bytes_eq(method, "GET") {
            var out: u8[>..] = [];
            if !usage_ingest_summary_json(cp.db, out) {
                return send_control_error(t, ControlErrCode.Internal, "failed reading usage summary", req.keep_alive);
            }
            return http_send_json(t, 200, out, req.keep_alive);
        }
        if bytes_eq(method, "POST") {
            var accepted: i64 = 0;
            var batch_id: u8[>..] = [];
            let status = usage_ingest_status(cp.db, path, body_s, batch_id, accepted);
            if status == 500 {
                return send_control_error(t, ControlErrCode.Internal, "usage transaction failed", req.keep_alive);
            }
            if status == 409 {
                return send_control_error(t, ControlErrCode.Conflict, "usage batch already has different data", req.keep_alive);
            }
            if status != 200 {
                return send_control_error(t, ControlErrCode.Contract, "invalid usage payload", req.keep_alive);
            }
            var out: u8[>..] = [];
            out.append("{\"accepted\":");
            format(out, accepted);
            if batch_id.len > 0 {
                out.append(",\"batch_id\":");
                write_json_string(out, batch_id);
            }
            out.push('}');
            return http_send_json(t, 200, out, req.keep_alive);
        }
    }

    // ---- Replica Snapshot & Policy Push Sync ----
    if bytes_eq(path, "/v1/replicas/sync") && bytes_eq(method, "POST") {
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(body_s, doc, dec);
        var acl_in: u8[>..] = [];
        if root {
            let a, aok = json::as_string(json::member(root, "acl"));
            if aok { acl_in.append(a); }
        }
        var pool = ReplicaPool { .. };
        if cp.config_json.len > 0 {
            replicas_load_from_control_json(pool, cp.config_json);
        }
        // Also support ad-hoc replica target array in POST body if provided
        if pool.items.len == 0 && root {
            let adhoc = json::member(root, "replicas");
            if adhoc {
                var rc = adhoc.first;
                while rc {
                    let napi, _ = json::as_string(json::member(rc, "node_api"));
                    let nca, _ = json::as_string(json::member(rc, "node_ca"));
                    let ncc, _ = json::as_string(json::member(rc, "node_client_cert"));
                    let nck, _ = json::as_string(json::member(rc, "node_client_key"));
                    let ntok, _ = json::as_string(json::member(rc, "node_token"));
                    if napi.len > 0 {
                        pool.items.push(ReplicaSpec {
                            id: arena_push(pool.buf, "adhoc"),
                            node_api: arena_push(pool.buf, napi),
                            node_ca: arena_push(pool.buf, nca),
                            node_client_cert: arena_push(pool.buf, ncc),
                            node_client_key: arena_push(pool.buf, nck),
                            node_token_env: Span { .. },
                            node_token_lit: arena_push(pool.buf, ntok),
                        });
                    }
                    rc .= rc.next;
                }
            }
        }
        var pushed: i64 = 0;
        let all_ok = replicas_sync_all(pool, cp.db, acl_in, pushed);
        var out: u8[>..] = [];
        out.append("{\"all_ok\":");
        out.append(if all_ok { "true" } else { "false" });
        out.append(",\"synced_replicas\":");
        format(out, pushed);
        out.push('}');
        return http_send_json(t, if all_ok { 200 } else { 502 }, out, req.keep_alive);
    }

    // ---- Kense Keys & Revocations ----
    if bytes_eq(path, "/v1/keys") {
        if bytes_eq(method, "GET") {
            var out: u8[>..] = [];
            if !identity_list_json(cp.db, out) {
                return send_control_error(t, ControlErrCode.Internal, "failed listing keys", req.keep_alive);
            }
            return http_send_json(t, 200, out, req.keep_alive);
        }
        if bytes_eq(method, "POST") {
            var doc: json::Node[>..] = [];
            var dec: u8[>..] = [];
            let root, _ = json::parse(body_s, doc, dec);
            if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
            let kid_in, kok = json::as_string(json::member(root, "id"));
            let ten, tok = json::as_string(json::member(root, "tenant"));
            let proj, pok = json::as_string(json::member(root, "project"));
            let env_s, eok = json::as_string(json::member(root, "env"));
            let org_s, ook = json::as_string(json::member(root, "org"));
            let plane_s, plok = json::as_string(json::member(root, "plane"));
            let ops_s, opok = json::as_string(json::member(root, "allowed_ops"));
            if !tok || !pok || !eok || !ook {
                return send_control_error(t, ControlErrCode.Contract, "tenant, project, env, and org are required", req.keep_alive);
            }
            var out_id: u8[>..] = [];
            var out_token: u8[>..] = [];
            var err_m: u8[>..] = [];
            if !db_exec(cp.db, "BEGIN IMMEDIATE;") { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
            var committed = false;
            defer if !committed { let _ = db_exec(cp.db, "ROLLBACK;"); };
            if !identity_issue_key(
                cp.db,
                if kok { kid_in } else { "" },
                ten, proj, env_s, org_s,
                if plok { plane_s } else { "tenant" },
                if opok { ops_s } else { "*" },
                0,
                out_id, out_token, err_m,
            ) {
                return send_control_error(t, ControlErrCode.Contract, err_m, req.keep_alive);
            }
            if db_changes(cp.db) != 1 {
                return send_control_error(t, ControlErrCode.Internal, "database write was skipped", req.keep_alive);
            }
            var ts: u8[>..] = [];
            format_rfc3339(now_unix_us(), ts);
            committed = audit_append_in_tx(cp.db, cp.priv_pem, ten, DomainEvent {
                kind: DomainEventKind.KenseKeyCreated,
                aggregate_type: "kense_key",
                aggregate_id: out_id,
                actor: "control-admin",
                occurred_at: ts,
                detail_json: "{\"created\":true}",
            }) && db_exec(cp.db, "COMMIT;");
            if !committed {
                return send_control_error(t, ControlErrCode.Internal, "failed appending audit event", req.keep_alive);
            }
            var resp: u8[>..] = [];
            resp.append("{\"id\":");
            write_json_string(resp, out_id);
            resp.append(",\"token\":");
            write_json_string(resp, out_token);
            resp.append(",\"tenant\":");
            write_json_string(resp, ten);
            resp.push('}');
            return http_send_json(t, 201, resp, req.keep_alive);
        }
    }

    if starts_with(path, "/v1/keys/") && ends_with(path, "/revoke") && bytes_eq(method, "POST") {
        let kid = path[9..path.len - 7];
        if !db_exec(cp.db, "BEGIN IMMEDIATE;") { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        var committed = false;
        defer if !committed { let _ = db_exec(cp.db, "ROLLBACK;"); };
        if !identity_revoke_key(cp.db, kid) {
            return send_control_error(t, ControlErrCode.NotFound, "kense key not found or already revoked", req.keep_alive);
        }
        var ts: u8[>..] = [];
        format_rfc3339(now_unix_us(), ts);
        committed = audit_append_in_tx(cp.db, cp.priv_pem, "platform", DomainEvent {
            kind: DomainEventKind.KenseKeyRevoked,
            aggregate_type: "kense_key",
            aggregate_id: kid,
            actor: "control-admin",
            occurred_at: ts,
            detail_json: "{\"revoked\":true}",
        }) && db_exec(cp.db, "COMMIT;");
        if !committed {
            return send_control_error(t, ControlErrCode.Internal, "failed appending audit event", req.keep_alive);
        }
        return http_send_json(t, 200, "{\"revoked\":true}", req.keep_alive);
    }

    if starts_with(path, "/v1/keys/") && bytes_eq(method, "GET") {
        let kid = path[9..];
        var out: u8[>..] = [];
        let krc = identity_get_key_json(cp.db, kid, out);
        if krc < 0 { return send_control_error(t, ControlErrCode.Internal, "failed querying key", req.keep_alive); }
        if krc == 0 { return send_control_error(t, ControlErrCode.NotFound, "kense key not found", req.keep_alive); }
        return http_send_json(t, 200, out, req.keep_alive);
    }

    if bytes_eq(path, "/v1/revocations") && bytes_eq(method, "GET") {
        var out: u8[>..] = [];
        if !identity_revocations_json(cp.db, out) {
            return send_control_error(t, ControlErrCode.Internal, "failed listing revocations", req.keep_alive);
        }
        return http_send_json(t, 200, out, req.keep_alive);
    }

    // ---- Budgets ----
    if bytes_eq(path, "/v1/budgets") {
        if bytes_eq(method, "GET") {
            var out: u8[>..] = [];
            if !budgets_list_json(cp.db, out) {
                return send_control_error(t, ControlErrCode.Internal, "failed listing budgets", req.keep_alive);
            }
            return http_send_json(t, 200, out, req.keep_alive);
        }
        if bytes_eq(method, "POST") {
            var doc: json::Node[>..] = [];
            var dec: u8[>..] = [];
            let root, _ = json::parse(body_s, doc, dec);
            if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
            let tier, tok = json::as_string(json::member(root, "tier"));
            let scope, sok = json::as_string(json::member(root, "scope"));
            let op, ook = json::as_string(json::member(root, "operation"));
            let lim, lok = json::as_i64(json::member(root, "limit_requests"));
            if !tok || !sok || !ook || !lok {
                return send_control_error(t, ControlErrCode.Contract, "tier, scope, operation, limit_requests required", req.keep_alive);
            }
            if !db_exec(cp.db, "BEGIN IMMEDIATE;") { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
            var committed = false;
            defer if !committed { let _ = db_exec(cp.db, "ROLLBACK;"); };
            if !budgets_set(cp.db, tier, scope, op, lim) {
                return send_control_error(t, ControlErrCode.Contract, "invalid budget configuration", req.keep_alive);
            }
            if db_changes(cp.db) != 1 {
                return send_control_error(t, ControlErrCode.Internal, "database write was skipped", req.keep_alive);
            }
            var ts: u8[>..] = [];
            format_rfc3339(now_unix_us(), ts);
            committed = audit_append_in_tx(cp.db, cp.priv_pem, scope, DomainEvent {
                kind: DomainEventKind.BudgetUpdated,
                aggregate_type: "budget",
                aggregate_id: scope,
                actor: "control-admin",
                occurred_at: ts,
                detail_json: "{\"updated\":true}",
            }) && db_exec(cp.db, "COMMIT;");
            if !committed {
                return send_control_error(t, ControlErrCode.Internal, "failed appending audit event", req.keep_alive);
            }
            return http_send_json(t, 200, "{\"ok\":true}", req.keep_alive);
        }
    }

    if bytes_eq(path, "/v1/budgets/reserve") && bytes_eq(method, "POST") {
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(body_s, doc, dec);
        if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
        let ten, tok = json::as_string(json::member(root, "tenant"));
        let proj, pok = json::as_string(json::member(root, "project"));
        let env_s, eok = json::as_string(json::member(root, "env"));
        let op, ook = json::as_string(json::member(root, "operation"));
        let requested_units = json::member(root, "units");
        let units, uok = json::as_i64(requested_units);
        if !tok || !pok || !eok || !ook {
            return send_control_error(t, ControlErrCode.Contract, "tenant, project, env, operation required", req.keep_alive);
        }
        if requested_units && !uok {
            return send_control_error(t, ControlErrCode.Invalid, "invalid lease units", req.keep_alive);
        }
        var lid: u8[>..] = [];
        let st = budgets_reserve_lease(cp.db, ten, proj, env_s, op, if uok { units } else { 1 }, lid);
        if st == 429 { return send_control_error(t, ControlErrCode.Conflict, "budget quota exceeded", req.keep_alive); }
        if st == 400 { return send_control_error(t, ControlErrCode.Invalid, "invalid lease units", req.keep_alive); }
        if st != 200 { return send_control_error(t, ControlErrCode.Internal, "failed reserving budget lease", req.keep_alive); }
        var out: u8[>..] = [];
        out.append("{\"lease_id\":");
        write_json_string(out, lid);
        out.push('}');
        return http_send_json(t, 200, out, req.keep_alive);
    }

    // ---- Vault Providers & __local/vault compatibility endpoints ----
    if bytes_eq(path, "/v1/vault/providers") || bytes_eq(path, "/v1/api/__local/vault/materialize") {
        if bytes_eq(method, "GET") && bytes_eq(path, "/v1/vault/providers") {
            var out: u8[>..] = [];
            if !vault_list_json(cp.db, out) {
                return send_control_error(t, ControlErrCode.Internal, "failed listing vault providers", req.keep_alive);
            }
            return http_send_json(t, 200, out, req.keep_alive);
        }
        if bytes_eq(method, "POST") {
            var doc: json::Node[>..] = [];
            var dec: u8[>..] = [];
            let root, _ = json::parse(body_s, doc, dec);
            if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
            let pid, pid_ok = json::as_string(json::member(root, "provider_id"));
            let ten, t_ok = json::as_string(json::member(root, "tenant"));
            let purl, u_ok = json::as_string(json::member(root, "provider_url"));
            let sref, s_ok = json::as_string(json::member(root, "secret_ref"));
            let kms, k_ok = json::as_string(json::member(root, "kms_key_id"));
            if !pid_ok || !t_ok || !u_ok || !s_ok || !k_ok {
                return send_control_error(t, ControlErrCode.Contract, "missing vault provider fields", req.keep_alive);
            }
            if !db_exec(cp.db, "BEGIN IMMEDIATE;") { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
            var committed = false;
            defer if !committed { let _ = db_exec(cp.db, "ROLLBACK;"); };
            var agg = VaultProviderAggregate { .. };
            var ts: u8[>..] = [];
            format_rfc3339(now_unix_us(), ts);
            var err_m: u8[>..] = [];
            if !vault_register(agg, pid, ten, purl, sref, kms, "control-admin", ts, err_m) {
                return send_control_error(t, ControlErrCode.Contract, err_m, req.keep_alive);
            }
            committed = vault_write_in_tx(cp.db, cp.priv_pem, agg) && db_exec(cp.db, "COMMIT;");
            if !committed {
                return send_control_error(t, ControlErrCode.Internal, "failed saving vault provider", req.keep_alive);
            }
            var out: u8[>..] = [];
            vault_aggregate_to_json(agg, out);
            return http_send_json(t, 201, out, req.keep_alive);
        }
    }

    if bytes_eq(path, "/v1/api/__local/vault/redeem") && bytes_eq(method, "POST") {
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(body_s, doc, dec);
        if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
        let pid, pid_ok = json::as_string(json::member(root, "provider_id"));
        let consumer, cok = json::as_string(json::member(root, "consumer"));
        if !pid_ok || !cok || !valid_id(consumer) {
            return send_control_error(t, ControlErrCode.Contract, "provider_id and consumer required", req.keep_alive);
        }
        var agg = VaultProviderAggregate { .. };
        let found, qok = vault_load_aggregate(cp.db, pid, agg);
        if !qok { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        if !found { return send_control_error(t, ControlErrCode.NotFound, "vault provider not found", req.keep_alive); }
        match agg.status {
            Revoked => { return send_control_error(t, ControlErrCode.Forbidden, "vault provider revoked", req.keep_alive); },
            Active => {},
        }
        var ts: u8[>..] = [];
        format_rfc3339(now_unix_us(), ts);
        if !audit_append_event(cp.db, cp.priv_pem, vault_agg_str(agg, agg.tenant), DomainEvent {
            kind: DomainEventKind.VaultProviderRegistered,
            aggregate_type: "vault_redemption",
            aggregate_id: pid,
            actor: consumer,
            occurred_at: ts,
            detail_json: "{\"redeemed\":true}",
        }) {
            return send_control_error(t, ControlErrCode.Internal, "failed appending audit event", req.keep_alive);
        }
        var out: u8[>..] = [];
        vault_aggregate_to_json(agg, out);
        return http_send_json(t, 200, out, req.keep_alive);
    }

    if starts_with(path, "/v1/vault/providers/") && ends_with(path, "/rotate") && bytes_eq(method, "POST") {
        let pid = path[20..path.len - 7];
        if !db_exec(cp.db, "BEGIN IMMEDIATE;") { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        var committed = false;
        defer if !committed { let _ = db_exec(cp.db, "ROLLBACK;"); };
        var agg = VaultProviderAggregate { .. };
        let found, qok = vault_load_aggregate(cp.db, pid, agg);
        if !qok { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        if !found { return send_control_error(t, ControlErrCode.NotFound, "vault provider not found", req.keep_alive); }
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(body_s, doc, dec);
        if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
        let sref, sok = json::as_string(json::member(root, "secret_ref"));
        let kms, kok = json::as_string(json::member(root, "kms_key_id"));
        if !sok { return send_control_error(t, ControlErrCode.Contract, "missing secret_ref", req.keep_alive); }
        var ts: u8[>..] = [];
        format_rfc3339(now_unix_us(), ts);
        var err_m: u8[>..] = [];
        if !vault_rotate(agg, sref, if kok { kms } else { "" }, "control-admin", ts, err_m) {
            return send_control_error(t, ControlErrCode.Conflict, err_m, req.keep_alive);
        }
        committed = vault_write_in_tx(cp.db, cp.priv_pem, agg) && db_exec(cp.db, "COMMIT;");
        if !committed {
            return send_control_error(t, ControlErrCode.Internal, "failed saving rotated vault provider", req.keep_alive);
        }
        var out: u8[>..] = [];
        vault_aggregate_to_json(agg, out);
        return http_send_json(t, 200, out, req.keep_alive);
    }

    if starts_with(path, "/v1/vault/providers/") && ends_with(path, "/revoke") && bytes_eq(method, "POST") {
        let pid = path[20..path.len - 7];
        if !db_exec(cp.db, "BEGIN IMMEDIATE;") { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        var committed = false;
        defer if !committed { let _ = db_exec(cp.db, "ROLLBACK;"); };
        var agg = VaultProviderAggregate { .. };
        let found, qok = vault_load_aggregate(cp.db, pid, agg);
        if !qok { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        if !found { return send_control_error(t, ControlErrCode.NotFound, "vault provider not found", req.keep_alive); }
        var ts: u8[>..] = [];
        format_rfc3339(now_unix_us(), ts);
        var err_m: u8[>..] = [];
        if !vault_revoke(agg, "control-admin", ts, err_m) {
            return send_control_error(t, ControlErrCode.Conflict, err_m, req.keep_alive);
        }
        committed = vault_write_in_tx(cp.db, cp.priv_pem, agg) && db_exec(cp.db, "COMMIT;");
        if !committed {
            return send_control_error(t, ControlErrCode.Internal, "failed saving revoked vault provider", req.keep_alive);
        }
        var out: u8[>..] = [];
        vault_aggregate_to_json(agg, out);
        return http_send_json(t, 200, out, req.keep_alive);
    }

    // ---- MaaS Releases ----
    if bytes_eq(path, "/v1/maas/releases") {
        if bytes_eq(method, "GET") {
            var out: u8[>..] = [];
            if !releases_list_json(cp.db, out) {
                return send_control_error(t, ControlErrCode.Internal, "failed listing releases", req.keep_alive);
            }
            return http_send_json(t, 200, out, req.keep_alive);
        }
        if bytes_eq(method, "POST") {
            var doc: json::Node[>..] = [];
            var dec: u8[>..] = [];
            let root, _ = json::parse(body_s, doc, dec);
            if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
            let alias, aok = json::as_string(json::member(root, "model_alias"));
            let dep_id, dok = json::as_i64(json::member(root, "deployment_id"));
            let dig, gok = json::as_string(json::member(root, "digest"));
            if !aok || !dok || !gok {
                return send_control_error(t, ControlErrCode.Contract, "model_alias, deployment_id, digest required", req.keep_alive);
            }
            if !db_exec(cp.db, "BEGIN IMMEDIATE;") { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
            var committed = false;
            defer if !committed { let _ = db_exec(cp.db, "ROLLBACK;"); };
            var agg = MaasReleaseAggregate { .. };
            let _, qok = releases_load_aggregate(cp.db, alias, agg);
            if !qok { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
            var ts: u8[>..] = [];
            format_rfc3339(now_unix_us(), ts);
            var err_m: u8[>..] = [];
            if !maas_publish(agg, alias, dep_id, dig, "control-admin", ts, err_m) {
                return send_control_error(t, ControlErrCode.Contract, err_m, req.keep_alive);
            }
            committed = releases_write_in_tx(cp.db, cp.priv_pem, agg) && db_exec(cp.db, "COMMIT;");
            if !committed {
                return send_control_error(t, ControlErrCode.Internal, "failed saving release", req.keep_alive);
            }
            var out: u8[>..] = [];
            maas_aggregate_to_json(agg, out);
            return http_send_json(t, 200, out, req.keep_alive);
        }
    }

    if starts_with(path, "/v1/maas/releases/") && ends_with(path, "/override") && bytes_eq(method, "POST") {
        let alias = path[18..path.len - 9];
        if !db_exec(cp.db, "BEGIN IMMEDIATE;") { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        var committed = false;
        defer if !committed { let _ = db_exec(cp.db, "ROLLBACK;"); };
        var agg = MaasReleaseAggregate { .. };
        let found, qok = releases_load_aggregate(cp.db, alias, agg);
        if !qok { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        if !found { return send_control_error(t, ControlErrCode.NotFound, "release not found", req.keep_alive); }
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(body_s, doc, dec);
        if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
        let ten, tok = json::as_string(json::member(root, "tenant"));
        let dig, gok = json::as_string(json::member(root, "digest"));
        if !tok || !gok { return send_control_error(t, ControlErrCode.Contract, "tenant and digest required", req.keep_alive); }
        var ts: u8[>..] = [];
        format_rfc3339(now_unix_us(), ts);
        var err_m: u8[>..] = [];
        if !maas_set_tenant_override(agg, ten, dig, "control-admin", ts, err_m) {
            return send_control_error(t, ControlErrCode.Contract, err_m, req.keep_alive);
        }
        committed = releases_write_in_tx(cp.db, cp.priv_pem, agg) && db_exec(cp.db, "COMMIT;");
        if !committed {
            return send_control_error(t, ControlErrCode.Internal, "failed saving override", req.keep_alive);
        }
        var out: u8[>..] = [];
        maas_aggregate_to_json(agg, out);
        return http_send_json(t, 200, out, req.keep_alive);
    }

    if starts_with(path, "/v1/maas/releases/") && ends_with(path, "/rollback") && bytes_eq(method, "POST") {
        let alias = path[18..path.len - 9];
        if !db_exec(cp.db, "BEGIN IMMEDIATE;") { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        var committed = false;
        defer if !committed { let _ = db_exec(cp.db, "ROLLBACK;"); };
        var agg = MaasReleaseAggregate { .. };
        let found, qok = releases_load_aggregate(cp.db, alias, agg);
        if !qok { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        if !found { return send_control_error(t, ControlErrCode.NotFound, "release not found", req.keep_alive); }
        var ts: u8[>..] = [];
        format_rfc3339(now_unix_us(), ts);
        var err_m: u8[>..] = [];
        if !maas_rollback(agg, "control-admin", ts, err_m) {
            return send_control_error(t, ControlErrCode.Conflict, err_m, req.keep_alive);
        }
        committed = releases_write_in_tx(cp.db, cp.priv_pem, agg) && db_exec(cp.db, "COMMIT;");
        if !committed {
            return send_control_error(t, ControlErrCode.Internal, "failed saving rollback", req.keep_alive);
        }
        var out: u8[>..] = [];
        maas_aggregate_to_json(agg, out);
        return http_send_json(t, 200, out, req.keep_alive);
    }

    if bytes_eq(path, "/v1/maas/releases/readiness") && bytes_eq(method, "GET") {
        var rels: u8[>..] = [];
        if !releases_list_json(cp.db, rels) {
            return send_control_error(t, ControlErrCode.Internal, "failed checking release readiness", req.keep_alive);
        }
        var out: u8[>..] = [];
        out.append("{\"ready\":true,\"releases\":");
        out.append(rels);
        out.push('}');
        return http_send_json(t, 200, out, req.keep_alive);
    }

    if starts_with(path, "/v1/maas/releases/") && bytes_eq(method, "GET") {
        let alias = path[18..];
        var agg = MaasReleaseAggregate { .. };
        let found, qok = releases_load_aggregate(cp.db, alias, agg);
        if !qok { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        if !found { return send_control_error(t, ControlErrCode.NotFound, "release not found", req.keep_alive); }
        var out: u8[>..] = [];
        maas_aggregate_to_json(agg, out);
        return http_send_json(t, 200, out, req.keep_alive);
    }

    // ---- Batch Reports ----
    if bytes_eq(path, "/v1/batches/reports") {
        if bytes_eq(method, "GET") {
            var out: u8[>..] = [];
            if !batch_list_json(cp.db, out) {
                return send_control_error(t, ControlErrCode.Internal, "failed listing batches", req.keep_alive);
            }
            return http_send_json(t, 200, out, req.keep_alive);
        }
        if bytes_eq(method, "POST") {
            var doc: json::Node[>..] = [];
            var dec: u8[>..] = [];
            let root, _ = json::parse(body_s, doc, dec);
            if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
            let bid, bok = json::as_string(json::member(root, "batch_id"));
            let ten, tok = json::as_string(json::member(root, "tenant"));
            let tot, totok = json::as_i64(json::member(root, "total_requests"));
            if !bok || !tok || !totok {
                return send_control_error(t, ControlErrCode.Contract, "batch_id, tenant, total_requests required", req.keep_alive);
            }
            if !db_exec(cp.db, "BEGIN IMMEDIATE;") { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
            var committed = false;
            defer if !committed { let _ = db_exec(cp.db, "ROLLBACK;"); };
            var agg = BatchReportAggregate { .. };
            let found, qok = batch_load_aggregate(cp.db, bid, agg);
            if !qok { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
            if found {
                if agg.total_requests != tot || !bytes_eq(batch_str(agg, agg.tenant), ten) {
                    return send_control_error(t, ControlErrCode.Conflict, "batch_id already has different attributes", req.keep_alive);
                }
                committed = db_exec(cp.db, "COMMIT;");
                if !committed { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
                var existing: u8[>..] = [];
                batch_aggregate_to_json(agg, existing);
                return http_send_json(t, 200, existing, req.keep_alive);
            }
            var ts: u8[>..] = [];
            format_rfc3339(now_unix_us(), ts);
            var err_m: u8[>..] = [];
            if !batch_submit(agg, bid, ten, tot, "control-admin", ts, err_m) {
                return send_control_error(t, ControlErrCode.Contract, err_m, req.keep_alive);
            }
            committed = batch_write_in_tx(cp.db, cp.priv_pem, agg) && db_exec(cp.db, "COMMIT;");
            if !committed {
                return send_control_error(t, ControlErrCode.Internal, "failed saving batch report", req.keep_alive);
            }
            var out: u8[>..] = [];
            batch_aggregate_to_json(agg, out);
            return http_send_json(t, 201, out, req.keep_alive);
        }
    }

    if starts_with(path, "/v1/batches/reports/") && ends_with(path, "/reconcile") && bytes_eq(method, "POST") {
        let bid = path[20..path.len - 10];
        if !db_exec(cp.db, "BEGIN IMMEDIATE;") { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        var committed = false;
        defer if !committed { let _ = db_exec(cp.db, "ROLLBACK;"); };
        var agg = BatchReportAggregate { .. };
        let found, qok = batch_load_aggregate(cp.db, bid, agg);
        if !qok { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        if !found { return send_control_error(t, ControlErrCode.NotFound, "batch report not found", req.keep_alive); }
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(body_s, doc, dec);
        if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
        let comp, cok = json::as_i64(json::member(root, "completed_requests"));
        let fail, fok = json::as_i64(json::member(root, "failed_requests"));
        let st_s, sok = json::as_string(json::member(root, "status"));
        if !cok || !fok || !sok {
            return send_control_error(t, ControlErrCode.Contract, "completed_requests, failed_requests, status required", req.keep_alive);
        }
        let st, st_ok = parse_batch_status(st_s);
        if !st_ok { return send_control_error(t, ControlErrCode.Contract, "invalid batch status", req.keep_alive); }
        var ts: u8[>..] = [];
        format_rfc3339(now_unix_us(), ts);
        var err_m: u8[>..] = [];
        if !batch_reconcile(agg, comp, fail, st, "control-admin", ts, err_m) {
            return send_control_error(t, ControlErrCode.Conflict, err_m, req.keep_alive);
        }
        committed = batch_write_in_tx(cp.db, cp.priv_pem, agg) && db_exec(cp.db, "COMMIT;");
        if !committed {
            return send_control_error(t, ControlErrCode.Internal, "failed saving batch reconciliation", req.keep_alive);
        }
        var out: u8[>..] = [];
        batch_aggregate_to_json(agg, out);
        return http_send_json(t, 200, out, req.keep_alive);
    }

    if starts_with(path, "/v1/batches/reports/") && bytes_eq(method, "GET") {
        let bid = path[20..];
        var agg = BatchReportAggregate { .. };
        let found, qok = batch_load_aggregate(cp.db, bid, agg);
        if !qok { return send_control_error(t, ControlErrCode.Internal, "db error", req.keep_alive); }
        if !found { return send_control_error(t, ControlErrCode.NotFound, "batch report not found", req.keep_alive); }
        var out: u8[>..] = [];
        batch_aggregate_to_json(agg, out);
        return http_send_json(t, 200, out, req.keep_alive);
    }

    // ---- A2A Delegations (Issue, Exchange, Verify) ----
    if bytes_eq(path, "/v1/delegations") && bytes_eq(method, "POST") {
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(body_s, doc, dec);
        if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
        let sub, sok = json::as_string(json::member(root, "subject"));
        let del, dok = json::as_string(json::member(root, "delegate"));
        let ten, tok = json::as_string(json::member(root, "tenant"));
        let op, ook = json::as_string(json::member(root, "operation"));
        let res, rok = json::as_string(json::member(root, "resource"));
        let ttl, ttok = json::as_i64(json::member(root, "ttl_sec"));
        let depth, dpok = json::as_i64(json::member(root, "depth"));
        if !sok || !dok || !tok || !ook || !rok {
            return send_control_error(t, ControlErrCode.Contract, "missing delegation fields", req.keep_alive);
        }
        var ticket: u8[>..] = [];
        var err_m: u8[>..] = [];
        if !delegation_issue_ticket(cp.priv_pem, DelegationRequest {
            subject: sub,
            delegate: del,
            tenant: ten,
            operation: op,
            resource: res,
            ttl_sec: if ttok { ttl } else { 300 },
            depth: if dpok { depth } else { 1 },
        }, now_unix_us() / 1000000, ticket, err_m) {
            return send_control_error(t, ControlErrCode.Contract, err_m, req.keep_alive);
        }
        var ts: u8[>..] = [];
        format_rfc3339(now_unix_us(), ts);
        if !audit_append_event(cp.db, cp.priv_pem, ten, DomainEvent {
            kind: DomainEventKind.DelegationIssued,
            aggregate_type: "delegation",
            aggregate_id: del,
            actor: sub,
            occurred_at: ts,
            detail_json: "{\"issued\":true}",
        }) {
            return send_control_error(t, ControlErrCode.Internal, "failed appending audit event", req.keep_alive);
        }
        var out: u8[>..] = [];
        out.append("{\"ticket\":");
        write_json_string(out, ticket);
        out.push('}');
        return http_send_json(t, 201, out, req.keep_alive);
    }

    if bytes_eq(path, "/v1/delegations/exchange") && bytes_eq(method, "POST") {
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(body_s, doc, dec);
        if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
        let parent_tick, pok = json::as_string(json::member(root, "ticket"));
        let next_del, dok = json::as_string(json::member(root, "delegate"));
        let ttl, ttok = json::as_i64(json::member(root, "ttl_sec"));
        if !pok || !dok {
            return send_control_error(t, ControlErrCode.Contract, "ticket and delegate required", req.keep_alive);
        }
        var new_tick: u8[>..] = [];
        var err_m: u8[>..] = [];
        if !delegation_attenuate(
            cp.priv_pem,
            cp.pub_pem,
            parent_tick,
            next_del,
            if ttok { ttl } else { 120 },
            now_unix_us() / 1000000,
            new_tick,
            err_m,
        ) {
            return send_control_error(t, ControlErrCode.Unauthorized, err_m, req.keep_alive);
        }
        var out: u8[>..] = [];
        out.append("{\"ticket\":");
        write_json_string(out, new_tick);
        out.push('}');
        return http_send_json(t, 200, out, req.keep_alive);
    }

    if bytes_eq(path, "/v1/delegations/verify") && bytes_eq(method, "POST") {
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(body_s, doc, dec);
        if !root { return send_control_error(t, ControlErrCode.Invalid, "invalid JSON", req.keep_alive); }
        let tick, tok = json::as_string(json::member(root, "ticket"));
        let op, ook = json::as_string(json::member(root, "operation"));
        let res, rok = json::as_string(json::member(root, "resource"));
        if !tok { return send_control_error(t, ControlErrCode.Contract, "missing ticket", req.keep_alive); }
        var claims: u8[>..] = [];
        var err_m: u8[>..] = [];
        if !delegation_verify_ticket(
            cp.pub_pem,
            tick,
            if ook { op } else { "" },
            if rok { res } else { "" },
            now_unix_us() / 1000000,
            claims,
            err_m,
        ) {
            return send_control_error(t, ControlErrCode.Unauthorized, err_m, req.keep_alive);
        }
        var out: u8[>..] = [];
        out.append("{\"valid\":true,\"claims\":");
        out.append(claims);
        out.push('}');
        return http_send_json(t, 200, out, req.keep_alive);
    }

    // ---- Audit Chain & Cursor Pagination ----
    if bytes_eq(path, "/v1/audit/verify") && bytes_eq(method, "GET") {
        if cp.witness_url.len > 0 {
            let _ = audit_sync_witness(cp.db, cp.witness_url, cp.witness_token, cp.witness_ca_file);
        }
        var cnt: i64 = 0;
        let ok = audit_verify_chain(cp.db, cp.pub_pem, cnt);
        var wit_cnt: i64 = 0;
        let _ = audit_count_witness_receipts(cp.db, wit_cnt);
        var out: u8[>..] = [];
        out.append("{\"valid\":");
        out.append(if ok { "true" } else { "false" });
        out.append(",\"event_count\":");
        format(out, cnt);
        out.append(",\"witness_anchored\":");
        format(out, wit_cnt);
        out.push('}');
        return http_send_json(t, if ok { 200 } else { 409 }, out, req.keep_alive);
    }

    if (bytes_eq(path, "/v1/audit/events") || starts_with(path, "/v1/audit/")) && bytes_eq(method, "GET") {
        let tenant_f = if starts_with(path, "/v1/audit/") && !bytes_eq(path, "/v1/audit/events") {
            path[10..]
        } else {
            ""
        };
        let after_seq = parse_query_i64(query_s, "after", 0);
        let lim = parse_query_i64(query_s, "limit", 0);
        var out: u8[>..] = [];
        if !audit_list_page_json(cp.db, tenant_f, after_seq, lim, out) {
            return send_control_error(t, ControlErrCode.Internal, "failed listing audit events", req.keep_alive);
        }
        return http_send_json(t, 200, out, req.keep_alive);
    }

    return send_control_error(t, ControlErrCode.NotFound, "unknown control plane endpoint", req.keep_alive);
}

struct ControlWorkerInit {
    managed: bool,
    db_path: u8[],
    priv_pem: u8[],
    pub_pem: u8[],
    admin_token: u8[],
    audit_token: u8[],
    usage_token: u8[],
    openapi_cache: u8[],
    config_json: u8[],
    config_path: u8[],
    release_token: u8[],
    delegation_key: u8[],
    witness_url: u8[],
    witness_token: u8[],
    witness_ca_file: u8[],
}

struct ControlConnJob {
    client_fd: i64,
    tls_ctx: u64,
}

thread_fn control_worker(init: ControlWorkerInit) {
    defer tls_thread_stop();
    var cp = ControlPlaneRuntime { .. };
    cp.managed = init.managed;
    cp.db = db_open(init.db_path);
    if cp.db == 0 { return; }
    defer db_close(cp.db);
    cp.priv_pem.append(init.priv_pem);
    cp.pub_pem.append(init.pub_pem);
    cp.admin_token.append(init.admin_token);
    cp.audit_token.append(init.audit_token);
    cp.usage_token.append(init.usage_token);
    cp.openapi_cache.append(init.openapi_cache);
    cp.config_json.append(init.config_json);
    cp.config_path.append(init.config_path);
    cp.release_token.append(init.release_token);
    cp.delegation_key.append(init.delegation_key);
    cp.witness_url.append(init.witness_url);
    cp.witness_token.append(init.witness_token);
    cp.witness_ca_file.append(init.witness_ca_file);

    loop {
        let job = qget<ControlConnJob>();
        if job.client_fd <= 0 { break; }
        let _ = net_set_timeout(job.client_fd, 15000, 15000);
        var ssl: u64 = 0;
        if job.tls_ctx != 0 {
            ssl = tls_accept(job.tls_ctx, job.client_fd);
            if ssl == 0 {
                net_close(job.client_fd);
                continue;
            }
        }
        let t = Transport { net_fd: job.client_fd, tls_ssl: ssl };
        var req = HttpMessage { .. };
        loop {
            let rc = http_read_request(t, req);
            if rc <= 0 { break; }
            if cp.managed { req.keep_alive = false; }
            let cont = handle_control_http_request(t, req, cp);
            if !cont || !req.keep_alive || stop_requested() { break; }
        }
        transport_close(t);
    }
}

struct WitnessAnchorArgs {
    db_path: u8[],
    witness_url: u8[],
    witness_token: u8[],
    witness_ca_file: u8[],
}

thread_fn witness_anchor_worker(args: WitnessAnchorArgs) {
    defer tls_thread_stop();
    let db = db_open(args.db_path);
    if db == 0 { return; }
    defer db_close(db);

    var ticks: i64 = 0;
    while !stop_requested() {
        sleep_ms(100);
        ticks++;
        if (ticks % 2) != 0 { continue; }
        let _ = audit_sync_witness(db, args.witness_url, args.witness_token, args.witness_ca_file);
    }
}

struct ReplicaSyncArgs {
    db_path: u8[],
    config_json: u8[],
    interval_ms: i64,
}

thread_fn replica_sync_worker(args: ReplicaSyncArgs) {
    defer tls_thread_stop();
    let db = db_open(args.db_path);
    if db == 0 { return; }
    defer db_close(db);

    var pool = ReplicaPool { .. };
    replicas_load_from_control_json(pool, args.config_json);
    if pool.items.len == 0 { return; }

    let step_ticks = max(3, max(300, args.interval_ms) / 100);
    var ticks: i64 = 0;
    while !stop_requested() {
        sleep_ms(100);
        ticks++;
        if ticks < step_ticks { continue; }
        ticks = 0;
        var pushed: i64 = 0;
        let _ = replicas_sync_all(pool, db, "", pushed);
    }
}

fn run_control_server_from_config(config_json: const u8[:], port_override: i32, config_path: const u8[:]) -> i32 {
    install_signal_handlers();

    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(config_json, doc, dec);
    let managed = json::member(root, "budget_window_seconds") || json::member(root, "budgets");
    let window = json::member(root, "budget_window_seconds");
    var window_seconds: i64 = 3600;
    if managed && window {
        let seconds, valid = json::as_i64(window);
        if !valid { return 1; }
        window_seconds = seconds;
    }
    var bind_host: u8[>..] = [];
    var port: i32 = 9443;
    var db_path: u8[>..] = [];
    var adm_env: u8[>..] = [];
    var aud_env: u8[>..] = [];
    var usg_env: u8[>..] = [];
    var tls_cert: u8[>..] = [];
    var tls_key: u8[>..] = [];
    var tls_ca: u8[>..] = [];
    var wit_url: u8[>..] = [];
    var wit_tenv: u8[>..] = [];
    var wit_tok_lit: u8[>..] = [];
    var wit_ca: u8[>..] = [];
    var rep_sync_ms: i64 = 0;

    if root {
        let b, bok = json::as_string(json::member(root, "bind"));
        bind_host.append(if bok { b } else { "127.0.0.1" });
        let p, pok = json::as_i64(json::member(root, "port"));
        if pok && p > 0 { port = p as! i32; }
        let dbp, dbok = json::as_string(json::member(root, "state_db"));
        if managed {
            if !dbok || dbp.len == 0 || !bok || !pok || p <= 0 || p > 65535 {
                write_stderr("kgateway control: invalid managed bind, port, or state_db\n");
                return 1;
            }
            witness_resolve_path(config_path, dbp, db_path);
        } else {
            db_path.append(if dbok { dbp } else { "/tmp/kgateway-control.sqlite" });
        }
        let ae, aeok = json::as_string(json::member(root, "admin_token_env"));
        if aeok { adm_env.append(ae); }
        let aue, aueok = json::as_string(json::member(root, "audit_token_env"));
        if aueok { aud_env.append(aue); }
        let ue, ueok = json::as_string(json::member(root, "maas_usage_token_env"));
        if ueok { usg_env.append(ue); }
        let tls_n = json::member(root, "tls");
        if tls_n {
            let tc, tcok = json::as_string(json::member(tls_n, "cert"));
            let tk, tkok = json::as_string(json::member(tls_n, "key"));
            let tca, tcaok = json::as_string(json::member(tls_n, "client_ca"));
            if managed {
                if !tcok || !tkok || tc.len == 0 || tk.len == 0 {
                    write_stderr("kgateway control: managed TLS requires a certificate and key\n");
                    return 1;
                }
                witness_resolve_path(config_path, tc, tls_cert);
                witness_resolve_path(config_path, tk, tls_key);
            } else {
                if tcok { tls_cert.append(tc); }
                if tkok { tls_key.append(tk); }
            }
            if tcaok { tls_ca.append(tca); }
        }
        let wit_n = json::member(root, "witness");
        if wit_n {
            let wu, wuok = json::as_string(json::member(wit_n, "url"));
            let wte, wteok = json::as_string(json::member(wit_n, "token_env"));
            let wt, wtok = json::as_string(json::member(wit_n, "token"));
            let wca, wcaok = json::as_string(json::member(wit_n, "ca_file"));
            if wuok { wit_url.append(wu); }
            if wteok { wit_tenv.append(wte); }
            if wtok { wit_tok_lit.append(wt); }
            if wcaok { wit_ca.append(wca); }
        }
        let rs_iv, rs_ok = json::as_i64(json::member(root, "replica_sync_interval_ms"));
        if rs_ok && rs_iv > 0 { rep_sync_ms = rs_iv; }
    } else {
        bind_host.append("127.0.0.1");
        db_path.append("/tmp/kgateway-control.sqlite");
    }
    if port_override > 0 { port = port_override; }

    var admin_tok: u8[>..] = [];
    var audit_tok: u8[>..] = [];
    var usage_tok: u8[>..] = [];
    var release_tok: u8[>..] = [];
    var wit_tok: u8[>..] = [];
    if adm_env.len > 0 { let _ = env(adm_env, admin_tok); }
    if aud_env.len > 0 { let _ = env(aud_env, audit_tok); }
    if usg_env.len > 0 { let _ = env(usg_env, usage_tok); }
    let release_env, has_release_token = json::as_string(json::member(root, "maas_release_token_env"));
    if wit_tenv.len > 0 { let _ = env(wit_tenv, wit_tok); }
    if wit_tok.len == 0 && wit_tok_lit.len > 0 { wit_tok.append(wit_tok_lit); }

    var openapi_cache: u8[>..] = [];
    var oa_err: u8[>..] = [];
    let registry_ok = registry_generate_openapi_bytes(config_json, openapi_cache, oa_err);
    var writer_lock: i64 = -1;
    var managed_witness = ManagedWitnessClient { .. };
    var delegation_key: u8[>..] = [];
    if managed {
        if has_release_token { let _ = env(release_env, release_tok); }
        if !managed_control_tokens_valid(root) ||
            !managed_delegation_key(root, config_path, delegation_key) ||
            !managed_delegation_config_valid(root, delegation_key.len > 0) ||
            !managed_budget_config_valid(root) || !registry_ok ||
            !managed_witness_client_load(root, config_path, managed_witness) {
            write_stderr("kgateway control: invalid managed credentials or Registry\n");
            return 1;
        }
    }
    writer_lock = flock_open(str(db_path, ".lock"));
    if writer_lock <= 0 {
        let reason = last_error();
        if bytes_eq(reason, "lock already held by another process") {
            write_stderr("kgateway control: state already has an active writer\n");
        } else {
            write_stderr(str("kgateway control: failed opening state_db lock: ", reason, "\n"));
        }
        return 1;
    }
    defer flock_close(writer_lock);
    if managed && stat_kind(str(db_path, ".fenced"), false) != 0 {
        write_stderr("kgateway control: state was fenced for recovery\n");
        return 1;
    }
    if managed && stat_kind(str(db_path, ".restore"), false) != 0 {
        write_stderr("kgateway control: state has an incomplete recovery\n");
        return 1;
    }

    let init_db = db_open(db_path);
    if init_db == 0 {
        write_stderr("kgateway control: failed opening state_db: ");
        write_stderr(last_error());
        write_stderr("\n");
        return 1;
    }
    block {
        let journal = stmt_prepare(init_db, "PRAGMA journal_mode;");
        if journal != 0 {
            defer stmt_finalize(journal);
            var mode: u8[>..] = [];
            if stmt_step(journal) == 1 && stmt_col_text(journal, 0, mode) {
                write_stderr(str("kgateway control: SQLite journal_mode=", mode, "\n"));
            }
        }
    }
    let initialized = if managed { managed_control_initialize(init_db, window_seconds) }
        else { control_init_schemas(init_db) };
    if !initialized {
        db_close(init_db);
        write_stderr("kgateway control: failed initializing SQLite schemas\n");
        return 1;
    }
    db_close(init_db);

    let key_path = str(db_path, ".ed25519.pem");
    var priv_pem: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    if !managed && !load_or_create_ed25519_keypair(key_path, priv_pem, pub_pem) {
        write_stderr("kgateway control: failed loading or creating Ed25519 audit signing key\n");
        return 1;
    }

    var tls_ctx: u64 = 0;
    if tls_cert.len > 0 && tls_key.len > 0 {
        tls_ctx = tls_server_ctx_new(tls_cert, tls_key, tls_ca);
        if tls_ctx == 0 {
            write_stderr("kgateway control: failed configuring TLS/mTLS server context\n");
            return 1;
        }
    }
    defer if tls_ctx != 0 { tls_ctx_free(tls_ctx); };

    let listener = net_listen_tcp(bind_host, port);
    if listener <= 0 {
        write_stderr("kgateway control: failed binding listener socket\n");
        return 1;
    }
    defer net_close(listener);

    var cfg_copy: u8[>..] = [];
    cfg_copy.append(config_json);

    let nw = clamp(hardware_threads(), 2, 8);
    qlimit<ControlConnJob>(128);
    var wids: i64[>..] = [];
    for _ in nw {
        wids.push(thread_spawn_contained(control_worker, ControlWorkerInit {
            managed: managed,
            db_path: copy(db_path),
            priv_pem: copy(priv_pem),
            pub_pem: copy(pub_pem),
            admin_token: copy(admin_tok),
            audit_token: copy(audit_tok),
            usage_token: copy(usage_tok),
            openapi_cache: copy(openapi_cache),
            config_json: copy(cfg_copy),
            config_path: str(config_path),
            release_token: copy(release_tok),
            delegation_key: copy(delegation_key),
            witness_url: copy(wit_url),
            witness_token: copy(wit_tok),
            witness_ca_file: copy(wit_ca),
        }));
    }

    var wit_wid: i64 = -1;
    if !managed && wit_url.len > 0 {
        wit_wid = thread_spawn_contained(witness_anchor_worker, WitnessAnchorArgs {
            db_path: copy(db_path),
            witness_url: copy(wit_url),
            witness_token: copy(wit_tok),
            witness_ca_file: copy(wit_ca),
        });
    }
    if managed && managed_witness.endpoint.len > 0 {
        wit_wid = thread_spawn_contained(managed_witness_worker, ManagedWitnessWorkerArgs {
            config: copy(cfg_copy),
            config_path: str(config_path),
            db_path: copy(db_path),
        });
    }
    var rep_wid: i64 = -1;
    if !managed && rep_sync_ms > 0 {
        rep_wid = thread_spawn_contained(replica_sync_worker, ReplicaSyncArgs {
            db_path: copy(db_path),
            config_json: copy(cfg_copy),
            interval_ms: rep_sync_ms,
        });
    }
    var publish_threads: i64[>..] = [];
    if managed {
        let replicas = json::member(root, "replicas");
        if replicas {
            var entry = replicas.first;
            while entry {
                let replica, _ = json::as_string(json::member(entry, "id"));
                var id: u8[>..] = [];
                id.append(replica);
                publish_threads.push(thread_spawn_contained(managed_publisher, ManagedPublisherArgs {
                    configuration: copy(cfg_copy),
                    configuration_path: str(config_path),
                    db_path: copy(db_path),
                    replica: copy(id),
                    window: window_seconds,
                }));
                entry .= entry.next;
            }
        }
    }

    while !stop_requested() {
        let fd = net_accept(listener, 100);
        if fd > 0 {
            if !qput(ControlConnJob { client_fd: fd, tls_ctx: tls_ctx }) {
                net_close(fd);
            }
        }
    }

    for _ in nw {
        let _ = qput(ControlConnJob { client_fd: -1, tls_ctx: 0 });
    }
    for wid in wids {
        let _ = thread_wait(wid);
    }
    if wit_wid >= 0 { let _ = thread_wait(wit_wid); }
    if rep_wid >= 0 { let _ = thread_wait(rep_wid); }
    for wid in publish_threads { let _ = thread_wait(wid); }
    return 0;
}
