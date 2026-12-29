namespace kgateway;

import std;
import json;

root struct GatewayRuntimeStats {
    started_at_us: i64 = 0,
    active_connections: i64 = 0,
    total_requests: i64 = 0,
    proxied_requests: i64 = 0,
    rejected_requests: i64 = 0,
    upstream_errors: i64 = 0,
    upstream_pool_hits: i64 = 0,
    circuit_breaker_trips: i64 = 0,
    llm_prompt_tokens: i64 = 0,
    llm_completion_tokens: i64 = 0,
    status_2xx: i64 = 0,
    status_4xx: i64 = 0,
    status_5xx: i64 = 0,
    latency_count: i64 = 0,
    latency_sum_us: i64 = 0,
    lat_buckets: i64[8] = [0; 8],
}

fn stats_record_response(stats: GatewayRuntimeStats&, status: i32, latency_us: i64) {
    if status >= 200 && status < 300 { stats.status_2xx += 1; }
    else if status >= 400 && status < 500 { stats.status_4xx += 1; }
    else if status >= 500 { stats.status_5xx += 1; }
    let lat = max(0, latency_us);
    stats.latency_count += 1;
    stats.latency_sum_us += lat;
    if lat <= 1000 { stats.lat_buckets[0] += 1; }
    else if lat <= 5000 { stats.lat_buckets[1] += 1; }
    else if lat <= 10000 { stats.lat_buckets[2] += 1; }
    else if lat <= 25000 { stats.lat_buckets[3] += 1; }
    else if lat <= 50000 { stats.lat_buckets[4] += 1; }
    else if lat <= 100000 { stats.lat_buckets[5] += 1; }
    else if lat <= 500000 { stats.lat_buckets[6] += 1; }
    else { stats.lat_buckets[7] += 1; }
}

fn node_api_authorize(req: HttpMessage&, expected_token: const u8[:]) -> bool {
    if expected_token.len == 0 { return true; }
    let auth, ok = msg_header(req, "Authorization");
    if !ok { return false; }
    if auth.len <= 7 || !ascii_eq_ignore_case(auth[..7], "Bearer ") { return false; }
    return ct_eq(auth[7..], expected_token);
}

// Prometheus text exposition uses a smaller escape set than JSON strings.
// Keep label values valid when service names or upstream URLs contain quotes,
// backslashes, newlines, or other control bytes.
fn write_prometheus_label(out: u8[>..]&, value: const u8[:]) {
    out.push('"');
    for byte in value {
        if byte == '\\' { out.append("\\\\"); }
        else if byte == '"' { out.append("\\\""); }
        else if byte == '\n' { out.append("\\n"); }
        else if byte == '\r' || byte < 0x20 || byte == 0x7f { out.push(' '); }
        else { out.push(byte); }
    }
    out.push('"');
}

fn strip_node_prefix(path: const u8[:], prefix: const u8[:]) -> const u8[:], bool {
    if prefix.len == 0 || bytes_eq(prefix, "/") { return path, true; }
    if starts_with(path, prefix) {
        let rest = path[prefix.len..];
        if rest.len == 0 { return "/", true; }
        if rest[0] == '/' { return rest, true; }
    }
    return "", false;
}

fn normalize_managed_node_config(cfg: GatewayConfig&, err: u8[>..]&) -> bool {
    if !cfg.management_enabled { return true; }
    if cfg.management_address.len == 0 { cfg.management_address = arena_push(cfg.buf, "127.0.0.1:9090"); }
    if cfg.management_prefix.len == 0 { cfg.management_prefix = arena_push(cfg.buf, "/api/gateway"); }
    if cfg.management_token_env.len == 0 { cfg.management_token_env = arena_push(cfg.buf, "KGATEWAY_ADMIN_TOKEN"); }
    if !cfg.management_allowed_ips_configured {
        cfg.management_allowed_ips[0] = arena_push(cfg.buf, "127.0.0.1");
        cfg.management_allowed_ips[1] = arena_push(cfg.buf, "::1");
        cfg.management_allowed_ip_count = 2;
    }
    let host, _, valid_address = split_host_port(cfg_str(cfg, cfg.management_address), -1);
    if !valid_address || find_byte(host, '/') >= 0 || !ip_rule_valid(host) {
        err.append("Invalid management.address");
        return false;
    }
    if cfg.management_allowed_ip_count == 0 {
        err.append("management.enabled requires at least one allowed_ips entry");
        return false;
    }
    for i in cfg.management_allowed_ip_count {
        if !ip_rule_valid(cfg_str(cfg, cfg.management_allowed_ips[i])) {
            err.append("Invalid management.allowed_ips entry");
            return false;
        }
    }
    var token: u8[>..] = [];
    if cfg.management_token.len > 0 ||
        !env(cfg_str(cfg, cfg.management_token_env), token) || token.len == 0 || token.len > 4096 {
        err.append("management.enabled requires a non-empty bearer token from auth_token_env");
        return false;
    }
    for byte in token {
        if byte <= ' ' || byte > '~' {
            err.append("Node API bearer token must be ASCII graphic text");
            return false;
        }
    }
    if cfg.management_tls_configured {
        if cfg.management_tls_min_version.len == 0 {
            cfg.management_tls_min_version = arena_push(cfg.buf, "1.2");
        }
        let tls_version = cfg_str(cfg, cfg.management_tls_min_version);
        if (!bytes_eq(tls_version, "1.2") && !bytes_eq(tls_version, "1.3")) ||
            cfg.management_cert_file.len == 0 || cfg.management_key_file.len == 0 ||
            cfg.management_require_mtls != (cfg.management_client_ca.len > 0) {
            err.append("Invalid Node API TLS policy");
            return false;
        }
    }
    return true;
}

fn node_api_build_tls_ctx(cfg: GatewayConfig&) -> u64 {
    let ctx = tls_server_ctx_new(cfg_str(cfg, cfg.management_cert_file),
        cfg_str(cfg, cfg.management_key_file), cfg_str(cfg, cfg.management_client_ca));
    if ctx != 0 && bytes_eq(cfg_str(cfg, cfg.management_tls_min_version), "1.3") &&
        !tls_ctx_require_tls13(ctx) {
        tls_ctx_free(ctx);
        return 0;
    }
    return ctx;
}

fn format_prometheus_metrics_ex(
    cfg: GatewayConfig&,
    snap: ManagedSnapshotStore&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    balancer: BalancerPool&,
    pa: PlatformAdmission&,
    ms: MiddlewareState&,
    out: u8[>..]&,
) {
    let up_s = max(0, (now_unix_us() - stats.started_at_us) / 1000000);
    out.append("# TYPE kgateway_uptime_seconds gauge\nkgateway_uptime_seconds ");
    format(out, up_s);
    out.append("\n# TYPE kgateway_requests_total counter\nkgateway_requests_total ");
    format(out, stats.total_requests);
    out.append("\n# TYPE kgateway_requests_proxied_total counter\nkgateway_requests_proxied_total ");
    format(out, stats.proxied_requests);
    out.append("\n# TYPE kgateway_requests_rejected_total counter\nkgateway_requests_rejected_total ");
    format(out, stats.rejected_requests);
    out.append("\n# TYPE kgateway_upstream_errors_total counter\nkgateway_upstream_errors_total ");
    format(out, stats.upstream_errors);
    out.append("\n# TYPE kgateway_upstream_pool_hits_total counter\nkgateway_upstream_pool_hits_total ");
    format(out, stats.upstream_pool_hits);
    out.append("\n# TYPE kgateway_circuit_breaker_trips_total counter\nkgateway_circuit_breaker_trips_total ");
    format(out, stats.circuit_breaker_trips);
    out.append("\n# TYPE kgateway_llm_prompt_tokens_total counter\nkgateway_llm_prompt_tokens_total ");
    format(out, stats.llm_prompt_tokens);
    out.append("\n# TYPE kgateway_llm_completion_tokens_total counter\nkgateway_llm_completion_tokens_total ");
    format(out, stats.llm_completion_tokens);
    out.append("\n# TYPE kgateway_usage_spool_recorded_total counter\nkgateway_usage_spool_recorded_total ");
    format(out, spool.recorded_count);
    out.append("\n# TYPE kgateway_snapshot_generation gauge\nkgateway_snapshot_generation ");
    format(out, snap.generation);
    out.append("\n# TYPE kgateway_loaded_keys gauge\nkgateway_loaded_keys ");
    format(out, pa.keys.len);
    out.append("\n# TYPE kgateway_backend_healthy gauge\n");
    for si in min(cfg.services.len, balancer.services.len) {
        let sname = cfg_str(cfg, cfg.services[si].name);
        for bi in min(cfg.services[si].server_count, 16) {
            let burl = cfg_str(cfg, cfg.services[si].servers[bi].url);
            out.append("kgateway_backend_healthy{service=");
            write_prometheus_label(out, sname);
            out.append(",backend=");
            write_prometheus_label(out, burl);
            out.append("} ");
            out.append(if balancer.services[si].backends[bi].healthy { "1\n" } else { "0\n" });
        }
    }
    let now_us = now_unix_us();
    out.append("# TYPE kgateway_service_in_flight gauge\n");
    for si in cfg.services.len {
        let sname = cfg_str(cfg, cfg.services[si].name);
        var inflight: i64 = 0;
        var last_us: i64 = 0;
        concurrency_snapshot(ms, sname, inflight, last_us);
        out.append("kgateway_service_in_flight{service=");
        write_prometheus_label(out, sname);
        out.append("} ");
        format(out, inflight);
        out.push('\n');
    }
    out.append("# TYPE kgateway_service_desired_replicas gauge\n");
    for si in cfg.services.len {
        let svc = cfg.services[si];
        let sname = cfg_str(cfg, svc.name);
        var inflight: i64 = 0;
        var last_us: i64 = 0;
        var queued: i64 = 0;
        let _ = service_load_snapshot(ms, sname, inflight, queued, last_us);
        let pol = service_scaling_policy(svc);
        let cur_rep = max(svc.min_replicas, min(1, svc.server_count));
        let dec = autoscaler_compute_desired(pol, inflight, queued, cur_rep, last_us, 0, now_us);
        out.append("kgateway_service_desired_replicas{service=");
        write_prometheus_label(out, sname);
        out.append("} ");
        format(out, dec.desired_replicas);
        out.push('\n');
    }
    out.append("# TYPE kgateway_responses_total counter\nkgateway_responses_total{class=\"2xx\"} ");
    format(out, stats.status_2xx);
    out.append("\nkgateway_responses_total{class=\"4xx\"} ");
    format(out, stats.status_4xx);
    out.append("\nkgateway_responses_total{class=\"5xx\"} ");
    format(out, stats.status_5xx);
    out.append("\n# TYPE kgateway_request_duration_ms histogram\n");
    let le_lbls: const u8[:][8] = ["1", "5", "10", "25", "50", "100", "500", "+Inf"];
    var cum: i64 = 0;
    for bi in 8 {
        cum += stats.lat_buckets[bi];
        out.append("kgateway_request_duration_ms_bucket{le=\"");
        out.append(le_lbls[bi]);
        out.append("\"} ");
        format(out, cum);
        out.push('\n');
    }
    let ms_whole = stats.latency_sum_us / 1000;
    let ms_frac = stats.latency_sum_us % 1000;
    out.append("kgateway_request_duration_ms_sum ");
    format(out, ms_whole);
    out.push('.');
    out.push(('0' + (ms_frac / 100)) as! u8);
    out.push(('0' + ((ms_frac / 10) % 10)) as! u8);
    out.push(('0' + (ms_frac % 10)) as! u8);
    out.append("\nkgateway_request_duration_ms_count ");
    format(out, stats.latency_count);
    out.push('\n');
}

fn format_prometheus_metrics(
    cfg: GatewayConfig&,
    snap: ManagedSnapshotStore&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    balancer: BalancerPool&,
    pa: PlatformAdmission&,
    out: u8[>..]&,
) {
    var empty_ms = MiddlewareState { .. };
    format_prometheus_metrics_ex(cfg, snap, spool, stats, balancer, pa, empty_ms, out);
}

fn node_api_managed_snapshot(
    t: Transport,
    req: HttpMessage&,
    cfg: GatewayConfig&,
    snap: ManagedSnapshotStore&,
    balancer: BalancerPool&,
    apply: bool,
) -> bool {
    var gateway_id: u8[>..] = [];
    let _ = snapshot_uuid(cfg_str(cfg, cfg.gateway_id), gateway_id);
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    if !apply {
        var requested = ManagedSnapshotMetadata { .. };
        let query = msg_str(req, req.query);
        if query.len > 0 && !snapshot_parse_status_query(query, requested, err) {
            return node_api_error(t, 400, err, req.keep_alive);
        }
        snapshot_v1_status(snap, gateway_id, requested, query.len > 0, false, "", "", out);
        return http_send_json(t, 200, out, req.keep_alive);
    }

    let body = msg_str(req, req.body);
    if req.body_limit_exceeded || body.len > SNAPSHOT_BODY_LIMIT {
        return node_api_error(t, 413, "Managed snapshot request exceeds 6356992 bytes or could not be read", false);
    }
    var envelope = ManagedSnapshotEnvelope { .. };
    if !snapshot_parse_envelope(body, envelope, err) {
        return node_api_error(t, 400, err, req.keep_alive);
    }
    let revision = snap.generation;
    let status, replayed = snapshot_apply_v1(snap, cfg, gateway_id, envelope, err);
    if status != 200 && err.len > 0 {
        snap.rejected = envelope.meta;
        snap.rejected.recorded_at = now_unix_us();
        snap.rejection_reason.clear();
        snap.rejection_reason.append(err[..min(err.len, 4096)]);
    }
    if status == 200 && snap.generation != revision {
        balancer_sync_with_config(balancer, cfg);
    }
    snapshot_v1_status(snap, gateway_id, envelope.meta, true, replayed,
        envelope.schema, err, out);
    // Return control to the accept loop before serving any request queued on this connection.
    req.keep_alive = false;
    return http_send_json(t, status, out, false);
}

fn node_api_error(t: Transport, status: i32, reason: const u8[:], keep_alive: bool) -> bool {
    var body: u8[>..] = [];
    body.append("{\"error\":");
    write_json_string(body, reason);
    body.push('}');
    return http_send_json(t, status, body, keep_alive);
}

fn node_api_flush_usage(t: Transport, spool: UsageSpool&, ep: const u8[:], tok: const u8[:],
    ca: const u8[:], keep_alive: bool, cancel: u64,
) -> bool {
    var lines: i64 = 0;
    var fbytes: i64 = 0;
    if !usage_spool_flush_batch(spool, ep, tok, ca, lines, fbytes, cancel) {
        return http_send_json(t, 503,
            "{\"flushed_records\":0,\"flushed_bytes\":0,\"retryable\":true,\"error\":\"usage_flush_failed\"}",
            keep_alive);
    }
    var out: u8[>..] = [];
    out.append("{\"flushed_records\":");
    format(out, lines);
    out.append(",\"flushed_bytes\":");
    format(out, fbytes);
    out.push('}');
    return http_send_json(t, 200, out, keep_alive);
}

fn handle_node_api_request_full(
    t: Transport,
    req: HttpMessage&,
    cfg: GatewayConfig&,
    snap: ManagedSnapshotStore&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    expected_token: const u8[:],
    balancer: BalancerPool&,
    pa: PlatformAdmission&,
    ms: MiddlewareState&,
    mstore: ManagedServiceStore&,
    peer_ip_s: const u8[:],
    listeners: GatewayListeners? = null,
) -> bool {
    let configured_prefix = cfg_str(cfg, cfg.management_prefix);
    let prefix = if configured_prefix.len == 0 && cfg.management_enabled { "/api/gateway" } else { configured_prefix };
    let rel_path, matches_prefix = strip_node_prefix(msg_str(req, req.path), prefix);
    let method = msg_str(req, req.method);

    if !matches_prefix {
        return http_send_json(t, 404, "{\"error\":\"Not found\"}", req.keep_alive);
    }

    if cfg.management_allowed_ip_count > 0 {
        var allowed = false;
        for i in cfg.management_allowed_ip_count {
            if ip_rule_matches(peer_ip_s, cfg_str(cfg, cfg.management_allowed_ips[i])) {
                allowed = true;
                break;
            }
        }
        if !allowed { return http_send_json(t, 403, "{\"error\":\"Forbidden\"}", req.keep_alive); }
    }

    if !node_api_authorize(req, expected_token) {
        return http_send_json(t, 401, "{\"error\":\"Unauthorized\"}", req.keep_alive);
    }

    if bytes_eq(method, "POST") && (bytes_eq(rel_path, "/snapshots/apply") || bytes_eq(rel_path, "/snapshots/apply/")) {
        return node_api_managed_snapshot(t, req, cfg, snap, balancer, true);
    }
    if bytes_eq(method, "GET") && (bytes_eq(rel_path, "/snapshots/status") || bytes_eq(rel_path, "/snapshots/status/")) {
        return node_api_managed_snapshot(t, req, cfg, snap, balancer, false);
    }
    if bytes_eq(rel_path, "/platform/revocations") || bytes_eq(rel_path, "/platform/revocations/") {
        if !cfg.managed_platform_configured {
            return node_api_error(t, 404, "Platform admission is not configured", req.keep_alive);
        }
        var gateway_id: u8[>..] = [];
        let _ = snapshot_uuid(cfg_str(cfg, cfg.gateway_id), gateway_id);
        var body: u8[>..] = [];
        let result = if req.body_limit_exceeded { 413 }
            else { revocation_access(pa, gateway_id, method, msg_str(req, req.body), body) };
        if result == 200 { return http_send_json(t, 200, body, req.keep_alive); }
        let reason: const u8[:] = if result == 413 { "Platform revocation update exceeds the body limit or could not be read" }
            else if result == 405 { "Unsupported platform revocation method" }
            else if result == 409 { "Platform revocation sequence conflict" }
            else if result == 400 { "Invalid platform revocation update" }
            else if result == 422 { "Invalid or expired platform revocation update" }
            else { "Platform admission state is unavailable" };
        return node_api_error(t, if result == 422 { 400 } else { result }, reason, result != 413 && req.keep_alive);
    }
    if snap.controller_managed && !bytes_eq(method, "GET") && !bytes_eq(method, "HEAD") {
        return http_send_json(t, 404, "{\"error\":\"Not found\"}", req.keep_alive);
    }

    if bytes_eq(method, "GET") {
        if bytes_eq(rel_path, "/healthz") || bytes_eq(rel_path, "/readyz") {
            return http_send_json(t, 200, "{\"status\":\"ok\"}", req.keep_alive);
        }
        if bytes_eq(rel_path, "/") || bytes_eq(rel_path, "/health") || bytes_eq(rel_path, "/health/") {
            var body: u8[>..] = [];
            body.append("{\"state\":");
            write_json_string(body, if stop_requested() { "Stopping" } else { "Running" });
            body.append(",\"mode\":");
            let mode = cfg_str(cfg, cfg.mode_kind);
            write_json_string(body, if mode.len == 0 { "standalone" } else { mode });
            let gateway_id = cfg_str(cfg, cfg.gateway_id);
            var canonical_gateway_id: u8[>..] = [];
            if snap.controller_managed { let _ = snapshot_uuid(gateway_id, canonical_gateway_id); }
            if gateway_id.len > 0 {
                body.append(",\"gateway_id\":");
                write_json_string(body, if canonical_gateway_id.len > 0 { canonical_gateway_id } else { gateway_id });
            }
            body.append(",\"uptime_secs\":");
            format(body, max(0, (now_unix_us() - stats.started_at_us) / 1000000));
            body.append(",\"active_connections\":");
            format(body, stats.active_connections);
            body.append(",\"total_requests\":");
            format(body, stats.total_requests);
            if spool.managed_boot_epoch.len > 0 {
                body.append(",\"usage_spool\":");
                managed_usage_status_json(spool, canonical_gateway_id, ms.rl_db, body);
            }
            body.push('}');
            return http_send_json(t, 200, body, req.keep_alive);
        }
    }

    if bytes_eq(rel_path, "/version") && bytes_eq(method, "GET") {
        var body: u8[>..] = [];
        body.append("{\"name\":\"kgateway\",\"version\":");
        write_json_string(body, KGW_VERSION);
        body.append(",\"api_version\":\"v1\"}");
        return http_send_json(t, 200, body, req.keep_alive);
    }

    if (bytes_eq(rel_path, "/scaling") || bytes_eq(rel_path, "/v1/scaling")) && bytes_eq(method, "GET") {
        var body: u8[>..] = [];
        format_scaling_status_json(cfg, ms, now_unix_us(), body);
        return http_send_json(t, 200, body, req.keep_alive);
    }

    if bytes_eq(rel_path, "/metrics/prometheus") && bytes_eq(method, "GET") {
        var body: u8[>..] = [];
        format_prometheus_metrics_ex(cfg, snap, spool, stats, balancer, pa, ms, body);
        return http_send_response(t, 200, "text/plain; version=0.0.4; charset=utf-8", body, req.keep_alive);
    }

    if bytes_eq(rel_path, "/metrics") && bytes_eq(method, "GET") {
        let acc, has_acc = msg_header(req, "Accept");
        let q = msg_str(req, req.query);
        if (has_acc && (find_bytes(acc, "text/plain") >= 0 || find_bytes(acc, "openmetrics") >= 0))
            || find_bytes(q, "format=prometheus") >= 0
        {
            var pbody: u8[>..] = [];
            format_prometheus_metrics_ex(cfg, snap, spool, stats, balancer, pa, ms, pbody);
            return http_send_response(t, 200, "text/plain; version=0.0.4; charset=utf-8", pbody, req.keep_alive);
        }
        let up_s = max(0, (now_unix_us() - stats.started_at_us) / 1000000);
        var body: u8[>..] = [];
        body.append("{\"uptime_sec\":");
        format(body, up_s);
        body.append(",\"total_requests\":");
        format(body, stats.total_requests);
        body.append(",\"proxied_requests\":");
        format(body, stats.proxied_requests);
        body.append(",\"rejected_requests\":");
        format(body, stats.rejected_requests);
        body.append(",\"upstream_errors\":");
        format(body, stats.upstream_errors);
        body.append(",\"upstream_pool_hits\":");
        format(body, stats.upstream_pool_hits);
        body.append(",\"circuit_breaker_trips\":");
        format(body, stats.circuit_breaker_trips);
        body.append(",\"llm_prompt_tokens\":");
        format(body, stats.llm_prompt_tokens);
        body.append(",\"llm_completion_tokens\":");
        format(body, stats.llm_completion_tokens);
        body.append(",\"usage_recorded\":");
        format(body, spool.recorded_count);
        body.append(",\"snapshot_generation\":");
        format(body, snap.generation);
        body.append(",\"loaded_keys\":");
        format(body, pa.keys.len);
        body.append(",\"status_2xx\":");
        format(body, stats.status_2xx);
        body.append(",\"status_4xx\":");
        format(body, stats.status_4xx);
        body.append(",\"status_5xx\":");
        format(body, stats.status_5xx);
        body.append(",\"latency_count\":");
        format(body, stats.latency_count);
        body.append(",\"latency_sum_us\":");
        format(body, stats.latency_sum_us);
        body.push('}');
        return http_send_json(t, 200, body, req.keep_alive);
    }

    if bytes_eq(rel_path, "/snapshot") || bytes_eq(rel_path, "/v1/snapshot") {
        if bytes_eq(method, "GET") {
            var body: u8[>..] = [];
            snapshot_status_json(snap, body);
            return http_send_json(t, 200, body, req.keep_alive);
        }
        if bytes_eq(method, "PUT") {
            let body_s = msg_str(req, req.body);
            var doc: json::Node[>..] = [];
            var decoded: u8[>..] = [];
            let root, _ = json::parse(body_s, doc, decoded);
            var acl_in: u8[>..] = [];
            var expected_gen: i64 = -1;
            if root {
                let a, aok = json::as_string(json::member(root, "acl"));
                if aok { acl_in.append(a); }
                else { acl_in.append(body_s); }
                let g, gok = json::as_i64(json::member(root, "expected_generation"));
                if gok { expected_gen = g; }
            } else {
                acl_in.append(body_s);
            }
            let if_match, has_im = msg_header(req, "If-Match");
            if has_im && expected_gen < 0 {
                var clean_im = trim_ascii(if_match);
                if clean_im.len >= 2 && clean_im[0] == '"' && clean_im[clean_im.len - 1] == '"' {
                    clean_im = clean_im[1..clean_im.len - 1];
                }
                let gv, gok = parse_i64_slice(clean_im);
                if gok { expected_gen = gv; }
            }
            var serr: u8[>..] = [];
            let applied = if listeners {
                snapshot_apply_gateway_listeners(snap, cfg, listeners, expected_gen, acl_in, serr)
            } else {
                snapshot_apply_cas(snap, cfg, expected_gen, acl_in, serr)
            };
            if !applied {
                let code: i32 = if find_bytes(serr, "conflict") >= 0 { 409 } else { 422 };
                var err_body: u8[>..] = [];
                err_body.append("{\"error\":{\"code\":");
                write_json_string(err_body, if code == 409 { "conflict" } else { "invalid_snapshot" });
                err_body.append(",\"message\":");
                write_json_string(err_body, serr);
                err_body.append("}}");
                return http_send_json(t, code, err_body, req.keep_alive);
            }
            balancer_sync_with_config(balancer, cfg);
            var out: u8[>..] = [];
            snapshot_status_json(snap, out);
            return http_send_json(t, 200, out, req.keep_alive);
        }
        return http_send_json(t, 405, "{\"error\":{\"code\":\"method_not_allowed\",\"message\":\"method not allowed\"}}", req.keep_alive);
    }

    if (bytes_eq(rel_path, "/policy/sync") || bytes_eq(rel_path, "/v1/policy/sync")) && bytes_eq(method, "POST") {
        let body_s = msg_str(req, req.body);
        if !admission_load_policy_json(pa, body_s) {
            return http_send_json(t, 400, "{\"error\":{\"code\":\"invalid_policy\",\"message\":\"malformed policy sync payload\"}}", req.keep_alive);
        }
        var out: u8[>..] = [];
        out.append("{\"ok\":true,\"keys\":");
        format(out, pa.keys.len);
        out.append(",\"budgets\":");
        format(out, pa.budgets.len);
        out.push('}');
        return http_send_json(t, 200, out, req.keep_alive);
    }

    if (bytes_eq(rel_path, "/usage/flush") || bytes_eq(rel_path, "/v1/usage/flush")) && bytes_eq(method, "POST") {
        let ep = cfg_str(cfg, cfg.cloud_ingest_endpoint);
        var tok: u8[>..] = [];
        if ep.len > 0 {
            let tenv = cfg_str(cfg, cfg.cloud_ingest_token_env);
            if tenv.len > 0 { let _ = env(tenv, tok); }
        }
        let ca = cfg_str(cfg, cfg.cloud_ingest_ca_file);
        if t.management_reply {
            var url: u8[>..] = [];
            var cert: u8[>..] = [];
            url.append(ep);
            cert.append(ca);
            return qput(ManagementReply { client: t, flush: true, dir: copy(spool.dir_path),
                endpoint: copy(url), token: copy(tok), ca: copy(cert), .. });
        }
        return node_api_flush_usage(t, spool, ep, tok, ca, req.keep_alive, 0);
    }

    if bytes_eq(rel_path, "/services") || bytes_eq(rel_path, "/v1/services") {
        if bytes_eq(method, "GET") {
            var out: u8[>..] = [];
            managed_services_list_json(mstore, out);
            return http_send_json(t, 200, out, req.keep_alive);
        }
        if bytes_eq(method, "POST") {
            let body_s = msg_str(req, req.body);
            var id_cp: u8[>..] = [];
            var pp_cp: u8[>..] = [];
            var up_cp: u8[>..] = [];
            var cup_cp: u8[>..] = [];
            var cw_val: i64 = 0;
            var strip_p = true;
            {
                var doc: json::Node[>..] = [];
                var dec: u8[>..] = [];
                let root, _ = json::parse(body_s, doc, dec);
                if !root {
                    return http_send_json(t, 400, "{\"error\":{\"code\":\"invalid_json\",\"message\":\"malformed service binding payload\"}}", req.keep_alive);
                }
                let sid, iok = json::as_string(json::member(root, "id"));
                let spp, pok = json::as_string(json::member(root, "path_prefix"));
                let sup, uok = json::as_string(json::member(root, "upstream"));
                let scup, cuok = json::as_string(json::member(root, "canary_upstream"));
                let scw, cwok = json::as_i64(json::member(root, "canary_weight"));
                let spv, sok = json::as_bool(json::member(root, "strip_prefix"));
                if !iok || !pok || !uok {
                    return http_send_json(t, 422, "{\"error\":{\"code\":\"invalid_managed_service\",\"message\":\"missing id, path_prefix or upstream\"}}", req.keep_alive);
                }
                id_cp.append(sid);
                pp_cp.append(spp);
                up_cp.append(sup);
                if cuok { cup_cp.append(scup); }
                if cwok { cw_val = scw; }
                if sok { strip_p = spv; }
            }
            var replayed = false;
            var uerr: u8[>..] = [];
            var staged = ManagedServiceStore { .. };
            managed_services_copy(mstore, staged);
            if !managed_services_upsert_canary(staged, id_cp, pp_cp, up_cp, cup_cp, cw_val, strip_p, replayed, uerr) {
                var err_body: u8[>..] = [];
                err_body.append("{\"error\":{\"code\":\"invalid_managed_service\",\"message\":");
                write_json_string(err_body, uerr);
                err_body.append("}}");
                return http_send_json(t, 422, err_body, req.keep_alive);
            }
            if !replayed {
                var serr: u8[>..] = [];
                if !managed_services_publish(mstore, staged, snap, cfg, serr) {
                    var err_body: u8[>..] = [];
                    err_body.append("{\"error\":{\"code\":\"invalid_snapshot\",\"message\":");
                    write_json_string(err_body, serr);
                    err_body.append("}}");
                    return http_send_json(t, 422, err_body, req.keep_alive);
                }
                balancer_sync_with_config(balancer, cfg);
            }
            var out: u8[>..] = [];
            out.append("{\"ok\":true,\"replayed\":");
            out.append(if replayed { "true" } else { "false" });
            out.append(",\"id\":");
            write_json_string(out, id_cp);
            out.append(",\"generation\":");
            format(out, snap.generation);
            out.push('}');
            return http_send_json(t, if replayed { 200 } else { 201 }, out, req.keep_alive);
        }
        return http_send_json(t, 405, "{\"error\":{\"code\":\"method_not_allowed\",\"message\":\"method not allowed\"}}", req.keep_alive);
    }

    let svc_del_prefix = if starts_with(rel_path, "/v1/services/") {
        "/v1/services/"
    } else if starts_with(rel_path, "/services/") {
        "/services/"
    } else {
        ""
    };
    if svc_del_prefix.len > 0 && bytes_eq(method, "DELETE") {
        let del_id = rel_path[svc_del_prefix.len..];
        var staged = ManagedServiceStore { .. };
        managed_services_copy(mstore, staged);
        if del_id.len == 0 || !managed_services_delete(staged, del_id) {
            return http_send_json(t, 404, "{\"error\":{\"code\":\"not_found\",\"message\":\"managed service binding not found\"}}", req.keep_alive);
        }
        var serr: u8[>..] = [];
        if !managed_services_publish(mstore, staged, snap, cfg, serr) {
            var err_body: u8[>..] = [];
            err_body.append("{\"error\":{\"code\":\"invalid_snapshot\",\"message\":");
            write_json_string(err_body, serr);
            err_body.append("}}");
            return http_send_json(t, 422, err_body, req.keep_alive);
        }
        balancer_sync_with_config(balancer, cfg);
        var out: u8[>..] = [];
        out.append("{\"ok\":true,\"deleted\":true,\"id\":");
        write_json_string(out, del_id);
        out.append(",\"generation\":");
        format(out, snap.generation);
        out.push('}');
        return http_send_json(t, 200, out, req.keep_alive);
    }

    let rev_prefix = if starts_with(rel_path, "/v1/revisions/") {
        "/v1/revisions/"
    } else if starts_with(rel_path, "/revisions/") {
        "/revisions/"
    } else {
        ""
    };
    if rev_prefix.len > 0 && bytes_eq(method, "PUT") {
        var svc_target: u8[>..] = [];
        svc_target.append(rel_path[rev_prefix.len..]);
        if svc_target.len == 0 {
            return http_send_json(t, 400, "{\"error\":{\"code\":\"invalid_request\",\"message\":\"missing target service name\"}}", req.keep_alive);
        }
        var rev_buf: u8[>..] = [];
        var rev_names: Span[8] = [Span { .. }; 8];
        var rev_pcts: i64[8] = [0; 8];
        var rev_cnt: i64 = 0;
        {
            var doc: json::Node[>..] = [];
            var dec: u8[>..] = [];
            let root, _ = json::parse(msg_str(req, req.body), doc, dec);
            if !root {
                return http_send_json(t, 400, "{\"error\":{\"code\":\"invalid_json\",\"message\":\"malformed revision weights payload\"}}", req.keep_alive);
            }
            let rarr = json::member(root, "revisions");
            if !rarr || !platform_array(rarr) || !rarr.first {
                return http_send_json(t, 422, "{\"error\":{\"code\":\"invalid_revisions\",\"message\":\"missing revisions array\"}}", req.keep_alive);
            }
            var rc_n = rarr.first;
            while rc_n {
                let rn, rnok = json::as_string(json::member(rc_n, "name"));
                let rp, rpok = json::as_i64(json::member(rc_n, "traffic_percent"));
                if !rnok || !rpok || rn.len == 0 || rev_cnt >= 8 {
                    return http_send_json(t, 422, "{\"error\":{\"code\":\"invalid_revisions\",\"message\":\"invalid or excessive revision entries\"}}", req.keep_alive);
                } else {
                    rev_names[rev_cnt] = arena_push(rev_buf, rn);
                    rev_pcts[rev_cnt] = rp;
                    rev_cnt++;
                }
                rc_n .= rc_n.next;
            }
        }
        var next_acl: u8[>..] = [];
        var rerr: u8[>..] = [];
        if !revision_update_acl_weights(cfg, snap.acl_text, svc_target, rev_names, rev_pcts, rev_buf, rev_cnt, next_acl, rerr) {
            var eb: u8[>..] = [];
            eb.append("{\"error\":{\"code\":\"invalid_revisions\",\"message\":");
            write_json_string(eb, rerr);
            eb.append("}}");
            return http_send_json(t, 422, eb, req.keep_alive);
        }
        var serr: u8[>..] = [];
        if !snapshot_apply_cas(snap, cfg, -1, next_acl, serr) {
            var eb: u8[>..] = [];
            eb.append("{\"error\":{\"code\":\"invalid_snapshot\",\"message\":");
            write_json_string(eb, serr);
            eb.append("}}");
            return http_send_json(t, 422, eb, req.keep_alive);
        }
        balancer_sync_with_config(balancer, cfg);
        var out: u8[>..] = [];
        out.append("{\"ok\":true,\"service\":");
        write_json_string(out, svc_target);
        out.append(",\"generation\":");
        format(out, snap.generation);
        out.push('}');
        return http_send_json(t, 200, out, req.keep_alive);
    }

    if bytes_eq(rel_path, "/inference/workers") || bytes_eq(rel_path, "/v1/inference/workers") {
        if bytes_eq(method, "GET") {
            let now_us = now_unix_us();
            var out: u8[>..] = [];
            out.append("{\"workers\":[");
            for i in cfg.inference_workers.len {
                if i != 0 { out.push(','); }
                let w .= cfg.inference_workers[i];
                var exp_s: u8[>..] = [];
                format_rfc3339(w.expires_at_us, exp_s);
                out.append("{\"unit_id\":");
                write_json_string(out, cfg_str(cfg, w.unit_id));
                out.append(",\"target_id\":");
                write_json_string(out, cfg_str(cfg, w.target_id));
                out.append(",\"generation\":");
                format(out, w.generation);
                out.append(",\"observation_generation\":");
                format(out, w.observation_generation);
                out.append(",\"expires_at\":");
                write_json_string(out, exp_s);
                out.append(",\"active\":");
                format(out, w.active);
                out.append(",\"waiting\":");
                format(out, w.waiting);
                out.append(",\"active_limit\":");
                if w.active_limit >= 0 { format(out, w.active_limit); } else { out.append("null"); }
                out.append(",\"pressure_basis_points\":");
                format(out, inference_pressure_bp(w));
                out.append(",\"ready_phases\":");
                append_worker_phases_acl(w.ready_mask, out);
                out.append(",\"fresh\":");
                out.append(if w.expires_at_us > now_us { "true" } else { "false" });
                out.push('}');
            }
            out.append("]}");
            return http_send_json(t, 200, out, req.keep_alive);
        }
        if bytes_eq(method, "PUT") {
            var tmp = GatewayConfig { .. };
            var werr: u8[>..] = [];
            var has_obj = false;
            {
                var doc: json::Node[>..] = [];
                var dec: u8[>..] = [];
                let root, _ = json::parse(msg_str(req, req.body), doc, dec);
                if !root {
                    return http_send_json(t, 400, "{\"error\":{\"code\":\"invalid_json\",\"message\":\"malformed inference workers payload\"}}", req.keep_alive);
                }
                let wmap = json::member(root, "workers");
                if !wmap {
                    return http_send_json(t, 400, "{\"error\":{\"code\":\"invalid_json\",\"message\":\"missing workers object\"}}", req.keep_alive);
                }
                match wmap.val {
                    Obj => { has_obj = true; },
                    _ => {},
                }
                if !has_obj {
                    return http_send_json(t, 400, "{\"error\":{\"code\":\"invalid_json\",\"message\":\"workers field must be a JSON object\"}}", req.keep_alive);
                }
                if !parse_inference_workers_json_map(tmp, wmap, werr) {
                    var eb: u8[>..] = [];
                    eb.append("{\"error\":{\"code\":\"invalid_inference_workers\",\"message\":");
                    write_json_string(eb, werr);
                    eb.append("}}");
                    return http_send_json(t, 422, eb, req.keep_alive);
                }
            }
            let now_us = now_unix_us();
            for wi in tmp.inference_workers.len {
                if !validate_inference_worker(tmp, tmp.inference_workers[wi], true, now_us, werr) {
                    var eb: u8[>..] = [];
                    eb.append("{\"error\":{\"code\":\"invalid_inference_workers\",\"message\":");
                    write_json_string(eb, werr);
                    eb.append("}}");
                    return http_send_json(t, 422, eb, req.keep_alive);
                }
            }
            var wacl: u8[>..] = [];
            render_inference_workers_acl(tmp, wacl);
            var next_acl: u8[>..] = [];
            acl_replace_marked_block(snap.acl_text, infer_begin_mark(), infer_end_mark(), wacl, next_acl);
            var serr: u8[>..] = [];
            if !snapshot_apply_cas(snap, cfg, -1, next_acl, serr) {
                var eb: u8[>..] = [];
                eb.append("{\"error\":{\"code\":\"invalid_snapshot\",\"message\":");
                write_json_string(eb, serr);
                eb.append("}}");
                return http_send_json(t, 422, eb, req.keep_alive);
            }
            balancer_sync_with_config(balancer, cfg);
            var out: u8[>..] = [];
            out.append("{\"ok\":true,\"workers\":");
            format(out, tmp.inference_workers.len);
            out.append(",\"generation\":");
            format(out, snap.generation);
            out.push('}');
            return http_send_json(t, 200, out, req.keep_alive);
        }
        return http_send_json(t, 405, "{\"error\":{\"code\":\"method_not_allowed\",\"message\":\"method not allowed\"}}", req.keep_alive);
    }

    return http_send_json(t, 404, "{\"error\":{\"code\":\"not_found\",\"message\":\"unknown node api endpoint\"}}", req.keep_alive);
}

fn handle_node_api_request_ex(
    t: Transport,
    req: HttpMessage&,
    cfg: GatewayConfig&,
    snap: ManagedSnapshotStore&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    expected_token: const u8[:],
    balancer: BalancerPool&,
    pa: PlatformAdmission&,
    ms: MiddlewareState&,
    peer_ip_s: const u8[:],
) -> bool {
    var empty_mstore = ManagedServiceStore { .. };
    return handle_node_api_request_full(t, req, cfg, snap, spool, stats, expected_token, balancer, pa, ms, empty_mstore, peer_ip_s);
}

fn handle_node_api_request(
    t: Transport,
    req: HttpMessage&,
    cfg: GatewayConfig&,
    snap: ManagedSnapshotStore&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    expected_token: const u8[:],
    balancer: BalancerPool&,
    pa: PlatformAdmission&,
    peer_ip_s: const u8[:],
) -> bool {
    var empty_ms = MiddlewareState { .. };
    return handle_node_api_request_ex(t, req, cfg, snap, spool, stats, expected_token, balancer, pa, empty_ms, peer_ip_s);
}
