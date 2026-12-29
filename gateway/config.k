namespace kgateway;

import std;
import os;
import json;
import math;

struct Span {
    off: i64 = 0,
    len: i64 = 0,
}

fn span_slice(buf: const u8[:], sp: Span) -> const u8[:] {
    if sp.len <= 0 || sp.off < 0 || sp.off + sp.len > buf.len { return ""; }
    return buf[sp.off..sp.off + sp.len];
}

fn arena_push(buf: u8[>..]&, s: const u8[:]) -> Span {
    let off = buf.len;
    buf.append(s);
    return Span { off: off, len: s.len };
}

struct SniCertCfg {
    server_name: Span,
    cert_file: Span,
    key_file: Span,
}

let UDP_DEFAULT_MAX_SESSIONS: u64 = 10000;
let UDP_DEFAULT_TIMEOUT_MS: u64 = 30000;

fn udp_seconds_to_millis(seconds: u64) -> u64 {
    let max_millis: u64 = 18446744073709551615;
    if seconds > max_millis / 1000 { return max_millis; }
    return seconds * 1000;
}

fn parse_udp_acl_limit(text: const u8[:]) -> u64, bool {
    // The Rust ACL reader reads numbers as f64, then converts integral
    // values to i64 with saturation before checking the UDP policy.
    let value, valid = parse_flt(text);
    if !valid || !is_finite(value) || value <= 0.0 || floor(value) != value {
        return 0, false;
    }
    if value >= 9223372036854775808.0 { return 9223372036854775807, true; }
    return value as! u64, true;
}

struct EntrypointCfg {
    name: Span,
    address: Span,
    protocol: Span,
    tcp_service: Span,
    udp_service: Span = Span { .. },
    udp_max_sessions: u64 = UDP_DEFAULT_MAX_SESSIONS,
    udp_session_timeout_ms: u64 = UDP_DEFAULT_TIMEOUT_MS,
    cert_file: Span,
    key_file: Span,
    client_ca_file: Span,
    require_client_cert: bool = false,
    tls13: bool = false,
    http3: bool = false,
    acme: bool = false,
    acme_staging: bool = false,
    acme_email: Span = Span { .. },
    acme_domains: Span = Span { .. },
    acme_storage_path: Span = Span { .. },
    sni_certs: SniCertCfg[..16],
    sni_cert_count: i64 = 0,
    allowed_ips: Span[..16],
    allowed_ip_count: i64 = 0,
    max_connections: i64 = 0,
}

struct RouterRuleOp {
    kind: u8 = 0, // 1=Path, 2=PathPrefix, 3=PathTemplate, 4=PathGlob, 5=Method, 6=Host, 7=HostSuffix, 8=QueryKey, 9=QueryKV, 10=ClientIP, 11=Headers, 12=HeadersContains, 20=NOT, 21=AND, 22=OR
    arg1: Span = Span { .. },
    arg2: Span = Span { .. },
}

struct RouterCfg {
    name: Span,
    rule: Span,
    service: Span,
    entrypoints: Span[..16],
    entrypoint_count: i64 = 0,
    middlewares: Span[..8],
    middleware_count: i64 = 0,
    priority: i64 = 0,
    strip_prefix: Span,
    mirror_service: Span,
    mirror_percent: i64 = 0,
    accept_delegation: bool = false,
    fast_kind: u8 = 0, // 0=VM/fallback, 1=PathPrefix, 2=Path, 3=Host, 4=Host&&PathPrefix, 5=Method&&PathPrefix, 6=PathTemplate, 7=PathGlob
    fast_arg1: Span = Span { .. },
    fast_arg2: Span = Span { .. },
    rule_ops_off: i64 = 0,
    rule_ops_len: i64 = 0,
    compiled: bool = false,
    resolved_service_idx: i64 = -1,
}

struct ServerCfg {
    url: Span,
    weight: i64 = 1,
    has_target: bool = false,
    target_id: Span = Span { .. },
    unit_id: Span = Span { .. },
    target_generation: i64 = 0,
    parsed_ok: bool = false,
    use_tls: bool = false,
    port: i32 = 0,
    host: Span = Span { .. },
    base_path: Span = Span { .. },
    authority: Span = Span { .. },
    url_hash: u64 = 0,
}

struct RevisionCfg {
    name: Span = Span { .. },
    service: Span = Span { .. },
    traffic_percent: i64 = 0,
}

fn service_timeout_value(raw: const u8[:], millis: i64&) -> bool {
    let value = trim_ascii(raw);
    var end = value.len;
    var unit: i64 = 1000;
    if ends_with(value, "ms") { end -= 2; unit = 1; }
    else if ends_with(value, "s") { end--; }
    else if ends_with(value, "m") { end--; unit = 60000; }
    let amount, valid = parse_uint(trim_ascii(value[..end]));
    if !valid || amount == 0 || amount > (MAX_SAFE_INT / unit) as! u64 { return false; }
    millis = (amount as! i64) * unit;
    return true;
}

fn service_timeout_key(key: const u8[:]) -> bool {
    return bytes_eq(key, "connect_timeout") || bytes_eq(key, "request_timeout") || bytes_eq(key, "stream_idle_timeout") ||
        bytes_eq(key, "stream_total_timeout");
}

fn parse_service_timeout(key: const u8[:], raw: const u8[:], svc: ServiceCfg&) -> bool {
    if bytes_eq(key, "connect_timeout") { return service_timeout_value(raw, svc.connect_timeout_ms); }
    if bytes_eq(key, "request_timeout") { return service_timeout_value(raw, svc.request_timeout_ms); }
    if bytes_eq(key, "stream_idle_timeout") { return service_timeout_value(raw, svc.stream_idle_timeout_ms); }
    return service_timeout_value(raw, svc.stream_total_timeout_ms);
}

struct ServiceCfg {
    name: Span,
    strategy: Span,
    strategy_kind: u8 = 0, // 0=round_robin, 1=weighted, 2=least_conn, 3=random
    all_plain_http: bool = false,
    connect_timeout_ms: i64 = 10000,
    request_timeout_ms: i64 = 30000,
    stream_idle_timeout_ms: i64 = 300000,
    stream_total_timeout_ms: i64 = 3600000,
    servers: ServerCfg[..16],
    server_count: i64 = 0,
    revisions: RevisionCfg[..8],
    revision_count: i64 = 0,
    tls_ca_file: Span,
    tls_client_cert_file: Span,
    tls_client_key_file: Span,
    health_path: Span,
    health_interval_ms: i64 = 5000,
    passive_eject_ms: i64 = 10000,
    sticky_cookie: Span,
    static_root: Span,
    spa_fallback: Span,
    min_replicas: i64 = 0,
    max_replicas: i64 = 0,
    container_concurrency: i64 = 0,
    target_utilization_pct: i64 = 70,
    scale_to_zero_grace_sec: i64 = 300,
    scale_down_delay_sec: i64 = 60,
    max_queue_ms: i64 = 0,
    fallback_service: Span = Span { .. },
    max_tpm: i64 = 0,
    allowed_models: Span[..16],
    allowed_model_count: i64 = 0,
    static_cache_max_bytes: i64 = 0,
    static_manifest: Span = Span { .. },
    static_precompressed: bool = false,
    dist_prefill_url: Span = Span { .. },
    dist_decode_url: Span = Span { .. },
    dist_profile_sha256: Span = Span { .. },
    dist_fallback_to_unified: bool = true,
    failover_service: Span = Span { .. },
    buffer_enabled: bool = false,
    buffer_size: i64 = 100,
    buffer_timeout_secs: i64 = 30,
    scale_executor: Span = Span { .. },
    scale_executor_endpoint: Span = Span { .. },
    scale_executor_timeout_secs: i64 = 10,
    box_static_server_count: i64 = 0,
    box_endpoints: Span = Span { .. },
    box_storage_allocated: bool = false,
    sched_enabled: bool = false,
    sched_target_id: Span = Span { .. },
    sched_phase: Span = Span { .. },
    sched_max_concurrent: i64 = 0,
    sched_max_queued: i64 = 0,
    sched_queue_timeout_ms: i64 = 0,
    sched_prompt_cache_affinity: bool = false,
    sched_dist_api_key_env: Span = Span { .. },
    sched_dist_timeout_ms: i64 = 0,
}

struct InferenceWorkerCfg {
    unit_id: Span = Span { .. },
    target_id: Span = Span { .. },
    generation: i64 = 0,
    schema: Span = Span { .. },
    worker_epoch: Span = Span { .. },
    profile_sha256: Span = Span { .. },
    observation_generation: i64 = 0,
    observed_at_us: i64 = 0,
    expires_at_us: i64 = 0,
    phases_mask: i64 = 0,
    ready_mask: i64 = 0,
    phase_error: bool = false,
    prompt_cache_capable: bool = false,
    state_transfer_capable: bool = false,
    active_limit: i64 = -1,
    active: i64 = 0,
    waiting: i64 = 0,
    prompt_cache_supported: bool = false,
    prompt_cache_entries: i64 = 0,
    prompt_cache_capacity: i64 = 0,
    prompt_cache_pressure_bp: i64 = 0,
    transfer_health: Span = Span { .. },
    certified_latency_ms: i64 = -1,
}

struct MiddlewareCfg {
    name: Span,
    kind: Span,
    prefix: Span,
    header_name: Span,
    header_value: Span,
    allow_origin: Span,
    allow_methods: Span,
    allow_headers: Span,
    credentials: Span,
    address: Span,
    tls_ca_file: Span,
    rate_limit_rpm: i64 = 0,
    body_limit_bytes: i64 = 0,
    cb_failure_threshold: i64 = 0,
    cb_recovery_ms: i64 = 0,
    retry_attempts: i64 = 0,
    retry_backoff_ms: i64 = 0,
    retry_fixed_interval: bool = false,
    jwt_secret: Span,
    jwt_pubkey_file: Span,
    jwt_issuer: Span,
    jwt_audience: Span,
    compress_min_bytes: i64 = 0,
    compress_level: i64 = 0,
    allowed_ips: Span[..16],
    allowed_ip_count: i64 = 0,
    redis_url: Span = Span { .. },
    redis_rate: i64 = 0,
    redis_burst: i64 = 0,
    redis_key_prefix: Span = Span { .. },
    redis_fail_open: bool = false,
}

fn normalize_middleware_kind(kind: const u8[:]) -> const u8[:] {
    return if bytes_eq(kind, "body-limit") { "body_limit" } else { kind };
}

root struct GatewayConfig {
    acme_runtime: u64 = 0,
    buf: u8[>..] = [],
    mode_kind: Span,
    gateway_id: Span,
    state_file: Span,
    usage_dir: Span,
    managed_usage_max_bytes: i64 = MANAGED_USAGE_DEFAULT_LIMIT,
    cloud_ingest_endpoint: Span,
    cloud_ingest_token_env: Span,
    cloud_ingest_ca_file: Span,
    cloud_ingest_client_identity: Span,
    signing_key_file: Span,
    signing_kid: Span,
    issuer: Span,
    budget_state_file: Span,
    mcp_session_key_file: Span,
    delegation_verification_key_file: Span,
    managed_platform_configured: bool = false,
    platform_policy_configured: bool = false,
    platform_policy_json: Span,
    inference_policy_configured: bool = false,
    managed_inference_expiry: i64 = 0,
    managed_snapshot_generation: i64 = 0,
    managed_snapshot_expiry: i64 = 0,
    audit_receipt_endpoint: Span,
    revocation_max_age_sec: i64 = 0,
    management_enabled: bool = false,
    management_address: Span,
    management_prefix: Span,
    management_token_env: Span,
    management_token: Span,
    management_cert_file: Span,
    management_key_file: Span,
    management_client_ca: Span,
    management_tls_min_version: Span,
    management_tls_configured: bool = false,
    management_require_mtls: bool = false,
    management_allowed_ips: Span[16] = [Span { .. }; 16],
    management_allowed_ip_count: i64 = 0,
    management_allowed_ips_configured: bool = false,
    access_log_enabled: bool = false,
    access_log_file: Span,
    access_log_max_bytes: i64 = 0,
    metrics_enabled: bool = true,
    obs_access_log_enabled: bool = true,
    tracing_enabled: bool = true,
    shutdown_timeout_secs: i64 = 30,
    file_provider_dir: Span = Span { .. },
    file_provider_watch: bool = true,
    discovery_seeds: Span[16] = [Span { .. }; 16],
    discovery_seed_count: i64 = 0,
    discovery_poll_interval_secs: i64 = 30,
    discovery_timeout_secs: i64 = 5,
    docker_enabled: bool = false,
    docker_host: Span = Span { .. },
    docker_label_prefix: Span = Span { .. },
    docker_poll_interval_secs: i64 = 10,
    kubernetes_enabled: bool = false,
    kubernetes_namespace: Span = Span { .. },
    kubernetes_label_selector: Span = Span { .. },
    kubernetes_watch_interval_secs: i64 = 30,
    kubernetes_ingress_route_crd: bool = false,
    kubernetes_gateway_api: bool = false,
    file_provider_enabled: bool = false,
    discovery_enabled: bool = false,
    entrypoints: EntrypointCfg[>..] = [],
    routers: RouterCfg[>..] = [],
    router_order: i64[>..] = [],
    compiled_ops: RouterRuleOp[>..] = [],
    services: ServiceCfg[>..] = [],
    middlewares: MiddlewareCfg[>..] = [],
    inference_workers: InferenceWorkerCfg[>..] = [],
    managed_inference_credentials: ManagedInferenceCredential[>..] = [],
    managed_inference_routes: ManagedInferenceRoute[>..] = [],
    managed_inference_models: ManagedInferenceModel[>..] = [],
    managed_inference_targets: ManagedInferenceTarget[>..] = [],
    managed_inference_grants: ManagedInferenceGrant[>..] = [],
    managed_inference_model_grants: Span[>..] = [],
}

fn cfg_str(cfg: GatewayConfig&, sp: Span) -> const u8[:] {
    span_slice(cfg.buf, sp)
}

fn split_host_port(addr: const u8[:], default_port: i32) -> const u8[:], i32, bool {
    let trim = trim_ascii(addr);
    if trim.len == 0 { return "127.0.0.1", default_port, false; }
    var colon: i64 = -1;
    var i = trim.len - 1;
    while i >= 0 {
        if trim[i] == ':' {
            colon = i;
            break;
        }
        if trim[i] == ']' { break; }
        i--;
    }
    if colon < 0 {
        if trim.len > 2 && trim[0] == '[' && trim[trim.len - 1] == ']' {
            return trim[1..trim.len - 1], default_port, default_port > 0;
        }
        return trim, default_port, default_port > 0;
    }
    var host = trim[..colon];
    if host.len >= 2 && host[0] == '[' && host[host.len - 1] == ']' {
        host = host[1..host.len - 1];
    }
    let port_s = trim[colon + 1..];
    var port: i64 = 0;
    if port_s.len == 0 { return host, 0, false; }
    for j in port_s.len {
        let c = port_s[j];
        if c < '0' || c > '9' { return host, 0, false; }
        port = port * 10 + (c - '0');
        if port > 65535 { return host, 0, false; }
    }
    if host.len == 0 {
        return "0.0.0.0", port as! i32, port >= 0;
    }
    return host, port as! i32, port >= 0;
}

fn parse_url_parts(raw: const u8[:]) -> bool, const u8[:], i32, const u8[:] {
    var is_tls = false;
    var rest = raw;
    if starts_with(rest, "https://") {
        is_tls = true;
        rest = rest[8..];
    } else if starts_with(rest, "tls://") || starts_with(rest, "wss://") {
        is_tls = true;
        rest = rest[6..];
    } else if starts_with(rest, "http://") {
        is_tls = false;
        rest = rest[7..];
    } else if starts_with(rest, "ws://") {
        rest = rest[5..];
    } else if starts_with(rest, "tcp://") || starts_with(rest, "udp://") || starts_with(rest, "h2c://") {
        is_tls = false;
        rest = rest[6..];
    } else {
        return false, "", 0, "/";
    }
    let slash = find_byte(rest, '/');
    let authority = if slash >= 0 { rest[..slash] } else { rest };
    let host, port, ok = split_host_port(authority, if is_tls { 443 } else { 80 });
    let path = if slash >= 0 { rest[slash..] } else { "/" };
    if !ok { return is_tls, host, 0, path; }
    return is_tls, host, port, path;
}

// ---- .acl recursive-descent parser ----

fn skip_ws_and_comments(text: const u8[:], pos: i64) -> i64 {
    var p = pos;
    while p < text.len {
        let c = text[p];
        if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' {
            p++;
        } else if c == '#' {
            while p < text.len && text[p] != '\n' { p++; }
        } else if c == '/' && p + 1 < text.len && text[p + 1] == '/' {
            p += 2;
            while p < text.len && text[p] != '\n' { p++; }
        } else {
            break;
        }
    }
    return p;
}

fn read_acl_ident(text: const u8[:], pos: i64) -> const u8[:], i64 {
    var p = pos;
    while p < text.len {
        let c = text[p];
        if is_ascii_alnum(c) || c == '_' || c == '-' || c == '.' || c == ':' || c == '/' {
            p++;
        } else {
            break;
        }
    }
    return text[pos..p], p;
}

fn read_acl_string(text: const u8[:], pos: i64, out: u8[>..]&) -> i64, bool {
    if pos >= text.len || text[pos] != '"' { return pos, false; }
    var p = pos + 1;
    while p < text.len {
        let c = text[p];
        if c == '"' { return p + 1, true; }
        if c == '\\' {
            if p + 1 >= text.len { return p, false; }
            let esc = text[p + 1];
            if esc == 'n' { out.push('\n'); }
            else if esc == 'r' { out.push('\r'); }
            else if esc == 't' { out.push('\t'); }
            else { out.push(esc); }
            p += 2;
        } else {
            out.push(c);
            p++;
        }
    }
    return p, false;
}

fn parse_i64_slice(s: const u8[:]) -> i64, bool {
    if s.len == 0 { return 0, false; }
    var neg = false;
    var i: i64 = 0;
    if s[0] == '-' { neg = true; i = 1; }
    if i >= s.len { return 0, false; }
    var v: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c < '0' || c > '9' { return 0, false; }
        v = v * 10 + (c - '0');
        i++;
    }
    return if neg { -v } else { v }, true;
}

fn find_matching_brace(text: const u8[:], open_pos: i64) -> i64 {
    if open_pos >= text.len || text[open_pos] != '{' { return -1; }
    var depth: i64 = 0;
    var p = open_pos;
    var in_str = false;
    while p < text.len {
        let c = text[p];
        if in_str {
            if c == '\\' { p += 2; continue; }
            if c == '"' { in_str = false; }
            p++;
        } else {
            if c == '#' || (c == '/' && p + 1 < text.len && text[p + 1] == '/') {
                p = skip_ws_and_comments(text, p);
            } else if c == '"' { in_str = true; p++; }
            else if c == '{' { depth++; p++; }
            else if c == '}' {
                depth--;
                if depth == 0 { return p; }
                p++;
            } else {
                p++;
            }
        }
    }
    return -1;
}

fn parse_acl_value_str(text: const u8[:], pos: i64, tmp: u8[>..]&) -> const u8[:], i64, bool {
    var p = skip_ws_and_comments(text, pos);
    if p < text.len && text[p] == '"' {
        let start = tmp.len;
        let next_p, ok = read_acl_string(text, p, tmp);
        if !ok { return "", next_p, false; }
        return tmp[start..], next_p, true;
    }
    let tok, next_p = read_acl_ident(text, p);
    return tok, next_p, tok.len > 0;
}

fn parse_acl_str_list(text: const u8[:], pos: i64, cfg: GatewayConfig&, out_arr: Span[:], out_count: i64&) -> i64, bool {
    var p = skip_ws_and_comments(text, pos);
    if p >= text.len || text[p] != '[' { return p, false; }
    p++;
    out_count = 0;
    loop {
        p = skip_ws_and_comments(text, p);
        if p >= text.len { return p, false; }
        if text[p] == ']' { return p + 1, true; }
        var tmp: u8[>..] = [];
        let val, next_p, ok = parse_acl_value_str(text, p, tmp);
        if !ok { return next_p, false; }
        if out_count >= out_arr.len || val.len == 0 { return next_p, false; }
        out_arr[out_count] = arena_push(cfg.buf, val);
        out_count++;
        p = next_p;
    }
}

fn skip_acl_value(text: const u8[:], pos: i64) -> i64, bool {
    var p = skip_ws_and_comments(text, pos);
    if p >= text.len { return p, false; }
    if text[p] == '"' {
        var tmp: u8[>..] = [];
        return read_acl_string(text, p, tmp);
    }
    if text[p] == '{' {
        let close = find_matching_brace(text, p);
        if close < 0 { return p, false; }
        return close + 1, true;
    }
    if text[p] == '[' {
        var depth: i64 = 0;
        var in_str = false;
        while p < text.len {
            let c = text[p];
            if in_str {
                if c == '\\' { p += 2; continue; }
                if c == '"' { in_str = false; }
                p++;
            } else {
                if c == '#' || (c == '/' && p + 1 < text.len && text[p + 1] == '/') {
                    p = skip_ws_and_comments(text, p);
                } else if c == '"' { in_str = true; p++; }
                else if c == '[' { depth++; p++; }
                else if c == ']' {
                    depth--;
                    if depth == 0 { return p + 1, true; }
                    p++;
                } else { p++; }
            }
        }
        return p, false;
    }
    let _, next_p = read_acl_ident(text, p);
    return next_p, next_p > p;
}

fn parse_entrypoint_sni_certs(text: const u8[:], start: i64, end: i64, cfg: GatewayConfig&, ep: EntrypointCfg&) -> i64, bool {
    var p = skip_ws_and_comments(text, start);
    if p >= end || text[p] != '[' { return p, false; }
    p++;
    loop {
        p = skip_ws_and_comments(text, p);
        if p >= end { return p, false; }
        if text[p] == ']' { return p + 1, true; }
        if text[p] != '{' { return p, false; }
        let b_end = find_matching_brace(text, p);
        if b_end < 0 || b_end > end { return p, false; }
        var sp = p + 1;
        var sc = SniCertCfg { server_name: Span { .. }, cert_file: Span { .. }, key_file: Span { .. } };
        while sp < b_end {
            sp = skip_ws_and_comments(text, sp);
            if sp >= b_end { break; }
            let k, knp = read_acl_ident(text, sp);
            sp = skip_ws_and_comments(text, knp);
            if sp >= b_end || text[sp] != '=' { return sp, false; }
            sp++;
            var tmp: u8[>..] = [];
            let v, vnp, vok = parse_acl_value_str(text, sp, tmp);
            if !vok { return sp, false; }
            if bytes_eq(k, "server_name") || bytes_eq(k, "host") { sc.server_name = arena_push(cfg.buf, v); }
            else if bytes_eq(k, "cert_file") { sc.cert_file = arena_push(cfg.buf, v); }
            else if bytes_eq(k, "key_file") { sc.key_file = arena_push(cfg.buf, v); }
            sp = vnp;
        }
        if sc.server_name.len > 0 && sc.cert_file.len > 0 && sc.key_file.len > 0 && ep.sni_cert_count < 16 {
            ep.sni_certs[ep.sni_cert_count] = sc;
            ep.sni_cert_count++;
        }
        p = b_end + 1;
    }
}

fn parse_entrypoint_block(text: const u8[:], name: const u8[:], start: i64, end: i64, cfg: GatewayConfig&) -> bool {
    var ep = EntrypointCfg {
        name: arena_push(cfg.buf, name),
        address: Span { .. },
        protocol: arena_push(cfg.buf, "http"),
        tcp_service: Span { .. },
        udp_service: Span { .. },
        udp_max_sessions: UDP_DEFAULT_MAX_SESSIONS,
        udp_session_timeout_ms: UDP_DEFAULT_TIMEOUT_MS,
        cert_file: Span { .. },
        key_file: Span { .. },
        client_ca_file: Span { .. },
        require_client_cert: false,
        sni_certs: [SniCertCfg { server_name: Span { .. }, cert_file: Span { .. }, key_file: Span { .. } }; 16],
        sni_cert_count: 0,
        allowed_ips: [Span { .. }; 16],
        allowed_ip_count: 0,
    };
    var udp_policy = false;
    var udp_timeout_secs: u64 = 0;
    var p = start;
    while p < end {
        p = skip_ws_and_comments(text, p);
        if p >= end { break; }
        let key, next_p = read_acl_ident(text, p);
        if key.len == 0 { return false; }
        p = skip_ws_and_comments(text, next_p);
        if p < end && text[p] == '{' && bytes_eq(key, "tls") {
            let b_end = find_matching_brace(text, p);
            if b_end < 0 || b_end > end { return false; }
            var tp = p + 1;
            while tp < b_end {
                tp = skip_ws_and_comments(text, tp);
                if tp >= b_end { break; }
                let tkey, tnp = read_acl_ident(text, tp);
                tp = skip_ws_and_comments(text, tnp);
                if tp >= b_end || text[tp] != '=' { return false; }
                tp++;
                tp = skip_ws_and_comments(text, tp);
                if bytes_eq(tkey, "acme_domains") {
                    if tp >= b_end || text[tp] != '[' { return false; }
                    tp++;
                    var names: u8[>..] = [];
                    loop {
                        tp = skip_ws_and_comments(text, tp);
                        if tp >= b_end { return false; }
                        if text[tp] == ']' { tp++; break; }
                        var tmp: u8[>..] = [];
                        let domain, np, ok = parse_acl_value_str(text, tp, tmp);
                        if !ok || !acme_domain_valid(domain) { return false; }
                        names.append(domain);
                        names.push('\n');
                        tp = np;
                    }
                    ep.acme_domains = arena_push(cfg.buf, names);
                } else if bytes_eq(tkey, "sni_certs") && tp < b_end && text[tp] == '[' {
                    let ntp, sok = parse_entrypoint_sni_certs(text, tp, b_end, cfg, ep);
                    if !sok { return false; }
                    tp = ntp;
                } else {
                    var tmp: u8[>..] = [];
                    let val, vnp, vok = parse_acl_value_str(text, tp, tmp);
                    if !vok { return false; }
                    if bytes_eq(tkey, "cert_file") { ep.cert_file = arena_push(cfg.buf, val); }
                    else if bytes_eq(tkey, "key_file") { ep.key_file = arena_push(cfg.buf, val); }
                    else if bytes_eq(tkey, "client_ca_file") { ep.client_ca_file = arena_push(cfg.buf, val); }
                    else if bytes_eq(tkey, "require_client_cert") { ep.require_client_cert = bytes_eq(val, "true"); }
                    else if bytes_eq(tkey, "min_version") {
                        if !bytes_eq(val, "1.2") && !bytes_eq(val, "1.3") { return false; }
                        ep.tls13 = bytes_eq(val, "1.3");
                    }
                    else if bytes_eq(tkey, "acme") || bytes_eq(tkey, "acme_staging") {
                        if !bytes_eq(val, "true") && !bytes_eq(val, "false") { return false; }
                        if bytes_eq(tkey, "acme") { ep.acme = bytes_eq(val, "true"); }
                        else { ep.acme_staging = bytes_eq(val, "true"); }
                    }
                    else if bytes_eq(tkey, "acme_email") { ep.acme_email = arena_push(cfg.buf, val); }
                    else if bytes_eq(tkey, "acme_storage_path") { ep.acme_storage_path = arena_push(cfg.buf, val); }
                    tp = vnp;
                }
            }
            p = b_end + 1;
            continue;
        }
        if p >= end || text[p] != '=' { return false; }
        p++;
        p = skip_ws_and_comments(text, p);
        if p < end && text[p] == '[' {
            if bytes_eq(key, "udp_max_sessions") || bytes_eq(key, "udp_session_timeout_secs") { return false; }
            if bytes_eq(key, "allowed_ips") || bytes_eq(key, "tcp_allowed_ips") {
                p++;
                ep.allowed_ip_count = 0;
                loop {
                    p = skip_ws_and_comments(text, p);
                    if p >= end { return false; }
                    if text[p] == ']' { p++; break; }
                    var tmp: u8[>..] = [];
                    let val, next_p, ok = parse_acl_value_str(text, p, tmp);
                    if !ok { return false; }
                    if ep.allowed_ip_count < 16 {
                        ep.allowed_ips[ep.allowed_ip_count] = arena_push(cfg.buf, val);
                        ep.allowed_ip_count++;
                    }
                    p = next_p;
                }
            } else {
                let np, ok = skip_acl_value(text, p);
                if !ok { return false; }
                p = np;
            }
            continue;
        }
        var tmp: u8[>..] = [];
        let val, vnp, vok = parse_acl_value_str(text, p, tmp);
        if !vok { return false; }
        if bytes_eq(key, "address") { ep.address = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "protocol") { ep.protocol = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "tcp_service") { ep.tcp_service = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "udp_service") { ep.udp_service = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "service") {
            let sp = arena_push(cfg.buf, val);
            ep.tcp_service = sp;
            ep.udp_service = sp;
        } else if bytes_eq(key, "udp_max_sessions") || bytes_eq(key, "udp_session_timeout_secs") {
            let amount, valid = parse_udp_acl_limit(val);
            if text[p] == '"' || !valid { return false; }
            udp_policy = true;
            if bytes_eq(key, "udp_max_sessions") { ep.udp_max_sessions = amount; }
            else { udp_timeout_secs = amount; }
        } else if bytes_eq(key, "udp_session_timeout_ms") {
            let millis, valid = parse_uint(val);
            if valid && millis > 0 { ep.udp_session_timeout_ms = millis; }
        } else if bytes_eq(key, "max_connections") {
            let mv, mok = parse_i64_slice(val);
            if mok && mv >= 0 { ep.max_connections = mv; }
        } else if bytes_eq(key, "http3") {
            if !bytes_eq(val, "true") && !bytes_eq(val, "false") { return false; }
            ep.http3 = bytes_eq(val, "true");
        }
        p = vnp;
    }
    if udp_policy && !bytes_eq(cfg_str(cfg, ep.protocol), "udp") { return false; }
    if udp_timeout_secs > 0 { ep.udp_session_timeout_ms = udp_seconds_to_millis(udp_timeout_secs); }
    cfg.entrypoints.push(ep);
    return true;
}

fn parse_router_block(text: const u8[:], name: const u8[:], start: i64, end: i64, cfg: GatewayConfig&) -> bool {
    var rt = RouterCfg {
        name: arena_push(cfg.buf, name),
        rule: Span { .. },
        service: Span { .. },
        entrypoints: [Span { .. }; 16],
        entrypoint_count: 0,
        middlewares: [Span { .. }; 8],
        middleware_count: 0,
        priority: 0,
        strip_prefix: Span { .. },
        mirror_service: Span { .. },
        mirror_percent: 0,
    };
    var p = start;
    while p < end {
        p = skip_ws_and_comments(text, p);
        if p >= end { break; }
        let key, next_p = read_acl_ident(text, p);
        if key.len == 0 { return false; }
        p = skip_ws_and_comments(text, next_p);
        if p >= end || text[p] != '=' { return false; }
        p++;
        p = skip_ws_and_comments(text, p);
        if bytes_eq(key, "entrypoints") {
            let np, ok = parse_acl_str_list(text, p, cfg, rt.entrypoints, rt.entrypoint_count);
            if !ok { return false; }
            p = np;
        } else if bytes_eq(key, "middlewares") {
            let np, ok = parse_acl_str_list(text, p, cfg, rt.middlewares, rt.middleware_count);
            if !ok { return false; }
            p = np;
        } else {
            var tmp: u8[>..] = [];
            let val, np, ok = parse_acl_value_str(text, p, tmp);
            if !ok { return false; }
            if bytes_eq(key, "rule") { rt.rule = arena_push(cfg.buf, val); }
            else if bytes_eq(key, "service") { rt.service = arena_push(cfg.buf, val); }
            else if bytes_eq(key, "mirror_service") { rt.mirror_service = arena_push(cfg.buf, val); }
            else if bytes_eq(key, "accept_delegation") { rt.accept_delegation = bytes_eq(val, "true"); }
            else if bytes_eq(key, "mirror_percent") {
                let mpv, mpok = parse_i64_slice(val);
                if mpok { rt.mirror_percent = clamp(mpv, 0, 100); }
            }
            else if bytes_eq(key, "priority") {
                let pv, pok = parse_i64_slice(val);
                if pok { rt.priority = pv; }
            }
            p = np;
        }
    }
    cfg.routers.push(rt);
    return true;
}

fn parse_service_lb_server(text: const u8[:], start: i64, end: i64, cfg: GatewayConfig&, svc: ServiceCfg&) -> bool {
    var sp = start;
    var srv = ServerCfg { url: Span { .. }, weight: 1 };
    while sp < end {
        sp = skip_ws_and_comments(text, sp);
        if sp >= end { break; }
        let k, knp = read_acl_ident(text, sp);
        sp = skip_ws_and_comments(text, knp);
        if sp >= end { return false; }
        if text[sp] == '=' {
            sp = skip_ws_and_comments(text, sp + 1);
        } else if !bytes_eq(k, "target") || text[sp] != '{' { return false; }
        if bytes_eq(k, "target") && sp < end && text[sp] == '{' {
            if srv.has_target { return false; }
            let tend = find_matching_brace(text, sp);
            if tend < 0 || tend > end { return false; }
            var tp = sp + 1;
            while tp < tend {
                tp = skip_ws_and_comments(text, tp);
                if tp >= tend { break; }
                let tk, tknp = read_acl_ident(text, tp);
                tp = skip_ws_and_comments(text, tknp);
                if tp >= tend || text[tp] != '=' { return false; }
                tp++;
                var tmp: u8[>..] = [];
                let tv, tvnp, tvok = parse_acl_value_str(text, tp, tmp);
                if !tvok { return false; }
                if bytes_eq(tk, "target_id") { srv.target_id = arena_push(cfg.buf, tv); }
                else if bytes_eq(tk, "unit_id") { srv.unit_id = arena_push(cfg.buf, tv); }
                else if bytes_eq(tk, "generation") {
                    let gv, gok = parse_i64_slice(tv);
                    if gok { srv.target_generation = gv; }
                }
                tp = tvnp;
            }
            srv.has_target = true;
            sp = tend + 1;
        } else {
            var tmp: u8[>..] = [];
            let v, vnp, vok = parse_acl_value_str(text, sp, tmp);
            if !vok { return false; }
            if bytes_eq(k, "url") { srv.url = arena_push(cfg.buf, v); }
            else if bytes_eq(k, "weight") {
                let wv, wok = parse_i64_slice(v);
                if wok && wv > 0 { srv.weight = wv; }
            }
            sp = vnp;
        }
    }
    if svc.server_count >= 16 || srv.url.len == 0 { return false; }
    svc.servers[svc.server_count] = srv;
    svc.server_count++;
    return true;
}

fn parse_service_lb_servers(text: const u8[:], start: i64, end: i64, cfg: GatewayConfig&, svc: ServiceCfg&) -> bool {
    var p = skip_ws_and_comments(text, start);
    if p >= end || text[p] != '[' { return false; }
    p++;
    loop {
        p = skip_ws_and_comments(text, p);
        if p >= end { return false; }
        if text[p] == ']' { return true; }
        if text[p] == '{' {
            let b_end = find_matching_brace(text, p);
            if b_end < 0 || b_end > end { return false; }
            if !parse_service_lb_server(text, p + 1, b_end, cfg, svc) { return false; }
            p = b_end + 1;
        } else {
            var tmp: u8[>..] = [];
            let v, vnp, vok = parse_acl_value_str(text, p, tmp);
            if !vok { return false; }
            if svc.server_count >= 16 || v.len == 0 { return false; }
            svc.servers[svc.server_count] = ServerCfg { url: arena_push(cfg.buf, v), weight: 1 };
            svc.server_count++;
            p = vnp;
        }
    }
}

fn parse_service_revisions(text: const u8[:], start: i64, end: i64, cfg: GatewayConfig&, svc: ServiceCfg&) -> bool {
    var p = skip_ws_and_comments(text, start);
    if p >= end || text[p] != '[' { return false; }
    p++;
    loop {
        p = skip_ws_and_comments(text, p);
        if p >= end { return false; }
        if text[p] == ']' { return true; }
        if text[p] != '{' { return false; }
        let b_end = find_matching_brace(text, p);
        if b_end < 0 || b_end > end { return false; }
        var rp = p + 1;
        var rv = RevisionCfg { .. };
        while rp < b_end {
            rp = skip_ws_and_comments(text, rp);
            if rp >= b_end { break; }
            let k, knp = read_acl_ident(text, rp);
            rp = skip_ws_and_comments(text, knp);
            if rp >= b_end || text[rp] != '=' { return false; }
            rp++;
            var tmp: u8[>..] = [];
            let v, vnp, vok = parse_acl_value_str(text, rp, tmp);
            if !vok { return false; }
            if bytes_eq(k, "name") { rv.name = arena_push(cfg.buf, v); }
            else if bytes_eq(k, "service") { rv.service = arena_push(cfg.buf, v); }
            else if bytes_eq(k, "traffic_percent") || bytes_eq(k, "weight") {
                let wv, wok = parse_i64_slice(v);
                if wok { rv.traffic_percent = wv; }
            }
            rp = vnp;
        }
        if svc.revision_count >= 8 || rv.name.len == 0 || rv.service.len == 0 { return false; }
        svc.revisions[svc.revision_count] = rv;
        svc.revision_count++;
        p = b_end + 1;
    }
}

fn parse_service_block(text: const u8[:], name: const u8[:], start: i64, end: i64, cfg: GatewayConfig&) -> bool {
    var svc = ServiceCfg {
        name: arena_push(cfg.buf, name),
        strategy: arena_push(cfg.buf, "round_robin"),
        servers: [ServerCfg { url: Span { .. }, weight: 1 }; 16],
        server_count: 0,
        revisions: [RevisionCfg { .. }; 8],
        revision_count: 0,
        tls_ca_file: Span { .. },
        tls_client_cert_file: Span { .. },
        tls_client_key_file: Span { .. },
        health_path: Span { .. },
        sticky_cookie: Span { .. },
        static_root: Span { .. },
        spa_fallback: Span { .. },
        allowed_models: [Span { .. }; 16],
        allowed_model_count: 0,
    };
    var p = start;
    while p < end {
        p = skip_ws_and_comments(text, p);
        if p >= end { break; }
        let key, knp = read_acl_ident(text, p);
        if key.len == 0 { return false; }
        p = skip_ws_and_comments(text, knp);
        if bytes_eq(key, "load_balancer") && p < end && text[p] == '{' {
            let b_end = find_matching_brace(text, p);
            if b_end < 0 || b_end > end { return false; }
            var lp = p + 1;
            while lp < b_end {
                lp = skip_ws_and_comments(text, lp);
                if lp >= b_end { break; }
                let lkey, lknp = read_acl_ident(text, lp);
                lp = skip_ws_and_comments(text, lknp);
                if lp >= b_end { return false; }
                if bytes_eq(lkey, "servers") && text[lp] == '{' {
                    let close = find_matching_brace(text, lp);
                    if close < 0 || close > b_end || !parse_service_lb_server(text, lp + 1, close, cfg, svc) { return false; }
                    lp = close + 1;
                    continue;
                }
                if text[lp] != '=' { return false; }
                lp++;
                lp = skip_ws_and_comments(text, lp);
                if bytes_eq(lkey, "servers") && lp < b_end && text[lp] == '[' {
                    if !parse_service_lb_servers(text, lp, b_end, cfg, svc) { return false; }
                    let n_lp, ok = skip_acl_value(text, lp);
                    if !ok { return false; }
                    lp = n_lp;
                } else {
                    var tmp: u8[>..] = [];
                    let val, vnp, vok = parse_acl_value_str(text, lp, tmp);
                    if !vok { return false; }
                    if bytes_eq(lkey, "strategy") { svc.strategy = arena_push(cfg.buf, val); }
                    else if service_timeout_key(lkey) {
                        if !parse_service_timeout(lkey, val, svc) { return false; }
                    }
                    else if bytes_eq(lkey, "tls_ca_file") { svc.tls_ca_file = arena_push(cfg.buf, val); }
                    else if bytes_eq(lkey, "tls_client_identity_file") {
                        let identity = arena_push(cfg.buf, val);
                        svc.tls_client_cert_file = identity;
                        svc.tls_client_key_file = identity;
                    }
                    else if bytes_eq(lkey, "tls_client_cert_file") {
                        svc.tls_client_cert_file = arena_push(cfg.buf, val);
                    }
                    else if bytes_eq(lkey, "tls_client_key_file") { svc.tls_client_key_file = arena_push(cfg.buf, val); }
                    else if bytes_eq(lkey, "health_check_path") || bytes_eq(lkey, "health_path") { svc.health_path = arena_push(cfg.buf, val); }
                    else if bytes_eq(lkey, "sticky_cookie") { svc.sticky_cookie = arena_push(cfg.buf, val); }
                    else if bytes_eq(lkey, "health_interval_ms") || bytes_eq(lkey, "health_check_interval_ms") {
                        let iv, iok = parse_i64_slice(val);
                        if iok && iv > 0 { svc.health_interval_ms = iv; }
                    }
                    else if bytes_eq(lkey, "passive_eject_ms") {
                        let pv, pok = parse_i64_slice(val);
                        if pok && pv > 0 { svc.passive_eject_ms = pv; }
                    }
                    lp = vnp;
                }
            }
            p = b_end + 1;
        } else if (bytes_eq(key, "scaling") || bytes_eq(key, "inference") || bytes_eq(key, "distributed") || bytes_eq(key, "failover") || bytes_eq(key, "inference_scheduling")) && p < end && text[p] == '{' {
            let b_end = find_matching_brace(text, p);
            if b_end < 0 || b_end > end { return false; }
            if bytes_eq(key, "inference_scheduling") { svc.sched_enabled = true; }
            var sp = p + 1;
            while sp < b_end {
                sp = skip_ws_and_comments(text, sp);
                if sp >= b_end { break; }
                let skey, sknp = read_acl_ident(text, sp);
                sp = skip_ws_and_comments(text, sknp);
                if sp >= b_end || text[sp] != '=' { return false; }
                sp++;
                sp = skip_ws_and_comments(text, sp);
                if sp < b_end && text[sp] == '[' {
                    if bytes_eq(skey, "allowed_models") {
                        sp++;
                        svc.allowed_model_count = 0;
                        loop {
                            sp = skip_ws_and_comments(text, sp);
                            if sp >= b_end { return false; }
                            if text[sp] == ']' { sp++; break; }
                            var tmp: u8[>..] = [];
                            let mv, mnp, mok = parse_acl_value_str(text, sp, tmp);
                            if !mok || mv.len == 0 || svc.allowed_model_count >= 16 { return false; }
                            svc.allowed_models[svc.allowed_model_count] = arena_push(cfg.buf, mv);
                            svc.allowed_model_count++;
                            sp = mnp;
                        }
                    } else {
                        let n_sp, ok = skip_acl_value(text, sp);
                        if !ok { return false; }
                        sp = n_sp;
                    }
                } else {
                    var tmp: u8[>..] = [];
                    let val, vnp, vok = parse_acl_value_str(text, sp, tmp);
                    if !vok { return false; }
                    if bytes_eq(key, "inference_scheduling") {
                        if bytes_eq(skey, "target_id") { svc.sched_target_id = arena_push(cfg.buf, val); }
                        else if bytes_eq(skey, "phase") { svc.sched_phase = arena_push(cfg.buf, val); }
                        else if bytes_eq(skey, "prompt_cache_affinity") { svc.sched_prompt_cache_affinity = bytes_eq(val, "true"); }
                        else if bytes_eq(skey, "distributed_api_key_env") { svc.sched_dist_api_key_env = arena_push(cfg.buf, val); }
                        else {
                            let iv, iok = parse_i64_slice(val);
                            if iok && iv >= 0 {
                                if bytes_eq(skey, "max_concurrent_requests") { svc.sched_max_concurrent = iv; }
                                else if bytes_eq(skey, "max_queued_requests") { svc.sched_max_queued = iv; }
                                else if bytes_eq(skey, "queue_timeout_ms") { svc.sched_queue_timeout_ms = iv; }
                                else if bytes_eq(skey, "distributed_execution_timeout_ms") { svc.sched_dist_timeout_ms = iv; }
                            }
                        }
                    } else if bytes_eq(key, "failover") && bytes_eq(skey, "service") {
                        svc.failover_service = arena_push(cfg.buf, val);
                    }
                    else if bytes_eq(skey, "fallback_service") { svc.fallback_service = arena_push(cfg.buf, val); }
                    else if bytes_eq(skey, "prefill_url") { svc.dist_prefill_url = arena_push(cfg.buf, val); }
                    else if bytes_eq(skey, "decode_url") { svc.dist_decode_url = arena_push(cfg.buf, val); }
                    else if bytes_eq(skey, "profile_sha256") { svc.dist_profile_sha256 = arena_push(cfg.buf, val); }
                    else if bytes_eq(skey, "fallback_to_unified") { svc.dist_fallback_to_unified = bytes_eq(val, "true"); }
                    else if bytes_eq(skey, "executor") { svc.scale_executor = arena_push(cfg.buf, val); }
                    else if bytes_eq(skey, "executor_endpoint") { svc.scale_executor_endpoint = arena_push(cfg.buf, val); }
                    else if bytes_eq(skey, "executor_timeout_secs") {
                        let ev, eok = parse_int(val);
                        if !eok { return false; }
                        svc.scale_executor_timeout_secs = ev;
                    }
                    else if bytes_eq(skey, "buffer_enabled") { svc.buffer_enabled = bytes_eq(val, "true"); }
                    else if bytes_eq(skey, "buffer_size") {
                        let bv, bok = parse_i64_slice(val);
                        if bok && bv > 0 { svc.buffer_size = bv; }
                    } else if bytes_eq(skey, "buffer_timeout_secs") {
                        let bv, bok = parse_i64_slice(val);
                        if bok && bv >= 0 { svc.buffer_timeout_secs = bv; }
                    } else if bytes_eq(skey, "max_tpm") {
                        let tv, tok = parse_i64_slice(val);
                        if tok && tv >= 0 { svc.max_tpm = tv; }
                    } else {
                        let iv, iok = parse_i64_slice(val);
                        if iok && iv >= 0 {
                            if bytes_eq(skey, "min_replicas") { svc.min_replicas = iv; }
                            else if bytes_eq(skey, "max_replicas") { svc.max_replicas = iv; }
                            else if bytes_eq(skey, "container_concurrency") { svc.container_concurrency = iv; }
                            else if bytes_eq(skey, "target_utilization_pct") { svc.target_utilization_pct = iv; }
                            else if bytes_eq(skey, "scale_to_zero_grace_sec") || bytes_eq(skey, "scale_to_zero_grace_secs") { svc.scale_to_zero_grace_sec = iv; }
                            else if bytes_eq(skey, "scale_down_delay_sec") || bytes_eq(skey, "scale_down_delay_secs") { svc.scale_down_delay_sec = iv; }
                            else if bytes_eq(skey, "max_queue_ms") { svc.max_queue_ms = iv; }
                        }
                    }
                    sp = vnp;
                }
            }
            p = b_end + 1;
        } else if p < end && text[p] == '=' {
            p++;
            p = skip_ws_and_comments(text, p);
            if p < end && text[p] == '[' {
                if bytes_eq(key, "allowed_models") {
                    p++;
                    svc.allowed_model_count = 0;
                    loop {
                        p = skip_ws_and_comments(text, p);
                        if p >= end { return false; }
                        if text[p] == ']' { p++; break; }
                        var tmp: u8[>..] = [];
                        let mv, mnp, mok = parse_acl_value_str(text, p, tmp);
                        if !mok || mv.len == 0 || svc.allowed_model_count >= 16 { return false; }
                        svc.allowed_models[svc.allowed_model_count] = arena_push(cfg.buf, mv);
                        svc.allowed_model_count++;
                        p = mnp;
                    }
                } else if bytes_eq(key, "revisions") {
                    if !parse_service_revisions(text, p, end, cfg, svc) { return false; }
                    let np, ok = skip_acl_value(text, p);
                    if !ok { return false; }
                    p = np;
                } else {
                    let np, ok = skip_acl_value(text, p);
                    if !ok { return false; }
                    p = np;
                }
            } else {
                var tmp: u8[>..] = [];
                let val, np, ok = parse_acl_value_str(text, p, tmp);
                if !ok { return false; }
                if bytes_eq(key, "static_root") { svc.static_root = arena_push(cfg.buf, val); }
                else if bytes_eq(key, "spa_fallback") { svc.spa_fallback = arena_push(cfg.buf, val); }
                else if bytes_eq(key, "static_manifest") { svc.static_manifest = arena_push(cfg.buf, val); }
                else if bytes_eq(key, "static_precompressed") { svc.static_precompressed = bytes_eq(val, "true"); }
                else if bytes_eq(key, "static_cache_max_bytes") {
                    let cbv, cbok = parse_i64_slice(val);
                    if cbok && cbv >= 0 { svc.static_cache_max_bytes = cbv; }
                }
                else if bytes_eq(key, "fallback_service") { svc.fallback_service = arena_push(cfg.buf, val); }
                else if bytes_eq(key, "max_tpm") {
                    let tv, tok = parse_i64_slice(val);
                    if tok && tv >= 0 { svc.max_tpm = tv; }
                } else if bytes_eq(key, "min_replicas") || bytes_eq(key, "max_replicas") || bytes_eq(key, "container_concurrency") {
                    let iv, iok = parse_i64_slice(val);
                    if iok && iv >= 0 {
                        if bytes_eq(key, "min_replicas") { svc.min_replicas = iv; }
                        else if bytes_eq(key, "max_replicas") { svc.max_replicas = iv; }
                        else if bytes_eq(key, "container_concurrency") { svc.container_concurrency = iv; }
                    }
                }
                p = np;
            }
        } else {
            return false;
        }
    }
    cfg.services.push(svc);
    return true;
}

fn set_fixed_retry_policy(mw: MiddlewareCfg&, retries: i64, interval_ms: i64) -> bool {
    if retries < 1 || retries > 10 || interval_ms < 0 || interval_ms > 60000 { return false; }
    mw.retry_attempts = retries;
    mw.retry_backoff_ms = interval_ms;
    mw.retry_fixed_interval = true;
    return true;
}

fn parse_middleware_block(text: const u8[:], name: const u8[:], start: i64, end: i64, cfg: GatewayConfig&) -> bool {
    var mw = MiddlewareCfg {
        name: arena_push(cfg.buf, name),
        kind: Span { .. },
        prefix: Span { .. },
        header_name: Span { .. },
        header_value: Span { .. },
        allow_origin: Span { .. },
        allow_methods: Span { .. },
        allow_headers: Span { .. },
        credentials: Span { .. },
        address: Span { .. },
        tls_ca_file: Span { .. },
        rate_limit_rpm: 0,
        body_limit_bytes: 0,
        cb_failure_threshold: 0,
        cb_recovery_ms: 0,
        retry_attempts: 0,
        retry_backoff_ms: 0,
        jwt_secret: Span { .. },
        jwt_pubkey_file: Span { .. },
        jwt_issuer: Span { .. },
        jwt_audience: Span { .. },
        compress_min_bytes: 0,
        compress_level: 0,
        allowed_ips: [Span { .. }; 16],
        allowed_ip_count: 0,
    };
    var typed_middleware = false;
    var legacy_retry = false;
    var fixed_retry = false;
    var fixed_retries: i64 = 3;
    var fixed_interval_ms: i64 = 100;
    var p = start;
    while p < end {
        p = skip_ws_and_comments(text, p);
        if p >= end { break; }
        let key, knp = read_acl_ident(text, p);
        if key.len == 0 { return false; }
        p = skip_ws_and_comments(text, knp);
        if p >= end || text[p] != '=' { return false; }
        p++;
        p = skip_ws_and_comments(text, p);
        if p < end && text[p] == '[' {
            if bytes_eq(key, "allowed_ips") || bytes_eq(key, "tcp_allowed_ips") {
                p++;
                mw.allowed_ip_count = 0;
                loop {
                    p = skip_ws_and_comments(text, p);
                    if p >= end { return false; }
                    if text[p] == ']' { p++; break; }
                    var tmp: u8[>..] = [];
                    let val, next_p, ok = parse_acl_value_str(text, p, tmp);
                    if !ok { return false; }
                    if mw.allowed_ip_count < 16 {
                        mw.allowed_ips[mw.allowed_ip_count] = arena_push(cfg.buf, val);
                        mw.allowed_ip_count++;
                    }
                    p = next_p;
                }
            } else {
                let np, ok = skip_acl_value(text, p);
                if !ok { return false; }
                p = np;
            }
            continue;
        }
        var tmp: u8[>..] = [];
        let val, vnp, vok = parse_acl_value_str(text, p, tmp);
        if !vok { return false; }
        if bytes_eq(key, "type") || bytes_eq(key, "kind") {
            mw.kind = arena_push(cfg.buf, normalize_middleware_kind(val));
            typed_middleware = bytes_eq(key, "type");
        }
        else if bytes_eq(key, "prefix") { mw.prefix = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "header_name") { mw.header_name = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "header_value") { mw.header_value = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "allow_origin") { mw.allow_origin = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "allow_methods") { mw.allow_methods = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "allow_headers") { mw.allow_headers = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "credentials") { mw.credentials = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "address") { mw.address = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "tls_ca_file") { mw.tls_ca_file = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "jwt_secret") { mw.jwt_secret = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "jwt_pubkey_file") { mw.jwt_pubkey_file = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "jwt_issuer") { mw.jwt_issuer = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "jwt_audience") { mw.jwt_audience = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "redis_url") { mw.redis_url = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "key_prefix") || bytes_eq(key, "redis_key_prefix") { mw.redis_key_prefix = arena_push(cfg.buf, val); }
        else if bytes_eq(key, "redis_fail_open") || bytes_eq(key, "fail_open") { mw.redis_fail_open = bytes_eq(val, "true"); }
        else if bytes_eq(key, "rate") || bytes_eq(key, "redis_rate") {
            let v, ok = parse_i64_slice(val);
            if ok { mw.redis_rate = v; }
        } else if bytes_eq(key, "burst") || bytes_eq(key, "redis_burst") {
            let v, ok = parse_i64_slice(val);
            if ok { mw.redis_burst = v; }
        }
        else if bytes_eq(key, "rate_limit_rpm") {
            let v, ok = parse_i64_slice(val);
            if ok { mw.rate_limit_rpm = v; }
        } else if bytes_eq(key, "body_limit_bytes") || bytes_eq(key, "max_body_bytes") {
            let v, ok = parse_i64_slice(val);
            if ok { mw.body_limit_bytes = v; }
        } else if bytes_eq(key, "failure_threshold") {
            let v, ok = parse_i64_slice(val);
            if ok { mw.cb_failure_threshold = v; }
        } else if bytes_eq(key, "recovery_ms") || bytes_eq(key, "recovery_timeout_ms") {
            let v, ok = parse_i64_slice(val);
            if ok { mw.cb_recovery_ms = v; }
        } else if bytes_eq(key, "max_retries") || bytes_eq(key, "retry_interval_ms") {
            let v, ok = parse_i64_slice(val);
            if !ok { return false; }
            fixed_retry = true;
            if bytes_eq(key, "max_retries") { fixed_retries = v; }
            else { fixed_interval_ms = v; }
        } else if bytes_eq(key, "attempts") || bytes_eq(key, "retry_attempts") {
            let v, ok = parse_i64_slice(val);
            if ok { mw.retry_attempts = v; legacy_retry = true; }
        } else if bytes_eq(key, "backoff_ms") || bytes_eq(key, "retry_backoff_ms") {
            let v, ok = parse_i64_slice(val);
            if ok { mw.retry_backoff_ms = v; legacy_retry = true; }
        } else if bytes_eq(key, "min_size") || bytes_eq(key, "compress_min_bytes") {
            let v, ok = parse_i64_slice(val);
            if ok { mw.compress_min_bytes = v; }
        } else if bytes_eq(key, "level") || bytes_eq(key, "compress_level") {
            let v, ok = parse_i64_slice(val);
            if ok { mw.compress_level = v; }
        }
        p = vnp;
    }
    if bytes_eq(cfg_str(cfg, mw.kind), "retry") && (fixed_retry || (typed_middleware && !legacy_retry)) &&
        !set_fixed_retry_policy(mw, fixed_retries, fixed_interval_ms) { return false; }
    cfg.middlewares.push(mw);
    return true;
}

fn parse_managed_block(text: const u8[:], start: i64, end: i64, cfg: GatewayConfig&) -> bool {
    var p = start;
    while p < end {
        p = skip_ws_and_comments(text, p);
        if p >= end { break; }
        let key, knp = read_acl_ident(text, p);
        if key.len == 0 { return false; }
        p = skip_ws_and_comments(text, knp);
        if p < end && text[p] == '{' {
            let b_end = find_matching_brace(text, p);
            if b_end < 0 || b_end > end { return false; }
            var sp = p + 1;
            while sp < b_end {
                sp = skip_ws_and_comments(text, sp);
                if sp >= b_end { break; }
                let sk, sknp = read_acl_ident(text, sp);
                sp = skip_ws_and_comments(text, sknp);
                if sp >= b_end || text[sp] != '=' { return false; }
                sp++;
                var tmp: u8[>..] = [];
                let val, vnp, vok = parse_acl_value_str(text, sp, tmp);
                if !vok { return false; }
                if bytes_eq(key, "usage_spool") {
                    if bytes_eq(sk, "directory") { cfg.usage_dir = arena_push(cfg.buf, val); }
                    else if bytes_eq(sk, "max_bytes") {
                        let maximum, valid = parse_i64_slice(val);
                        if !valid || maximum < 1024 * 1024 { return false; }
                        cfg.managed_usage_max_bytes = maximum;
                    }
                    else if bytes_eq(sk, "cloud_ingest_endpoint") { cfg.cloud_ingest_endpoint = arena_push(cfg.buf, val); }
                    else if bytes_eq(sk, "cloud_ingest_token_env") { cfg.cloud_ingest_token_env = arena_push(cfg.buf, val); }
                    else if bytes_eq(sk, "cloud_ingest_server_ca_file") { cfg.cloud_ingest_ca_file = arena_push(cfg.buf, val); }
                    else if bytes_eq(sk, "cloud_ingest_client_identity_file") { cfg.cloud_ingest_client_identity = arena_push(cfg.buf, val); }
                } else if bytes_eq(key, "platform") {
                    cfg.managed_platform_configured = true;
                    if bytes_eq(sk, "signing_key_file") { cfg.signing_key_file = arena_push(cfg.buf, val); }
                    else if bytes_eq(sk, "signing_kid") { cfg.signing_kid = arena_push(cfg.buf, val); }
                    else if bytes_eq(sk, "issuer") { cfg.issuer = arena_push(cfg.buf, val); }
                    else if bytes_eq(sk, "budget_state_file") { cfg.budget_state_file = arena_push(cfg.buf, val); }
                    else if bytes_eq(sk, "mcp_session_key_file") { cfg.mcp_session_key_file = arena_push(cfg.buf, val); }
                    else if bytes_eq(sk, "delegation_verification_key_file") { cfg.delegation_verification_key_file = arena_push(cfg.buf, val); }
                    else if bytes_eq(sk, "audit_receipt_endpoint") { cfg.audit_receipt_endpoint = arena_push(cfg.buf, val); }
                    else if bytes_eq(sk, "revocation_max_age_sec") {
                        let rv, rok = parse_i64_slice(val);
                        if rok && rv >= 0 { cfg.revocation_max_age_sec = rv; }
                    }
                }
                sp = vnp;
            }
            p = b_end + 1;
        } else if p < end && text[p] == '=' {
            p++;
            var tmp: u8[>..] = [];
            let val, vnp, vok = parse_acl_value_str(text, p, tmp);
            if !vok { return false; }
            if bytes_eq(key, "gateway_id") { cfg.gateway_id = arena_push(cfg.buf, val); }
            else if bytes_eq(key, "state_file") { cfg.state_file = arena_push(cfg.buf, val); }
            p = vnp;
        } else {
            return false;
        }
    }
    return true;
}

fn parse_management_block(text: const u8[:], start: i64, end: i64, cfg: GatewayConfig&) -> bool {
    var p = start;
    while p < end {
        p = skip_ws_and_comments(text, p);
        if p >= end { break; }
        let key, knp = read_acl_ident(text, p);
        if key.len == 0 { return false; }
        p = skip_ws_and_comments(text, knp);
        if p < end && text[p] == '{' && bytes_eq(key, "tls") {
            let b_end = find_matching_brace(text, p);
            if b_end < 0 || b_end > end { return false; }
            cfg.management_tls_configured = true;
            var tp = p + 1;
            while tp < b_end {
                tp = skip_ws_and_comments(text, tp);
                if tp >= b_end { break; }
                let tk, tknp = read_acl_ident(text, tp);
                tp = skip_ws_and_comments(text, tknp);
                if tp >= b_end || text[tp] != '=' { return false; }
                tp++;
                var tmp: u8[>..] = [];
                let val, vnp, vok = parse_acl_value_str(text, tp, tmp);
                if !vok { return false; }
                if bytes_eq(tk, "cert_file") { cfg.management_cert_file = arena_push(cfg.buf, val); }
                else if bytes_eq(tk, "key_file") { cfg.management_key_file = arena_push(cfg.buf, val); }
                else if bytes_eq(tk, "client_ca_file") { cfg.management_client_ca = arena_push(cfg.buf, val); }
                else if bytes_eq(tk, "min_version") { cfg.management_tls_min_version = arena_push(cfg.buf, val); }
                else if bytes_eq(tk, "require_client_cert") { cfg.management_require_mtls = bytes_eq(val, "true"); }
                tp = vnp;
            }
            p = b_end + 1;
        } else if p < end && text[p] == '=' {
            p++;
            p = skip_ws_and_comments(text, p);
            if p < end && text[p] == '[' {
                if bytes_eq(key, "allowed_ips") {
                    p++;
                    cfg.management_allowed_ip_count = 0;
                    cfg.management_allowed_ips_configured = true;
                    loop {
                        p = skip_ws_and_comments(text, p);
                        if p >= end { return false; }
                        if text[p] == ']' { p++; break; }
                        var tmp: u8[>..] = [];
                        let val, next_p, ok = parse_acl_value_str(text, p, tmp);
                        if !ok { return false; }
                        if cfg.management_allowed_ip_count >= 16 { return false; }
                        cfg.management_allowed_ips[cfg.management_allowed_ip_count] = arena_push(cfg.buf, val);
                        cfg.management_allowed_ip_count++;
                        p = next_p;
                    }
                } else {
                    let np, ok = skip_acl_value(text, p);
                    if !ok { return false; }
                    p = np;
                }
            } else {
                var tmp: u8[>..] = [];
                let val, vnp, vok = parse_acl_value_str(text, p, tmp);
                if !vok { return false; }
                if bytes_eq(key, "enabled") { cfg.management_enabled = bytes_eq(val, "true"); }
                else if bytes_eq(key, "address") { cfg.management_address = arena_push(cfg.buf, val); }
                else if bytes_eq(key, "path_prefix") { cfg.management_prefix = arena_push(cfg.buf, val); }
                else if bytes_eq(key, "auth_token_env") { cfg.management_token_env = arena_push(cfg.buf, val); }
                else if bytes_eq(key, "auth_token") { cfg.management_token = arena_push(cfg.buf, val); }
                p = vnp;
            }
        } else {
            return false;
        }
    }
    return true;
}

fn parse_providers_block(text: const u8[:], start: i64, end: i64, cfg: GatewayConfig&) -> bool {
    var p = start;
    while p < end {
        p = skip_ws_and_comments(text, p);
        if p >= end { break; }
        let key, knp = read_acl_ident(text, p);
        if key.len == 0 { return false; }
        p = skip_ws_and_comments(text, knp);
        if p >= end || text[p] != '{' { return false; }
        let b_end = find_matching_brace(text, p);
        if b_end < 0 || b_end > end { return false; }
        var bp = p + 1;
        if bytes_eq(key, "file") {
            cfg.file_provider_enabled = true;
            while bp < b_end {
                bp = skip_ws_and_comments(text, bp);
                if bp >= b_end { break; }
                let fk, fknp = read_acl_ident(text, bp);
                if fk.len == 0 { return false; }
                bp = skip_ws_and_comments(text, fknp);
                if bp >= b_end || text[bp] != '=' { return false; }
                bp++;
                var tmp: u8[>..] = [];
                let fv, vnp, vok = parse_acl_value_str(text, bp, tmp);
                if !vok { return false; }
                if bytes_eq(fk, "directory") || bytes_eq(fk, "dir") {
                    cfg.file_provider_dir = arena_push(cfg.buf, fv);
                } else if bytes_eq(fk, "watch") {
                    cfg.file_provider_watch = bytes_eq(fv, "true");
                }
                bp = vnp;
            }
        } else if bytes_eq(key, "discovery") {
            cfg.discovery_enabled = true;
            while bp < b_end {
                bp = skip_ws_and_comments(text, bp);
                if bp >= b_end { break; }
                let dk, dknp = read_acl_ident(text, bp);
                if dk.len == 0 { return false; }
                bp = skip_ws_and_comments(text, dknp);
                if bytes_eq(dk, "seed") && bp < b_end && text[bp] == '{' {
                    let sb_end = find_matching_brace(text, bp);
                    if sb_end < 0 || sb_end > b_end { return false; }
                    var sp = bp + 1;
                    while sp < sb_end {
                        sp = skip_ws_and_comments(text, sp);
                        if sp >= sb_end { break; }
                        let sk, sknp = read_acl_ident(text, sp);
                        sp = skip_ws_and_comments(text, sknp);
                        if sp >= sb_end || text[sp] != '=' { return false; }
                        sp++;
                        var tmp: u8[>..] = [];
                        let sv, vnp, vok = parse_acl_value_str(text, sp, tmp);
                        if !vok { return false; }
                        if bytes_eq(sk, "url") && sv.len > 0 && cfg.discovery_seed_count < 16 {
                            cfg.discovery_seeds[cfg.discovery_seed_count] = arena_push(cfg.buf, sv);
                            cfg.discovery_seed_count++;
                        }
                        sp = vnp;
                    }
                    bp = sb_end + 1;
                } else if bp < b_end && text[bp] == '=' {
                    bp++;
                    bp = skip_ws_and_comments(text, bp);
                    if bytes_eq(dk, "seeds") && bp < b_end && text[bp] == '[' {
                        bp++;
                        loop {
                            bp = skip_ws_and_comments(text, bp);
                            if bp >= b_end { return false; }
                            if text[bp] == ']' { bp++; break; }
                            if text[bp] == '{' {
                                let sb_end = find_matching_brace(text, bp);
                                if sb_end < 0 || sb_end > b_end { return false; }
                                var sp = bp + 1;
                                while sp < sb_end {
                                    sp = skip_ws_and_comments(text, sp);
                                    if sp >= sb_end { break; }
                                    let sk, sknp = read_acl_ident(text, sp);
                                    sp = skip_ws_and_comments(text, sknp);
                                    if sp >= sb_end || text[sp] != '=' { return false; }
                                    sp++;
                                    var tmp: u8[>..] = [];
                                    let sv, vnp, vok = parse_acl_value_str(text, sp, tmp);
                                    if !vok { return false; }
                                    if bytes_eq(sk, "url") && sv.len > 0 && cfg.discovery_seed_count < 16 {
                                        cfg.discovery_seeds[cfg.discovery_seed_count] = arena_push(cfg.buf, sv);
                                        cfg.discovery_seed_count++;
                                    }
                                    sp = vnp;
                                }
                                bp = sb_end + 1;
                            } else {
                                var tmp: u8[>..] = [];
                                let sv, vnp, vok = parse_acl_value_str(text, bp, tmp);
                                if !vok { return false; }
                                if sv.len > 0 && cfg.discovery_seed_count < 16 {
                                    cfg.discovery_seeds[cfg.discovery_seed_count] = arena_push(cfg.buf, sv);
                                    cfg.discovery_seed_count++;
                                }
                                bp = vnp;
                            }
                        }
                    } else {
                        var tmp: u8[>..] = [];
                        let dv, vnp, vok = parse_acl_value_str(text, bp, tmp);
                        if !vok { return false; }
                        if bytes_eq(dk, "poll_interval_secs") {
                            let iv, iok = parse_i64_slice(dv);
                            if iok { cfg.discovery_poll_interval_secs = iv; }
                        } else if bytes_eq(dk, "timeout_secs") {
                            let iv, iok = parse_i64_slice(dv);
                            if iok { cfg.discovery_timeout_secs = iv; }
                        }
                        bp = vnp;
                    }
                } else {
                    return false;
                }
            }
        } else if bytes_eq(key, "kubernetes") {
            cfg.kubernetes_enabled = true;
            while bp < b_end {
                bp = skip_ws_and_comments(text, bp);
                if bp >= b_end { break; }
                let field, after = read_acl_ident(text, bp);
                bp = skip_ws_and_comments(text, after);
                if field.len == 0 || bp >= b_end || text[bp] != '=' { return false; }
                var parsed: u8[>..] = [];
                let value, next, valid = parse_acl_value_str(text, bp + 1, parsed);
                if !valid { return false; }
                if bytes_eq(field, "namespace") { cfg.kubernetes_namespace = arena_push(cfg.buf, value); }
                else if bytes_eq(field, "label_selector") { cfg.kubernetes_label_selector = arena_push(cfg.buf, value); }
                else if bytes_eq(field, "watch_interval_secs") {
                    let seconds, parsed_ok = parse_i64_slice(value);
                    if !parsed_ok { return false; }
                    cfg.kubernetes_watch_interval_secs = seconds;
                } else if bytes_eq(field, "ingress_route_crd") || bytes_eq(field, "gateway_api") {
                    if !bytes_eq(value, "true") && !bytes_eq(value, "false") { return false; }
                    if bytes_eq(field, "ingress_route_crd") { cfg.kubernetes_ingress_route_crd = bytes_eq(value, "true"); }
                    else { cfg.kubernetes_gateway_api = bytes_eq(value, "true"); }
                }
                bp = next;
            }
        } else if bytes_eq(key, "docker") {
            cfg.docker_enabled = true;
            while bp < b_end {
                bp = skip_ws_and_comments(text, bp);
                if bp >= b_end { break; }
                let dk, dknp = read_acl_ident(text, bp);
                if dk.len == 0 { return false; }
                bp = skip_ws_and_comments(text, dknp);
                if bp >= b_end || text[bp] != '=' { return false; }
                bp++;
                var tmp: u8[>..] = [];
                let dv, vnp, vok = parse_acl_value_str(text, bp, tmp);
                if !vok { return false; }
                if bytes_eq(dk, "host") {
                    cfg.docker_host = arena_push(cfg.buf, dv);
                } else if bytes_eq(dk, "label_prefix") {
                    cfg.docker_label_prefix = arena_push(cfg.buf, dv);
                } else if bytes_eq(dk, "poll_interval_secs") {
                    let iv, iok = parse_i64_slice(dv);
                    if iok { cfg.docker_poll_interval_secs = iv; }
                }
                bp = vnp;
            }
        }
        p = b_end + 1;
    }
    return true;
}

fn docker_host_eff(cfg: GatewayConfig&) -> const u8[:] {
    let h = cfg_str(cfg, cfg.docker_host);
    if h.len == 0 { return "/var/run/docker.sock"; }
    return h;
}

fn docker_prefix_eff(cfg: GatewayConfig&) -> const u8[:] {
    let p = cfg_str(cfg, cfg.docker_label_prefix);
    if p.len == 0 { return "a3s"; }
    return p;
}

fn parse_worker_phase_bit(s: const u8[:]) -> i64 {
    if bytes_eq(s, "aggregated") { return 1; }
    if bytes_eq(s, "prefill") { return 2; }
    if bytes_eq(s, "decode") { return 4; }
    return 0;
}

fn find_inference_worker_index(cfg: GatewayConfig&, unit_id: const u8[:]) -> i64 {
    for i in cfg.inference_workers.len {
        if bytes_eq(cfg_str(cfg, cfg.inference_workers[i].unit_id), unit_id) {
            return i;
        }
    }
    return -1;
}

fn upsert_inference_worker(cfg: GatewayConfig&, w: InferenceWorkerCfg) {
    let uid = cfg_str(cfg, w.unit_id);
    let idx = find_inference_worker_index(cfg, uid);
    if idx >= 0 {
        cfg.inference_workers[idx] = w;
    } else {
        cfg.inference_workers.push(w);
    }
}

fn parse_worker_phase_acl_list(text: const u8[:], start: i64, end: i64, out_mask: i64&, out_err: bool&, out_next: i64&) -> bool {
    var p = skip_ws_and_comments(text, start);
    if p >= end || text[p] != '[' { return false; }
    p++;
    out_mask = 0;
    loop {
        p = skip_ws_and_comments(text, p);
        if p >= end { return false; }
        if text[p] == ']' { out_next = p + 1; return true; }
        var tmp: u8[>..] = [];
        let pv, pnp, pok = parse_acl_value_str(text, p, tmp);
        if !pok { return false; }
        let bit = parse_worker_phase_bit(pv);
        if bit == 0 || (out_mask & bit) != 0 {
            out_err = true;
        } else {
            out_mask = out_mask | bit;
        }
        p = pnp;
    }
}

fn parse_inference_worker_block(text: const u8[:], unit_id: const u8[:], start: i64, end: i64, cfg: GatewayConfig&) -> bool {
    var w = InferenceWorkerCfg { unit_id: arena_push(cfg.buf, unit_id), .. };
    var p = start;
    while p < end {
        p = skip_ws_and_comments(text, p);
        if p >= end { break; }
        let key, knp = read_acl_ident(text, p);
        if key.len == 0 { return false; }
        p = skip_ws_and_comments(text, knp);
        if p >= end || text[p] != '=' { return false; }
        p++;
        p = skip_ws_and_comments(text, p);
        if p < end && text[p] == '[' {
            if bytes_eq(key, "phases") {
                var pm: i64 = 0;
                var pe = false;
                var n_p: i64 = 0;
                if !parse_worker_phase_acl_list(text, p, end, pm, pe, n_p) { return false; }
                w.phases_mask = pm;
                if pe { w.phase_error = true; }
                p = n_p;
            } else if bytes_eq(key, "ready_phases") {
                var rm: i64 = 0;
                var re = false;
                var n_p: i64 = 0;
                if !parse_worker_phase_acl_list(text, p, end, rm, re, n_p) { return false; }
                w.ready_mask = rm;
                if re { w.phase_error = true; }
                p = n_p;
            } else {
                let n_p, ok = skip_acl_value(text, p);
                if !ok { return false; }
                p = n_p;
            }
        } else {
            var tmp: u8[>..] = [];
            let val, vnp, vok = parse_acl_value_str(text, p, tmp);
            if !vok { return false; }
            if bytes_eq(key, "target_id") { w.target_id = arena_push(cfg.buf, val); }
            else if bytes_eq(key, "schema") { w.schema = arena_push(cfg.buf, val); }
            else if bytes_eq(key, "worker_epoch") { w.worker_epoch = arena_push(cfg.buf, val); }
            else if bytes_eq(key, "execution_profile_sha256") { w.profile_sha256 = arena_push(cfg.buf, val); }
            else if bytes_eq(key, "transfer_health") { w.transfer_health = arena_push(cfg.buf, val); }
            else if bytes_eq(key, "prompt_cache_capable") { w.prompt_cache_capable = bytes_eq(val, "true"); }
            else if bytes_eq(key, "state_transfer_capable") { w.state_transfer_capable = bytes_eq(val, "true"); }
            else if bytes_eq(key, "prompt_cache_supported") { w.prompt_cache_supported = bytes_eq(val, "true"); }
            else if bytes_eq(key, "observed_at") {
                var ts: i64 = 0;
                if !parse_rfc3339(val, ts) { return false; }
                w.observed_at_us = ts;
            } else if bytes_eq(key, "expires_at") {
                var ts: i64 = 0;
                if !parse_rfc3339(val, ts) { return false; }
                w.expires_at_us = ts;
            } else {
                let iv, iok = parse_i64_slice(val);
                if iok {
                    if bytes_eq(key, "generation") { w.generation = iv; }
                    else if bytes_eq(key, "observation_generation") { w.observation_generation = iv; }
                    else if bytes_eq(key, "active_limit") { w.active_limit = iv; }
                    else if bytes_eq(key, "active") { w.active = iv; }
                    else if bytes_eq(key, "waiting") { w.waiting = iv; }
                    else if bytes_eq(key, "prompt_cache_entries") { w.prompt_cache_entries = iv; }
                    else if bytes_eq(key, "prompt_cache_capacity") { w.prompt_cache_capacity = iv; }
                    else if bytes_eq(key, "prompt_cache_pressure_basis_points") { w.prompt_cache_pressure_bp = iv; }
                    else if bytes_eq(key, "certified_latency_ms") { w.certified_latency_ms = iv; }
                }
            }
            p = vnp;
        }
    }
    upsert_inference_worker(cfg, w);
    return true;
}

fn parse_inference_policy_block(text: const u8[:], start: i64, end: i64, cfg: GatewayConfig&) -> bool {
    var p = start;
    while p < end {
        p = skip_ws_and_comments(text, p);
        if p >= end { break; }
        let key, knp = read_acl_ident(text, p);
        if key.len == 0 { return false; }
        p = skip_ws_and_comments(text, knp);
        if p < end && text[p] == '=' {
            p++;
            let n_p, ok = skip_acl_value(text, p);
            if !ok { return false; }
            p = n_p;
            continue;
        }
        var label_buf: u8[>..] = [];
        var has_label = false;
        if p < end && text[p] == '"' {
            let lnp, lok = read_acl_string(text, p, label_buf);
            if !lok { return false; }
            has_label = true;
            p = skip_ws_and_comments(text, lnp);
        }
        if p >= end || text[p] != '{' { return false; }
        let b_end = find_matching_brace(text, p);
        if b_end < 0 || b_end > end { return false; }
        if bytes_eq(key, "workers") || bytes_eq(key, "worker") {
            if !has_label { return false; }
            if !parse_inference_worker_block(text, label_buf, p + 1, b_end, cfg) {
                return false;
            }
        }
        p = b_end + 1;
    }
    return true;
}

fn parse_worker_phase_json_arr(arr_n: json::Node?, out_mask: i64&, out_err: bool&) -> bool {
    if !arr_n { return false; }
    out_mask = 0;
    var el = arr_n.first;
    while el {
        let s, ok = json::as_string(el);
        if !ok { return false; }
        let bit = parse_worker_phase_bit(s);
        if bit == 0 || (out_mask & bit) != 0 {
            out_err = true;
        } else {
            out_mask = out_mask | bit;
        }
        el .= el.next;
    }
    return true;
}

fn parse_inference_workers_json_map(cfg: GatewayConfig&, map: json::Node?, err: u8[>..]&) -> bool {
    if !map { return true; }
    var c = map.first;
    while c {
        let m_unit = c.key;
        let tgt = json::member(c, "target");
        if !tgt {
            err.append("inference worker missing target");
            return false;
        }
        let tid, tid_ok = json::as_string(json::member(tgt, "target_id"));
        let uid, uid_ok = json::as_string(json::member(tgt, "unit_id"));
        let gen, gen_ok = json::as_i64(json::member(tgt, "generation"));
        if !tid_ok || !uid_ok || !gen_ok {
            err.append("inference worker has incomplete target");
            return false;
        }
        if !bytes_eq(m_unit, uid) {
            err.append("inference worker key does not match target.unit_id");
            return false;
        }
        let schema, sch_ok = json::as_string(json::member(c, "schema"));
        let epoch, ep_ok = json::as_string(json::member(c, "worker_epoch"));
        let obs_gen, og_ok = json::as_i64(json::member(c, "observation_generation"));
        let obs_s, os_ok = json::as_string(json::member(c, "observed_at"));
        let exp_s, ex_ok = json::as_string(json::member(c, "expires_at"));
        let th, th_ok = json::as_string(json::member(c, "transfer_health"));
        if !sch_ok || !ep_ok || !og_ok || !os_ok || !ex_ok || !th_ok {
            err.append("inference worker missing required metadata");
            return false;
        }
        var obs_us: i64 = 0;
        var exp_us: i64 = 0;
        if !parse_rfc3339(obs_s, obs_us) || !parse_rfc3339(exp_s, exp_us) {
            err.append("inference worker has invalid RFC3339 timestamp");
            return false;
        }
        var pm: i64 = 0;
        var rm: i64 = 0;
        var pe = false;
        if !parse_worker_phase_json_arr(json::member(c, "phases"), pm, pe)
            || !parse_worker_phase_json_arr(json::member(c, "ready_phases"), rm, pe)
        {
            err.append("inference worker has invalid phases array");
            return false;
        }
        let pcc, pcc_ok = json::as_bool(json::member(c, "prompt_cache_capable"));
        let stc, stc_ok = json::as_bool(json::member(c, "state_transfer_capable"));
        let pcs, pcs_ok = json::as_bool(json::member(c, "prompt_cache_supported"));
        let act, act_ok = json::as_i64(json::member(c, "active"));
        let wait, wait_ok = json::as_i64(json::member(c, "waiting"));
        let pce, pce_ok = json::as_i64(json::member(c, "prompt_cache_entries"));
        let pcp, pcp_ok = json::as_i64(json::member(c, "prompt_cache_capacity"));
        let pcbp, pcbp_ok = json::as_i64(json::member(c, "prompt_cache_pressure_basis_points"));
        if !pcc_ok || !stc_ok || !pcs_ok || !act_ok || !wait_ok || !pce_ok || !pcp_ok || !pcbp_ok {
            err.append("inference worker missing required counter/capability fields");
            return false;
        }
        var w = InferenceWorkerCfg {
            unit_id: arena_push(cfg.buf, uid),
            target_id: arena_push(cfg.buf, tid),
            generation: gen,
            schema: arena_push(cfg.buf, schema),
            worker_epoch: arena_push(cfg.buf, epoch),
            profile_sha256: Span { .. },
            observation_generation: obs_gen,
            observed_at_us: obs_us,
            expires_at_us: exp_us,
            phases_mask: pm,
            ready_mask: rm,
            phase_error: pe,
            prompt_cache_capable: pcc,
            state_transfer_capable: stc,
            active_limit: -1,
            active: act,
            waiting: wait,
            prompt_cache_supported: pcs,
            prompt_cache_entries: pce,
            prompt_cache_capacity: pcp,
            prompt_cache_pressure_bp: pcbp,
            transfer_health: arena_push(cfg.buf, th),
            certified_latency_ms: -1,
        };
        let psha, psha_ok = json::as_string(json::member(c, "execution_profile_sha256"));
        if psha_ok { w.profile_sha256 = arena_push(cfg.buf, psha); }
        let alim, alim_ok = json::as_i64(json::member(c, "active_limit"));
        if alim_ok { w.active_limit = alim; }
        let clat, clat_ok = json::as_i64(json::member(c, "certified_latency_ms"));
        if clat_ok { w.certified_latency_ms = clat; }

        upsert_inference_worker(cfg, w);
        c .= c.next;
    }
    return true;
}

fn cache_pressure_bp(entries: i64, capacity: i64) -> i64 {
    if capacity <= 0 {
        return if entries == 0 { 0 } else { 10000 };
    }
    if entries <= 0 { return 0; }
    if entries >= capacity { return 10000; }
    // Inputs are bounded to 2^53-1. Four decimal digits keep each
    // intermediate below ten times capacity, even for near-full caches.
    var remainder = entries;
    var pressure: i64 = 0;
    for _ in 4 {
        remainder *= 10;
        pressure = pressure * 10 + remainder / capacity;
        remainder = remainder % capacity;
    }
    return pressure;
}

fn valid_env_var_name(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 128 { return false; }
    let c0 = s[0];
    if !((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_') { return false; }
    for i in 1..s.len {
        let c = s[i];
        if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
            return false;
        }
    }
    return true;
}

fn is_lower_hex_64(s: const u8[:]) -> bool {
    if s.len != 64 { return false; }
    for i in 64 {
        let c = s[i];
        if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
            return false;
        }
    }
    return true;
}

fn validate_inference_worker(
    cfg: GatewayConfig&,
    w: InferenceWorkerCfg&,
    check_freshness: bool,
    now_us: i64,
    err: u8[>..]&,
) -> bool {
    let max_exact: i64 = 9007199254740991;
    let uid = cfg_str(cfg, w.unit_id);
    if uid.len == 0 || uid.len > 128 {
        err.append("inference worker unit_id empty or too long");
        return false;
    }
    for i in uid.len {
        let c = uid[i];
        if c <= 32 || c == 127 {
            err.append("inference worker unit_id contains whitespace or control bytes");
            return false;
        }
    }
    if w.generation < 1 {
        err.append("inference worker target generation must be positive");
        return false;
    }
    var uuid_tmp: u8[>..] = [];
    if !canonical_uuid_str(cfg_str(cfg, w.target_id), uuid_tmp) {
        err.append("inference worker target_id must be a non-nil canonical UUID");
        return false;
    }
    uuid_tmp.clear();
    if !canonical_uuid_str(cfg_str(cfg, w.worker_epoch), uuid_tmp) {
        err.append("inference worker worker_epoch must be a non-nil canonical UUID");
        return false;
    }
    if !bytes_eq(cfg_str(cfg, w.schema), "a3s.power.worker-observation.v1") {
        err.append("inference worker uses unsupported observation schema");
        return false;
    }
    if w.observation_generation < 1 || w.observation_generation > max_exact {
        err.append("inference worker observation_generation out of range");
        return false;
    }
    let psha = cfg_str(cfg, w.profile_sha256);
    if psha.len > 0 && !is_lower_hex_64(psha) {
        err.append("inference worker execution_profile_sha256 invalid");
        return false;
    }
    let validity = w.expires_at_us - w.observed_at_us;
    if validity <= 0 || validity > 300 * 1000000 {
        err.append("inference worker validity window invalid");
        return false;
    }
    if check_freshness {
        if w.expires_at_us <= now_us || w.observed_at_us > now_us + 30 * 1000000 {
            err.append("inference worker observation expired or too far in future");
            return false;
        }
    }
    if w.phase_error || w.phases_mask == 0 || (w.ready_mask & (~w.phases_mask)) != 0 {
        err.append("inference worker has invalid phases or ready_phases");
        return false;
    }
    if w.active < 0 || w.active > max_exact || w.waiting < 0 || w.waiting > max_exact {
        err.append("inference worker active/waiting counter invalid");
        return false;
    }
    if w.active_limit != -1 {
        if w.active_limit <= 0 || w.active_limit > max_exact || w.active > w.active_limit {
            err.append("inference worker active_limit constraint violated");
            return false;
        }
    }
    if w.prompt_cache_entries < 0 || w.prompt_cache_entries > max_exact
        || w.prompt_cache_capacity < 0 || w.prompt_cache_capacity > max_exact
        || w.prompt_cache_entries > w.prompt_cache_capacity
        || w.prompt_cache_pressure_bp != cache_pressure_bp(w.prompt_cache_entries, w.prompt_cache_capacity)
        || w.prompt_cache_capable != w.prompt_cache_supported
        || (!w.prompt_cache_capable && (w.prompt_cache_entries != 0 || w.prompt_cache_capacity != 0))
    {
        err.append("inference worker has inconsistent prompt-cache pressure");
        return false;
    }
    let th = cfg_str(cfg, w.transfer_health);
    if !bytes_eq(th, "unsupported") && !bytes_eq(th, "ready") && !bytes_eq(th, "degraded") && !bytes_eq(th, "unavailable") {
        err.append("inference worker has unknown transfer_health");
        return false;
    }
    let is_unsup = bytes_eq(th, "unsupported");
    if w.state_transfer_capable == is_unsup {
        err.append("inference worker has inconsistent transfer capability");
        return false;
    }
    if w.certified_latency_ms != -1 && (w.certified_latency_ms <= 0 || w.certified_latency_ms > 3600000) {
        err.append("inference worker certified_latency_ms out of bounds");
        return false;
    }
    return true;
}

fn append_worker_phases_acl(mask: i64, out: u8[>..]&) {
    out.push('[');
    var first = true;
    if (mask & 1) != 0 {
        out.append("\"aggregated\"");
        first = false;
    }
    if (mask & 2) != 0 {
        if !first { out.push(','); }
        out.append("\"prefill\"");
        first = false;
    }
    if (mask & 4) != 0 {
        if !first { out.push(','); }
        out.append("\"decode\"");
    }
    out.push(']');
}

fn render_inference_workers_acl(cfg: GatewayConfig&, out: u8[>..]&) {
    out.clear();
    if cfg.inference_workers.len == 0 { return; }
    out.append("inference {\n");
    for i in cfg.inference_workers.len {
        let w .= cfg.inference_workers[i];
        out.append("  workers ");
        write_json_string(out, cfg_str(cfg, w.unit_id));
        out.append(" {\n    target_id = ");
        write_json_string(out, cfg_str(cfg, w.target_id));
        out.append("\n    generation = ");
        format(out, w.generation);
        out.append("\n    schema = ");
        write_json_string(out, cfg_str(cfg, w.schema));
        out.append("\n    worker_epoch = ");
        write_json_string(out, cfg_str(cfg, w.worker_epoch));
        let psha = cfg_str(cfg, w.profile_sha256);
        if psha.len > 0 {
            out.append("\n    execution_profile_sha256 = ");
            write_json_string(out, psha);
        }
        out.append("\n    observation_generation = ");
        format(out, w.observation_generation);
        var obs_s: u8[>..] = [];
        format_rfc3339(w.observed_at_us, obs_s);
        out.append("\n    observed_at = ");
        write_json_string(out, obs_s);
        var exp_s: u8[>..] = [];
        format_rfc3339(w.expires_at_us, exp_s);
        out.append("\n    expires_at = ");
        write_json_string(out, exp_s);
        out.append("\n    phases = ");
        append_worker_phases_acl(w.phases_mask, out);
        out.append("\n    ready_phases = ");
        append_worker_phases_acl(w.ready_mask, out);
        out.append("\n    prompt_cache_capable = ");
        out.append(if w.prompt_cache_capable { "true" } else { "false" });
        out.append("\n    state_transfer_capable = ");
        out.append(if w.state_transfer_capable { "true" } else { "false" });
        if w.active_limit >= 0 {
            out.append("\n    active_limit = ");
            format(out, w.active_limit);
        }
        out.append("\n    active = ");
        format(out, w.active);
        out.append("\n    waiting = ");
        format(out, w.waiting);
        out.append("\n    prompt_cache_supported = ");
        out.append(if w.prompt_cache_supported { "true" } else { "false" });
        out.append("\n    prompt_cache_entries = ");
        format(out, w.prompt_cache_entries);
        out.append("\n    prompt_cache_capacity = ");
        format(out, w.prompt_cache_capacity);
        out.append("\n    prompt_cache_pressure_basis_points = ");
        format(out, w.prompt_cache_pressure_bp);
        out.append("\n    transfer_health = ");
        write_json_string(out, cfg_str(cfg, w.transfer_health));
        if w.certified_latency_ms >= 0 {
            out.append("\n    certified_latency_ms = ");
            format(out, w.certified_latency_ms);
        }
        out.append("\n  }\n");
    }
    out.append("}\n");
}

fn parse_acl_config(text: const u8[:], cfg: GatewayConfig&, err: u8[>..]&) -> bool {
    var p: i64 = 0;
    var inference_body = Span { .. };
    var inference_blocks = 0;
    var inference_labeled = false;
    while p < text.len {
        p = skip_ws_and_comments(text, p);
        if p >= text.len { break; }
        let kind, knp = read_acl_ident(text, p);
        if kind.len == 0 {
            err.append("expected top-level .acl block identifier");
            return false;
        }
        p = skip_ws_and_comments(text, knp);
        var label_buf: u8[>..] = [];
        var has_label = false;
        if p < text.len && text[p] == '"' {
            let lnp, lok = read_acl_string(text, p, label_buf);
            if !lok {
                err.append("unterminated block label string in .acl");
                return false;
            }
            has_label = true;
            p = skip_ws_and_comments(text, lnp);
        }
        if p >= text.len || text[p] != '{' {
            err.append("expected '{' after .acl block header");
            return false;
        }
        let b_end = find_matching_brace(text, p);
        if b_end < 0 {
            err.append("unclosed '{' block in .acl");
            return false;
        }
        let b_start = p + 1;
        if (bytes_eq(kind, "entrypoints") || bytes_eq(kind, "entrypoint")) && has_label {
            if !parse_entrypoint_block(text, label_buf, b_start, b_end, cfg) {
                err.append("invalid entrypoints block");
                return false;
            }
        } else if (bytes_eq(kind, "routers") || bytes_eq(kind, "router")) && has_label {
            if !parse_router_block(text, label_buf, b_start, b_end, cfg) {
                err.append("invalid routers block");
                return false;
            }
        } else if (bytes_eq(kind, "services") || bytes_eq(kind, "service")) && has_label {
            if !parse_service_block(text, label_buf, b_start, b_end, cfg) {
                err.append("invalid services block");
                return false;
            }
        } else if (bytes_eq(kind, "middlewares") || bytes_eq(kind, "middleware")) && has_label {
            if !parse_middleware_block(text, label_buf, b_start, b_end, cfg) {
                err.append("invalid middlewares block");
                return false;
            }
        } else if bytes_eq(kind, "managed") {
            if !parse_managed_block(text, b_start, b_end, cfg) {
                err.append("invalid managed block");
                return false;
            }
        } else if bytes_eq(kind, "management") {
            if !parse_management_block(text, b_start, b_end, cfg) {
                err.append("invalid management block");
                return false;
            }
        } else if bytes_eq(kind, "mode") {
            var mp = b_start;
            while mp < b_end {
                mp = skip_ws_and_comments(text, mp);
                if mp >= b_end { break; }
                let mk, mknp = read_acl_ident(text, mp);
                mp = skip_ws_and_comments(text, mknp);
                if mp < b_end && text[mp] == '=' {
                    mp++;
                    var tmp: u8[>..] = [];
                    let mv, vnp, vok = parse_acl_value_str(text, mp, tmp);
                    if !vok { err.append("invalid mode value"); return false; }
                    if bytes_eq(mk, "kind") { cfg.mode_kind = arena_push(cfg.buf, mv); }
                    mp = vnp;
                } else { err.append("invalid mode block"); return false; }
            }
        } else if bytes_eq(kind, "access_log") {
            var ap = b_start;
            while ap < b_end {
                ap = skip_ws_and_comments(text, ap);
                if ap >= b_end { break; }
                let ak, aknp = read_acl_ident(text, ap);
                ap = skip_ws_and_comments(text, aknp);
                if ap < b_end && text[ap] == '=' {
                    ap++;
                    var tmp: u8[>..] = [];
                    let av, vnp, vok = parse_acl_value_str(text, ap, tmp);
                    if !vok { err.append("invalid access_log value"); return false; }
                    if bytes_eq(ak, "enabled") { cfg.access_log_enabled = bytes_eq(av, "true"); }
                    else if bytes_eq(ak, "file") || bytes_eq(ak, "path") { cfg.access_log_file = arena_push(cfg.buf, av); }
                    else if bytes_eq(ak, "max_bytes") {
                        let limit, ok = parse_int(av, 10);
                        if !ok || limit <= 0 { err.append("access_log max_bytes must be positive"); return false; }
                        cfg.access_log_max_bytes = limit;
                    }
                    ap = vnp;
                } else { err.append("invalid access_log block"); return false; }
            }
        } else if bytes_eq(kind, "providers") {
            if !parse_providers_block(text, b_start, b_end, cfg) {
                err.append("invalid providers block");
                return false;
            }
        } else if bytes_eq(kind, "inference") {
            cfg.inference_policy_configured = true;
            inference_blocks++;
            inference_labeled = inference_labeled || has_label;
            inference_body = Span { off: b_start, len: b_end - b_start };
            if !parse_inference_policy_block(text, b_start, b_end, cfg) {
                err.append("invalid inference block");
                return false;
            }
        } else if bytes_eq(kind, "platform_policy") {
            if cfg.platform_policy_configured || has_label ||
                !platform_parse_policy_acl(text, Span { off: b_start, len: b_end - b_start }, cfg, err) {
                if err.len == 0 { err.append("invalid platform_policy block"); }
                return false;
            }
            cfg.platform_policy_configured = true;
        } else if bytes_eq(kind, "shutdown_timeout_secs") {
            let start = skip_ws_and_comments(text, b_start);
            if start < b_end {
                let key, next = read_acl_ident(text, start);
                let assignment = skip_ws_and_comments(text, next);
                if !bytes_eq(key, "shutdown_timeout_secs") || assignment >= b_end || text[assignment] != '=' {
                    err.append("invalid shutdown timeout");
                    return false;
                }
                var decoded: u8[>..] = [];
                let value, end, ok = parse_acl_value_str(text, assignment + 1, decoded);
                let seconds, valid = parse_uint(value);
                if !ok || !valid || skip_ws_and_comments(text, end) != b_end {
                    err.append("invalid shutdown timeout");
                    return false;
                }
                cfg.shutdown_timeout_secs = min(seconds, 2147483647) as! i64;
            }
        } else if bytes_eq(kind, "observability") {
            var op = b_start;
            while op < b_end {
                op = skip_ws_and_comments(text, op);
                if op >= b_end { break; }
                let ok_k, oknp = read_acl_ident(text, op);
                op = skip_ws_and_comments(text, oknp);
                if op < b_end && text[op] == '=' {
                    op++;
                    var tmp: u8[>..] = [];
                    let ov, vnp, vok = parse_acl_value_str(text, op, tmp);
                    if !vok { err.append("invalid observability value"); return false; }
                    if bytes_eq(ok_k, "metrics_enabled") { cfg.metrics_enabled = bytes_eq(ov, "true"); }
                    else if bytes_eq(ok_k, "access_log_enabled") { cfg.obs_access_log_enabled = bytes_eq(ov, "true"); }
                    else if bytes_eq(ok_k, "tracing_enabled") { cfg.tracing_enabled = bytes_eq(ov, "true"); }
                    op = vnp;
                } else { err.append("invalid observability block"); return false; }
            }
        }
        p = b_end + 1;
    }
    if cfg.inference_policy_configured && bytes_eq(cfg_str(cfg, cfg.mode_kind), "cloud-managed") &&
        (inference_blocks != 1 || inference_labeled || !parse_managed_inference_policy(text, inference_body, cfg)) {
        err.append("invalid cloud-managed inference policy");
        return false;
    }
    return true;
}

fn udp_json_positive_option(node: json::Node?, value: u64&) -> bool {
    if node {
        match node.val {
            Null => {},
            Int n => {
                if n.v <= 0 { return false; }
                value = n.v as u64;
            },
            _ => { return false; },
        }
    }
    return true;
}

// A dropped name can broaden a route or skip a required middleware.
fn parse_router_names(node: json::Node?, cfg: GatewayConfig&, names: Span[:], count: i64&) -> bool {
    if !node { return true; }
    match node.val {
        Arr => {},
        _ => { return false; },
    }
    var item = node.first;
    while item {
        let name, valid = json::as_string(item);
        if !valid || name.len == 0 || count >= names.len { return false; }
        names[count] = arena_push(cfg.buf, name);
        count++;
        item .= item.next;
    }
    return true;
}

fn parse_gateway_json(text: const u8[:], cfg: GatewayConfig&, err: u8[>..]&) -> bool {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, jerr = json::parse(text, doc, decoded);
    if !root {
        err.append(jerr);
        return false;
    }
    let gid, gok = json::as_string(json::member(root, "gateway_id"));
    if gok { cfg.gateway_id = arena_push(cfg.buf, gid); }
    let alog = json::member(root, "access_log");
    if alog {
        let aen, aen_ok = json::as_bool(json::member(alog, "enabled"));
        if aen_ok { cfg.access_log_enabled = aen; }
        let af, af_ok = json::as_string(json::member(alog, "file"));
        if af_ok { cfg.access_log_file = arena_push(cfg.buf, af); }
        if json::member(alog, "max_bytes") != null {
            let limit, ok = json::as_i64(json::member(alog, "max_bytes"));
            if !ok || limit <= 0 { err.append("access_log max_bytes must be positive"); return false; }
            cfg.access_log_max_bytes = limit;
        }
    }
    let obs = json::member(root, "observability");
    if obs {
        let me, mok = json::as_bool(json::member(obs, "metrics_enabled"));
        if mok { cfg.metrics_enabled = me; }
        let ale, alok = json::as_bool(json::member(obs, "access_log_enabled"));
        if alok { cfg.obs_access_log_enabled = ale; }
        let te, tok = json::as_bool(json::member(obs, "tracing_enabled"));
        if tok { cfg.tracing_enabled = te; }
    }
    let prov = json::member(root, "providers");
    if prov {
        let pf = json::member(prov, "file");
        if pf {
            cfg.file_provider_enabled = true;
            let pdir, pdok = json::as_string(json::member(pf, "directory"));
            if pdok { cfg.file_provider_dir = arena_push(cfg.buf, pdir); }
            let pw, pwok = json::as_bool(json::member(pf, "watch"));
            if pwok { cfg.file_provider_watch = pw; }
        }
        let pd = json::member(prov, "discovery");
        if pd {
            cfg.discovery_enabled = true;
            let pi, piok = json::as_i64(json::member(pd, "poll_interval_secs"));
            if piok { cfg.discovery_poll_interval_secs = pi; }
            let pt, ptok = json::as_i64(json::member(pd, "timeout_secs"));
            if ptok { cfg.discovery_timeout_secs = pt; }
            let pseeds = json::member(pd, "seeds");
            if pseeds {
                var sc = pseeds.first;
                while sc && cfg.discovery_seed_count < 16 {
                    let s_str, ss_ok = json::as_string(sc);
                    if ss_ok && s_str.len > 0 {
                        cfg.discovery_seeds[cfg.discovery_seed_count] = arena_push(cfg.buf, s_str);
                        cfg.discovery_seed_count++;
                    } else {
                        let s_url, su_ok = json::as_string(json::member(sc, "url"));
                        if su_ok && s_url.len > 0 {
                            cfg.discovery_seeds[cfg.discovery_seed_count] = arena_push(cfg.buf, s_url);
                            cfg.discovery_seed_count++;
                        }
                    }
                    sc .= sc.next;
                }
            }
        }
        let pdk = json::member(prov, "docker");
        if pdk {
            cfg.docker_enabled = true;
            let dh, dh_ok = json::as_string(json::member(pdk, "host"));
            if dh_ok { cfg.docker_host = arena_push(cfg.buf, dh); }
            let dlp, dlp_ok = json::as_string(json::member(pdk, "label_prefix"));
            if dlp_ok { cfg.docker_label_prefix = arena_push(cfg.buf, dlp); }
            let dpi, dpi_ok = json::as_i64(json::member(pdk, "poll_interval_secs"));
            if dpi_ok { cfg.docker_poll_interval_secs = dpi; }
        }
        let kube = json::member(prov, "kubernetes");
        if kube {
            cfg.kubernetes_enabled = true;
            let ns, known_ns = json::as_string(json::member(kube, "namespace"));
            let selector, selected = json::as_string(json::member(kube, "label_selector"));
            let interval, scheduled = json::as_i64(json::member(kube, "watch_interval_secs"));
            let crd, enabled = json::as_bool(json::member(kube, "ingress_route_crd"));
            let gateway_api, gateway_enabled = json::as_bool(json::member(kube, "gateway_api"));
            if known_ns { cfg.kubernetes_namespace = arena_push(cfg.buf, ns); }
            if selected { cfg.kubernetes_label_selector = arena_push(cfg.buf, selector); }
            if scheduled { cfg.kubernetes_watch_interval_secs = interval; }
            if enabled { cfg.kubernetes_ingress_route_crd = crd; }
            if gateway_enabled { cfg.kubernetes_gateway_api = gateway_api; }
        }
    }

    let eps = json::member(root, "entrypoints");
    if eps {
        var c = eps.first;
        while c {
            let addr, aok = json::as_string(json::member(c, "address"));
            let proto, pok = json::as_string(json::member(c, "protocol"));
            let tsvc, tok = json::as_string(json::member(c, "tcp_service"));
            let usvc, uok = json::as_string(json::member(c, "udp_service"));
            let gsvc, gsok = json::as_string(json::member(c, "service"));
            var udp_max: u64 = 0;
            var udp_timeout_secs: u64 = 0;
            if !udp_json_positive_option(json::member(c, "udp_max_sessions"), udp_max) ||
                !udp_json_positive_option(json::member(c, "udp_session_timeout_secs"), udp_timeout_secs) { return false; }
            if (udp_max > 0 || udp_timeout_secs > 0) && !bytes_eq(proto, "udp") { return false; }
            let utm, utok = json::as_i64(json::member(c, "udp_session_timeout_ms"));
            let mc, mcok = json::as_i64(json::member(c, "max_connections"));
            let h3_en, _ = json::as_bool(json::member(c, "http3"));
            let tls = json::member(c, "tls");
            var tls_source: json::Node? = null;
            tls_source .= c;
            if tls { tls_source .= tls; }
            let cs, cok = json::as_string(json::member(tls_source, "cert_file"));
            let ks, kok = json::as_string(json::member(tls_source, "key_file"));
            let ca, ca_ok = json::as_string(json::member(tls_source, "client_ca_file"));
            let mtls, _ = json::as_bool(json::member(tls_source, "require_client_cert"));
            let min_tls, min_ok = json::as_string(json::member(tls_source, "min_version"));
            if min_ok && !bytes_eq(min_tls, "1.2") && !bytes_eq(min_tls, "1.3") { return false; }
            let acme, _ = json::as_bool(json::member(tls_source, "acme"));
            let staging, _ = json::as_bool(json::member(tls_source, "acme_staging"));
            let email, _ = json::as_string(json::member(tls_source, "acme_email"));
            let storage, _ = json::as_string(json::member(tls_source, "acme_storage_path"));
            let dns = json::member(tls_source, "acme_domains");
            var names: u8[>..] = [];
            if dns {
                var domain_node = dns.first;
                while domain_node {
                    let name, ok = json::as_string(domain_node);
                    if !ok || !acme_domain_valid(name) { return false; }
                    names.append(name);
                    names.push('\n');
                    domain_node .= domain_node.next;
                }
            }
            var ep = EntrypointCfg {
                name: arena_push(cfg.buf, c.key),
                address: arena_push(cfg.buf, if aok { addr } else { "0.0.0.0:8080" }),
                protocol: arena_push(cfg.buf, if pok { proto } else { "http" }),
                tcp_service: arena_push(cfg.buf, if tok { tsvc } else if gsok { gsvc } else { "" }),
                udp_service: arena_push(cfg.buf, if uok { usvc } else if gsok { gsvc } else { "" }),
                udp_max_sessions: if udp_max > 0 { udp_max } else { UDP_DEFAULT_MAX_SESSIONS },
                udp_session_timeout_ms: if udp_timeout_secs > 0 { udp_seconds_to_millis(udp_timeout_secs) }
                    else if utok && utm > 0 { utm as u64 } else { UDP_DEFAULT_TIMEOUT_MS },
                cert_file: arena_push(cfg.buf, if cok { cs } else { "" }),
                key_file: arena_push(cfg.buf, if kok { ks } else { "" }),
                client_ca_file: arena_push(cfg.buf, if ca_ok { ca } else { "" }),
                require_client_cert: mtls,
                tls13: bytes_eq(min_tls, "1.3"),
                http3: h3_en,
                acme: acme,
                acme_staging: staging,
                acme_email: arena_push(cfg.buf, email),
                acme_domains: arena_push(cfg.buf, names),
                acme_storage_path: arena_push(cfg.buf, storage),
                sni_certs: [SniCertCfg { server_name: Span { .. }, cert_file: Span { .. }, key_file: Span { .. } }; 16],
                sni_cert_count: 0,
                allowed_ips: [Span { .. }; 16],
                allowed_ip_count: 0,
                max_connections: if mcok && mc >= 0 { mc } else { 0 },
            };
            let ep_aips = json::member(c, "allowed_ips");
            let ep_taips = json::member(c, "tcp_allowed_ips");
            let ep_ips_node = if ep_aips { ep_aips } else { ep_taips };
            if ep_ips_node {
                var eac = ep_ips_node.first;
                while eac && ep.allowed_ip_count < 16 {
                    let ip_s, ip_ok = json::as_string(eac);
                    if ip_ok && ip_s.len > 0 {
                        ep.allowed_ips[ep.allowed_ip_count] = arena_push(cfg.buf, ip_s);
                        ep.allowed_ip_count++;
                    }
                    eac .= eac.next;
                }
            }
            let snis = json::member(tls_source, "sni_certs");
            if snis {
                var sc = snis.first;
                while sc && ep.sni_cert_count < 16 {
                    let sname, snok = json::as_string(json::member(sc, "server_name"));
                    let scert, scok = json::as_string(json::member(sc, "cert_file"));
                    let skey, skok = json::as_string(json::member(sc, "key_file"));
                    if snok && scok && skok && sname.len > 0 && scert.len > 0 && skey.len > 0 {
                        ep.sni_certs[ep.sni_cert_count] = SniCertCfg {
                            server_name: arena_push(cfg.buf, sname),
                            cert_file: arena_push(cfg.buf, scert),
                            key_file: arena_push(cfg.buf, skey),
                        };
                        ep.sni_cert_count++;
                    }
                    sc .= sc.next;
                }
            }
            cfg.entrypoints.push(ep);
            c .= c.next;
        }
    }
    let svcs = json::member(root, "services");
    if svcs {
        var c = svcs.first;
        while c {
            var svc = ServiceCfg {
                name: arena_push(cfg.buf, c.key),
                strategy: arena_push(cfg.buf, "round_robin"),
                servers: [ServerCfg { url: Span { .. }, weight: 1 }; 16],
                server_count: 0,
                revisions: [RevisionCfg { .. }; 8],
                revision_count: 0,
                tls_ca_file: Span { .. },
                tls_client_cert_file: Span { .. },
                tls_client_key_file: Span { .. },
                health_path: Span { .. },
                sticky_cookie: Span { .. },
                static_root: Span { .. },
                spa_fallback: Span { .. },
                allowed_models: [Span { .. }; 16],
                allowed_model_count: 0,
            };
            let declared_balancer = json::member(c, "load_balancer");
            var lb: json::Node? = null;
            lb .= c;
            if declared_balancer { lb .= declared_balancer; }
            let st, stok = json::as_string(json::member(lb, "strategy"));
            if stok { svc.strategy = arena_push(cfg.buf, st); }
            for field in ["health_path", "health_check_path"] {
                let value = json::member(lb, field);
                if value {
                    let path, ok = json::as_string(value);
                    if !ok { err.append("invalid service health path"); return false; }
                    svc.health_path = arena_push(cfg.buf, path);
                }
            }
            for field in ["health_interval_ms", "health_check_interval_ms"] {
                let value = json::member(lb, field);
                if value {
                    let interval, ok = json::as_i64(value);
                    if !ok || interval <= 0 { err.append("invalid service health interval"); return false; }
                    svc.health_interval_ms = interval;
                }
            }
            for field in ["connect_timeout", "request_timeout", "stream_idle_timeout", "stream_total_timeout"] {
                let requested_timeout = json::member(lb, field);
                if requested_timeout {
                    let duration, valid = json::as_string(requested_timeout);
                    if !valid || !parse_service_timeout(field, duration, svc) {
                        err.append("invalid service ");
                        err.append(field);
                        return false;
                    }
                }
            }
            let sck, sckok = json::as_string(json::member(c, "sticky_cookie"));
            if sckok { svc.sticky_cookie = arena_push(cfg.buf, sck); }
            let sr, srok = json::as_string(json::member(c, "static_root"));
            if srok { svc.static_root = arena_push(cfg.buf, sr); }
            let spf, spfok = json::as_string(json::member(c, "spa_fallback"));
            if spfok { svc.spa_fallback = arena_push(cfg.buf, spf); }
            let smf, smfok = json::as_string(json::member(c, "static_manifest"));
            if smfok { svc.static_manifest = arena_push(cfg.buf, smf); }
            let spc, spcok = json::as_bool(json::member(c, "static_precompressed"));
            if spcok { svc.static_precompressed = spc; }
            let scb, scbok = json::as_i64(json::member(c, "static_cache_max_bytes"));
            if scbok && scb >= 0 { svc.static_cache_max_bytes = scb; }
            let dst = json::member(c, "distributed");
            if dst {
                let pu, puok = json::as_string(json::member(dst, "prefill_url"));
                if puok { svc.dist_prefill_url = arena_push(cfg.buf, pu); }
                let du, duok = json::as_string(json::member(dst, "decode_url"));
                if duok { svc.dist_decode_url = arena_push(cfg.buf, du); }
                let ps, psok = json::as_string(json::member(dst, "profile_sha256"));
                if psok { svc.dist_profile_sha256 = arena_push(cfg.buf, ps); }
                let fu, fuok = json::as_bool(json::member(dst, "fallback_to_unified"));
                if fuok { svc.dist_fallback_to_unified = fu; }
            }
            let fbs, fbok = json::as_string(json::member(c, "fallback_service"));
            if fbok { svc.fallback_service = arena_push(cfg.buf, fbs); }
            let fo = json::member(c, "failover");
            if fo {
                let fos, fook = json::as_string(json::member(fo, "service"));
                if fook { svc.failover_service = arena_push(cfg.buf, fos); }
            }
            let tpm, tpmok = json::as_i64(json::member(c, "max_tpm"));
            if tpmok && tpm >= 0 { svc.max_tpm = tpm; }
            let pem, pemok = json::as_i64(json::member(c, "passive_eject_ms"));
            if pemok && pem > 0 { svc.passive_eject_ms = pem; }
            let ams = json::member(c, "allowed_models");
            if ams {
                if !platform_array(ams) { err.append("expected service member array"); return false; }
                var amc = ams.first;
                while amc {
                    if svc.allowed_model_count >= 16 { err.append("excessive service allowed_model_count"); return false; }
                    let ms, mok = json::as_string(amc);
                    if !mok || ms.len == 0 { err.append("invalid service model name"); return false; }
                    svc.allowed_models[svc.allowed_model_count] = arena_push(cfg.buf, ms);
                    svc.allowed_model_count++;
                    amc .= amc.next;
                }
            }
            let scl = json::member(c, "scaling");
            if scl {
                let mn, mnok = json::as_i64(json::member(scl, "min_replicas"));
                if mnok && mn >= 0 { svc.min_replicas = mn; }
                let mx, mxok = json::as_i64(json::member(scl, "max_replicas"));
                if mxok && mx >= 0 { svc.max_replicas = mx; }
                let cc, ccok = json::as_i64(json::member(scl, "container_concurrency"));
                if ccok && cc >= 0 { svc.container_concurrency = cc; }
                let tu, tuok = json::as_i64(json::member(scl, "target_utilization_pct"));
                if tuok && tu > 0 { svc.target_utilization_pct = tu; }
                let sz, szok = json::as_i64(json::member(scl, "scale_to_zero_grace_sec"));
                if szok && sz >= 0 { svc.scale_to_zero_grace_sec = sz; }
                let sd, sdok = json::as_i64(json::member(scl, "scale_down_delay_sec"));
                if sdok && sd >= 0 { svc.scale_down_delay_sec = sd; }
                let mq, mqok = json::as_i64(json::member(scl, "max_queue_ms"));
                if mqok && mq >= 0 { svc.max_queue_ms = mq; }
                let be, beok = json::as_bool(json::member(scl, "buffer_enabled"));
                if beok { svc.buffer_enabled = be; }
                let bs, bsok = json::as_i64(json::member(scl, "buffer_size"));
                if bsok && bs > 0 { svc.buffer_size = bs; }
                let bt, btok = json::as_i64(json::member(scl, "buffer_timeout_secs"));
                if btok && bt >= 0 { svc.buffer_timeout_secs = bt; }
                let ex, exok = json::as_string(json::member(scl, "executor"));
                if exok { svc.scale_executor = arena_push(cfg.buf, ex); }
                let exe, exeok = json::as_string(json::member(scl, "executor_endpoint"));
                if exeok { svc.scale_executor_endpoint = arena_push(cfg.buf, exe); }
                let timeout = json::member(scl, "executor_timeout_secs");
                if timeout {
                    let ext, extok = json::as_i64(timeout);
                    if !extok {
                        err.append("executor_timeout_secs must be an integer");
                        return false;
                    }
                    svc.scale_executor_timeout_secs = ext;
                }
            }
            let isch = json::member(c, "inference_scheduling");
            if isch {
                svc.sched_enabled = true;
                let stid, stid_ok = json::as_string(json::member(isch, "target_id"));
                if stid_ok { svc.sched_target_id = arena_push(cfg.buf, stid); }
                let sph, sph_ok = json::as_string(json::member(isch, "phase"));
                if sph_ok { svc.sched_phase = arena_push(cfg.buf, sph); }
                let smc, smc_ok = json::as_i64(json::member(isch, "max_concurrent_requests"));
                if smc_ok && smc >= 0 { svc.sched_max_concurrent = smc; }
                let smq, smq_ok = json::as_i64(json::member(isch, "max_queued_requests"));
                if smq_ok && smq >= 0 { svc.sched_max_queued = smq; }
                let sqt, sqt_ok = json::as_i64(json::member(isch, "queue_timeout_ms"));
                if sqt_ok && sqt >= 0 { svc.sched_queue_timeout_ms = sqt; }
                let spca, spca_ok = json::as_bool(json::member(isch, "prompt_cache_affinity"));
                if spca_ok { svc.sched_prompt_cache_affinity = spca; }
                let sake, sake_ok = json::as_string(json::member(isch, "distributed_api_key_env"));
                if sake_ok { svc.sched_dist_api_key_env = arena_push(cfg.buf, sake); }
                let sdet, sdet_ok = json::as_i64(json::member(isch, "distributed_execution_timeout_ms"));
                if sdet_ok && sdet >= 0 { svc.sched_dist_timeout_ms = sdet; }
            }
            let srvs = json::member(lb, "servers");
            if srvs {
                if !platform_array(srvs) { err.append("expected service member array"); return false; }
                var sc = srvs.first;
                while sc {
                    if svc.server_count >= 16 { err.append("excessive service server_count"); return false; }
                    let u, uok = json::as_string(json::member(sc, "url"));
                    if !uok || u.len == 0 { err.append("invalid service server URL"); return false; }
                    block {
                        let w, wok = json::as_i64(json::member(sc, "weight"));
                        var srv = ServerCfg {
                            url: arena_push(cfg.buf, u),
                            weight: if wok && w > 0 { w } else { 1 },
                        };
                        let stg = json::member(sc, "target");
                        if stg {
                            let tid, tid_ok = json::as_string(json::member(stg, "target_id"));
                            let uid, uid_ok = json::as_string(json::member(stg, "unit_id"));
                            let tgn, tgn_ok = json::as_i64(json::member(stg, "generation"));
                            if tid_ok { srv.target_id = arena_push(cfg.buf, tid); }
                            if uid_ok { srv.unit_id = arena_push(cfg.buf, uid); }
                            if tgn_ok { srv.target_generation = tgn; }
                            srv.has_target = true;
                        }
                        svc.servers[svc.server_count] = srv;
                        svc.server_count++;
                    }
                    sc .= sc.next;
                }
            }
            let revs = json::member(c, "revisions");
            if revs {
                if !platform_array(revs) { err.append("expected service member array"); return false; }
                var rc_n = revs.first;
                while rc_n {
                    if svc.revision_count >= 8 { err.append("excessive service revision_count"); return false; }
                    let rn, rnok = json::as_string(json::member(rc_n, "name"));
                    let rs, rsok = json::as_string(json::member(rc_n, "service"));
                    let rp, rpok = json::as_i64(json::member(rc_n, "traffic_percent"));
                    if !rnok || !rsok || rn.len == 0 || rs.len == 0 {
                        err.append("invalid service revision"); return false;
                    }
                    svc.revisions[svc.revision_count] = RevisionCfg {
                        name: arena_push(cfg.buf, rn),
                        service: arena_push(cfg.buf, rs),
                        traffic_percent: if rpok { rp } else { 0 },
                    };
                    svc.revision_count++;
                    rc_n .= rc_n.next;
                }
            }
            cfg.services.push(svc);
            c .= c.next;
        }
    }
    let inf = json::member(root, "inference");
    if inf {
        let wmap = json::member(inf, "workers");
        if wmap && !parse_inference_workers_json_map(cfg, wmap, err) {
            return false;
        }
    }
    let rts = json::member(root, "routers");
    if rts {
        var c = rts.first;
        while c {
            let rule, rok = json::as_string(json::member(c, "rule"));
            let service, sok = json::as_string(json::member(c, "service"));
            var rt = RouterCfg {
                name: arena_push(cfg.buf, c.key),
                rule: arena_push(cfg.buf, if rok { rule } else { "" }),
                service: arena_push(cfg.buf, if sok { service } else { "" }),
                entrypoints: [Span { .. }; 16],
                entrypoint_count: 0,
                middlewares: [Span { .. }; 8],
                middleware_count: 0,
                priority: 0,
                strip_prefix: Span { .. },
                mirror_service: Span { .. },
                mirror_percent: 0,
            };
            let ms, msok = json::as_string(json::member(c, "mirror_service"));
            if msok { rt.mirror_service = arena_push(cfg.buf, ms); }
            let mp, mpok = json::as_i64(json::member(c, "mirror_percent"));
            if mpok { rt.mirror_percent = clamp(mp, 0, 100); }
            let pr, pok = json::as_i64(json::member(c, "priority"));
            if pok { rt.priority = pr; }
            let ad, adok = json::as_bool(json::member(c, "accept_delegation"));
            if adok { rt.accept_delegation = ad; }
            if !parse_router_names(json::member(c, "entrypoints"), cfg, rt.entrypoints, rt.entrypoint_count) {
                err.append("invalid router entrypoints list");
                return false;
            }
            if !parse_router_names(json::member(c, "middlewares"), cfg, rt.middlewares, rt.middleware_count) {
                err.append("invalid router middlewares list");
                return false;
            }
            cfg.routers.push(rt);
            c .= c.next;
        }
    }
    let mws_obj = json::member(root, "middlewares");
    if mws_obj {
        var c = mws_obj.first;
        while c {
            let kind, kok = json::as_string(json::member(c, "kind"));
            let type_s, tok = json::as_string(json::member(c, "type"));
            let pfx, pok = json::as_string(json::member(c, "prefix"));
            let hn, hnok = json::as_string(json::member(c, "header_name"));
            let hv, hvok = json::as_string(json::member(c, "header_value"));
            let ao, aook = json::as_string(json::member(c, "allow_origin"));
            let am, amok = json::as_string(json::member(c, "allow_methods"));
            let ah, ahok = json::as_string(json::member(c, "allow_headers"));
            let creds, cok = json::as_string(json::member(c, "credentials"));
            let addr, adok = json::as_string(json::member(c, "address"));
            let ca, caok = json::as_string(json::member(c, "tls_ca_file"));
            let jsec, jsok = json::as_string(json::member(c, "jwt_secret"));
            let jpk, jpok = json::as_string(json::member(c, "jwt_pubkey_file"));
            let jiss, jiok = json::as_string(json::member(c, "jwt_issuer"));
            let jaud, jaok = json::as_string(json::member(c, "jwt_audience"));
            let rpm, rpm_ok = json::as_i64(json::member(c, "rate_limit_rpm"));
            let blim, bl_ok = json::as_i64(json::member(c, "body_limit_bytes"));
            let max_body, max_body_ok = json::as_i64(json::member(c, "max_body_bytes"));
            let cb_f, cbf_ok = json::as_i64(json::member(c, "failure_threshold"));
            let cb_r, cbr_ok = json::as_i64(json::member(c, "recovery_ms"));
            let r_att, ra_ok = json::as_i64(json::member(c, "attempts"));
            let r_bo, rb_ok = json::as_i64(json::member(c, "backoff_ms"));
            let fixed_retries, fixed_retries_ok = json::as_i64(json::member(c, "max_retries"));
            let fixed_interval, fixed_interval_ok = json::as_i64(json::member(c, "retry_interval_ms"));
            let cmin, cmok = json::as_i64(json::member(c, "min_size"));
            let clvl, clok = json::as_i64(json::member(c, "level"));
            let rurl, ruok = json::as_string(json::member(c, "redis_url"));
            let rrate, rrok = json::as_i64(json::member(c, "rate"));
            let rburst, rbok = json::as_i64(json::member(c, "burst"));
            let rpfx, rpok = json::as_string(json::member(c, "key_prefix"));
            let rfo, rfook = json::as_bool(json::member(c, "redis_fail_open"));
            var mw_obj = MiddlewareCfg {
                name: arena_push(cfg.buf, c.key),
                kind: arena_push(cfg.buf, normalize_middleware_kind(if kok { kind } else if tok { type_s } else { "" })),
                prefix: arena_push(cfg.buf, if pok { pfx } else { "" }),
                header_name: arena_push(cfg.buf, if hnok { hn } else { "" }),
                header_value: arena_push(cfg.buf, if hvok { hv } else { "" }),
                allow_origin: arena_push(cfg.buf, if aook { ao } else { "" }),
                allow_methods: arena_push(cfg.buf, if amok { am } else { "" }),
                allow_headers: arena_push(cfg.buf, if ahok { ah } else { "" }),
                credentials: arena_push(cfg.buf, if cok { creds } else { "" }),
                address: arena_push(cfg.buf, if adok { addr } else { "" }),
                tls_ca_file: arena_push(cfg.buf, if caok { ca } else { "" }),
                rate_limit_rpm: if rpm_ok { rpm } else { 0 },
                body_limit_bytes: if bl_ok { blim } else if max_body_ok { max_body } else { 0 },
                cb_failure_threshold: if cbf_ok { cb_f } else { 0 },
                cb_recovery_ms: if cbr_ok { cb_r } else { 0 },
                retry_attempts: if ra_ok { r_att } else { 0 },
                retry_backoff_ms: if rb_ok { r_bo } else { 0 },
                jwt_secret: arena_push(cfg.buf, if jsok { jsec } else { "" }),
                jwt_pubkey_file: arena_push(cfg.buf, if jpok { jpk } else { "" }),
                jwt_issuer: arena_push(cfg.buf, if jiok { jiss } else { "" }),
                jwt_audience: arena_push(cfg.buf, if jaok { jaud } else { "" }),
                compress_min_bytes: if cmok { cmin } else { 0 },
                compress_level: if clok { clvl } else { 0 },
                allowed_ips: [Span { .. }; 16],
                allowed_ip_count: 0,
                redis_url: arena_push(cfg.buf, if ruok { rurl } else { "" }),
                redis_rate: if rrok { rrate } else { 0 },
                redis_burst: if rbok { rburst } else { 0 },
                redis_key_prefix: arena_push(cfg.buf, if rpok { rpfx } else { "" }),
                redis_fail_open: if rfook { rfo } else { false },
            };
            let aips = json::member(c, "allowed_ips");
            if aips {
                var ac = aips.first;
                while ac && mw_obj.allowed_ip_count < 16 {
                    let ip_s, ip_ok = json::as_string(ac);
                    if ip_ok && ip_s.len > 0 {
                        mw_obj.allowed_ips[mw_obj.allowed_ip_count] = arena_push(cfg.buf, ip_s);
                        mw_obj.allowed_ip_count++;
                    }
                    ac .= ac.next;
                }
            }
            if bytes_eq(cfg_str(cfg, mw_obj.kind), "retry") &&
                (fixed_retries_ok || fixed_interval_ok || (!kok && tok && !ra_ok && !rb_ok)) &&
                !set_fixed_retry_policy(mw_obj, if fixed_retries_ok { fixed_retries } else { 3 },
                    if fixed_interval_ok { fixed_interval } else { 100 }) {
                err.append("invalid fixed interval retry policy");
                return false;
            }
            cfg.middlewares.push(mw_obj);
            c .= c.next;
        }
    }
    return true;
}

fn find_service_index(cfg: GatewayConfig&, name: const u8[:]) -> i64 {
    for i in cfg.services.len {
        if bytes_eq(cfg_str(cfg, cfg.services[i].name), name) { return i; }
    }
    return -1;
}

fn l4_entrypoint_service(cfg: GatewayConfig&, ep: EntrypointCfg, udp: bool) -> i64 {
    let explicit = if udp && ep.udp_service.len > 0 { ep.udp_service } else { ep.tcp_service };
    if explicit.len > 0 { return find_service_index(cfg, cfg_str(cfg, explicit)); }
    let route = match_router_ex(
        cfg, "", if udp { "UDP" } else { "TCP" }, "/", "", "", cfg_str(cfg, ep.name), [], [], "",
    );
    if route < 0 { return -1; }
    return find_service_index(cfg, cfg_str(cfg, cfg.routers[route].service));
}

fn validate_gateway_config(cfg: GatewayConfig&, err: u8[>..]&) -> bool {
    if cfg.access_log_max_bytes > 0 && cfg.access_log_file.len == 0 {
        err.append("access_log max_bytes requires file");
        return false;
    }
    for i in cfg.entrypoints.len {
        let ep_addr = cfg_str(cfg, cfg.entrypoints[i].address);
        let _, port, ok = split_host_port(ep_addr, -1);
        if !ok || port < 0 {
            err.append("entrypoint missing valid host:port address");
            return false;
        }
        let ep_proto = cfg_str(cfg, cfg.entrypoints[i].protocol);
        let ep = cfg.entrypoints[i];
        let udp = bytes_eq(ep_proto, "udp");
        let is_tcp = bytes_eq(ep_proto, "tcp");
        let is_h3 = bytes_eq(ep_proto, "http3");
        if ep_proto.len > 0 && !bytes_eq(ep_proto, "http") && !is_tcp && !udp && !is_h3 {
            err.append("entrypoint protocol must be http, tcp, udp, or http3");
            return false;
        }
        if (is_h3 || ep.http3) && (udp || is_tcp) {
            err.append("http3 cannot be combined with tcp or udp entrypoint");
            return false;
        }
        if (is_h3 || ep.http3) && (ep.cert_file.len == 0 || ep.key_file.len == 0) {
            err.append("http3 entrypoint requires TLS cert_file and key_file");
            return false;
        }
        let explicit = if udp && ep.udp_service.len > 0 { ep.udp_service } else { ep.tcp_service };
        if (udp || is_tcp) && explicit.len > 0 {
            let si = find_service_index(cfg, cfg_str(cfg, explicit));
            if si < 0 || cfg.services[si].server_count == 0 {
                err.append(if udp { "udp entrypoint requires valid udp_service with servers" }
                    else { "tcp entrypoint requires valid tcp_service with servers" });
                return false;
            }
        }
    }
    var external_count: i64 = 0;
    for i in cfg.services.len {
        if i >= 64 && cfg.services[i].health_path.len > 0 {
            err.append("active health checks require a service in the first 64 slots"); return false;
        }
        let has_dist = cfg.services[i].dist_prefill_url.len > 0 && cfg.services[i].dist_decode_url.len > 0;
        let has_revs = cfg.services[i].revision_count > 0;
        let box_executor = bytes_eq(cfg_str(cfg, cfg.services[i].scale_executor), "box");
        if box_executor || (bytes_eq(cfg_str(cfg, cfg.services[i].scale_executor), "k8s") &&
            cfg.services[i].container_concurrency > 0) {
            external_count++;
            if external_count > 16 { err.append("at most 16 external scaling services are supported"); return false; }
        }
        let box_discovery = box_executor && cfg.services[i].container_concurrency > 0;
        if box_executor { cfg.services[i].box_static_server_count = cfg.services[i].server_count; }
        if cfg.services[i].server_count == 0 && cfg.services[i].static_root.len == 0 && !has_dist && !has_revs && !box_discovery {
            err.append("service has no backend servers");
            return false;
        }
        if has_revs {
            var rev_sum: i64 = 0;
            for ri in cfg.services[i].revision_count {
                let rsvc = cfg_str(cfg, cfg.services[i].revisions[ri].service);
                let name = cfg_str(cfg, cfg.services[i].revisions[ri].name);
                for prev in ri {
                    if bytes_eq(name, cfg_str(cfg, cfg.services[i].revisions[prev].name)) {
                        err.append("duplicate service revision name"); return false;
                    }
                }
                if find_service_index(cfg, rsvc) < 0 {
                    err.append("service revision references unknown target service");
                    return false;
                }
                if cfg.services[i].revisions[ri].traffic_percent < 0 {
                    err.append("service revision traffic_percent must be non-negative");
                    return false;
                }
                rev_sum += cfg.services[i].revisions[ri].traffic_percent;
            }
            if rev_sum <= 0 {
                err.append("service revisions total traffic_percent must be positive");
                return false;
            }
        }
        if cfg.services[i].max_replicas > 0 && cfg.services[i].min_replicas > cfg.services[i].max_replicas {
            err.append("service min_replicas exceeds max_replicas");
            return false;
        }
        if cfg.services[i].fallback_service.len > 0 {
            let fbs = cfg_str(cfg, cfg.services[i].fallback_service);
            if find_service_index(cfg, fbs) < 0 {
                err.append("service references unknown fallback_service");
                return false;
            }
        }
        if cfg.services[i].failover_service.len > 0 {
            let fos = cfg_str(cfg, cfg.services[i].failover_service);
            let fidx = find_service_index(cfg, fos);
            if fidx < 0 {
                err.append("service failover references unknown service");
                return false;
            }
            if fidx == i {
                err.append("service failover must reference a different service");
                return false;
            }
        }
        if cfg.services[i].buffer_enabled && cfg.services[i].buffer_timeout_secs <= 0 {
            err.append("scale-from-zero buffer_timeout_secs must be positive");
            return false;
        }
        let timeout_secs = cfg.services[i].scale_executor_timeout_secs;
        if timeout_secs <= 0 || timeout_secs > MAX_SAFE_INT / 1000 {
            err.append("executor_timeout_secs must be positive and representable in milliseconds");
            return false;
        }
        if cfg.services[i].scale_executor.len > 0 {
            let ex = cfg_str(cfg, cfg.services[i].scale_executor);
            if !bytes_eq(ex, "box") && !bytes_eq(ex, "noop") && !bytes_eq(ex, "k8s") {
                err.append("unknown scaling executor");
                return false;
            }
            if bytes_eq(ex, "k8s") && (!kube_dns_name(cfg_str(cfg, cfg.services[i].name), true) ||
                !kube_dns_name(kube_namespace(cfg), false)) {
                err.append("k8s scaling executor requires a valid namespace and deployment name");
                return false;
            }
            if bytes_eq(ex, "box") {
                let exe = cfg_str(cfg, cfg.services[i].scale_executor_endpoint);
                if exe.len == 0 || (!starts_with(exe, "http://") && !starts_with(exe, "https://")) {
                    err.append("box scaling executor requires valid http/https executor_endpoint");
                    return false;
                }
                let _, eh, ep, _ = parse_url_parts(exe);
                if eh.len == 0 || ep <= 0 {
                    err.append("box scaling executor_endpoint URL invalid");
                    return false;
                }
            }
        }
        for j in cfg.services[i].server_count {
            let u = cfg_str(cfg, cfg.services[i].servers[j].url);
            let _, _, port, _ = parse_url_parts(u);
            if port <= 0 {
                err.append("service server URL invalid");
                return false;
            }
        }
    }
    for wi in cfg.inference_workers.len {
        if !validate_inference_worker(cfg, cfg.inference_workers[wi], false, 0, err) {
            return false;
        }
    }
    for i in cfg.services.len {
        if !cfg.services[i].sched_enabled { continue; }
        let s .= cfg.services[i];
        var st_uuid: u8[>..] = [];
        let stid = cfg_str(cfg, s.sched_target_id);
        if !canonical_uuid_str(stid, st_uuid) {
            err.append("scheduled service requires valid target_id UUID");
            return false;
        }
        if s.sched_max_concurrent <= 0 || s.sched_max_concurrent > 100000
            || s.sched_max_queued < 0 || s.sched_max_queued > 100000
            || s.sched_queue_timeout_ms <= 0 || s.sched_queue_timeout_ms > 300000
        {
            err.append("scheduled service has invalid pool scheduling bounds");
            return false;
        }
        let ph = cfg_str(cfg, s.sched_phase);
        if bytes_eq(ph, "prefill") {
            err.append("cannot expose prefill as a client-facing terminal phase");
            return false;
        } else if bytes_eq(ph, "aggregated") {
            if s.sched_dist_api_key_env.len > 0 || s.sched_dist_timeout_ms > 0 {
                err.append("aggregated scheduling must not configure distributed_serving");
                return false;
            }
        } else if bytes_eq(ph, "decode") {
            let ake = cfg_str(cfg, s.sched_dist_api_key_env);
            if !valid_env_var_name(ake) {
                err.append("decode scheduling requires valid distributed_api_key_env");
                return false;
            }
            if s.sched_dist_timeout_ms <= 0 || s.sched_dist_timeout_ms > 300000 {
                err.append("decode scheduling requires distributed_execution_timeout_ms in 1..=300000");
                return false;
            }
        } else {
            err.append("unknown scheduling phase");
            return false;
        }
        if s.revision_count > 0 || s.sticky_cookie.len > 0 || s.failover_service.len > 0 {
            err.append("scheduled inference service cannot use revisions, sticky_cookie, or failover");
            return false;
        }
        if s.server_count <= 0 {
            err.append("scheduled inference target has no configured workers");
            return false;
        }
        var has_prefill_unit = false;
        var has_decode_unit = false;
        var has_distinct_pair = false;
        for j in s.server_count {
            let srv = s.servers[j];
            if !srv.has_target {
                err.append("scheduled inference service server missing target metadata");
                return false;
            }
            var srv_tid: u8[>..] = [];
            if !canonical_uuid_str(cfg_str(cfg, srv.target_id), srv_tid) || !bytes_eq(srv_tid, st_uuid) {
                err.append("scheduled service server target_id does not match inference_scheduling.target_id");
                return false;
            }
            let uid = cfg_str(cfg, srv.unit_id);
            let wi = find_inference_worker_index(cfg, uid);
            if wi < 0 {
                err.append("scheduled service endpoint has no worker observation");
                return false;
            }
            let w .= cfg.inference_workers[wi];
            var w_tid: u8[>..] = [];
            if !canonical_uuid_str(cfg_str(cfg, w.target_id), w_tid)
                || !bytes_eq(w_tid, st_uuid)
                || w.generation != srv.target_generation
            {
                err.append("worker observation does not match configured target generation");
                return false;
            }
            for k in i {
                if !cfg.services[k].sched_enabled { continue; }
                var other_tid: u8[>..] = [];
                let _ = canonical_uuid_str(cfg_str(cfg, cfg.services[k].sched_target_id), other_tid);
                if bytes_eq(other_tid, st_uuid) { continue; }
                for kj in cfg.services[k].server_count {
                    if bytes_eq(cfg_str(cfg, cfg.services[k].servers[kj].unit_id), uid) {
                        err.append("worker observation is bound to more than one scheduled target");
                        return false;
                    }
                }
            }
            if bytes_eq(ph, "decode") {
                if (w.phases_mask & 6) == 0 {
                    err.append("distributed inference worker lacks prefill or decode capability");
                    return false;
                }
                if !w.state_transfer_capable || bytes_eq(cfg_str(cfg, w.transfer_health), "unsupported") {
                    err.append("distributed inference worker does not support state transfer");
                    return false;
                }
                if !is_lower_hex_64(cfg_str(cfg, w.profile_sha256)) {
                    err.append("distributed inference worker missing valid execution_profile_sha256");
                    return false;
                }
                if (w.phases_mask & 2) != 0 { has_prefill_unit = true; }
                if (w.phases_mask & 4) != 0 { has_decode_unit = true; }
            }
        }
        if bytes_eq(ph, "decode") {
            if has_prefill_unit && has_decode_unit {
                for j1 in s.server_count {
                    let w1 .= cfg.inference_workers[find_inference_worker_index(cfg, cfg_str(cfg, s.servers[j1].unit_id))];
                    if (w1.phases_mask & 2) == 0 { continue; }
                    for j2 in s.server_count {
                        let w2 .= cfg.inference_workers[find_inference_worker_index(cfg, cfg_str(cfg, s.servers[j2].unit_id))];
                        if (w2.phases_mask & 4) == 0 { continue; }
                        if !bytes_eq(cfg_str(cfg, w1.unit_id), cfg_str(cfg, w2.unit_id)) {
                            has_distinct_pair = true;
                            break;
                        }
                    }
                    if has_distinct_pair { break; }
                }
            }
            if !has_distinct_pair {
                err.append("distributed inference target requires distinct prefill and decode workers");
                return false;
            }
        }
    }
    for i in cfg.routers.len {
        let router .= cfg.routers[i];
        for j in router.entrypoint_count {
            let name = cfg_str(cfg, router.entrypoints[j]);
            var found = false;
            for k in cfg.entrypoints.len {
                if bytes_eq(name, cfg_str(cfg, cfg.entrypoints[k].name)) { found = true; break; }
            }
            if !found {
                err.append("router references unknown entrypoint");
                return false;
            }
        }
        var has_retry = false;
        for j in router.middleware_count {
            let index = find_middleware_index(cfg, cfg_str(cfg, router.middlewares[j]));
            if index < 0 {
                err.append("router references unknown middleware");
                return false;
            }
            if bytes_eq(cfg_str(cfg, cfg.middlewares[index].kind), "retry") {
                if has_retry {
                    err.append("router references retry middleware more than once");
                    return false;
                }
                has_retry = true;
            }
        }
        let r_rule = cfg_str(cfg, cfg.routers[i].rule);
        let r_svc = cfg_str(cfg, cfg.routers[i].service);
        if r_rule.len == 0 || r_svc.len == 0 {
            err.append("router requires non-empty rule and service");
            return false;
        }
        if cfg.services.len > 0 && find_service_index(cfg, r_svc) < 0 {
            err.append("router references unknown service");
            return false;
        }
    }
    if cfg.discovery_poll_interval_secs <= 0 {
        err.append("discovery poll_interval_secs must be positive");
        return false;
    }
    if cfg.discovery_timeout_secs <= 0 {
        err.append("discovery timeout_secs must be positive");
        return false;
    }
    for i in cfg.discovery_seed_count {
        let su = cfg_str(cfg, cfg.discovery_seeds[i]);
        if !starts_with(su, "http://") && !starts_with(su, "https://") {
            err.append("discovery seed URL must use http:// or https://");
            return false;
        }
        let _, sh, sp, _ = parse_url_parts(su);
        if sh.len == 0 || sp <= 0 {
            err.append("discovery seed URL invalid");
            return false;
        }
    }
    if cfg.kubernetes_enabled {
        let ns = cfg_str(cfg, cfg.kubernetes_namespace);
        if (ns.len > 0 && !kube_dns_name(ns, false)) || cfg.kubernetes_watch_interval_secs <= 0 ||
            cfg.kubernetes_watch_interval_secs > MAX_SAFE_INT / 1000000 ||
            bytes_eq(cfg_str(cfg, cfg.mode_kind), "cloud-managed") {
            err.append("invalid Kubernetes provider namespace, mode, or watch interval");
            return false;
        }
    }
    if cfg.docker_enabled {
        if cfg.docker_poll_interval_secs < 1 {
            err.append("providers.docker poll_interval_secs must be >= 1");
            return false;
        }
        let dh = docker_host_eff(cfg);
        if !starts_with(dh, "/") && !starts_with(dh, "tcp://") && !starts_with(dh, "http://") {
            err.append("providers.docker host must be a unix socket path or tcp:// / http:// URL");
            return false;
        }
        let dp = docker_prefix_eff(cfg);
        if dp.len == 0 || dp.len > 64 {
            err.append("providers.docker label_prefix must be 1..64 bytes");
            return false;
        }
        for i in dp.len {
            let c = dp[i];
            if !(is_ascii_alnum(c) || c == '.' || c == '_' || c == '-') {
                err.append("providers.docker label_prefix contains invalid characters");
                return false;
            }
        }
    }
    return true;
}

fn parse_and_validate_gateway_config(text: const u8[:], cfg: GatewayConfig&, err: u8[>..]&) -> bool {
    let trimmed = trim_ascii(text);
    if trimmed.len == 0 {
        err.append("empty gateway configuration");
        return false;
    }
    let parsed = if trimmed[0] == '{' {
        let end = find_matching_brace(trimmed, 0);
        if end < 0 { err.append("unterminated JSON configuration"); return false; }
        let overlay = trim_ascii(trimmed[end + 1..]);
        if !parse_gateway_json(trimmed[..end + 1], cfg, err) { return false; }
        var rest = overlay;
        while rest.len > 0 {
            let discovery = starts_with(rest, disc_begin_mark()) && (cfg.discovery_enabled || cfg.kubernetes_enabled);
            let docker = starts_with(rest, docker_begin_mark()) && cfg.docker_enabled;
            if !discovery && !docker { err.append("unexpected or disabled provider after gateway JSON"); return false; }
            let close = if discovery { disc_end_mark() } else { docker_end_mark() };
            let stop = find_bytes(rest, close);
            if stop < 0 { err.append("unterminated gateway overlay"); return false; }
            rest = trim_ascii(rest[stop + close.len..]);
        }
        overlay.len == 0 || parse_acl_config(overlay, cfg, err)
    } else {
        parse_acl_config(trimmed, cfg, err)
    };
    if !parsed { return false; }
    if !validate_gateway_config(cfg, err) { return false; }
    if cfg.router_order.len == 0 && cfg.compiled_ops.len == 0 {
        compile_gateway_hot_tables_append(cfg);
    }
    var acme = AcmePlan { .. };
    return acme_load_plan(cfg, acme, err);
}

fn gateway_config_reset(cfg: GatewayConfig&) {
    cfg.buf.clear();
    cfg.entrypoints.clear();
    cfg.routers.clear();
    cfg.router_order.clear();
    cfg.compiled_ops.clear();
    cfg.services.clear();
    cfg.middlewares.clear();
    cfg.mode_kind = Span { .. };
    cfg.gateway_id = Span { .. };
    cfg.state_file = Span { .. };
    cfg.usage_dir = Span { .. };
    cfg.managed_usage_max_bytes = MANAGED_USAGE_DEFAULT_LIMIT;
    cfg.cloud_ingest_endpoint = Span { .. };
    cfg.cloud_ingest_token_env = Span { .. };
    cfg.cloud_ingest_ca_file = Span { .. };
    cfg.cloud_ingest_client_identity = Span { .. };
    cfg.signing_key_file = Span { .. };
    cfg.signing_kid = Span { .. };
    cfg.issuer = Span { .. };
    cfg.budget_state_file = Span { .. };
    cfg.mcp_session_key_file = Span { .. };
    cfg.delegation_verification_key_file = Span { .. };
    cfg.managed_platform_configured = false;
    cfg.platform_policy_configured = false;
    cfg.platform_policy_json = Span { .. };
    cfg.inference_policy_configured = false;
    cfg.managed_inference_expiry = 0;
    cfg.managed_snapshot_generation = 0;
    cfg.managed_snapshot_expiry = 0;
    cfg.audit_receipt_endpoint = Span { .. };
    cfg.revocation_max_age_sec = 0;
    cfg.management_enabled = false;
    cfg.management_address = Span { .. };
    cfg.management_prefix = Span { .. };
    cfg.management_token_env = Span { .. };
    cfg.management_token = Span { .. };
    cfg.management_cert_file = Span { .. };
    cfg.management_key_file = Span { .. };
    cfg.management_client_ca = Span { .. };
    cfg.management_tls_min_version = Span { .. };
    cfg.management_tls_configured = false;
    cfg.management_require_mtls = false;
    cfg.management_allowed_ip_count = 0;
    cfg.management_allowed_ips_configured = false;
    cfg.access_log_enabled = false;
    cfg.access_log_file = Span { .. };
    cfg.access_log_max_bytes = 0;
    cfg.metrics_enabled = true;
    cfg.obs_access_log_enabled = true;
    cfg.tracing_enabled = true;
    cfg.shutdown_timeout_secs = 30;
    cfg.file_provider_dir = Span { .. };
    cfg.file_provider_watch = true;
    cfg.discovery_seed_count = 0;
    cfg.discovery_poll_interval_secs = 30;
    cfg.discovery_timeout_secs = 5;
    cfg.docker_enabled = false;
    cfg.docker_host = Span { .. };
    cfg.docker_label_prefix = Span { .. };
    cfg.docker_poll_interval_secs = 10;
    cfg.kubernetes_enabled = false;
    cfg.kubernetes_namespace = Span { .. };
    cfg.kubernetes_label_selector = Span { .. };
    cfg.kubernetes_watch_interval_secs = 30;
    cfg.kubernetes_ingress_route_crd = false;
    cfg.kubernetes_gateway_api = false;
    cfg.file_provider_enabled = false;
    cfg.discovery_enabled = false;
    cfg.inference_workers.clear();
    cfg.managed_inference_credentials.clear();
    cfg.managed_inference_routes.clear();
    cfg.managed_inference_models.clear();
    cfg.managed_inference_targets.clear();
    cfg.managed_inference_grants.clear();
    cfg.managed_inference_model_grants.clear();
}

fn dump_gateway_config_json(cfg: GatewayConfig&, out: u8[>..]&) {
    var raw: u8[>..] = [];
    raw.append("{\"gateway_id\":");
    write_json_string(raw, cfg_str(cfg, cfg.gateway_id));
    raw.append(",\"entrypoints\":{");
    for i in cfg.entrypoints.len {
        if i != 0 { raw.push(','); }
        write_json_string(raw, cfg_str(cfg, cfg.entrypoints[i].name));
        raw.append(":{\"address\":");
        write_json_string(raw, cfg_str(cfg, cfg.entrypoints[i].address));
        raw.push('}');
    }
    raw.append("},\"routers\":{");
    for i in cfg.routers.len {
        if i != 0 { raw.push(','); }
        write_json_string(raw, cfg_str(cfg, cfg.routers[i].name));
        raw.append(":{\"rule\":");
        write_json_string(raw, cfg_str(cfg, cfg.routers[i].rule));
        raw.append(",\"service\":");
        write_json_string(raw, cfg_str(cfg, cfg.routers[i].service));
        raw.push('}');
    }
    raw.append("},\"services\":{");
    for i in cfg.services.len {
        if i != 0 { raw.push(','); }
        write_json_string(raw, cfg_str(cfg, cfg.services[i].name));
        raw.append(":{\"strategy\":");
        write_json_string(raw, cfg_str(cfg, cfg.services[i].strategy));
        raw.append(",\"servers\":[");
        for j in cfg.services[i].server_count {
            if j != 0 { raw.push(','); }
            raw.append("{\"url\":");
            write_json_string(raw, cfg_str(cfg, cfg.services[i].servers[j].url));
            raw.append(",\"weight\":");
            format(raw, cfg.services[i].servers[j].weight);
            raw.push('}');
        }
        raw.append("]}");
    }
    raw.append("}}");
    let _ = pretty_json(raw, out);
}
