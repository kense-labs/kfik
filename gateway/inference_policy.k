namespace kgateway;

import std;

struct InferenceAclField {
    name: Span,
    label: Span,
    value: Span,
    is_block: bool = false,
}

struct ManagedInferenceCredential {
    id: Span,
    environment_id: Span,
    prefix: Span,
    verifier: Span,
    generation: u64 = 0,
    expires_at: i64 = 0,
    revoked: bool = false,
}

struct ManagedInferenceRoute {
    id: Span,
    router: Span,
    environment_id: Span,
    revision: u64 = 0,
    models_start: i64 = 0,
    models_end: i64 = 0,
    grants_start: i64 = 0,
    grants_end: i64 = 0,
}

struct ManagedInferenceScheduling {
    phase: i64 = 0,
    max_concurrent: i64 = 0,
    max_queued: i64 = 0,
    queue_timeout_ms: i64 = 0,
    prompt_cache_affinity: bool = false,
    api_key_env: Span,
    execution_timeout_ms: i64 = 0,
}

struct ManagedInferenceModel {
    id: Span,
    alias: Span,
    scheduling: ManagedInferenceScheduling,
    targets_start: i64 = 0,
    targets_end: i64 = 0,
}

struct ManagedInferenceTarget {
    id: Span,
    service: Span,
    upstream_model: Span,
    priority: i64 = 0,
    weight: i64 = 0,
}

struct ManagedInferenceGrant {
    credential_id: Span,
    generation: u64 = 0,
    models_start: i64 = 0,
    models_end: i64 = 0,
    endpoints: i64 = 0,
    concurrency: i64 = 0,
    rpm: i64 = 0,
    burst: i64 = 0,
    tpm: i64 = 0,
}

fn inference_acl_fields(
    text: const u8[:], body: Span, fields: InferenceAclField[>..]&,
) -> bool {
    let end = body.off + body.len;
    var pos = body.off;
    while pos < end {
        pos = skip_ws_and_comments(text, pos);
        if pos >= end { break; }
        let name, name_end = read_acl_ident(text, pos);
        if name.len == 0 { return false; }
        var field = InferenceAclField { name: Span { off: pos, len: name.len }, .. };
        pos = skip_ws_and_comments(text, name_end);
        if pos >= end { return false; }
        if text[pos] == '=' {
            let start = skip_ws_and_comments(text, pos + 1);
            let next, valid = skip_acl_value(text, start);
            if !valid || next > end { return false; }
            field.value = Span { off: start, len: next - start };
            for previous in fields {
                if !previous.is_block && bytes_eq(span_slice(text, previous.name), name) { return false; }
            }
            pos = next;
        } else {
            if text[pos] == '"' {
                var decoded: u8[>..] = [];
                let next, valid = read_acl_string(text, pos, decoded);
                if !valid || decoded.len == 0 { return false; }
                field.label = Span { off: pos, len: next - pos };
                pos = skip_ws_and_comments(text, next);
            }
            if pos >= end || text[pos] != '{' { return false; }
            let close = find_matching_brace(text, pos);
            if close <= pos || close >= end { return false; }
            field.value = Span { off: pos + 1, len: close - pos - 1 };
            field.is_block = true;
            pos = close + 1;
        }
        fields.push(field);
    }
    return true;
}

fn inference_acl_attr(text: const u8[:], fields: InferenceAclField[>..]&, name: const u8[:]) -> Span {
    for field in fields {
        if !field.is_block && bytes_eq(span_slice(text, field.name), name) { return field.value; }
    }
    return Span { .. };
}

fn inference_acl_shape(
    text: const u8[:], fields: InferenceAclField[>..]&,
    allowed_attrs: const u8[:][:], allowed_blocks: const u8[:][:],
) -> bool {
    for field in fields {
        let name = span_slice(text, field.name);
        let allowed = if field.is_block { allowed_blocks } else { allowed_attrs };
        var known = false;
        for candidate in allowed {
            if bytes_eq(name, candidate) {
                known = true;
                break;
            }
        }
        if !known { return false; }
    }
    return true;
}

fn inference_acl_text(text: const u8[:], value: Span, out: u8[>..]&) -> bool {
    if value.len == 0 || text[value.off] != '"' { return false; }
    let end, valid = read_acl_string(text, value.off, out);
    return valid && end == value.off + value.len;
}

fn inference_acl_uuid(text: const u8[:], value: Span, cfg: GatewayConfig&, id: Span&) -> bool {
    var decoded: u8[>..] = [];
    var normalized: u8[>..] = [];
    if !inference_acl_text(text, value, decoded) || !snapshot_uuid(decoded, normalized) ||
        bytes_eq(normalized, "00000000-0000-0000-0000-000000000000") { return false; }
    id = arena_push(cfg.buf, normalized);
    return true;
}

fn inference_acl_store_text(text: const u8[:], value: Span, cfg: GatewayConfig&, out: Span&) -> bool {
    var decoded: u8[>..] = [];
    if !inference_acl_text(text, value, decoded) || decoded.len == 0 { return false; }
    out = arena_push(cfg.buf, decoded);
    return true;
}

fn inference_acl_u64(text: const u8[:], value: Span, out: u64&) -> bool {
    let raw = span_slice(text, value);
    if raw.len == 0 || raw[0] < '0' || raw[0] > '9' { return false; }
    return snapshot_parse_revision(raw, out);
}

fn inference_acl_time(text: const u8[:], value: Span, out: i64&) -> bool {
    var decoded: u8[>..] = [];
    return inference_acl_text(text, value, decoded) && parse_rfc3339(decoded, out);
}

fn inference_phc_component(value: const u8[:], minimum: i64) -> bool {
    if value.len < minimum || value.len > 86 { return false; }
    var decoded: u8[>..] = [];
    var encoded: u8[>..] = [];
    if !b64_decode(value, decoded) { return false; }
    b64_nopad_encode(decoded, encoded);
    return bytes_eq(value, encoded);
}

fn normalize_inference_phc(verifier: const u8[:], normalized: u8[>..]&) -> bool {
    let header = "$argon2id$v=19$";
    if verifier.len > 512 || !starts_with(verifier, header) { return false; }
    let parts = verifier[header.len..];
    let param_end = find_byte(parts, '$');
    if param_end < 0 { return false; }
    let salt_end = find_byte(parts, '$', param_end + 1);
    if salt_end < 0 { return false; }
    let salt = parts[param_end + 1..salt_end];
    let output = parts[salt_end + 1..];
    if !inference_phc_component(salt, 22) || !inference_phc_component(output, 43) { return false; }
    let params = parts[..param_end];
    var memory: u64 = 0;
    var iterations: u64 = 0;
    var lanes: u64 = 0;
    var pos = 0;
    for i in 3 {
        let comma = find_byte(params, ',', pos);
        if (i < 2 && comma < 0) || (i == 2 && comma >= 0) { return false; }
        let end = if comma < 0 { params.len } else { comma };
        let parameter = params[pos..end];
        if parameter.len < 3 || parameter[1] != '=' || parameter[2] < '0' || parameter[2] > '9' {
            return false;
        }
        let value, valid = parse_uint(parameter[2..]);
        if !valid || value == 0 { return false; }
        if parameter[0] == 'm' && memory == 0 { memory = value; }
        else if parameter[0] == 't' && iterations == 0 { iterations = value; }
        else if parameter[0] == 'p' && lanes == 0 { lanes = value; }
        else { return false; }
        pos = end + 1;
    }
    if memory < 19456 || memory > 262144 || iterations < 2 || iterations > 10 || lanes < 1 || lanes > 4 {
        return false;
    }
    normalized.append(header);
    normalized.append("m=");
    format(normalized, memory);
    normalized.append(",t=");
    format(normalized, iterations);
    normalized.append(",p=");
    format(normalized, lanes);
    normalized.push('$');
    normalized.append(salt);
    normalized.push('$');
    normalized.append(output);
    return true;
}

fn inference_policy_credential(
    text: const u8[:], block_field: InferenceAclField, cfg: GatewayConfig&,
) -> bool {
    var fields: InferenceAclField[>..] = [];
    let allowed: const u8[:][7] = ["environment_id", "audience", "prefix", "verifier_hash", "generation", "expires_at", "revoked"];
    if !inference_acl_fields(text, block_field.value, fields) ||
        !inference_acl_shape(text, fields, allowed, []) { return false; }
    var item = ManagedInferenceCredential { .. };
    var audience: u8[>..] = [];
    var verifier: u8[>..] = [];
    var normalized: u8[>..] = [];
    if !inference_acl_uuid(text, block_field.label, cfg, item.id) ||
        !inference_acl_uuid(text, inference_acl_attr(text, fields, "environment_id"), cfg, item.environment_id) ||
        !inference_acl_text(text, inference_acl_attr(text, fields, "audience"), audience) ||
        !bytes_eq(audience, "cloud-inference") ||
        !inference_acl_store_text(text, inference_acl_attr(text, fields, "prefix"), cfg, item.prefix) ||
        !inference_acl_text(text, inference_acl_attr(text, fields, "verifier_hash"), verifier) ||
        !normalize_inference_phc(verifier, normalized) ||
        !inference_acl_u64(text, inference_acl_attr(text, fields, "generation"), item.generation) ||
        !inference_acl_time(text, inference_acl_attr(text, fields, "expires_at"), item.expires_at) ||
        item.generation == 0 { return false; }
    let revoked = span_slice(text, inference_acl_attr(text, fields, "revoked"));
    if !bytes_eq(revoked, "false") && !bytes_eq(revoked, "true") { return false; }
    item.revoked = bytes_eq(revoked, "true");
    item.verifier = arena_push(cfg.buf, normalized);
    let prefix = cfg_str(cfg, item.prefix);
    if !starts_with(prefix, "a3s_inf_") || prefix.len < 16 || prefix.len > 40 { return false; }
    for byte in prefix[8..] {
        if !((byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9')) { return false; }
    }
    for current in cfg.managed_inference_credentials {
        let previous = cfg_str(cfg, current.prefix);
        if bytes_eq(cfg_str(cfg, item.id), cfg_str(cfg, current.id)) ||
            starts_with(prefix, previous) || starts_with(previous, prefix) { return false; }
    }
    cfg.managed_inference_credentials.push(item);
    return true;
}

fn inference_policy_target(text: const u8[:], block_field: InferenceAclField, cfg: GatewayConfig&) -> bool {
    var fields: InferenceAclField[>..] = [];
    let allowed: const u8[:][4] = ["service", "upstream_model", "priority", "weight"];
    if !inference_acl_fields(text, block_field.value, fields) ||
        !inference_acl_shape(text, fields, allowed, []) { return false; }
    var item = ManagedInferenceTarget { .. };
    var priority: u64 = 0;
    var weight: u64 = 0;
    if !inference_acl_uuid(text, block_field.label, cfg, item.id) ||
        !inference_acl_store_text(text, inference_acl_attr(text, fields, "service"), cfg, item.service) ||
        !inference_acl_store_text(text, inference_acl_attr(text, fields, "upstream_model"), cfg, item.upstream_model) ||
        !inference_acl_u64(text, inference_acl_attr(text, fields, "priority"), priority) ||
        !inference_acl_u64(text, inference_acl_attr(text, fields, "weight"), weight) ||
        weight == 0 || priority > 4294967295 || weight > 4294967295 { return false; }
    item.priority = priority as! i64;
    item.weight = weight as! i64;
    cfg.managed_inference_targets.push(item);
    return true;
}

fn inference_policy_scheduling(text: const u8[:], block_field: InferenceAclField, cfg: GatewayConfig&,
    item: ManagedInferenceScheduling&,
) -> bool {
    if item.phase != 0 || block_field.label.len > 0 { return false; }
    var fields: InferenceAclField[>..] = [];
    if !inference_acl_fields(text, block_field.value, fields) || !inference_acl_shape(text, fields,
        ["phase", "max_concurrent_requests", "max_queued_requests", "queue_timeout_ms", "prompt_cache_affinity"],
        ["distributed_serving"]) { return false; }
    var phase: u8[>..] = [];
    if !inference_acl_text(text, inference_acl_attr(text, fields, "phase"), phase) { return false; }
    if bytes_eq(phase, "aggregated") { item.phase = 1; }
    else if bytes_eq(phase, "decode") { item.phase = 4; }
    else { return false; }

    var concurrent: u64 = 0;
    var queued: u64 = 0;
    var queue_ms: u64 = 0;
    if !inference_acl_u64(text, inference_acl_attr(text, fields, "max_concurrent_requests"), concurrent) ||
        !inference_acl_u64(text, inference_acl_attr(text, fields, "max_queued_requests"), queued) ||
        !inference_acl_u64(text, inference_acl_attr(text, fields, "queue_timeout_ms"), queue_ms) ||
        concurrent == 0 || concurrent > 100000 || queued > 100000 || queue_ms == 0 || queue_ms > 300000 { return false; }
    item.max_concurrent = concurrent as! i64;
    item.max_queued = queued as! i64;
    item.queue_timeout_ms = queue_ms as! i64;
    let affinity = span_slice(text, inference_acl_attr(text, fields, "prompt_cache_affinity"));
    if affinity.len > 0 && !bytes_eq(affinity, "true") && !bytes_eq(affinity, "false") { return false; }
    item.prompt_cache_affinity = bytes_eq(affinity, "true");
    for field in fields {
        if !field.is_block { continue; }
        if item.phase != 4 || item.api_key_env.len > 0 || field.label.len > 0 { return false; }
        var distributed: InferenceAclField[>..] = [];
        var execution_ms: u64 = 0;
        if !inference_acl_fields(text, field.value, distributed) ||
            !inference_acl_shape(text, distributed, ["api_key_env", "execution_timeout_ms"], []) ||
            !inference_acl_store_text(text, inference_acl_attr(text, distributed, "api_key_env"), cfg, item.api_key_env) ||
            !valid_env_var_name(cfg_str(cfg, item.api_key_env)) ||
            !inference_acl_u64(text, inference_acl_attr(text, distributed, "execution_timeout_ms"), execution_ms) ||
            execution_ms == 0 || execution_ms > 300000 { return false; }
        item.execution_timeout_ms = execution_ms as! i64;
    }
    return item.phase != 4 || item.execution_timeout_ms > 0;
}

fn inference_policy_model(text: const u8[:], block_field: InferenceAclField, cfg: GatewayConfig&) -> bool {
    var fields: InferenceAclField[>..] = [];
    if !inference_acl_fields(text, block_field.value, fields) ||
        !inference_acl_shape(text, fields, ["model_id"], ["targets", "scheduling"]) { return false; }
    var item = ManagedInferenceModel { targets_start: cfg.managed_inference_targets.len, .. };
    if !inference_acl_uuid(text, inference_acl_attr(text, fields, "model_id"), cfg, item.id) ||
        !inference_acl_store_text(text, block_field.label, cfg, item.alias) ||
        !valid_identifier(cfg_str(cfg, item.alias)) { return false; }
    for field in fields {
        if !field.is_block { continue; }
        if bytes_eq(span_slice(text, field.name), "scheduling") {
            if !inference_policy_scheduling(text, field, cfg, item.scheduling) { return false; }
        } else if !inference_policy_target(text, field, cfg) {
            return false;
        }
    }
    item.targets_end = cfg.managed_inference_targets.len;
    if item.targets_end <= item.targets_start || item.targets_end - item.targets_start > 32 {
        return false;
    }
    cfg.managed_inference_models.push(item);
    return true;
}

fn inference_endpoint_mask(endpoint: const u8[:]) -> i64 {
    return if bytes_eq(endpoint, "models") { 1 } else if bytes_eq(endpoint, "chat-completions") { 2 }
        else if bytes_eq(endpoint, "completions") { 4 } else if bytes_eq(endpoint, "embeddings") { 8 }
        else { 0 };
}

fn inference_policy_list(
    text: const u8[:], value: Span, cfg: GatewayConfig&, grant: ManagedInferenceGrant&, models: bool,
) -> bool {
    if value.len < 2 || text[value.off] != '[' { return false; }
    var pos = value.off + 1;
    let end = value.off + value.len - 1;
    while pos < end {
        pos = skip_ws_and_comments(text, pos);
        if pos == end { break; }
        var decoded: u8[>..] = [];
        let next, valid = read_acl_string(text, pos, decoded);
        if !valid || next > end || !valid_identifier(decoded) { return false; }
        if models {
            cfg.managed_inference_model_grants.push(arena_push(cfg.buf, decoded));
        } else {
            let endpoint = inference_endpoint_mask(decoded);
            if endpoint == 0 || (grant.endpoints & endpoint) != 0 { return false; }
            grant.endpoints |= endpoint;
        }
        pos = next;
    }
    return true;
}

fn inference_policy_limit(text: const u8[:], fields: InferenceAclField[>..]&, name: const u8[:], out: i64&) -> bool {
    var value: u64 = 0;
    if !inference_acl_u64(text, inference_acl_attr(text, fields, name), value) ||
        value == 0 || value > 9223372036854775807 { return false; }
    out = value as! i64;
    return true;
}

fn inference_policy_grant(text: const u8[:], block_field: InferenceAclField, cfg: GatewayConfig&) -> bool {
    var fields: InferenceAclField[>..] = [];
    if !inference_acl_fields(text, block_field.value, fields) ||
        !inference_acl_shape(text, fields, ["credential_generation", "models", "endpoints"], ["limits"]) {
        return false;
    }
    var item = ManagedInferenceGrant { models_start: cfg.managed_inference_model_grants.len, .. };
    if !inference_acl_uuid(text, block_field.label, cfg, item.credential_id) ||
        !inference_acl_u64(text, inference_acl_attr(text, fields, "credential_generation"), item.generation) ||
        item.generation == 0 || !inference_policy_list(text, inference_acl_attr(text, fields, "models"), cfg, item, true) ||
        !inference_policy_list(text, inference_acl_attr(text, fields, "endpoints"), cfg, item, false) {
        return false;
    }
    item.models_end = cfg.managed_inference_model_grants.len;
    if item.models_end == item.models_start || item.endpoints == 0 { return false; }
    var has_limits = false;
    for field in fields {
        if !field.is_block { continue; }
        if has_limits || field.label.len > 0 { return false; }
        has_limits = true;
        var limits: InferenceAclField[>..] = [];
        let names: const u8[:][4] = ["max_concurrent_requests", "requests_per_minute", "request_burst", "tokens_per_minute"];
        if !inference_acl_fields(text, field.value, limits) || !inference_acl_shape(text, limits, names, []) ||
            !inference_policy_limit(text, limits, names[0], item.concurrency) ||
            !inference_policy_limit(text, limits, names[1], item.rpm) ||
            !inference_policy_limit(text, limits, names[2], item.burst) ||
            !inference_policy_limit(text, limits, names[3], item.tpm) { return false; }
    }
    if !has_limits { return false; }
    cfg.managed_inference_grants.push(item);
    return true;
}

fn inference_policy_route(text: const u8[:], block_field: InferenceAclField, cfg: GatewayConfig&) -> bool {
    var fields: InferenceAclField[>..] = [];
    if !inference_acl_fields(text, block_field.value, fields) ||
        !inference_acl_shape(text, fields, ["router", "environment_id", "policy_revision"], ["models", "grants"]) {
        return false;
    }
    var item = ManagedInferenceRoute {
        models_start: cfg.managed_inference_models.len,
        grants_start: cfg.managed_inference_grants.len,
        ..
    };
    if !inference_acl_uuid(text, block_field.label, cfg, item.id) ||
        !inference_acl_uuid(text, inference_acl_attr(text, fields, "environment_id"), cfg, item.environment_id) ||
        !inference_acl_store_text(text, inference_acl_attr(text, fields, "router"), cfg, item.router) ||
        !inference_acl_u64(text, inference_acl_attr(text, fields, "policy_revision"), item.revision) ||
        item.revision == 0 { return false; }
    for current in cfg.managed_inference_routes {
        if bytes_eq(cfg_str(cfg, item.id), cfg_str(cfg, current.id)) ||
            bytes_eq(cfg_str(cfg, item.router), cfg_str(cfg, current.router)) { return false; }
    }
    for field in fields {
        if !field.is_block { continue; }
        if bytes_eq(span_slice(text, field.name), "models") {
            if !inference_policy_model(text, field, cfg) { return false; }
        } else if !inference_policy_grant(text, field, cfg) { return false; }
    }
    item.models_end = cfg.managed_inference_models.len;
    item.grants_end = cfg.managed_inference_grants.len;
    if item.models_end == item.models_start || item.models_end - item.models_start > 1000 ||
        item.grants_end - item.grants_start > 10000 { return false; }
    cfg.managed_inference_routes.push(item);
    return true;
}

fn parse_managed_inference_policy(text: const u8[:], body: Span, cfg: GatewayConfig&) -> bool {
    var fields: InferenceAclField[>..] = [];
    var revision: u8[>..] = [];
    if !inference_acl_fields(text, body, fields) ||
        !inference_acl_shape(text, fields, ["expires_at", "tokenizer_revision"], ["credentials", "routes", "workers"]) ||
        !inference_acl_text(text, inference_acl_attr(text, fields, "tokenizer_revision"), revision) ||
        !bytes_eq(revision, MANAGED_INFERENCE_TOKENIZER_REVISION) ||
        !inference_acl_time(text, inference_acl_attr(text, fields, "expires_at"), cfg.managed_inference_expiry) {
        return false;
    }
    for field in fields {
        if !field.is_block { continue; }
        let name = span_slice(text, field.name);
        if bytes_eq(name, "credentials") {
            if cfg.managed_inference_credentials.len >= 10000 || !inference_policy_credential(text, field, cfg) {
                return false;
            }
        } else if bytes_eq(name, "routes") {
            if cfg.managed_inference_routes.len >= 1000 || !inference_policy_route(text, field, cfg) { return false; }
        }
    }
    return true;
}

fn find_managed_inference_route(cfg: GatewayConfig&, router: const u8[:]) -> i64 {
    for i in cfg.managed_inference_routes.len {
        if bytes_eq(router, cfg_str(cfg, cfg.managed_inference_routes[i].router)) { return i; }
    }
    return -1;
}

fn managed_inference_credential_index(cfg: GatewayConfig&, id: const u8[:]) -> i64 {
    for i in cfg.managed_inference_credentials.len {
        if bytes_eq(id, cfg_str(cfg, cfg.managed_inference_credentials[i].id)) { return i; }
    }
    return -1;
}

fn managed_inference_model_index(cfg: GatewayConfig&, route: ManagedInferenceRoute&, alias: const u8[:]) -> i64 {
    for i in route.models_start..route.models_end {
        if bytes_eq(alias, cfg_str(cfg, cfg.managed_inference_models[i].alias)) { return i; }
    }
    return -1;
}

fn power_api_key(name: const u8[:], key: u8[>..]&) -> bool {
    if !env(name, key) || key.len == 0 || key.len > 4096 { return false; }
    for c in key { if c < 33 || c > 126 { return false; } }
    return true;
}

fn managed_inference_validate_pool(cfg: GatewayConfig&, scheduling: ManagedInferenceScheduling,
    target: ManagedInferenceTarget, service: ServiceCfg, err: u8[>..]&,
) -> bool {
    if service.sticky_cookie.len > 0 || service.failover_service.len > 0 {
        err.append("Managed inference scheduling requires an explicit backend pool");
        return false;
    }
    if scheduling.phase == 4 {
        var key: u8[>..] = [];
        if !power_api_key(cfg_str(cfg, scheduling.api_key_env), key) {
            err.append("Managed Power credential is unavailable or invalid");
            return false;
        }
    }
    var prefills: Span[..16] = [];
    var decodes: Span[..16] = [];
    let now = now_unix_us();
    for bi in service.server_count {
        let endpoint = service.servers[bi];
        var target_id: u8[>..] = [];
        let wi = find_inference_worker_index(cfg, cfg_str(cfg, endpoint.unit_id));
        if !endpoint.has_target || !snapshot_uuid(cfg_str(cfg, endpoint.target_id), target_id) ||
            !bytes_eq(target_id, cfg_str(cfg, target.id)) || wi < 0 {
            err.append("Managed inference endpoint identity does not match its scheduled target");
            return false;
        }
        let worker .= cfg.inference_workers[wi];
        target_id.clear();
        if !snapshot_uuid(cfg_str(cfg, worker.target_id), target_id) || !bytes_eq(target_id, cfg_str(cfg, target.id)) ||
            worker.generation != endpoint.target_generation || !validate_inference_worker(cfg, worker, true, now, err) {
            if err.len == 0 { err.append("Managed inference worker identity does not match the endpoint"); }
            return false;
        }
        if scheduling.phase == 1 {
            if (worker.phases_mask & 1) == 0 {
                err.append("Managed aggregated worker lacks its configured phase");
                return false;
            }
        } else {
            if (worker.phases_mask & 6) == 0 || !worker.state_transfer_capable ||
                worker.profile_sha256.len == 0 || bytes_eq(cfg_str(cfg, worker.transfer_health), "unsupported") {
                err.append("Managed Power worker lacks a phase or transfer profile");
                return false;
            }
            if (worker.phases_mask & 2) != 0 { prefills.push(worker.unit_id); }
            if (worker.phases_mask & 4) != 0 { decodes.push(worker.unit_id); }
        }
    }
    if scheduling.phase == 1 { return true; }
    for prefill in prefills {
        for decode in decodes {
            if !bytes_eq(cfg_str(cfg, prefill), cfg_str(cfg, decode)) { return true; }
        }
    }
    err.append("Managed Power target requires distinct prefill and decode workers");
    return false;
}

fn managed_inference_validate_routes(cfg: GatewayConfig&, err: u8[>..]&) -> i32 {
    if !cfg.inference_policy_configured { return 200; }
    for route in cfg.managed_inference_routes {
        let router_index = find_router_index(cfg, cfg_str(cfg, route.router));
        if router_index < 0 {
            err.append("Managed inference policy references an unknown router");
            return 422;
        }
        let router .= cfg.routers[router_index];
        if router.middleware_count > 0 || router.strip_prefix.len > 0 || router.mirror_service.len > 0 ||
            router.accept_delegation {
            err.append("Managed inference router middleware, mirroring, and delegation are unavailable");
            return 503;
        }
        for i in route.models_start..route.models_end {
            let model .= cfg.managed_inference_models[i];
            for j in route.models_start..i {
                if bytes_eq(cfg_str(cfg, model.alias), cfg_str(cfg, cfg.managed_inference_models[j].alias)) {
                    err.append("Duplicate managed inference model");
                    return 422;
                }
            }
            var priority: i64 = -1;
            var total_weight: i64 = 0;
            for ti in model.targets_start..model.targets_end {
                let target = cfg.managed_inference_targets[ti];
                if target.priority != priority {
                    if target.priority != priority + 1 {
                        err.append("Managed inference target priorities must be ordered and contiguous from zero");
                        return 422;
                    }
                    priority = target.priority;
                    total_weight = 0;
                }
                total_weight += target.weight;
                let upstream = cfg_str(cfg, target.upstream_model);
                var valid_model = upstream.len > 0 && upstream.len <= OPENAI_MAX_MODEL_LEN && bytes_eq(upstream, trim_ascii(upstream));
                for c in upstream { if c < 32 || c == 127 { valid_model = false; break; } }
                if total_weight > 4294967295 || !valid_model {
                    err.append("Managed inference target weight or upstream model is invalid");
                    return 422;
                }
                for previous in model.targets_start..ti {
                    if bytes_eq(cfg_str(cfg, target.id), cfg_str(cfg, cfg.managed_inference_targets[previous].id)) {
                        err.append("Duplicate managed inference target ID");
                        return 422;
                    }
                }
                let service_index = find_service_index(cfg, cfg_str(cfg, target.service));
                if service_index < 0 {
                    err.append("Managed inference policy references an unknown target service");
                    return 422;
                }
                let service = cfg.services[service_index];
                if service.server_count == 0 || service.revision_count > 0 || service.sched_enabled ||
                    service.dist_prefill_url.len > 0 || service.dist_decode_url.len > 0 {
                    err.append("Managed inference target requires an explicit set of HTTP backends");
                    return 503;
                }
                if model.scheduling.phase != 0 && !managed_inference_validate_pool(cfg, model.scheduling, target, service, err) {
                    return 422;
                }
                for backend in service.server_count {
                    let url = cfg_str(cfg, service.servers[backend].url);
                    if !starts_with(url, "http://") && !starts_with(url, "https://") {
                        err.append("Managed inference target requires HTTP or HTTPS");
                        return 422;
                    }
                }
            }
        }
        for gi in route.grants_start..route.grants_end {
            let grant .= cfg.managed_inference_grants[gi];
            let id = cfg_str(cfg, grant.credential_id);
            let owner = managed_inference_credential_index(cfg, id);
            if owner < 0 || grant.generation != cfg.managed_inference_credentials[owner].generation ||
                !bytes_eq(cfg_str(cfg, route.environment_id), cfg_str(cfg, cfg.managed_inference_credentials[owner].environment_id)) ||
                grant.burst > grant.rpm {
                err.append("Managed inference grant has inconsistent credential affinity or limits");
                return 422;
            }
            for previous in route.grants_start..gi {
                if bytes_eq(id, cfg_str(cfg, cfg.managed_inference_grants[previous].credential_id)) {
                    err.append("Duplicate managed inference grant");
                    return 422;
                }
            }
            for mi in grant.models_start..grant.models_end {
                let alias = cfg_str(cfg, cfg.managed_inference_model_grants[mi]);
                if managed_inference_model_index(cfg, route, alias) < 0 {
                    err.append("Managed inference grant references an unknown model");
                    return 422;
                }
            }
        }
    }
    return 200;
}
