namespace kgateway;

import std;
import json;

let PLATFORM_POLICY_SCHEMA = "kgateway.platform-policy.v1";

fn platform_json_timestamp(node: json::Node?, timestamp: i64&) -> bool {
    let value, present = json::as_string(node);
    return present && parse_rfc3339(value, timestamp);
}

fn platform_object(node: json::Node?) -> bool {
    if !node { return false; }
    match node.val {
        Obj => { return true; },
        _ => { return false; },
    }
}

fn platform_array(node: json::Node?) -> bool {
    if !node { return false; }
    match node.val {
        Arr => { return true; },
        _ => { return false; },
    }
}

fn platform_parse_policy_acl(
    text: const u8[:], body: Span, cfg: GatewayConfig&, err: u8[>..]&,
) -> bool {
    var fields: InferenceAclField[>..] = [];
    var policy: u8[>..] = [];
    if !inference_acl_fields(text, body, fields) || fields.len != 1 ||
        !inference_acl_shape(text, fields, ["json"], []) ||
        !inference_acl_text(text, fields[0].value, policy) || policy.len == 0 {
        err.append("platform_policy requires a single JSON string");
        return false;
    }
    cfg.platform_policy_json = arena_push(cfg.buf, policy);
    return true;
}

fn platform_policy_validate_credential(credential: json::Node?, prefix: const u8[:]) -> bool {
    let fields: const u8[:][9] = ["subject", "generation", "verifier_hash", "expires_at",
        "tenant", "project", "env", "org", "grants"];
    if !json_exact_object_fields(credential, fields) || !starts_with(prefix, "kense_") ||
        !valid_identifier(prefix) || find_byte(prefix, '.') >= 0 { return false; }
    let issued, issued_ok = json::as_i64(json::member(credential, "generation"));
    var expires: i64 = 0;
    if !issued_ok || issued <= 0 || !platform_json_timestamp(json::member(credential, "expires_at"), expires) {
        return false;
    }
    for name in ["subject", "tenant", "project", "env", "org"] {
        let label, _ = json::as_string(json::member(credential, name));
        if !valid_identifier(label) { return false; }
    }
    let verifier, _ = json::as_string(json::member(credential, "verifier_hash"));
    var normalized: u8[>..] = [];
    if !normalize_inference_phc(verifier, normalized) { return false; }
    let permission = json::member(credential, "grants");
    if !permission || !platform_object(permission) { return false; }
    var item = permission.first;
    while item {
        if !valid_identifier(item.key) || !platform_array(item) { return false; }
        var resource = item.first;
        if !resource { return false; }
        while resource {
            let urn, _ = json::as_string(resource);
            if !valid_urn(urn) { return false; }
            resource .= resource.next;
        }
        item .= item.next;
    }
    return true;
}

fn platform_policy_validate_operations(cfg: GatewayConfig&, routes: json::Node?) -> bool {
    if !routes || !platform_object(routes) { return false; }
    var operation = routes.first;
    var count = 0;
    while operation {
        count++;
        if find_router_index(cfg, operation.key) < 0 || !platform_object(operation) ||
            !platform_rpc_unique_fields(routes, [operation.key]) { return false; }
        let audience, _ = json::as_string(json::member(operation, "audience"));
        let name, _ = json::as_string(json::member(operation, "operation"));
        let method, _ = json::as_string(json::member(operation, "method"));
        let path, _ = json::as_string(json::member(operation, "path"));
        let resource = json::member(operation, "resource");
        let kind, _ = json::as_string(json::member(resource, "kind"));
        if !valid_identifier(audience) || !valid_identifier(name) || !starts_with(path, "/") ||
            path.len > 256 || find_byte(path, '?') >= 0 || find_byte(path, '#') >= 0 ||
            !(bytes_eq(method, "GET") || bytes_eq(method, "HEAD") || bytes_eq(method, "POST") ||
            bytes_eq(method, "PUT") || bytes_eq(method, "DELETE") || bytes_eq(method, "PATCH") ||
            bytes_eq(method, "OPTIONS")) { return false; }
        if !(bytes_eq(kind, "fixed") || bytes_eq(kind, "maas-asset") || bytes_eq(kind, "model") ||
            bytes_eq(kind, "model-list") || bytes_eq(kind, "rpc") || bytes_eq(kind, "mcp-session")) { return false; }
        if !bytes_eq(kind, "rpc") && !bytes_eq(kind, "model") {
            let urn, _ = json::as_string(json::member(resource, "urn"));
            if !valid_urn(urn) { return false; }
        }
        var other = routes.first;
        while other && !bytes_eq(other.key, operation.key) {
            let previous_name, _ = json::as_string(json::member(other, "operation"));
            if bytes_eq(previous_name, name) { return false; }
            other .= other.next;
        }
        operation .= operation.next;
    }
    return count == cfg.routers.len;
}

fn platform_policy_validate_leases(leases: json::Node?, gateway_id: const u8[:]) -> bool {
    if !leases || !platform_array(leases) { return false; }
    var lease = leases.first;
    while lease {
        if !platform_object(lease) { return false; }
        let gateway, _ = json::as_string(json::member(lease, "gateway_id"));
        let identifier, _ = json::as_string(json::member(lease, "id"));
        let tenant, _ = json::as_string(json::member(lease, "tenant"));
        let operation, _ = json::as_string(json::member(lease, "operation"));
        let project, has_project = json::as_string(json::member(lease, "project"));
        let environment, has_env = json::as_string(json::member(lease, "env"));
        let requests, requests_ok = json::as_i64(json::member(lease, "requests"));
        var normalized: u8[>..] = [];
        var id: u8[>..] = [];
        var expires: i64 = 0;
        var starts: i64 = 0;
        let start_field = json::member(lease, "starts_at");
        if !snapshot_uuid(gateway, normalized) || !bytes_eq(normalized, gateway_id) ||
            !canonical_uuid_str(identifier, id) || !valid_identifier(tenant) || !valid_identifier(operation) ||
            !requests_ok || requests < 0 || !platform_json_timestamp(json::member(lease, "expires_at"), expires) ||
            (has_env && (!has_project || !valid_identifier(environment))) ||
            (has_project && (!valid_identifier(project) || !start_field)) ||
            (!has_project && requests == 0) ||
            (start_field && (!platform_json_timestamp(start_field, starts) || starts >= expires)) {
            return false;
        }
        lease .= lease.next;
    }
    return true;
}

fn platform_validate_snapshot_policy(cfg: GatewayConfig&, meta: ManagedSnapshotMetadata&, err: u8[>..]&) -> bool {
    if !cfg.platform_policy_configured { return true; }
    if !cfg.managed_platform_configured || cfg.inference_policy_configured {
        err.append("platform_policy requires managed.platform");
        return false;
    }
    var document: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let body = cfg_str(cfg, cfg.platform_policy_json);
    let policy, _ = json::parse(body, document, decoded);
    let fields: const u8[:][6] = ["schema", "expires_at", "signer", "credentials", "routes", "leases"];
    if !json_exact_object_fields(policy, fields) {
        err.append("invalid platform_policy fields");
        return false;
    }
    let schema, _ = json::as_string(json::member(policy, "schema"));
    let signer = json::member(policy, "signer");
    let identity, _ = json::as_string(json::member(signer, "issuer"));
    let kid, _ = json::as_string(json::member(signer, "key_id"));
    var expires: i64 = 0;
    var authorized_until: i64 = 0;
    if (!bytes_eq(schema, PLATFORM_POLICY_SCHEMA) && !bytes_eq(schema, "kfik.platform-policy.v1")) ||
        !json_exact_object_fields(signer, ["issuer", "key_id", "authorized_until"]) ||
        !valid_identifier(kid) || !valid_identifier(identity) ||
        !platform_json_timestamp(json::member(policy, "expires_at"), expires) ||
        !platform_json_timestamp(json::member(signer, "authorized_until"), authorized_until) ||
        expires <= meta.issued_at || expires > meta.expires_at ||
        authorized_until / 1000000 - meta.issued_at / 1000000 < 300 {
        err.append("platform_policy validity must fit the snapshot and signing authorization");
        return false;
    }
    let credentials = json::member(policy, "credentials");
    if !credentials || !platform_object(credentials) {
        err.append("invalid platform_policy credentials");
        return false;
    }
    var credential = credentials.first;
    while credential {
        if !platform_policy_validate_credential(credential, credential.key) ||
            !platform_rpc_unique_fields(credentials, [credential.key]) {
            err.append("invalid platform_policy credential");
            return false;
        }
        let subject, _ = json::as_string(json::member(credential, "subject"));
        var previous = credentials.first;
        while previous && !bytes_eq(previous.key, credential.key) {
            let prior_subject, _ = json::as_string(json::member(previous, "subject"));
            if bytes_eq(prior_subject, subject) {
                err.append("duplicate platform_policy subject");
                return false;
            }
            previous .= previous.next;
        }
        credential .= credential.next;
    }
    if !platform_policy_validate_operations(cfg, json::member(policy, "routes")) ||
        !platform_policy_validate_leases(json::member(policy, "leases"), meta.gateway_id) {
        err.append("invalid platform_policy routes or budget leases");
        return false;
    }
    return true;
}

fn platform_snapshot_features(cfg: GatewayConfig&, err: u8[>..]&) -> i32 {
    if !cfg.managed_platform_configured { return 200; }
    if !cfg.platform_policy_configured {
        err.append("Managed platform snapshots must include the platform policy");
        return 422;
    }
    var session_key: u8[>..] = [];
    if !platform_load_mcp_key(cfg, session_key) {
        err.append("Platform MCP session key must be a private 32-byte file");
        return 422;
    }
    for entrypoint in cfg.entrypoints {
        let host, _, valid = split_host_port(cfg_str(cfg, entrypoint.address), -1);
        if !valid || (entrypoint.cert_file.len == 0 &&
            !ip_rule_matches(host, "127.0.0.0/8") && !ip_rule_matches(host, "::1")) {
            err.append("Platform ingress requires TLS outside loopback");
            return 422;
        }
    }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let policy, _ = json::parse(cfg_str(cfg, cfg.platform_policy_json), doc, decoded);
    let routes = json::member(policy, "routes");
    if !routes { return 422; }
    var delegation_key: u8[>..] = [];
    if !platform_delegation_key(cfg, delegation_key) ||
        !platform_delegation_validate_graph(routes, delegation_key.len > 0) {
        err.append("Managed platform delegation policy or verification key is invalid");
        return 422;
    }
    var op = routes.first;
    while op {
        let router_index = find_router_index(cfg, op.key);
        if router_index < 0 { return 422; }
        let router .= cfg.routers[router_index];
        let svc = find_service_index(cfg, cfg_str(cfg, router.service));
        if svc < 0 { return 422; }
        let service .= cfg.services[svc];
        if service.server_count == 0 || service.tls_client_cert_file.len == 0 ||
            service.tls_client_key_file.len == 0 || service.tls_ca_file.len == 0 ||
            router.mirror_service.len > 0 || service.failover_service.len > 0 ||
            service.fallback_service.len > 0 || service.revision_count > 0 {
            err.append("Platform policy upstreams require mTLS and one service audience");
            return 422;
        }
        for backend in service.server_count {
            if !starts_with(cfg_str(cfg, service.servers[backend].url), "https://") {
                err.append("Platform policy upstreams require HTTPS");
                return 422;
            }
        }
        let resource = json::member(op, "resource");
        let kind, _ = json::as_string(json::member(resource, "kind"));
        let method, _ = json::as_string(json::member(op, "method"));
        let rpc = json::member(resource, "policy");
        let protocol, _ = json::as_string(json::member(rpc, "protocol"));
        let session = bytes_eq(kind, "mcp-session");
        let rpc_enabled = bytes_eq(kind, "rpc") && bytes_eq(method, "POST") && platform_rpc_policy_valid(rpc);
        if bytes_eq(kind, "rpc") && !rpc_enabled {
            err.append("Managed platform RPC policy is invalid");
            return 422;
        }
        if session && (!(bytes_eq(method, "GET") || bytes_eq(method, "DELETE")) || session_key.len != 32 ||
            !platform_session_origins_valid(json::member(resource, "origins"))) {
            err.append("Managed platform MCP session route is invalid");
            return 422;
        }
        if (session || (bytes_eq(protocol, "mcp") && session_key.len > 0)) &&
            (service.server_count != 1 || service.max_replicas > 0 || service.scale_executor.len > 0) {
            err.append("Platform MCP sessions require a stable upstream");
            return 422;
        }
        let model_route = bytes_eq(kind, "model") || bytes_eq(kind, "model-list") || bytes_eq(kind, "maas-asset");
        if model_route && !platform_model_policy_valid(op, resource, kind) {
            err.append("Managed platform model or asset policy is invalid");
            return 422;
        }
        let tenant_targets = json::member(op, "tenant_targets");
        let audit, _ = json::as_bool(json::member(op, "requires_audit_receipt"));
        let delegated, _ = json::as_bool(json::member(op, "accept_delegation"));
        let vault = json::member(op, "vault_provider");
        let provider, _ = json::as_string(vault);
        let audience, _ = json::as_string(json::member(op, "audience"));
        if (audit && cfg.audit_receipt_endpoint.len == 0) ||
            (vault && (!audit || !valid_identifier(provider) || bytes_eq(audience, PLATFORM_MAAS_AUDIENCE))) {
            err.append("Managed platform audit or Vault policy is invalid");
            return 422;
        }
        if !(bytes_eq(kind, "fixed") || rpc_enabled || session || model_route) ||
            (!model_route && tenant_targets && tenant_targets.first) || router.middleware_count > 0 ||
            router.strip_prefix.len > 0 || (router.accept_delegation && !delegated) {
            err.append("Managed platform route requires unsupported policy capabilities: ");
            err.append(op.key);
            return 503;
        }
        op .= op.next;
    }
    return 200;
}
