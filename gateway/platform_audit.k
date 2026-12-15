namespace kgateway;

import std;
import json;

fn platform_audit_config_valid(cfg: GatewayConfig&) -> bool {
    let endpoint = cfg_str(cfg, cfg.audit_receipt_endpoint);
    if endpoint.len == 0 { return true; }
    let collector = cfg_str(cfg, cfg.cloud_ingest_endpoint);
    if collector.len == 0 || cfg.cloud_ingest_token_env.len == 0 ||
        find_byte(endpoint, '?') >= 0 || find_byte(endpoint, '#') >= 0 || find_byte(endpoint, '@') >= 0 ||
        find_byte(endpoint, '\r') >= 0 || find_byte(endpoint, '\n') >= 0 ||
        !(starts_with(endpoint, "https://") || starts_with(endpoint, "http://")) { return false; }
    let tls, host, port, _ = parse_url_parts(endpoint);
    let usage_tls, usage_host, usage_port, _ = parse_url_parts(collector);
    return port > 0 && host.len > 0 && tls == usage_tls && port == usage_port && ascii_eq_ignore_case(host, usage_host);
}

fn platform_write_lease_ids(out: u8[>..]&, debit: PlatformBudgetReceipt&) {
    out.append(",\"lease_id\":");
    write_json_string(out, debit.leases[0].id);
    if debit.leases.len > 1 {
        out.append(",\"scope_lease_ids\":[");
        for i in 1..debit.leases.len {
            if i > 1 { out.push(','); }
            write_json_string(out, debit.leases[i].id);
        }
        out.push(']');
    }
}

fn platform_confirm_audit(
    cfg: GatewayConfig&, gateway_id: const u8[:], request: PlatformInvocation&,
    debit: PlatformBudgetReceipt&, provider: const u8[:],
) -> bool {
    let endpoint = cfg_str(cfg, cfg.audit_receipt_endpoint);
    if endpoint.len == 0 { return false; }
    var token: u8[>..] = [];
    if !env(cfg_str(cfg, cfg.cloud_ingest_token_env), token) || token.len == 0 { return false; }
    for byte in token {
        if byte <= ' ' || byte > '~' { return false; }
    }
    var headers: u8[>..] = [];
    headers.append("Content-Type: application/json\r\nAuthorization: Bearer ");
    headers.append(token);
    headers.append("\r\n");
    var body: u8[>..] = [];
    body.append("{\"schema\":\"kgateway.audit-admission.v1\",\"gateway_id\":");
    write_json_string(body, gateway_id);
    body.append(",\"request_id\":");
    write_json_string(body, request.request_id);
    body.append(",\"reservation_id\":");
    write_json_string(body, request.reservation_id);
    body.append(",\"subject\":");
    write_json_string(body, request.subject);
    body.append(",\"tenant\":");
    write_json_string(body, request.tenant);
    body.append(",\"project\":");
    write_json_string(body, request.project);
    body.append(",\"env\":");
    write_json_string(body, request.environment);
    body.append(",\"trace_id\":");
    write_json_string(body, request.trace_id);
    body.append(",\"method\":");
    write_json_string(body, request.method);
    body.append(",\"path\":");
    write_json_string(body, request.path);
    body.append(",\"operation\":");
    write_json_string(body, request.operation);
    body.append(",\"urn\":");
    write_json_string(body, request.resource);
    body.append(",\"protocol_action\":");
    if request.action.len > 0 { write_json_string(body, request.action); }
    else { body.append("null"); }
    if request.query.len > 0 {
        body.append(",\"query\":");
        write_json_string(body, request.query);
    }
    if provider.len > 0 {
        body.append(",\"vault_provider\":");
        write_json_string(body, provider);
    }
    if request.delegation_route {
        body.append(",\"audience\":");
        write_json_string(body, request.audience);
        body.append(",\"credential_generation\":");
        format(body, request.generation);
        if request.delegation_id.len > 0 {
            body.append(",\"delegation_ticket\":");
            write_json_string(body, request.delegation_id);
        }
    }
    platform_write_lease_ids(body, debit);
    body.push('}');

    var response = HttpMessage { .. };
    if !http_client_request_timeout("POST", endpoint, headers, body, cfg_str(cfg, cfg.cloud_ingest_ca_file),
        "", "", 2000, response) || response.status_code != 200 || response.body.len > 4096 { return false; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let receipt, _ = json::parse(msg_str(response, response.body), doc, decoded);
    let binding = json::member(receipt, "vault_binding");
    let exact = if binding {
        json_exact_object_fields(receipt, ["schema", "gateway_id", "request_id", "sequence", "digest", "vault_binding"])
    } else {
        json_exact_object_fields(receipt, ["schema", "gateway_id", "request_id", "sequence", "digest"])
    };
    let schema, _ = json::as_string(json::member(receipt, "schema"));
    let replica, _ = json::as_string(json::member(receipt, "gateway_id"));
    let request_id, _ = json::as_string(json::member(receipt, "request_id"));
    let sequence, valid_sequence = json::as_i64(json::member(receipt, "sequence"));
    let digest, _ = json::as_string(json::member(receipt, "digest"));
    if !exact || !bytes_eq(schema, "kgateway.audit-receipt.v1") || !bytes_eq(replica, gateway_id) ||
        !bytes_eq(request_id, request.request_id) || !valid_sequence || sequence <= 0 || digest.len != 64 { return false; }
    for byte in digest {
        if !is_lower_hex(byte) { return false; }
    }
    if provider.len == 0 {
        if !binding { return true; }
        match binding.val {
            Null => { return true; },
            _ => { return false; },
        }
    }
    if !binding || !json_exact_object_fields(binding, ["secret_ref", "version"]) { return false; }
    let reference, _ = json::as_string(json::member(binding, "secret_ref"));
    let version, valid_version = json::as_i64(json::member(binding, "version"));
    if !valid_secret_ref(reference) || !valid_version || version <= 0 || version > MAX_SAFE_INT { return false; }
    write_json_node(request.vault_binding, binding, JsonStyle.Compact, 0);
    return true;
}
