namespace kgateway;

import std;
import json;

let PLATFORM_MODELS_URN = "urn:plat:maas:models";
let PLATFORM_MAAS_AUDIENCE = "urn:plat:maas:kstack";
let PLATFORM_BATCH_CREATE = "maas.batches.create";

fn platform_asset_route(operation: const u8[:]) -> const u8[:], const u8[:], const u8[:] {
    let files = "urn:plat:maas:files";
    let batches = "urn:plat:maas:batches";
    if bytes_eq(operation, "maas.files.list") { return "GET", "/v1/files", files; }
    if bytes_eq(operation, "maas.files.create") { return "POST", "/v1/files", files; }
    if bytes_eq(operation, "maas.files.get") { return "GET", "/v1/files/{id}", files; }
    if bytes_eq(operation, "maas.files.content") { return "GET", "/v1/files/{id}/content", files; }
    if bytes_eq(operation, "maas.files.delete") { return "DELETE", "/v1/files/{id}", files; }
    if bytes_eq(operation, "maas.batches.list") { return "GET", "/v1/batches", batches; }
    if bytes_eq(operation, PLATFORM_BATCH_CREATE) { return "POST", "/v1/batches", batches; }
    if bytes_eq(operation, "maas.batches.get") { return "GET", "/v1/batches/{id}", batches; }
    if bytes_eq(operation, "maas.batches.cancel") { return "POST", "/v1/batches/{id}/cancel", batches; }
    return "", "", "";
}

fn platform_asset_query(query: const u8[:], files: bool) -> bool {
    if query.len == 0 || query.len > 256 { return false; }
    var seen: u32 = 0;
    var position = 0;
    loop {
        let separator = find_byte(query, '&', position);
        let end = if separator < 0 { query.len } else { separator };
        let field = query[position..end];
        let equal = find_byte(field, '=');
        if equal < 0 { return false; }
        let name = field[..equal];
        let flag: u32 = if bytes_eq(name, "after") { 1 } else if bytes_eq(name, "limit") { 2 }
            else if bytes_eq(name, "order") { 4 } else if files && bytes_eq(name, "purpose") { 8 } else { 0 };
        if flag == 0 || (seen & flag) != 0 { return false; }
        seen |= flag;
        for byte in field[equal + 1..] {
            if !is_ascii_alnum(byte) && byte != '-' && byte != '_' { return false; }
        }
        if separator < 0 { return true; }
        position = end + 1;
    }
    return false;
}

fn platform_request_matches(req: HttpMessage&, operation: json::Node?) -> bool {
    let method, _ = json::as_string(json::member(operation, "method"));
    let template, _ = json::as_string(json::member(operation, "path"));
    let resource = json::member(operation, "resource");
    let kind, _ = json::as_string(json::member(resource, "kind"));
    if !operation || !bytes_eq(method, msg_str(req, req.method)) { return false; }
    let path = msg_str(req, req.path);
    let has_query = find_byte(msg_str(req, req.target), '?') >= 0;
    if !bytes_eq(kind, "maas-asset") { return bytes_eq(path, template) && !has_query; }
    let name, _ = json::as_string(json::member(operation, "operation"));
    if has_query {
        let is_files = bytes_eq(name, "maas.files.list");
        if !(is_files || bytes_eq(name, "maas.batches.list")) ||
            !platform_asset_query(msg_str(req, req.query), is_files) { return false; }
    }
    let location = find_bytes(template, "{id}");
    if location < 0 { return bytes_eq(path, template); }
    let prefix = template[..location];
    let suffix = template[location + 4..];
    if path.len != prefix.len + suffix.len + 29 + (if starts_with(name, "maas.batches.") { 1 } else { 0 }) ||
        !starts_with(path, prefix) || !ends_with(path, suffix) { return false; }
    let id = path[prefix.len..path.len - suffix.len];
    let marker = if starts_with(name, "maas.batches.") { "batch_" } else { "file-" };
    if !starts_with(id, marker) { return false; }
    for byte in id[marker.len..] {
        if !is_lower_hex(byte) { return false; }
    }
    return true;
}

fn platform_deployment_valid(target: json::Node&, seen: i64[..64]&) -> bool {
    let deployment = json::member(target, "deployment");
    let id, valid = json::as_i64(json::member(deployment, "id"));
    let version, _ = json::as_string(json::member(deployment, "version"));
    let weight, valid_weight = json::as_i64(json::member(target, "weight"));
    if !json_exact_object_fields(target, ["deployment", "weight"]) ||
        !json_exact_object_fields(deployment, ["id", "version"]) ||
        !valid || id <= 0 || id > MAX_SAFE_INT || !valid_sha256_digest(version) ||
        !valid_weight || weight <= 0 || weight > 65535 || seen.len == 64 { return false; }
    for previous in seen {
        if previous == id { return false; }
    }
    seen.push(id);
    return true;
}

fn platform_validate_targets(targets: json::Node?, overrides: json::Node?) -> bool {
    if !targets || !platform_object(targets) || (overrides && !platform_object(overrides)) { return false; }
    if overrides {
        if !overrides.first { return false; }
        var override = overrides.first;
        while override {
            if !json::member(targets, override.key) { return false; }
            override .= override.next;
        }
    }
    var seen: i64[..64] = [];
    var alias = targets.first;
    while alias {
        if !valid_identifier(alias.key) || !platform_rpc_unique_fields(targets, [alias.key]) ||
            !platform_rpc_unique_fields(overrides, [alias.key]) { return false; }
        let replacement = json::member(overrides, alias.key);
        var releases = replacement;
        if !releases { releases .= alias; }
        if !releases { return false; }
        if !platform_array(releases) || !releases.first { return false; }
        var target = releases.first;
        while target {
            if !platform_deployment_valid(target, seen) { return false; }
            target .= target.next;
        }
        alias .= alias.next;
    }
    return true;
}

fn platform_model_policy_valid(operation: json::Node?, resource: json::Node?, kind: const u8[:]) -> bool {
    let name, _ = json::as_string(json::member(operation, "operation"));
    let method, _ = json::as_string(json::member(operation, "method"));
    let path, _ = json::as_string(json::member(operation, "path"));
    let audience, _ = json::as_string(json::member(operation, "audience"));
    let urn, _ = json::as_string(json::member(resource, "urn"));
    let targets = json::member(resource, "targets");
    let tenants = json::member(operation, "tenant_targets");
    let cap_node = json::member(resource, "batch_max_requests");
    if bytes_eq(kind, "maas-asset") {
        let expected_method, expected_path, expected_urn = platform_asset_route(name);
        if !bytes_eq(audience, PLATFORM_MAAS_AUDIENCE) || expected_urn.len == 0 || !bytes_eq(urn, expected_urn) ||
            !bytes_eq(method, expected_method) || !bytes_eq(path, expected_path) { return false; }
        if !bytes_eq(name, PLATFORM_BATCH_CREATE) {
            return !cap_node && (!targets || (platform_object(targets) && !targets.first)) && (!tenants ||
                (platform_object(tenants) && !tenants.first));
        }
        let cap, valid = json::as_i64(cap_node);
        if !valid || cap < 1 || cap > 50000 || !targets || !targets.first { return false; }
        match targets.val {
            Obj shape => { if shape.count > 32 { return false; } },
            _ => { return false; },
        }
    } else if bytes_eq(kind, "model-list") {
        if !bytes_eq(method, "GET") || !bytes_eq(path, "/v1/models") || !bytes_eq(urn, PLATFORM_MODELS_URN) {
            return false;
        }
    } else if managed_inference_endpoint(method, path) < 2 {
        return false;
    }
    if !platform_validate_targets(targets, null) { return false; }
    if tenants {
        if !platform_object(tenants) { return false; }
        var tenant = tenants.first;
        var count = 0;
        while tenant {
            if !valid_identifier(tenant.key) || !platform_validate_targets(targets, tenant) { return false; }
            count++;
            if count > 64 { return false; }
            tenant .= tenant.next;
        }
    }
    return true;
}

fn platform_choose_deployment(releases: json::Node?, request_id: const u8[:]) -> json::Node? {
    if !releases { return null; }
    var total: i64 = 0;
    var target = releases.first;
    while target {
        let weight, _ = json::as_i64(json::member(target, "weight"));
        total += weight;
        target .= target.next;
    }
    if total <= 0 { return null; }
    var slot = 0;
    for digit in request_id {
        if digit != '-' { slot = (slot * 16 + hex_nibble(digit)) % total; }
    }
    target .= releases.first;
    while target {
        let weight, _ = json::as_i64(json::member(target, "weight"));
        if slot < weight { return json::member(target, "deployment"); }
        slot -= weight;
        target .= target.next;
    }
    return null;
}

fn platform_model_authorize(
    req: HttpMessage&, operation: json::Node?, resource: json::Node?, credential: json::Node&,
    invocation: PlatformInvocation&, kind: const u8[:],
) -> i32 {
    let targets = json::member(resource, "targets");
    let overrides = json::member(json::member(operation, "tenant_targets"), invocation.tenant);
    if bytes_eq(kind, "model") {
        let raw = msg_str(req, req.body);
        if raw.len > 4 * 1024 * 1024 { return 413; }
        let content, present, unique = msg_unique_header(req, "Content-Type");
        let delimiter = find_byte(content, ';');
        if !present || !unique || !ascii_eq_ignore_case(
            trim_ascii(if delimiter < 0 { content } else { content[..delimiter] }), "application/json") { return 415; }
        var model: u8[>..] = [];
        var name: u8[>..] = [];
        var problem: u8[>..] = [];
        var stream = false;
        if openai_inspect_request(invocation.method, invocation.path, raw, name, model, stream, problem) != 200 {
            return 400;
        }
        var doc: json::Node[>..] = [];
        var decoded: u8[>..] = [];
        let body, _ = json::parse(raw, doc, decoded);
        if !platform_rpc_unique_fields(body, ["model"]) { return 400; }
        invocation.resource.append("urn:plat:maas:model:");
        invocation.resource.append(model);
        let selected = json::member(targets, model);
        if !selected || !platform_has_grant(credential, invocation.operation, invocation.resource) { return 403; }
        let override = json::member(overrides, model);
        let deployment = platform_choose_deployment(if override { override } else { selected }, invocation.request_id);
        if !deployment { return 503; }
        write_json_node(invocation.deployments, deployment, JsonStyle.Compact, 0);
        return 200;
    }
    if !targets { return 200; }
    let batch = bytes_eq(invocation.operation, PLATFORM_BATCH_CREATE);
    let list_aliases = bytes_eq(invocation.operation, "maas.models.list") &&
        bytes_eq(invocation.audience, PLATFORM_MAAS_AUDIENCE);
    var alias = targets.first;
    while alias {
        let alias_urn = str("urn:plat:maas:model:", alias.key);
        if platform_has_grant(credential, invocation.operation, alias_urn) {
            let override = json::member(overrides, alias.key);
            var releases = override;
            if !releases { releases .= alias; }
            if !releases { return 503; }
            if batch {
                let deployment = platform_choose_deployment(releases, invocation.request_id);
                if !deployment { return 503; }
                if invocation.batch_targets.len > 0 {
                    invocation.batch_targets.push(',');
                    invocation.batch_models.push(',');
                }
                write_json_string(invocation.batch_models, alias.key);
                write_json_string(invocation.batch_targets, alias.key);
                invocation.batch_targets.push(':');
                write_json_node(invocation.batch_targets, deployment, JsonStyle.Compact, 0);
            } else {
                if list_aliases {
                    if invocation.model_aliases.len > 0 { invocation.model_aliases.push(','); }
                    write_json_string(invocation.model_aliases, alias.key);
                    invocation.model_aliases.append(":[");
                }
                var entry = releases.first;
                var variants = 0;
                while entry {
                    let deployment = json::member(entry, "deployment");
                    if !deployment { return 503; }
                    if invocation.deployments.len > 0 { invocation.deployments.push(','); }
                    write_json_node(invocation.deployments, deployment, JsonStyle.Compact, 0);
                    if list_aliases {
                        if variants > 0 { invocation.model_aliases.push(','); }
                        let id, _ = json::as_i64(json::member(deployment, "id"));
                        format(invocation.model_aliases, id);
                    }
                    variants++;
                    entry .= entry.next;
                }
                if list_aliases { invocation.model_aliases.push(']'); }
            }
        }
        alias .= alias.next;
    }
    if batch {
        if invocation.batch_targets.len == 0 { return 403; }
        let cap, valid = json::as_i64(json::member(resource, "batch_max_requests"));
        if !valid || cap < 1 || cap > 50000 { return 503; }
        invocation.cost = cap;
    }
    return 200;
}
