namespace kgateway;

import std;
import json;

fn platform_rpc_method(protocol: const u8[:], method: const u8[:]) -> bool {
    if bytes_eq(protocol, "mcp") {
        for name in ["initialize", "ping", "notifications/initialized", "tools/list", "tools/call",
            "notifications/cancelled"] {
            if bytes_eq(name, method) { return true; }
        }
    } else if bytes_eq(protocol, "a2a") {
        for name in ["SendMessage", "SendStreamingMessage", "GetTask", "ListTasks", "CancelTask",
            "SubscribeToTask", "GetExtendedAgentCard"] {
            if bytes_eq(name, method) { return true; }
        }
    }
    return false;
}

fn platform_session_origins_valid(origins: json::Node?) -> bool {
    if !origins { return true; }
    if !platform_array(origins) { return false; }
    var entry = origins.first;
    var count = 0;
    while entry {
        let origin, _ = json::as_string(entry);
        let tls, host, port, _ = parse_url_parts(origin);
        if !tls || origin.len <= 8 || !starts_with(origin, "https://") || host.len == 0 || port <= 0 ||
            find_byte(origin, '/', 8) >= 0 || find_byte(origin, '@') >= 0 || find_byte(origin, '?') >= 0 ||
            find_byte(origin, '#') >= 0 { return false; }
        for byte in host {
            if !is_ascii_alnum(byte) && byte != '.' && byte != '-' && byte != ':' { return false; }
        }
        count++;
        if count > 32 { return false; }
        entry .= entry.next;
    }
    return true;
}

fn platform_rpc_policy_valid(policy: json::Node?) -> bool {
    if !platform_object(policy) { return false; }
    let protocol, _ = json::as_string(json::member(policy, "protocol"));
    let methods = json::member(policy, "methods");
    let tools = json::member(policy, "tools");
    let authority = json::member(policy, "task_public_key");
    if !methods || !platform_object(methods) || !methods.first || (tools && !platform_object(tools)) ||
        !platform_session_origins_valid(json::member(policy, "origins")) { return false; }
    var method = methods.first;
    var requires_authority = false;
    var count = 0;
    while method {
        let urn, _ = json::as_string(method);
        if !platform_rpc_method(protocol, method.key) || !starts_with(urn, "urn:plat:") ||
            !valid_urn(urn) { return false; }
        requires_authority = requires_authority || a2a_method_needs_authority(method.key);
        count++;
        if count > 16 { return false; }
        method .= method.next;
    }
    if authority || requires_authority {
        let key, _ = json::as_string(authority);
        if !bytes_eq(protocol, "a2a") || !ed25519_validate_public_pem(key) { return false; }
    }
    let calls = json::member(methods, "tools/call");
    let lists = json::member(methods, "tools/list");
    if calls && (!tools || !tools.first) { return false; }
    if !tools || !tools.first { return true; }
    if !calls && !lists { return false; }
    var tool = tools.first;
    count = 0;
    while tool {
        let urn, _ = json::as_string(json::member(tool, "urn"));
        let description, valid = json::as_string(json::member(tool, "description"));
        let schema = json::member(tool, "inputSchema");
        let kind, _ = json::as_string(json::member(schema, "type"));
        if !valid_identifier(tool.key) || !json_exact_object_fields(tool, ["urn", "description", "inputSchema"]) ||
            !valid_urn(urn) || !starts_with(urn, "urn:plat:") || !valid || description.len > 4096 ||
            !bytes_eq(kind, "object") { return false; }
        count++;
        if count > 256 { return false; }
        tool .= tool.next;
    }
    return true;
}

fn platform_rpc_origin_allowed(req: HttpMessage&, origins: json::Node?) -> bool {
    let origin, present, valid = msg_unique_header(req, "Origin");
    if !valid { return false; }
    if !present { return true; }
    if !origins { return false; }
    var entry = origins.first;
    while entry {
        let value, _ = json::as_string(entry);
        if bytes_eq(value, origin) { return true; }
        entry .= entry.next;
    }
    return false;
}

fn platform_rpc_unique_fields(node: json::Node?, names: const u8[:][:]) -> bool {
    if !node { return true; }
    var fields: u64 = 0;
    var item = node.first;
    while item {
        for i in names.len {
            if bytes_eq(item.key, names[i]) {
                let bit = (1 as! u64) << i;
                if (fields & bit) != 0 { return false; }
                fields |= bit;
                break;
            }
        }
        item .= item.next;
    }
    return true;
}

fn platform_rpc_tools(
    tools: json::Node?, credential: json::Node&, operation: const u8[:], id: json::Node?, local: u8[>..]&,
) {
    local.append("{\"jsonrpc\":\"2.0\",\"id\":");
    if id { write_json_node(local, id, JsonStyle.Compact, 0); }
    else { local.append("null"); }
    local.append(",\"result\":{\"tools\":[");
    var first = true;
    if tools {
        var tool = tools.first;
        while tool {
            let urn, _ = json::as_string(json::member(tool, "urn"));
            if platform_has_grant(credential, operation, urn) {
                let description, _ = json::as_string(json::member(tool, "description"));
                let schema = json::member(tool, "inputSchema");
                if !first { local.push(','); }
                first = false;
                local.append("{\"name\":");
                write_json_string(local, tool.key);
                local.append(",\"description\":");
                write_json_string(local, description);
                local.append(",\"inputSchema\":");
                if schema { write_json_node(local, schema, JsonStyle.Compact, 0); }
                local.push('}');
            }
            tool .= tool.next;
        }
    }
    local.append("]}}");
}

fn platform_rpc_authorize(
    req: HttpMessage&, policy: json::Node?, credential: json::Node&, invocation: PlatformInvocation&,
    rewritten: u8[>..]&, local: u8[>..]&,
) -> i32 {
    if !platform_rpc_origin_allowed(req, json::member(policy, "origins")) { return 403; }
    let raw = msg_str(req, req.body);
    if raw.len > 1024 * 1024 { return 413; }
    let content_type, present, unique = msg_unique_header(req, "Content-Type");
    let separator = find_byte(content_type, ';');
    let media = trim_ascii(if separator < 0 { content_type } else { content_type[..separator] });
    if !present || !unique || !ascii_eq_ignore_case(media, "application/json") { return 400; }
    for i in req.h_names.len {
        if ascii_eq_ignore_case(msg_str(req, req.h_names[i]), "Content-Encoding") &&
            !bytes_eq(msg_str(req, req.h_vals[i]), "identity") { return 400; }
    }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(raw, doc, decoded);
    let version, _ = json::as_string(json::member(root, "jsonrpc"));
    let action, action_valid = json::as_string(json::member(root, "method"));
    if !root || !platform_object(root) || !bytes_eq(version, "2.0") || !action_valid ||
        !platform_rpc_unique_fields(root, ["jsonrpc", "method", "params", "id"]) { return 400; }
    var property = root.first;
    while property {
        if !(bytes_eq(property.key, "jsonrpc") || bytes_eq(property.key, "method") ||
            bytes_eq(property.key, "params") || bytes_eq(property.key, "id")) { return 400; }
        property .= property.next;
    }
    var has_id = false;
    let id = json::member(root, "id");
    if id {
        match id.val {
            Str, Int, Num => { has_id = true; },
            Null => {},
            _ => { return 400; },
        }
    }
    if !has_id && !starts_with(action, "notifications/") { return 400; }
    let params = json::member(root, "params");
    var has_params = false;
    if params {
        match params.val {
            Obj => { has_params = true; },
            Null => {},
            _ => { return 400; },
        }
    }
    let methods = json::member(policy, "methods");
    let method_urn, registered = json::as_string(json::member(methods, action));
    if !registered { return 403; }
    let tools = json::member(policy, "tools");
    var urn = method_urn;
    if bytes_eq(action, "tools/call") {
        if !has_params || !platform_rpc_unique_fields(params, ["name", "arguments"]) { return 400; }
        let args = json::member(params, "arguments");
        if args && !platform_object(args) { return 400; }
        let name, valid = json::as_string(json::member(params, "name"));
        if !valid { return 400; }
        let tool_urn, available = json::as_string(json::member(json::member(tools, name), "urn"));
        if !available { return 403; }
        urn = tool_urn;
    }
    if !platform_has_grant(credential, invocation.operation, method_urn) ||
        !platform_has_grant(credential, invocation.operation, urn) { return 403; }
    invocation.resource.append(urn);
    invocation.action.append(action);
    if bytes_eq(action, "tools/list") {
        if has_params && json::member(params, "cursor") { return 400; }
        platform_rpc_tools(tools, credential, invocation.operation, id, local);
        return 200;
    }
    let protocol, _ = json::as_string(json::member(policy, "protocol"));
    if bytes_eq(protocol, "a2a") {
        if !platform_rpc_unique_fields(params, ["id", "message"]) ||
            !platform_rpc_unique_fields(json::member(params, "message"), ["taskId", "contextId"]) { return 400; }
        let authority, _ = json::as_string(json::member(policy, "task_public_key"));
        var problem: u8[>..] = [];
        var scoped_body: u8[>..] = [];
        let status = a2a_authorize_and_rewrite_body(authority, raw, invocation.audience, invocation.tenant,
            invocation.project, invocation.environment, invocation.subject, now_unix_us() / 1000000,
            scoped_body, problem, true);
        if status >= 400 { return status; }
        if status == 200 {
            rewritten.append(scoped_body);
            return 200;
        }
    }
    rewritten.append("{\"jsonrpc\":\"2.0\",\"method\":");
    write_json_string(rewritten, action);
    if has_id && id {
        rewritten.append(",\"id\":");
        write_json_node(rewritten, id, JsonStyle.Compact, 0);
    }
    if has_params && params {
        rewritten.append(",\"params\":");
        write_json_node(rewritten, params, JsonStyle.Compact, 0);
    }
    rewritten.push('}');
    return 200;
}
