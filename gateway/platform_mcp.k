namespace kgateway;

import std;
import json;

struct PlatformMcpSession {
    enabled: bool = false,
    initializing: bool = false,
    key: u8[..32] = [],
    fingerprint: u8[..64] = [],
    upstream: u8[..512] = [],
    receipt: u8[..4096] = [],
    subject: u8[..128] = [],
    tenant: u8[..128] = [],
    project: u8[..128] = [],
    environment: u8[..128] = [],
    audience: u8[..128] = [],
    path: u8[..256] = [],
    generation: u64 = 0,
    expiry: i64 = 0,
}

fn platform_load_mcp_key(cfg: GatewayConfig&, key: u8[>..]&) -> bool {
    let path = cfg_str(cfg, cfg.mcp_session_key_file);
    if path.len == 0 { return true; }
    return starts_with(path, "/") && read_private_state(path, 32, key) == 1 && key.len == 32;
}

fn platform_mcp_valid_id(value: const u8[:]) -> bool {
    if value.len == 0 || value.len > 512 { return false; }
    for byte in value {
        if byte < '!' || byte > '~' { return false; }
    }
    return true;
}

fn platform_mcp_prepare(
    req: HttpMessage&, cfg: GatewayConfig&, service: i64, invocation: PlatformInvocation&,
    credential_expiry: i64, requires_session: bool,
) -> i32 {
    let ticket, present, valid = msg_unique_header(req, "Mcp-Session-Id");
    let _, has_cursor = msg_header(req, "Last-Event-ID");
    if !valid { return 400; }
    let session .= req.platform_mcp;
    session.enabled = true;
    session.initializing = bytes_eq(invocation.action, "initialize");
    if present && session.initializing { return 400; }
    if !present && (requires_session || has_cursor) { return 403; }
    var key: u8[>..] = [];
    if !platform_load_mcp_key(cfg, key) { return 503; }
    session.key.append(key);
    if present || session.initializing {
        if cfg.services[service].server_count != 1 {
            return if session.key.len == 0 && present { 403 } else if session.key.len == 0 { 200 } else { 503 };
        }
        var hash: u8[>..] = [];
        if !sha256_hex(cfg_str(cfg, cfg.services[service].servers[0].url), hash) { return 503; }
        session.fingerprint.append(hash);
    }
    if present {
        var fingerprint: u8[>..] = [];
        var upstream: u8[>..] = [];
        if !mcp_session_verify(session.key, ticket, invocation.subject, invocation.tenant,
            invocation.project, invocation.environment, invocation.audience, invocation.path,
            now_unix_us() / 1000000, fingerprint, upstream, invocation.generation) ||
            !ct_eq(fingerprint, session.fingerprint) || !platform_mcp_valid_id(upstream) { return 403; }
        session.upstream.append(upstream);
        session.receipt.append(ticket);
    }
    if session.initializing {
        session.subject.append(invocation.subject);
        session.tenant.append(invocation.tenant);
        session.project.append(invocation.project);
        session.environment.append(invocation.environment);
        session.audience.append(invocation.audience);
        session.path.append(invocation.path);
        session.generation = invocation.generation;
        session.expiry = credential_expiry / 1000000;
    }
    return 200;
}

fn platform_mcp_protect_response(session: PlatformMcpSession&, response: HttpMessage&) -> bool {
    if !session.enabled { return true; }
    let upstream, present, unique = msg_unique_header(response, "Mcp-Session-Id");
    if !present { return true; }
    if response.status_code < 200 || response.status_code >= 300 {
        msg_remove_header(response, "Mcp-Session-Id");
        return true;
    }
    if !unique || !platform_mcp_valid_id(upstream) || session.key.len != 32 { return false; }
    var ticket: u8[>..] = [];
    if session.initializing {
        let now = now_unix_us() / 1000000;
        if !mcp_session_sign(session.key, session.subject, session.tenant, session.project, session.environment,
            session.audience, session.path, session.fingerprint, upstream, now, session.expiry - now,
            ticket, session.generation) { return false; }
    } else {
        if !ct_eq(upstream, session.upstream) || session.receipt.len == 0 { return false; }
        ticket.append(session.receipt);
    }
    let name = arena_push(response.buf, "Mcp-Session-Id");
    let value = arena_push(response.buf, ticket);
    msg_remove_header(response, "Mcp-Session-Id");
    response.h_names.push(name);
    response.h_vals.push(value);
    return true;
}
