namespace kgateway;

import std;
import os;
import json;

root struct PlatformDelegation {
    id: u8[>..] = [],
    subject: u8[>..] = [],
    tenant: u8[>..] = [],
    project: u8[>..] = [],
    environment: u8[>..] = [],
    org: u8[>..] = [],
    trace_id: u8[>..] = [],
    action: u8[>..] = [],
    urn: u8[>..] = [],
    chain: u8[>..] = [],
    generation: i64 = 0,
    expires: i64 = 0,
}

fn platform_delegation_key(cfg: GatewayConfig&, key: u8[>..]&) -> bool {
    let path = cfg_str(cfg, cfg.delegation_verification_key_file);
    if path.len == 0 { return true; }
    let size = stat_size(path, false);
    return starts_with(path, "/") && stat_kind(path, false) == 1 && size > 0 && size <= 4096 &&
        read_file(path, key) && ed25519_validate_public_pem(key);
}

fn platform_delegation_route(operation: json::Node?) -> bool {
    let accepts, _ = json::as_bool(json::member(operation, "accept_delegation"));
    let targets = json::member(operation, "delegate_to");
    return accepts || (targets && targets.first);
}

fn platform_delegation_target_valid(target: json::Node?) -> bool {
    if !json_exact_object_fields(target, ["operation", "action", "urn"]) { return false; }
    let operation, _ = json::as_string(json::member(target, "operation"));
    let action, _ = json::as_string(json::member(target, "action"));
    let urn, _ = json::as_string(json::member(target, "urn"));
    return valid_identifier(operation) && platform_rpc_method("a2a", action) &&
        starts_with(urn, "urn:plat:") && valid_urn(urn);
}

fn platform_delegation_validate_graph(routes: json::Node?, enabled: bool) -> bool {
    if !routes { return false; }
    var source = routes.first;
    while source {
        let targets = json::member(source, "delegate_to");
        if targets && !platform_array(targets) { return false; }
        if platform_delegation_route(source) {
            let method, _ = json::as_string(json::member(source, "method"));
            let resource = json::member(source, "resource");
            let protocol, _ = json::as_string(json::member(json::member(resource, "policy"), "protocol"));
            let audit, _ = json::as_bool(json::member(source, "requires_audit_receipt"));
            if !enabled || !audit || !bytes_eq(method, "POST") || !bytes_eq(protocol, "a2a") { return false; }
        }
        if targets {
            let audience, _ = json::as_string(json::member(source, "audience"));
            var target = targets.first;
            var count = 0;
            while target {
                count++;
                if count > 16 || !platform_delegation_target_valid(target) { return false; }
                let name, _ = json::as_string(json::member(target, "operation"));
                let action, _ = json::as_string(json::member(target, "action"));
                let urn, _ = json::as_string(json::member(target, "urn"));
                var earlier = targets.first;
                for _ in count - 1 {
                    if !earlier { return false; }
                    let old_name, _ = json::as_string(json::member(earlier, "operation"));
                    let old_action, _ = json::as_string(json::member(earlier, "action"));
                    if bytes_eq(name, old_name) && bytes_eq(action, old_action) { return false; }
                    earlier .= earlier.next;
                }
                var found = false;
                var destination = routes.first;
                while destination {
                    let dest, _ = json::as_string(json::member(destination, "operation"));
                    if bytes_eq(dest, name) {
                        let accepts, _ = json::as_bool(json::member(destination, "accept_delegation"));
                        let dest_audience, _ = json::as_string(json::member(destination, "audience"));
                        let dest_resource = json::member(destination, "resource");
                        let rpc = json::member(dest_resource, "policy");
                        let allowed, _ = json::as_string(json::member(json::member(rpc, "methods"), action));
                        found = accepts && !bytes_eq(dest_audience, audience) && bytes_eq(allowed, urn);
                        break;
                    }
                    destination .= destination.next;
                }
                if !found { return false; }
                target .= target.next;
            }
        }
        source .= source.next;
    }
    return true;
}

fn platform_delegation_verify(
    cfg: GatewayConfig&, operation: json::Node?, encoded: const u8[:], proof: PlatformDelegation&,
) -> bool {
    let accepts, _ = json::as_bool(json::member(operation, "accept_delegation"));
    if !accepts || encoded.len > 16 * 1024 { return false; }
    var key: u8[>..] = [];
    if !platform_delegation_key(cfg, key) || key.len == 0 { return false; }
    let first = find_byte(encoded, '.');
    if first <= 0 { return false; }
    let second = find_byte(encoded, '.', first + 1);
    if second <= first + 1 || second + 1 >= encoded.len || find_byte(encoded, '.', second + 1) >= 0 { return false; }
    var signature: u8[>..] = [];
    if !b64url_decode(encoded[second + 1..], signature) || !ed25519_verify_pem(key, encoded[..second], signature) {
        return false;
    }
    var header: u8[>..] = [];
    var document: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    if !b64url_decode(encoded[..first], header) { return false; }
    let h, _ = json::parse(header, document, decoded);
    let algorithm, _ = json::as_string(json::member(h, "alg"));
    let kind, _ = json::as_string(json::member(h, "typ"));
    let kid, _ = json::as_string(json::member(h, "kid"));
    if !bytes_eq(algorithm, "EdDSA") || (!bytes_eq(kind, "kgateway-delegation") && !bytes_eq(kind, "kfik-delegation")) ||
        !bytes_eq(kid, "delegation-1") || !platform_rpc_unique_fields(h, ["alg", "typ", "kid"]) { return false; }
    var payload: u8[>..] = [];
    var claims: json::Node[>..] = [];
    var strings: u8[>..] = [];
    if !b64url_decode(encoded[first + 1..second], payload) { return false; }
    let ticket, _ = json::parse(payload, claims, strings);
    if !json_exact_object_fields(ticket, ["v", "iss", "aud", "iat", "exp", "chain_deadline", "jti",
        "parent_request_id", "sub", "generation", "tenant", "project", "env", "org", "trace_id",
        "method", "path", "operation", "action", "urn", "chain", "remaining"]) { return false; }
    let version, _ = json::as_i64(json::member(ticket, "v"));
    let issuer, _ = json::as_string(json::member(ticket, "iss"));
    let issued, valid_issued = json::as_i64(json::member(ticket, "iat"));
    let expires, valid_expires = json::as_i64(json::member(ticket, "exp"));
    let deadline, valid_deadline = json::as_i64(json::member(ticket, "chain_deadline"));
    let id, _ = json::as_string(json::member(ticket, "jti"));
    let parent, _ = json::as_string(json::member(ticket, "parent_request_id"));
    let generation, valid_generation = json::as_i64(json::member(ticket, "generation"));
    let trace, _ = json::as_string(json::member(ticket, "trace_id"));
    let urn, _ = json::as_string(json::member(ticket, "urn"));
    let action, _ = json::as_string(json::member(ticket, "action"));
    let now = now_unix_us() / 1000000;
    var parent_id: u8[>..] = [];
    if version != 1 || !bytes_eq(issuer, "urn:plat:identity:delegation") || !valid_issued || issued < 0 ||
        issued > now + 5 || !valid_expires || expires <= now || expires <= issued || expires > issued + 120 ||
        !valid_deadline || expires > deadline || deadline > issued + 240 ||
        !canonical_uuid_str(id, proof.id) || !canonical_uuid_str(parent, parent_id) ||
        !valid_generation || generation <= 0 || trace.len != 32 ||
        bytes_eq(trace, "00000000000000000000000000000000") || !platform_rpc_method("a2a", action) ||
        !starts_with(urn, "urn:plat:") || !valid_urn(urn) { return false; }
    for byte in trace {
        if !is_lower_hex(byte) { return false; }
    }
    let audience, _ = json::as_string(json::member(operation, "audience"));
    let ticket_audience, _ = json::as_string(json::member(ticket, "aud"));
    if !bytes_eq(ticket_audience, audience) { return false; }
    for name in ["method", "path", "operation"] {
        let expected, _ = json::as_string(json::member(operation, name));
        let provided, _ = json::as_string(json::member(ticket, name));
        if !bytes_eq(expected, provided) { return false; }
    }
    let chain = json::member(ticket, "chain");
    let remaining = json::member(ticket, "remaining");
    if !chain || !platform_array(chain) || !chain.first || !remaining || !platform_array(remaining) { return false; }
    var actor = chain.first;
    var count = 0;
    while actor {
        let name, _ = json::as_string(actor);
        if !valid_identifier(name) || bytes_eq(name, audience) || count == 4 { return false; }
        var earlier = chain.first;
        for _ in count {
            if !earlier { return false; }
            let prior, _ = json::as_string(earlier);
            if bytes_eq(name, prior) { return false; }
            earlier .= earlier.next;
        }
        count++;
        actor .= actor.next;
    }
    count = 0;
    var next = remaining.first;
    while next {
        if count == 16 || !platform_delegation_target_valid(next) { return false; }
        count++;
        next .= next.next;
    }

    let subject, _ = json::as_string(json::member(ticket, "sub"));
    let tenant, _ = json::as_string(json::member(ticket, "tenant"));
    let project, _ = json::as_string(json::member(ticket, "project"));
    let environment, _ = json::as_string(json::member(ticket, "env"));
    let org, _ = json::as_string(json::member(ticket, "org"));
    if !valid_identifier(subject) || !valid_identifier(tenant) || !valid_identifier(project) ||
        !valid_identifier(environment) || !valid_identifier(org) { return false; }
    proof.subject.append(subject);
    proof.tenant.append(tenant);
    proof.project.append(project);
    proof.environment.append(environment);
    proof.org.append(org);
    proof.generation = generation;
    proof.expires = expires;
    proof.action.append(action);
    proof.urn.append(urn);
    proof.trace_id.append(trace);
    write_json_node(proof.chain, chain, JsonStyle.Compact, 0);
    return true;
}

fn platform_delegation_credential(credentials: json::Node?, proof: PlatformDelegation&) -> json::Node? {
    if !credentials { return null; }
    var credential = credentials.first;
    while credential {
        let subject, _ = json::as_string(json::member(credential, "subject"));
        if bytes_eq(subject, proof.subject) {
            let tenant, _ = json::as_string(json::member(credential, "tenant"));
            let project, _ = json::as_string(json::member(credential, "project"));
            let environment, _ = json::as_string(json::member(credential, "env"));
            let org, _ = json::as_string(json::member(credential, "org"));
            let generation, _ = json::as_i64(json::member(credential, "generation"));
            if bytes_eq(tenant, proof.tenant) && bytes_eq(project, proof.project) &&
                bytes_eq(environment, proof.environment) && bytes_eq(org, proof.org) &&
                generation == proof.generation { return credential; }
            return null;
        }
        credential .= credential.next;
    }
    return null;
}
