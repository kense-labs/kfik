namespace kgateway;

import std;
import json;

let MAX_DELEGATION_DEPTH: i64 = 3;
let MAX_DELEGATION_TTL_SEC: i64 = 900;

struct DelegationRequest {
    subject: const u8[:],
    delegate: const u8[:],
    tenant: const u8[:],
    operation: const u8[:],
    resource: const u8[:],
    ttl_sec: i64,
    depth: i64,
}

fn delegation_issue_ticket(
    priv_pem: const u8[:],
    req: DelegationRequest,
    now_sec: i64,
    out_ticket: u8[>..]&,
    out_err: u8[>..]&,
) -> bool {
    if !valid_id(req.subject) || !valid_id(req.delegate) || !valid_tenant(req.tenant)
        || !valid_id(req.operation) || !valid_urn(req.resource)
    {
        out_err.append("invalid delegation identity or URN fields");
        return false;
    }
    if !delegation_depth_valid(req.depth, MAX_DELEGATION_DEPTH) {
        out_err.append("delegation depth must be 1..=3");
        return false;
    }
    if !delegation_ttl_valid(req.ttl_sec, MAX_DELEGATION_TTL_SEC) {
        out_err.append("delegation TTL must be 1..=900 seconds");
        return false;
    }
    var jti: u8[>..] = [];
    if !uuid_v4(jti) { out_err.append("uuid failure"); return false; }

    var payload: u8[>..] = [];
    payload.append("{\"delegate\":");
    write_json_string(payload, req.delegate);
    payload.append(",\"depth\":");
    format(payload, req.depth);
    payload.append(",\"exp\":");
    format(payload, now_sec + req.ttl_sec);
    payload.append(",\"iat\":");
    format(payload, now_sec);
    payload.append(",\"jti\":");
    write_json_string(payload, jti);
    payload.append(",\"operation\":");
    write_json_string(payload, req.operation);
    payload.append(",\"resource\":");
    write_json_string(payload, req.resource);
    payload.append(",\"sub\":");
    write_json_string(payload, req.subject);
    payload.append(",\"tenant\":");
    write_json_string(payload, req.tenant);
    payload.append(",\"v\":1}");

    var p_b64: u8[>..] = [];
    b64url_encode(payload, p_b64);
    var signing_input: u8[>..] = [];
    signing_input.append("kdel.");
    signing_input.append(p_b64);

    var sig: u8[>..] = [];
    if !ed25519_sign_pem(priv_pem, signing_input, sig) {
        out_err.append("delegation signing failed");
        return false;
    }
    out_ticket.append(signing_input);
    out_ticket.push('.');
    b64url_encode(sig, out_ticket);
    return true;
}

fn delegation_verify_ticket(
    pub_pem: const u8[:],
    ticket: const u8[:],
    expect_operation: const u8[:],
    expect_resource: const u8[:],
    now_sec: i64,
    out_claims_json: u8[>..]&,
    out_err: u8[>..]&,
) -> bool {
    if !starts_with(ticket, "kdel.") {
        out_err.append("missing kdel prefix");
        return false;
    }
    let dot2 = find_byte(ticket, '.', 5);
    if dot2 <= 5 || dot2 + 1 >= ticket.len || find_byte(ticket, '.', dot2 + 1) >= 0 {
        out_err.append("malformed kdel ticket structure");
        return false;
    }
    var sig: u8[>..] = [];
    if !b64url_decode(ticket[dot2 + 1..], sig) {
        out_err.append("invalid delegation signature encoding");
        return false;
    }
    if !ed25519_verify_pem(pub_pem, ticket[..dot2], sig) {
        out_err.append("invalid delegation signature");
        return false;
    }
    var payload: u8[>..] = [];
    if !b64url_decode(ticket[5..dot2], payload) {
        out_err.append("invalid delegation payload encoding");
        return false;
    }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(payload, doc, decoded);
    if !root { out_err.append("invalid delegation JSON"); return false; }

    let exp, eok = json::as_i64(json::member(root, "exp"));
    let depth, dok = json::as_i64(json::member(root, "depth"));
    let op, ook = json::as_string(json::member(root, "operation"));
    let res, rok = json::as_string(json::member(root, "resource"));
    if !eok || now_sec >= exp {
        out_err.append("delegation ticket expired");
        return false;
    }
    if !dok || !delegation_depth_valid(depth, MAX_DELEGATION_DEPTH) {
        out_err.append("delegation depth out of bounds");
        return false;
    }
    if expect_operation.len > 0 && (!ook || !bytes_eq(op, expect_operation)) {
        out_err.append("delegation operation mismatch");
        return false;
    }
    if expect_resource.len > 0 && (!rok || !bytes_eq(res, expect_resource)) {
        out_err.append("delegation resource mismatch");
        return false;
    }
    out_claims_json.append(payload);
    return true;
}

fn delegation_attenuate(
    priv_pem: const u8[:],
    pub_pem: const u8[:],
    parent_ticket: const u8[:],
    next_delegate: const u8[:],
    ttl_sec: i64,
    now_sec: i64,
    out_ticket: u8[>..]&,
    out_err: u8[>..]&,
) -> bool {
    var parent_json: u8[>..] = [];
    if !delegation_verify_ticket(pub_pem, parent_ticket, "", "", now_sec, parent_json, out_err) {
        return false;
    }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(parent_json, doc, decoded);
    if !root { out_err.append("parent parse error"); return false; }
    let sub, _ = json::as_string(json::member(root, "delegate"));
    let ten, _ = json::as_string(json::member(root, "tenant"));
    let op, _ = json::as_string(json::member(root, "operation"));
    let res, _ = json::as_string(json::member(root, "resource"));
    let p_depth, _ = json::as_i64(json::member(root, "depth"));
    let p_exp, _ = json::as_i64(json::member(root, "exp"));
    let rem = p_exp - now_sec;
    let eff_ttl = min(ttl_sec, rem);
    return delegation_issue_ticket(priv_pem, DelegationRequest {
        subject: sub,
        delegate: next_delegate,
        tenant: ten,
        operation: op,
        resource: res,
        ttl_sec: eff_ttl,
        depth: p_depth + 1,
    }, now_sec, out_ticket, out_err);
}
