namespace kgateway;

import std;
import json;

fn mcp_session_derive_key(seed: const u8[:], out_key32: u8[>..]&) -> bool {
    out_key32.clear();
    if seed.len == 0 { return false; }
    return sha256_raw(seed, out_key32) && out_key32.len == 32;
}

fn mcp_session_sign(
    key32: const u8[:],
    subject: const u8[:],
    tenant: const u8[:],
    project: const u8[:],
    env_name: const u8[:],
    audience: const u8[:],
    path: const u8[:],
    backend: const u8[:],
    upstream_sid: const u8[:],
    now_sec: i64,
    ttl_sec: i64,
    out_jwt: u8[>..]&,
    generation: u64 = 0,
) -> bool {
    out_jwt.clear();
    if key32.len != 32 || upstream_sid.len == 0 { return false; }
    if generation > 0 && ttl_sec <= 0 { return false; }
    let eff_ttl = if generation > 0 { min(ttl_sec, 900) } else { clamp(ttl_sec, 10, 900) };
    let exp = now_sec + eff_ttl;

    let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"kgateway-mcp-session\"}";
    var claims: u8[>..] = [];
    claims.append("{\"owner\":{\"subject\":");
    write_json_string(claims, subject);
    if generation > 0 {
        claims.append(",\"generation\":");
        format(claims, generation);
    }
    claims.append(",\"tenant\":");
    write_json_string(claims, tenant);
    claims.append(",\"project\":");
    write_json_string(claims, project);
    claims.append(",\"env\":");
    write_json_string(claims, env_name);
    claims.append(",\"audience\":");
    write_json_string(claims, audience);
    claims.append(",\"path\":");
    write_json_string(claims, path);
    claims.append("},\"backend\":");
    write_json_string(claims, backend);
    claims.append(",\"upstream\":");
    write_json_string(claims, upstream_sid);
    claims.append(",\"exp\":");
    format(claims, exp);
    claims.push('}');

    var sin: u8[>..] = [];
    b64url_encode(hdr_json, sin);
    sin.push('.');
    b64url_encode(claims, sin);

    var mac: u8[>..] = [];
    if !hmac_sha256(key32, sin, mac) { return false; }

    out_jwt.append(sin);
    out_jwt.push('.');
    b64url_encode(mac, out_jwt);
    return out_jwt.len <= 4096;
}

fn mcp_sign_response_session(response: HttpMessage&, key: const u8[:], subject: const u8[:],
    tenant: const u8[:], project: const u8[:], environment: const u8[:], audience: const u8[:],
    path: const u8[:], backend: const u8[:], ttl: i64,
) {
    let raw, present = msg_header(response, "Mcp-Session-Id");
    let upstream = trim_ascii(raw);
    if !present || upstream.len == 0 { return; }
    var signed: u8[>..] = [];
    if !mcp_session_sign(key, subject, tenant, project, environment, audience, path, backend,
        upstream, now_unix_us() / 1000000, ttl, signed) { return; }
    for i in response.h_names.len {
        if ascii_eq_ignore_case(msg_str(response, response.h_names[i]), "Mcp-Session-Id") {
            response.h_vals[i] = arena_push(response.buf, signed);
        }
    }
}

fn mcp_session_verify(
    key32: const u8[:],
    token: const u8[:],
    subject: const u8[:],
    tenant: const u8[:],
    project: const u8[:],
    env_name: const u8[:],
    audience: const u8[:],
    path: const u8[:],
    now_sec: i64,
    out_backend: u8[>..]&,
    out_upstream_sid: u8[>..]&,
    generation: u64 = 0,
) -> bool {
    out_backend.clear();
    out_upstream_sid.clear();
    if key32.len != 32 || token.len == 0 || token.len > 4096 { return false; }
    let dot1 = find_byte(token, '.');
    if dot1 <= 0 { return false; }
    let dot2 = find_byte(token, '.', dot1 + 1);
    if dot2 <= dot1 + 1 || dot2 + 1 >= token.len { return false; }
    if find_byte(token, '.', dot2 + 1) >= 0 { return false; }

    var sig: u8[>..] = [];
    if !b64url_decode(token[dot2 + 1..], sig) { return false; }
    var expected_mac: u8[>..] = [];
    if !hmac_sha256(key32, token[..dot2], expected_mac) { return false; }
    if !ct_eq(sig, expected_mac) { return false; }

    var hdr_bytes: u8[>..] = [];
    if !b64url_decode(token[..dot1], hdr_bytes) { return false; }
    var hdoc: json::Node[>..] = [];
    var hdec: u8[>..] = [];
    let hroot, _ = json::parse(hdr_bytes, hdoc, hdec);
    if !hroot { return false; }
    let alg, aok = json::as_string(json::member(hroot, "alg"));
    let typ, tok = json::as_string(json::member(hroot, "typ"));
    if !aok || !tok || !bytes_eq(alg, "HS256") || !bytes_eq(typ, "kgateway-mcp-session") {
        return false;
    }

    var cbytes: u8[>..] = [];
    if !b64url_decode(token[dot1 + 1..dot2], cbytes) { return false; }
    var cdoc: json::Node[>..] = [];
    var cdec: u8[>..] = [];
    let croot, _ = json::parse(cbytes, cdoc, cdec);
    if !croot || (generation > 0 && !json_exact_object_fields(croot, ["owner", "backend", "upstream", "exp"])) {
        return false;
    }

    let exp, eok = json::as_i64(json::member(croot, "exp"));
    if !eok || now_sec >= exp { return false; }

    let owner = json::member(croot, "owner");
    if !owner { return false; }
    if generation > 0 {
        let saved, valid = json::as_i64(json::member(owner, "generation"));
        if !valid || saved <= 0 || saved as! u64 != generation ||
            !json_exact_object_fields(owner, ["subject", "generation", "tenant", "project", "env", "audience", "path"]) {
            return false;
        }
    }
    let o_sub, ok1 = json::as_string(json::member(owner, "subject"));
    let o_ten, ok2 = json::as_string(json::member(owner, "tenant"));
    let o_prj, ok3 = json::as_string(json::member(owner, "project"));
    let o_env, ok4 = json::as_string(json::member(owner, "env"));
    let o_aud, ok5 = json::as_string(json::member(owner, "audience"));
    let o_pth, ok6 = json::as_string(json::member(owner, "path"));
    if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 { return false; }
    if !bytes_eq(o_sub, subject)
        || !bytes_eq(o_ten, tenant)
        || !bytes_eq(o_prj, project)
        || !bytes_eq(o_env, env_name)
        || !bytes_eq(o_aud, audience)
        || !bytes_eq(o_pth, path)
    {
        return false;
    }

    let be, bok = json::as_string(json::member(croot, "backend"));
    let usid, uok = json::as_string(json::member(croot, "upstream"));
    if !bok || !uok || be.len == 0 || usid.len == 0 { return false; }
    out_backend.append(be);
    out_upstream_sid.append(usid);
    return true;
}
