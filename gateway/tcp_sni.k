namespace kgateway;

import std;

// Pure-K TLS ClientHello SNI extractor (no key material or decryption needed).
// Returns:
//   1  -> SNI hostname extracted into `out_sni`
//   0  -> valid ClientHello without SNI extension
//  -1  -> not a TLS ClientHello or malformed/truncated record
fn tls_parse_client_hello_sni(raw: const u8[:], out_sni: u8[>..]&) -> i32 {
    out_sni.clear();
    if raw.len < 43 || raw.len > 1048576 { return -1; }
    if raw[0] != 0x16 || raw[1] != 0x03 || raw[2] > 0x04 { return -1; } // bce:elide
    let rec_len = ((raw[3] as i64) << 8) | raw[4]; // bce:elide
    if rec_len < 38 { return -1; }
    let limit = sni_record_limit(raw.len, rec_len);
    if raw[5] != 0x01 { return -1; } // bce:elide
    let hs_len = ((raw[6] as i64) << 16) | ((raw[7] as i64) << 8) | raw[8]; // bce:elide
    if !sni_handshake_len_valid(hs_len) { return -1; }

    var pos: i64 = 43; // 5 (record) + 4 (hs hdr) + 2 (version) + 32 (random)
    if pos + 1 > limit { return -1; }
    let sid_len = raw[pos] as i64;
    let next1, ok1 = sni_field_advance_safe(pos, 1, sid_len, limit);
    if !ok1 { return -1; }
    pos = next1;
    if pos + 2 > limit { return -1; }
    let cs_len = ((raw[pos] as i64) << 8) | raw[pos + 1];
    let next2, ok2 = sni_field_advance_safe(pos, 2, cs_len, limit);
    if !ok2 { return -1; }
    pos = next2;
    if pos + 1 > limit { return -1; }
    let cm_len = raw[pos] as i64;
    let next3, ok3 = sni_field_advance_safe(pos, 1, cm_len, limit);
    if !ok3 { return -1; }
    pos = next3;

    if pos == limit { return 0; }
    if pos + 2 > limit { return -1; }
    let exts_len = ((raw[pos] as i64) << 8) | raw[pos + 1];
    pos += 2;
    let exts_end = min(limit, pos + exts_len);

    while pos + 4 <= exts_end {
        let ext_type = ((raw[pos] as i64) << 8) | raw[pos + 1];
        let ext_len = ((raw[pos + 2] as i64) << 8) | raw[pos + 3];
        pos += 4;
        if !sni_ext_bounds_valid(pos, ext_len, exts_end) { return -1; }
        if ext_type == 0 {
            if ext_len < 2 { return -1; }
            let list_len = ((raw[pos] as i64) << 8) | raw[pos + 1];
            var sp = pos + 2;
            let s_end = min(pos + ext_len, sp + list_len);
            while sp + 3 <= s_end {
                let ntype = raw[sp];
                let nlen = ((raw[sp + 1] as i64) << 8) | raw[sp + 2];
                sp += 3;
                if sp + nlen > s_end { return -1; }
                if ntype == 0 && sni_name_entry_valid(sp, nlen, s_end) {
                    out_sni.append(raw[sp..sp + nlen]);
                    return 1;
                }
                sp += nlen;
            }
        }
        pos += ext_len;
    }
    return 0;
}

fn extract_hostsni_value(rule: const u8[:]) -> const u8[:], bool {
    let tr = trim_ascii(rule);
    if !starts_with(tr, "HostSNI(") || tr.len < 10 || tr[tr.len - 1] != ')' {
        return "", false;
    }
    if find_bytes(tr, "&&") >= 0 || find_bytes(tr, "||") >= 0 {
        return "", false;
    }
    let inner = trim_ascii(tr[8..tr.len - 1]);
    if inner.len >= 2 {
        let q0 = inner[0];
        let q1 = inner[inner.len - 1];
        if (q0 == '`' && q1 == '`') || (q0 == '"' && q1 == '"') || (q0 == '\'' && q1 == '\'') {
            return inner[1..inner.len - 1], true;
        }
    }
    if inner.len > 0 { return inner, true; }
    return "", false;
}

fn is_hostsni_router_rule(rule: const u8[:]) -> bool {
    let _, ok = extract_hostsni_value(rule);
    return ok;
}

fn cfg_has_hostsni_routers(cfg: GatewayConfig&, entrypoint: const u8[:] = "") -> bool {
    for i in cfg.routers.len {
        if !router_allows_entrypoint(cfg, i, entrypoint) { continue; }
        if is_hostsni_router_rule(cfg_str(cfg, cfg.routers[i].rule)) { return true; }
    }
    return false;
}

// Evaluates HostSNI pattern against `sni` and returns match specificity tier:
//   3 -> exact match
//   2 -> wildcard `*.domain`
//   1 -> catch-all `*`
//   0 -> no match
fn hostsni_pattern_match(pattern: const u8[:], sni: const u8[:]) -> i32 {
    if bytes_eq(pattern, "*") { return 1; }
    if sni.len == 0 { return 0; }
    if starts_with(pattern, "*.") {
        let suf = pattern[1..];
        if sni.len > suf.len && ascii_eq_ignore_case(sni[sni.len - suf.len..], suf) {
            return 2;
        }
        return 0;
    }
    if ascii_eq_ignore_case(sni, pattern) { return 3; }
    return 0;
}

// Matches highest-priority HostSNI route for the given entrypoint and SNI hostname.
// Returns matched service index in `cfg.services`, or -1 if none matched.
fn match_tcp_sni_router(cfg: GatewayConfig&, sni: const u8[:], ep_name: const u8[:]) -> i64 {
    var best_svc: i64 = -1;
    var best_prio: i64 = -9223372036854775807;
    var best_spec: i32 = 0;
    var best_len: i64 = -1;
    for i in cfg.routers.len {
        if !router_allows_entrypoint(cfg, i, ep_name) { continue; }
        let rule = cfg_str(cfg, cfg.routers[i].rule);
        let pat, ok = extract_hostsni_value(rule);
        if !ok { continue; }
        let spec = hostsni_pattern_match(pat, sni);
        if spec <= 0 { continue; }
        let prio = cfg.routers[i].priority;
        if best_svc < 0 || hostsni_route_is_better(prio, spec, pat.len, best_prio, best_spec, best_len) {
            let si = find_service_index(cfg, cfg_str(cfg, cfg.routers[i].service));
            if si >= 0 {
                best_svc = si;
                best_prio = prio;
                best_spec = spec;
                best_len = pat.len;
            }
        }
    }
    return best_svc;
}
