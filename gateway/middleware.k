namespace kgateway;

import std;
import os;
import json;

struct RateWindow {
    key_hash: u64 = 0,
    window_sec: i64 = 0,
    count: i64 = 0,
}

struct CircuitEntry {
    key_hash: u64 = 0,
    failures: i64 = 0,
    open_until_us: i64 = 0,
}

struct TokenWindow {
    key_hash: u64 = 0,
    window_min: i64 = 0,
    tokens: i64 = 0,
}

struct ConcurrencyEntry {
    key_hash: u64 = 0,
    in_flight: i64 = 0,
    last_active_us: i64 = 0,
}

struct ScaleObsEntry {
    key_hash: u64 = 0,
    replicas: i64 = 0,
    ready_replicas: i64 = 0,
    revision: Span = Span { .. },
    operation_id: Span = Span { .. },
    updated_us: i64 = 0,
}

struct StaticCacheEntry {
    active: bool = false,
    key: Span = Span { .. },
    body: Span = Span { .. },
    etag: Span = Span { .. },
    ct: Span = Span { .. },
    last_seq: i64 = 0,
}

root struct MiddlewareState {
    rl_db: u64 = 0,
    volatile_policy_db: u64 = 0,
    windows: RateWindow[>..] = [],
    circuits: CircuitEntry[>..] = [],
    token_windows: TokenWindow[>..] = [],
    concurrencies: ConcurrencyEntry[>..] = [],
    pending_releases: ConcurrencyEntry[>..] = [],
    pending_keys: u8[>..] = [],
    pending_grants: InferenceSettlement[>..] = [],
    scale_obs_buf: u8[>..] = [],
    scale_obs: ScaleObsEntry[>..] = [],
    static_cache_db: u64 = 0,
    static_cache_revision: i64 = 0,
    static_buf: u8[>..] = [],
    static_entries: StaticCacheEntry[>..] = [],
    static_bytes: i64 = 0,
    static_seq: i64 = 0,
    revision_seq: i64 = 0,
    mirror_sequences: i64[>..] = [],
    next_mirror_warning: i64 = 0,
    static_hits: i64 = 0,
    static_misses: i64 = 0,
    static_evictions: i64 = 0,
}

fn mirror_sample(ms: MiddlewareState&, percentage: i64, route: i64 = 0) -> bool {
    // Separate route sequences avoid aliasing with interleaved request patterns.
    if route < 0 || percentage <= 0 { return false; }
    if percentage >= 100 { return true; }
    if ms.mirror_sequences.len <= route { ms.mirror_sequences.resize(route + 1, 0); }
    ms.mirror_sequences[route] = (ms.mirror_sequences[route] + 37) % 100;
    return ms.mirror_sequences[route] < percentage;
}

fn middleware_open_rl_db(ms: MiddlewareState&, db_path: const u8[:]) -> bool {
    if db_path.len == 0 { return true; }
    if ms.rl_db != 0 {
        db_close(ms.rl_db);
        ms.rl_db = 0;
    }
    let db = db_open(db_path);
    if db == 0 { return false; }
    if !middleware_init_policy_schema(db)
        || !db_exec(db, "CREATE TABLE IF NOT EXISTS scale_observations (svc_hash INTEGER PRIMARY KEY, replicas INTEGER NOT NULL, ready_replicas INTEGER NOT NULL, revision TEXT NOT NULL, last_operation_id TEXT NOT NULL, updated_us INTEGER NOT NULL);")
        || !db_exec(db, "CREATE TABLE IF NOT EXISTS box_live_backends (service TEXT PRIMARY KEY, authority TEXT NOT NULL, endpoints TEXT NOT NULL);")
        || !db_exec(db, "CREATE TABLE IF NOT EXISTS managed_inference_grants (key TEXT PRIMARY KEY, requests INTEGER NOT NULL, tokens INTEGER NOT NULL, active INTEGER NOT NULL, updated_us INTEGER NOT NULL);")
        || !db_exec(db, "CREATE TABLE IF NOT EXISTS managed_inference_target_cursor (key TEXT PRIMARY KEY, sequence INTEGER NOT NULL);")
    {
        db_close(db);
        return false;
    }
    ms.rl_db = db;
    return true;
}

fn middleware_init_policy_schema(db: u64) -> bool {
    return db_exec(db, "CREATE TABLE IF NOT EXISTS rate_windows (key_hash INTEGER PRIMARY KEY, window_min INTEGER NOT NULL, req_count INTEGER NOT NULL);")
        && db_exec(db, "CREATE TABLE IF NOT EXISTS circuit_breakers (key_hash INTEGER PRIMARY KEY, failures INTEGER NOT NULL, open_until_us INTEGER NOT NULL);")
        && db_exec(db, "CREATE TABLE IF NOT EXISTS token_windows (key_hash INTEGER PRIMARY KEY, window_min INTEGER NOT NULL, tokens INTEGER NOT NULL);")
        && db_exec(db, "CREATE TABLE IF NOT EXISTS service_concurrency (svc_hash INTEGER PRIMARY KEY, in_flight INTEGER NOT NULL, last_active_us INTEGER NOT NULL);");
}

fn middleware_lock_policy_db(ms: MiddlewareState&) -> u64 {
    if ms.rl_db != 0 { return ms.rl_db; }
    if ms.volatile_policy_db != 0 { db_lock(ms.volatile_policy_db); }
    return ms.volatile_policy_db;
}

fn middleware_unlock_policy_db(ms: MiddlewareState&) {
    if ms.rl_db == 0 && ms.volatile_policy_db != 0 { db_unlock(ms.volatile_policy_db); }
}

fn middleware_close_rl_db(ms: MiddlewareState&) {
    if ms.rl_db != 0 {
        db_close(ms.rl_db);
        ms.rl_db = 0;
    }
}

fn rl_db_query(db: u64, kh: i64, out_win: i64&, out_cnt: i64&) -> i32 {
    let stmt = stmt_prepare(db, "SELECT window_min, req_count FROM rate_windows WHERE key_hash = ?1;");
    if stmt == 0 { return -1; }
    defer stmt_finalize(stmt);
    if !stmt_bind_i64(stmt, 1, kh) { return -1; }
    let rc = stmt_step(stmt);
    if rc < 0 { return -1; }
    if rc == 0 { return 0; }
    out_win = stmt_col_i64(stmt, 0);
    out_cnt = stmt_col_i64(stmt, 1);
    return 1;
}

fn rl_db_upsert(db: u64, kh: i64, win: i64, cnt: i64) -> bool {
    let stmt = stmt_prepare(db, "INSERT OR REPLACE INTO rate_windows (key_hash, window_min, req_count) VALUES (?1, ?2, ?3);");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_i64(stmt, 1, kh) || !stmt_bind_i64(stmt, 2, win) || !stmt_bind_i64(stmt, 3, cnt) {
        return false;
    }
    return stmt_step(stmt) == 0;
}

fn fnv1a_64(s: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for i in s.len {
        h ^= s[i];
        h *= 1099511628211;
    }
    return h;
}

fn parse_ipv4_u32(s: const u8[:]) -> u32, bool {
    var parts: u32[4] = [0; 4];
    var pidx: i64 = 0;
    var val: i64 = 0;
    var has_digit = false;
    for i in s.len {
        let c = s[i];
        if c == '.' {
            if !has_digit || pidx >= 3 || val > 255 { return 0, false; }
            parts[pidx] = val as! u32;
            pidx++;
            val = 0;
            has_digit = false;
        } else if c >= '0' && c <= '9' {
            val = val * 10 + (c - '0');
            if val > 255 { return 0, false; }
            has_digit = true;
        } else {
            return 0, false;
        }
    }
    if !has_digit || pidx != 3 || val > 255 { return 0, false; }
    parts[3] = val as! u32;
    let ip = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return ip, true;
}

fn ip_matches_rule(peer: const u8[:], rule: const u8[:]) -> bool {
    let slash = find_byte(rule, '/');
    if slash < 0 {
        return bytes_eq(peer, rule);
    }
    let net_ip, ok1 = parse_ipv4_u32(rule[..slash]);
    let peer_ip, ok2 = parse_ipv4_u32(peer);
    let prefix, ok3 = parse_i64_slice(rule[slash + 1..]);
    if !ok1 || !ok2 || !ok3 || !ipv4_cidr_prefix_valid(prefix) { return false; }
    if prefix == 0 { return true; }
    let mask: u32 = if prefix == 32 { 0xFFFFFFFF } else { (0xFFFFFFFF << (32 - prefix)) as! u32 };
    return (peer_ip & mask) == (net_ip & mask);
}

fn ip_allowed(peer: const u8[:], rules: Span[:], count: i64, buf: const u8[:]) -> bool {
    if count <= 0 { return true; }
    if peer.len == 0 { return false; }
    for i in count {
        if ip_matches_rule(peer, span_slice(buf, rules[i])) { return true; }
    }
    return false;
}

fn rate_limit_allow(ms: MiddlewareState&, client_key: const u8[:], rpm: i64, now_us: i64) -> bool {
    if rpm <= 0 { return true; }
    let win = (now_us / 1000000) / 60;
    let kh = fnv1a_64(client_key);
    let db = middleware_lock_policy_db(ms);
    defer middleware_unlock_policy_db(ms);
    if db != 0 {
        if !db_exec(db, "BEGIN IMMEDIATE;") { return true; }
        let kh_i = kh as! i64;
        var db_win: i64 = 0;
        var db_cnt: i64 = 0;
        let qrc = rl_db_query(db, kh_i, db_win, db_cnt);
        if qrc < 0 {
            let _ = db_exec(db, "ROLLBACK;");
            return true;
        }
        if qrc == 0 || db_win != win {
            if !rl_db_upsert(db, kh_i, win, 1) || !db_exec(db, "COMMIT;") {
                let _ = db_exec(db, "ROLLBACK;");
                return true;
            }
            return true;
        }
        if db_cnt >= rpm {
            let _ = db_exec(db, "ROLLBACK;");
            return false;
        }
        if !rl_db_upsert(db, kh_i, win, db_cnt + 1) || !db_exec(db, "COMMIT;") {
            let _ = db_exec(db, "ROLLBACK;");
            return true;
        }
        return true;
    }
    for i in ms.windows.len {
        if ms.windows[i].key_hash == kh {
            let next_cnt, allow = rl_fixed_window_admit(
                clamp(ms.windows[i].count, 0, 1000000000),
                clamp(rpm, 1, 1000000000),
                ms.windows[i].window_sec == win,
            );
            if ms.windows[i].window_sec != win { ms.windows[i].window_sec = win; }
            if !allow { return false; }
            ms.windows[i].count = next_cnt;
            return true;
        }
    }
    if ms.windows.len > 4096 { ms.windows.clear(); }
    ms.windows.push(RateWindow { key_hash: kh, window_sec: win, count: 1 });
    return true;
}

fn apply_strip_prefix(path: const u8[:], prefix: const u8[:], out: u8[>..]&) {
    if prefix.len > 0 && starts_with(path, prefix) {
        let rest = path[prefix.len..];
        if rest.len == 0 {
            out.push('/');
        } else if rest[0] == '/' {
            out.append(rest);
        } else {
            out.push('/');
            out.append(rest);
        }
    } else {
        out.append(path);
    }
}

fn apply_add_prefix(path: const u8[:], prefix: const u8[:], out: u8[>..]&) {
    if prefix.len == 0 {
        out.append(path);
        return;
    }
    if ends_with(prefix, "/") && path.len > 0 && path[0] == '/' {
        out.append(prefix[..prefix.len - 1]);
        out.append(path);
    } else {
        out.append(prefix);
        out.append(path);
    }
}

fn check_basic_auth(req: HttpMessage&, expected_creds: const u8[:]) -> bool {
    if expected_creds.len == 0 { return true; }
    let auth, ok = msg_header(req, "Authorization");
    if !ok || !starts_with(auth, "Basic ") { return false; }
    var decoded: u8[>..] = [];
    if !b64_decode(trim_ascii(auth[6..]), decoded) { return false; }
    return ct_eq(decoded, expected_creds);
}

fn check_forward_auth(req: HttpMessage&, auth_url: const u8[:], ca_file: const u8[:]) -> bool {
    if auth_url.len == 0 { return true; }
    var hdrs: u8[>..] = [];
    let auth_h, has_a = msg_header(req, "Authorization");
    if has_a {
        hdrs.append("Authorization: ");
        hdrs.append(auth_h);
        hdrs.append("\r\n");
    }
    hdrs.append("X-Forwarded-Method: ");
    hdrs.append(msg_str(req, req.method));
    hdrs.append("\r\nX-Forwarded-Uri: ");
    hdrs.append(msg_str(req, req.target));
    hdrs.append("\r\n");
    var resp = HttpMessage { .. };
    if !http_client_request("GET", auth_url, hdrs, "", ca_file, "", "", resp) {
        return false;
    }
    return resp.status_code >= 200 && resp.status_code < 300;
}

fn append_cors_headers(mw: MiddlewareCfg, cfg: GatewayConfig&, out_hdrs: u8[>..]&) {
    let orig = cfg_str(cfg, mw.allow_origin);
    let meths = cfg_str(cfg, mw.allow_methods);
    let hdrs = cfg_str(cfg, mw.allow_headers);
    out_hdrs.append("Access-Control-Allow-Origin: ");
    out_hdrs.append(if orig.len > 0 { orig } else { "*" });
    out_hdrs.append("\r\nAccess-Control-Allow-Methods: ");
    out_hdrs.append(if meths.len > 0 { meths } else { "GET, POST, PUT, PATCH, DELETE, OPTIONS" });
    out_hdrs.append("\r\nAccess-Control-Allow-Headers: ");
    out_hdrs.append(if hdrs.len > 0 { hdrs } else { "Authorization, Content-Type, X-API-Key" });
    out_hdrs.append("\r\n");
}

fn find_middleware_index(cfg: GatewayConfig&, name: const u8[:]) -> i64 {
    for i in cfg.middlewares.len {
        if bytes_eq(cfg_str(cfg, cfg.middlewares[i].name), name) { return i; }
    }
    return -1;
}

fn cb_db_query(db: u64, kh: i64, out_fail: i64&, out_until: i64&) -> i32 {
    let stmt = stmt_prepare(db, "SELECT failures, open_until_us FROM circuit_breakers WHERE key_hash = ?1;");
    if stmt == 0 { return -1; }
    defer stmt_finalize(stmt);
    if !stmt_bind_i64(stmt, 1, kh) { return -1; }
    let rc = stmt_step(stmt);
    if rc < 0 { return -1; }
    if rc == 0 { return 0; }
    out_fail = stmt_col_i64(stmt, 0);
    out_until = stmt_col_i64(stmt, 1);
    return 1;
}

fn cb_db_upsert(db: u64, kh: i64, fails: i64, until_us: i64) -> bool {
    let stmt = stmt_prepare(db, "INSERT OR REPLACE INTO circuit_breakers (key_hash, failures, open_until_us) VALUES (?1, ?2, ?3);");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_i64(stmt, 1, kh) || !stmt_bind_i64(stmt, 2, fails) || !stmt_bind_i64(stmt, 3, until_us) {
        return false;
    }
    return stmt_step(stmt) == 0;
}

fn cb_allow(ms: MiddlewareState&, cb_key: const u8[:], now_us: i64) -> bool {
    let kh = fnv1a_64(cb_key);
    let db = middleware_lock_policy_db(ms);
    defer middleware_unlock_policy_db(ms);
    if db != 0 {
        var fails: i64 = 0;
        var until_us: i64 = 0;
        let qrc = cb_db_query(db, kh as! i64, fails, until_us);
        if qrc <= 0 { return true; }
        return now_us >= until_us;
    }
    for i in ms.circuits.len {
        if ms.circuits[i].key_hash == kh {
            return now_us >= ms.circuits[i].open_until_us;
        }
    }
    return true;
}

fn cb_record_outcome(
    ms: MiddlewareState&,
    cb_key: const u8[:],
    success: bool,
    threshold: i64,
    recovery_ms: i64,
    now_us: i64,
) {
    let kh = fnv1a_64(cb_key);
    let eff_thresh = max(1, threshold);
    let eff_rec_us = max(100, recovery_ms) * 1000;

    let db = middleware_lock_policy_db(ms);
    defer middleware_unlock_policy_db(ms);
    if db != 0 {
        if !db_exec(db, "BEGIN IMMEDIATE;") { return; }
        let kh_i = kh as! i64;
        if success {
            if !cb_db_upsert(db, kh_i, 0, 0) || !db_exec(db, "COMMIT;") {
                let _ = db_exec(db, "ROLLBACK;");
                write_stderr("kgateway: could not reset circuit breaker\n");
            }
            return;
        }
        var fails: i64 = 0;
        var until_us: i64 = 0;
        let qrc = cb_db_query(db, kh_i, fails, until_us);
        if qrc < 0 {
            let _ = db_exec(db, "ROLLBACK;");
            return;
        }
        let next_fails = fails + 1;
        let next_until = if next_fails >= eff_thresh { now_us + eff_rec_us } else { until_us };
        if !cb_db_upsert(db, kh_i, next_fails, next_until) || !db_exec(db, "COMMIT;") {
            let _ = db_exec(db, "ROLLBACK;");
        }
        return;
    }

    for i in ms.circuits.len {
        if ms.circuits[i].key_hash == kh {
            if success {
                ms.circuits[i].failures = 0;
                ms.circuits[i].open_until_us = 0;
            } else {
                ms.circuits[i].failures += 1;
                if ms.circuits[i].failures >= eff_thresh {
                    ms.circuits[i].open_until_us = now_us + eff_rec_us;
                }
            }
            return;
        }
    }
    if ms.circuits.len > 1024 { ms.circuits.clear(); }
    if success {
        ms.circuits.push(CircuitEntry { key_hash: kh, failures: 0, open_until_us: 0 });
    } else {
        ms.circuits.push(CircuitEntry {
            key_hash: kh,
            failures: 1,
            open_until_us: if 1 >= eff_thresh { now_us + eff_rec_us } else { 0 },
        });
    }
}

fn is_idempotent_http_method(method: const u8[:]) -> bool {
    return bytes_eq(method, "GET")
        || bytes_eq(method, "HEAD")
        || bytes_eq(method, "OPTIONS")
        || bytes_eq(method, "PUT")
        || bytes_eq(method, "DELETE");
}

fn jwt_aud_matches(aud_node: json::Node?, expect_aud: const u8[:]) -> bool {
    guard aud_node else { return false; }
    let s, sok = json::as_string(aud_node);
    if sok { return bytes_eq(s, expect_aud); }
    match aud_node.val {
        Arr => {
            var ch = aud_node.first;
            while ch {
                let cs, cok = json::as_string(ch);
                if cok && bytes_eq(cs, expect_aud) { return true; }
                ch .= ch.next;
            }
            return false;
        },
        _ => { return false; },
    }
}

fn check_jwt_auth(
    req: HttpMessage&,
    secret: const u8[:],
    pubkey_file: const u8[:],
    expect_iss: const u8[:],
    expect_aud: const u8[:],
    now_us: i64,
) -> bool {
    let auth, ok = msg_header(req, "Authorization");
    if !ok || !starts_with(auth, "Bearer ") { return false; }
    let jwt = trim_ascii(auth[7..]);
    let dot1 = find_byte(jwt, '.');
    if dot1 <= 0 { return false; }
    let dot2 = find_byte(jwt, '.', dot1 + 1);
    if dot2 <= dot1 + 1 || dot2 + 1 >= jwt.len { return false; }

    var sig_bytes: u8[>..] = [];
    if !b64url_decode(jwt[dot2 + 1..], sig_bytes) { return false; }

    var hdr_bytes: u8[>..] = [];
    if !b64url_decode(jwt[..dot1], hdr_bytes) { return false; }
    var hdoc: json::Node[>..] = [];
    var hdec: u8[>..] = [];
    let hroot, _ = json::parse(hdr_bytes, hdoc, hdec);
    if !hroot { return false; }
    let alg, aok = json::as_string(json::member(hroot, "alg"));
    if !aok { return false; }

    let signing_input = jwt[..dot2];
    if bytes_eq(alg, "HS256") {
        if secret.len == 0 || sig_bytes.len != 32 { return false; }
        var mac: u8[>..] = [];
        if !hmac_sha256(secret, signing_input, mac) { return false; }
        if !ct_eq(mac, sig_bytes) { return false; }
    } else if bytes_eq(alg, "EdDSA") {
        if pubkey_file.len == 0 { return false; }
        var pem: u8[>..] = [];
        if !read_file(pubkey_file, pem) { return false; }
        if !ed25519_verify_pem(pem, signing_input, sig_bytes) { return false; }
    } else {
        return false;
    }

    var pay_bytes: u8[>..] = [];
    if !b64url_decode(jwt[dot1 + 1..dot2], pay_bytes) { return false; }
    var pdoc: json::Node[>..] = [];
    var pdec: u8[>..] = [];
    let proot, _ = json::parse(pay_bytes, pdoc, pdec);
    if !proot { return false; }
    match proot.val {
        Obj => {},
        _ => { return false; },
    }

    let now_sec = now_us / 1000000;
    let exp_node = json::member(proot, "exp");
    if exp_node {
        let exp_v, eok = json::as_i64(exp_node);
        if !eok || now_sec >= exp_v { return false; }
    }
    let nbf_node = json::member(proot, "nbf");
    if nbf_node {
        let nbf_v, nok = json::as_i64(nbf_node);
        if !nok || now_sec < nbf_v { return false; }
    }
    if expect_iss.len > 0 {
        let iss, iok = json::as_string(json::member(proot, "iss"));
        if !iok || !bytes_eq(iss, expect_iss) { return false; }
    }
    if expect_aud.len > 0 {
        if !jwt_aud_matches(json::member(proot, "aud"), expect_aud) { return false; }
    }
    return true;
}

fn resolve_client_ip(req: HttpMessage&) -> const u8[:] {
    let cip = msg_str(req, req.client_ip);
    if cip.len > 0 { return cip; }
    let xff, has_xff = msg_header(req, "X-Forwarded-For");
    if has_xff && xff.len > 0 {
        let comma = find_byte(xff, ',');
        return trim_ascii(if comma >= 0 { xff[..comma] } else { xff });
    }
    return "";
}

// HTTP quality is an integer number of thousandths. An explicit zero
// excludes a coding even when a wildcard would otherwise select it.
fn encoding_quality(params: const u8[:]) -> i64 {
    var pos = 0;
    while pos < params.len {
        let semi = find_byte(params, ';', pos);
        let end = if semi < 0 { params.len } else { semi };
        let field = trim_ascii(params[pos..end]);
        pos = end + 1;
        let eq = find_byte(field, '=');
        if eq < 0 || !ascii_eq_ignore_case(trim_ascii(field[..eq]), "q") { continue; }
        let value = trim_ascii(field[eq + 1..]);
        if value.len == 0 || value.len > 5 || (value[0] != '0' && value[0] != '1') { return 0; }
        var quality = ((value[0] - '0') as i64) * 1000;
        if value.len == 1 { return quality; }
        if value[1] != '.' { return 0; }
        var scale: i64 = 100;
        for i in 2..value.len {
            if value[i] < '0' || value[i] > '9' { return 0; }
            quality += (value[i] - '0') * scale;
            scale = scale / 10;
        }
        return if quality <= 1000 { quality } else { 0 };
    }
    return 1000;
}

fn compression_clamp_quality(raw: i64) -> i64
    requires true
    ensures result >= 0 && result <= 1000
{
    if raw < 0 { return 0; }
    if raw > 1000 { return 1000; }
    return raw;
}

// An explicit identity preference wins. Only a zero wildcard excludes
// implicit identity, while a positive wildcard leaves its default q=1.
fn compression_identity_quality(identity: i64, wildcard: i64) -> i64 {
    if identity >= 0 { return identity; }
    return if wildcard == 0 { 0 } else { 1000 };
}

fn compression_quality_for(req: HttpMessage&, target: i32) -> i64
    requires target >= 1 && target <= 4
{
    var explicit: i64 = -1;
    var wildcard: i64 = -1;
    for i in req.h_names.len {
        let key = msg_str(req, req.h_names[i]);
        if !ascii_eq_ignore_case(key, "Accept-Encoding") { continue; }
        let ae = msg_str(req, req.h_vals[i]);
        var pos = 0;
        while pos < ae.len {
            let comma = find_byte(ae, ',', pos);
            let end = if comma < 0 { ae.len } else { comma };
            let item = trim_ascii(ae[pos..end]);
            pos = end + 1;
            let semi = find_byte(item, ';');
            let token = trim_ascii(if semi >= 0 { item[..semi] } else { item });
            let raw_q = if semi >= 0 { encoding_quality(item[semi + 1..]) } else { 1000 };
            let q = compression_clamp_quality(raw_q);
            let matches = (target == COMPRESSION_BROTLI && ascii_eq_ignore_case(token, "br")) ||
                (target == 1 && ascii_eq_ignore_case(token, "gzip")) ||
                (target == 2 && ascii_eq_ignore_case(token, "deflate")) ||
                (target == COMPRESSION_IDENTITY && ascii_eq_ignore_case(token, "identity"));
            if matches { explicit = max(explicit, q); }
            else if bytes_eq(token, "*") { wildcard = max(wildcard, q); }
        }
    }
    if target == COMPRESSION_IDENTITY {
        return compression_identity_quality(explicit, wildcard);
    }
    return if explicit >= 0 { explicit } else { max(0, wildcard) };
}

// Zero skips the middleware. Identity still needs Vary on eligible responses.
let COMPRESSION_IDENTITY: i32 = 3;
let COMPRESSION_BROTLI: i32 = 4;

fn choose_compression_encoding(req: HttpMessage&) -> i32
    requires true
    ensures result == 0 || result == 1 || result == 2 || result == COMPRESSION_IDENTITY || result == COMPRESSION_BROTLI
{
    let request_cache_control, has_request_cache_control = msg_header(req, "Cache-Control");
    if has_request_cache_control && header_has_token(request_cache_control, "no-transform") { return 0; }
    var br: i64 = -1;
    var gzip: i64 = -1;
    var deflate: i64 = -1;
    var identity: i64 = -1;
    var wildcard: i64 = -1;
    for i in req.h_names.len {
        let key = msg_str(req, req.h_names[i]);
        if ascii_eq_ignore_case(key, "Range") { return 0; }
        if !ascii_eq_ignore_case(key, "Accept-Encoding") { continue; }
        let ae = msg_str(req, req.h_vals[i]);
        var pos = 0;
        while pos < ae.len {
            let comma = find_byte(ae, ',', pos);
            let end = if comma < 0 { ae.len } else { comma };
            let item = trim_ascii(ae[pos..end]);
            pos = end + 1;
            let semi = find_byte(item, ';');
            let token = trim_ascii(if semi >= 0 { item[..semi] } else { item });
            let raw_q = if semi >= 0 { encoding_quality(item[semi + 1..]) } else { 1000 };
            let q = compression_clamp_quality(raw_q);
            if ascii_eq_ignore_case(token, "br") { br = max(br, q); }
            else if ascii_eq_ignore_case(token, "gzip") { gzip = max(gzip, q); }
            else if ascii_eq_ignore_case(token, "deflate") { deflate = max(deflate, q); }
            else if ascii_eq_ignore_case(token, "identity") { identity = max(identity, q); }
            else if bytes_eq(token, "*") { wildcard = max(wildcard, q); }
        }
    }
    identity = compression_identity_quality(identity, wildcard);
    wildcard = max(0, wildcard);
    if br < 0 { br = wildcard; }
    if gzip < 0 { gzip = wildcard; }
    if deflate < 0 { deflate = wildcard; }
    if br > 0 && br >= gzip && br >= deflate && br >= identity { return COMPRESSION_BROTLI; }
    if gzip > 0 && gzip >= deflate && gzip >= identity { return 1; }
    if deflate > 0 && deflate >= identity { return 2; }
    return COMPRESSION_IDENTITY;
}

fn compression_media_type(value: const u8[:]) -> bool {
    let semi = find_byte(value, ';');
    var media: u8[>..] = [];
    to_ascii_lower(trim_ascii(if semi < 0 { value } else { value[..semi] }), media);
    return starts_with(media, "text/") || bytes_eq(media, "application/json") ||
        bytes_eq(media, "application/ndjson") || bytes_eq(media, "application/x-ndjson") ||
        ends_with(media, "+json") || bytes_eq(media, "application/xml") || ends_with(media, "+xml") ||
        bytes_eq(media, "application/javascript") || bytes_eq(media, "application/x-javascript");
}

fn compression_update_metadata(resp: HttpMessage&) {
    var kept = 0;
    for i in resp.h_names.len {
        let name = msg_str(resp, resp.h_names[i]);
        if ascii_eq_ignore_case(name, "Accept-Ranges") || ascii_eq_ignore_case(name, "Content-MD5") ||
            ascii_eq_ignore_case(name, "Digest") || ascii_eq_ignore_case(name, "Content-Digest") ||
            ascii_eq_ignore_case(name, "Repr-Digest") { continue; }
        if ascii_eq_ignore_case(name, "ETag") {
            let value = msg_str(resp, resp.h_vals[i]);
            if starts_with(value, "\"") {
                let weak = str("W/", value);
                resp.h_vals[i] = arena_push(resp.buf, weak);
            }
        }
        resp.h_names[kept] = resp.h_names[i];
        resp.h_vals[kept] = resp.h_vals[i];
        kept++;
    }
    while resp.h_names.len > kept {
        resp.h_names.pop();
        resp.h_vals.pop();
    }
}

fn maybe_compress_response(
    req: HttpMessage&,
    resp: HttpMessage&,
    min_bytes: i64,
    level: i64,
    out_extra_hdrs: u8[>..]&,
) -> bool {
    return compress_response_with_encoding(resp, choose_compression_encoding(req), min_bytes, level, out_extra_hdrs);
}

fn compress_response_with_encoding(resp: HttpMessage&, encoding: i32, min_bytes: i64, level: i64,
    out_extra_hdrs: u8[>..]&,
) -> bool {
    if encoding == 0 || resp.status_code < 200 || resp.status_code == 204 || resp.status_code == 205 ||
        resp.status_code == 206 || resp.status_code == 304 || resp.is_sse { return false; }
    let raw_body = msg_str(resp, resp.body);
    let eff_min = if min_bytes > 0 { min_bytes } else { 1024 };
    if raw_body.len < eff_min || raw_body.len > 8 * 1024 * 1024 { return false; }
    var varies = false;
    var eligible = false;
    for i in resp.h_names.len {
        let name = msg_str(resp, resp.h_names[i]);
        let value = msg_str(resp, resp.h_vals[i]);
        if ascii_eq_ignore_case(name, "Content-Encoding") || ascii_eq_ignore_case(name, "Content-Range") ||
            (ascii_eq_ignore_case(name, "Cache-Control") && header_has_token(value, "no-transform")) { return false; }
        if ascii_eq_ignore_case(name, "Content-Type") { eligible = compression_media_type(value); }
        if ascii_eq_ignore_case(name, "Vary") &&
            (header_has_token(value, "*") || header_has_token(value, "Accept-Encoding")) { varies = true; }
    }
    if !eligible { return false; }
    if !varies { out_extra_hdrs.append("vary: Accept-Encoding\r\n"); }
    if encoding == COMPRESSION_IDENTITY { return false; }
    let is_brotli = encoding == COMPRESSION_BROTLI;
    let is_gzip = encoding == 1;
    let lvl = clamp(if level > 0 { level } else { 6 }, 1, 9) as! i32;
    var comp: u8[>..] = [];
    if is_brotli {
        if !brotli_compress(raw_body, lvl, comp) { return false; }
    } else if !zlib_compress(raw_body, is_gzip, lvl, comp) { return false; }
    if comp.len == 0 || comp.len >= raw_body.len { return false; }

    compression_update_metadata(resp);
    resp.body = arena_push(resp.buf, comp);
    resp.content_length = comp.len;
    resp.is_chunked = false;
    out_extra_hdrs.append("content-encoding: ");
    out_extra_hdrs.append(if is_brotli { "br" } else if is_gzip { "gzip" } else { "deflate" });
    out_extra_hdrs.append("\r\n");
    return true;
}

fn ascii_contains_ignore_case(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    for i in hay.len - needle.len + 1 {
        if ascii_eq_ignore_case(hay[i..i + needle.len], needle) { return true; }
    }
    return false;
}

fn model_is_allowed(model: const u8[:], allowed: Span[:], count: i64, buf: const u8[:]) -> bool {
    if count <= 0 { return true; }
    if model.len == 0 { return false; }
    for i in count {
        let pat = span_slice(buf, allowed[i]);
        if pat.len == 0 { continue; }
        if bytes_eq(pat, "*") || ascii_eq_ignore_case(pat, model) { return true; }
        if pat.len >= 2 && pat[0] == '*' && pat[pat.len - 1] == '*' {
            if ascii_contains_ignore_case(model, pat[1..pat.len - 1]) { return true; }
        } else if pat[pat.len - 1] == '*' {
            let pfx = pat[..pat.len - 1];
            if model.len >= pfx.len && ascii_eq_ignore_case(model[..pfx.len], pfx) { return true; }
        }
    }
    return false;
}

fn tpm_db_query(db: u64, kh: i64, out_win: i64&, out_toks: i64&) -> i32 {
    let stmt = stmt_prepare(db, "SELECT window_min, tokens FROM token_windows WHERE key_hash = ?1;");
    if stmt == 0 { return -1; }
    defer stmt_finalize(stmt);
    if !stmt_bind_i64(stmt, 1, kh) { return -1; }
    let rc = stmt_step(stmt);
    if rc < 0 { return -1; }
    if rc == 0 { return 0; }
    out_win = stmt_col_i64(stmt, 0);
    out_toks = stmt_col_i64(stmt, 1);
    return 1;
}

fn tpm_db_upsert(db: u64, kh: i64, win: i64, toks: i64) -> bool {
    let stmt = stmt_prepare(db, "INSERT OR REPLACE INTO token_windows (key_hash, window_min, tokens) VALUES (?1, ?2, ?3);");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_i64(stmt, 1, kh) || !stmt_bind_i64(stmt, 2, win) || !stmt_bind_i64(stmt, 3, toks) {
        return false;
    }
    return stmt_step(stmt) == 0;
}

fn token_limit_allow(ms: MiddlewareState&, key: const u8[:], max_tpm: i64, now_us: i64) -> bool {
    if max_tpm <= 0 { return true; }
    let win = (now_us / 1000000) / 60;
    let kh = fnv1a_64(key);
    let db = middleware_lock_policy_db(ms);
    defer middleware_unlock_policy_db(ms);
    if db != 0 {
        var db_win: i64 = 0;
        var db_toks: i64 = 0;
        let qrc = tpm_db_query(db, kh as! i64, db_win, db_toks);
        if qrc <= 0 { return true; }
        if db_win != win { return true; }
        return db_toks < max_tpm;
    }
    for i in ms.token_windows.len {
        if ms.token_windows[i].key_hash == kh {
            if ms.token_windows[i].window_min != win { return true; }
            return ms.token_windows[i].tokens < max_tpm;
        }
    }
    return true;
}

fn token_limit_record(ms: MiddlewareState&, key: const u8[:], tokens: i64, now_us: i64) {
    if tokens <= 0 { return; }
    let win = (now_us / 1000000) / 60;
    let kh = fnv1a_64(key);
    let db = middleware_lock_policy_db(ms);
    defer middleware_unlock_policy_db(ms);
    if db != 0 {
        if !db_exec(db, "BEGIN IMMEDIATE;") { return; }
        let kh_i = kh as! i64;
        var db_win: i64 = 0;
        var db_toks: i64 = 0;
        let qrc = tpm_db_query(db, kh_i, db_win, db_toks);
        if qrc < 0 {
            let _ = db_exec(db, "ROLLBACK;");
            return;
        }
        let next_toks = if qrc == 0 || db_win != win { tokens } else { db_toks + tokens };
        if !tpm_db_upsert(db, kh_i, win, next_toks) || !db_exec(db, "COMMIT;") {
            let _ = db_exec(db, "ROLLBACK;");
        }
        return;
    }
    for i in ms.token_windows.len {
        if ms.token_windows[i].key_hash == kh {
            if ms.token_windows[i].window_min != win {
                ms.token_windows[i].window_min = win;
                ms.token_windows[i].tokens = tokens;
            } else {
                ms.token_windows[i].tokens += tokens;
            }
            return;
        }
    }
    if ms.token_windows.len > 4096 { ms.token_windows.clear(); }
    ms.token_windows.push(TokenWindow { key_hash: kh, window_min: win, tokens: tokens });
}

fn token_limit_reserve(
    ms: MiddlewareState&,
    key: const u8[:],
    est_tokens: i64,
    max_tpm: i64,
    now_us: i64,
) -> bool {
    if max_tpm <= 0 { return true; }
    let eff_est = max(1, est_tokens);
    let win = (now_us / 1000000) / 60;
    let kh = fnv1a_64(key);
    let db = middleware_lock_policy_db(ms);
    defer middleware_unlock_policy_db(ms);
    if db != 0 {
        if !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
        let kh_i = kh as! i64;
        var db_win: i64 = 0;
        var db_toks: i64 = 0;
        let qrc = tpm_db_query(db, kh_i, db_win, db_toks);
        if qrc < 0 {
            let _ = db_exec(db, "ROLLBACK;");
            return false;
        }
        let cur = if qrc == 0 || db_win != win { 0 } else { db_toks };
        if cur >= max_tpm || (cur + eff_est > max_tpm) {
            let _ = db_exec(db, "ROLLBACK;");
            return false;
        }
        if !tpm_db_upsert(db, kh_i, win, cur + eff_est) || !db_exec(db, "COMMIT;") {
            let _ = db_exec(db, "ROLLBACK;");
            return false;
        }
        return true;
    }
    for i in ms.token_windows.len {
        if ms.token_windows[i].key_hash == kh {
            let cur = if ms.token_windows[i].window_min != win { 0 } else { ms.token_windows[i].tokens };
            if cur >= max_tpm || (cur + eff_est > max_tpm) { return false; }
            ms.token_windows[i].window_min = win;
            ms.token_windows[i].tokens = cur + eff_est;
            return true;
        }
    }
    if eff_est > max_tpm { return false; }
    if ms.token_windows.len > 4096 { ms.token_windows.clear(); }
    ms.token_windows.push(TokenWindow { key_hash: kh, window_min: win, tokens: eff_est });
    return true;
}

fn token_limit_reconcile(ms: MiddlewareState&, key: const u8[:], delta_tokens: i64, now_us: i64) {
    if delta_tokens == 0 { return; }
    let win = (now_us / 1000000) / 60;
    let kh = fnv1a_64(key);
    let db = middleware_lock_policy_db(ms);
    defer middleware_unlock_policy_db(ms);
    if db != 0 {
        if !db_exec(db, "BEGIN IMMEDIATE;") { return; }
        let kh_i = kh as! i64;
        var db_win: i64 = 0;
        var db_toks: i64 = 0;
        let qrc = tpm_db_query(db, kh_i, db_win, db_toks);
        if qrc <= 0 || db_win != win {
            let _ = db_exec(db, "ROLLBACK;");
            return;
        }
        let cur = if qrc == 0 || db_win != win { 0 } else { db_toks };
        let next_toks = max(0, cur + delta_tokens);
        if !tpm_db_upsert(db, kh_i, win, next_toks) || !db_exec(db, "COMMIT;") {
            let _ = db_exec(db, "ROLLBACK;");
        }
        return;
    }
    for i in ms.token_windows.len {
        if ms.token_windows[i].key_hash == kh {
            if ms.token_windows[i].window_min != win { return; }
            let cur = ms.token_windows[i].tokens;
            ms.token_windows[i].window_min = win;
            ms.token_windows[i].tokens = max(0, cur + delta_tokens);
            return;
        }
    }

}
