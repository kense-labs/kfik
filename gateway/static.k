namespace kgateway;

import std;
import os;
import json;

// Strict relative path normalization rejecting traversal, backslashes, NUL bytes,
// schemes, leading slashes, empty segments, and unresolved percent sequences.
fn static_normalize_path(raw_rel: const u8[:], out_norm: u8[>..]&) -> bool {
    out_norm.clear();
    if raw_rel.len == 0 { return false; }
    for b in raw_rel {
        if b == 0 || b == '\\' || b == ':' { return false; }
    }
    if raw_rel[0] == '/' || find_bytes(raw_rel, "://") >= 0 { return false; }

    var decoded: u8[>..] = [];
    if !url_decode(raw_rel, false, decoded) { return false; }
    if decoded.len == 0 { return false; }
    for b in decoded {
        if b == 0 || b == '\\' || b == ':' { return false; }
    }
    if decoded[0] == '/' { return false; }

    var seg_count: i64 = 0;
    var pos: i64 = 0;
    while pos <= decoded.len {
        var slash = find_byte(decoded, '/', pos);
        let at_end = slash < 0;
        if at_end { slash = decoded.len; }
        let seg = decoded[pos..slash];
        if seg.len == 0 { return false; }
        if find_byte(seg, '%') >= 0 { return false; }
        if bytes_eq(seg, "..") { return false; }
        if !bytes_eq(seg, ".") {
            if seg_count > 0 { out_norm.push('/'); }
            out_norm.append(seg);
            seg_count++;
        }
        if at_end { break; }
        pos = slash + 1;
        if pos == decoded.len { return false; }
    }
    return seg_count > 0;
}

// Parses HTTP single `bytes=` Range header. Returns:
//   0  -> Ignore (no/unsupported/multipart range -> serve 200)
//   1  -> Satisfiable (`out_start..=out_end` inclusive -> serve 206)
//  -1  -> Unsatisfiable (serve 416)
fn static_parse_byte_range(range_hdr: const u8[:], size: i64, out_start: i64&, out_end: i64&) -> i32 {
    out_start = 0;
    out_end = 0;
    let raw = trim_ascii(range_hdr);
    if raw.len == 0 || !starts_with(raw, "bytes=") { return 0; }
    let spec = raw[6..];
    if find_byte(spec, ',') >= 0 { return 0; }
    if size <= 0 { return -1; }

    let dash = find_byte(spec, '-');
    if dash < 0 { return 0; }
    let s_raw = trim_ascii(spec[..dash]);
    let e_raw = trim_ascii(spec[dash + 1..]);

    if s_raw.len == 0 {
        // Suffix byte-range "-N"
        let suf, sok = parse_i64_slice(e_raw);
        if !sok || suf <= 0 { return 0; }
        out_start = if suf >= size { 0 } else { size - suf };
        out_end = size - 1;
        return 1;
    }

    let start, ok1 = parse_i64_slice(s_raw);
    if !ok1 || start < 0 { return 0; }
    if start >= size { return -1; }

    if e_raw.len == 0 {
        out_start = start;
        out_end = size - 1;
        return 1;
    }

    let req_end, ok2 = parse_i64_slice(e_raw);
    if !ok2 || req_end < 0 { return 0; }
    if req_end < start { return -1; }
    out_start = start;
    out_end = min(req_end, size - 1);
    return 1;
}

fn static_content_type(path: const u8[:]) -> const u8[:] {
    if ends_with(path, ".html") || ends_with(path, ".htm") { return "text/html; charset=utf-8"; }
    if ends_with(path, ".css") { return "text/css; charset=utf-8"; }
    if ends_with(path, ".js") || ends_with(path, ".mjs") { return "application/javascript; charset=utf-8"; }
    if ends_with(path, ".json") { return "application/json; charset=utf-8"; }
    if ends_with(path, ".svg") { return "image/svg+xml"; }
    if ends_with(path, ".png") { return "image/png"; }
    if ends_with(path, ".jpg") || ends_with(path, ".jpeg") { return "image/jpeg"; }
    if ends_with(path, ".txt") || ends_with(path, ".md") { return "text/plain; charset=utf-8"; }
    if ends_with(path, ".wasm") { return "application/wasm"; }
    return "application/octet-stream";
}

fn static_request_no_transform(req: HttpMessage&) -> bool {
    let value, present = msg_header(req, "Cache-Control");
    return present && header_has_token(value, "no-transform");
}

fn static_precompression_vary_enabled(
    precompressed: bool, no_transform: bool, media_eligible: bool, has_range: bool,
) -> bool
    requires true
    ensures exact: result == (precompressed && !no_transform && media_eligible && !has_range)
{
    // The absence of Accept-Encoding is itself a representation choice, so
    // shared caches must see Vary even when identity is served for this request.
    return precompressed && !no_transform && media_eligible && !has_range;
}

fn static_etag_matches(if_none_match: const u8[:], etag_hex: const u8[:]) -> bool {
    var trimmed = trim_ascii(if_none_match);
    if bytes_eq(trimmed, "*") { return true; }
    if starts_with(trimmed, "W/") { trimmed = trim_ascii(trimmed[2..]); }
    if trimmed.len >= 2 && trimmed[0] == '"' && trimmed[trimmed.len - 1] == '"' {
        trimmed = trimmed[1..trimmed.len - 1];
    }
    return bytes_eq(trimmed, etag_hex);
}

fn static_push_hdr(resp: HttpMessage&, k: const u8[:], v: const u8[:]) {
    resp.h_names.push(arena_push(resp.buf, k));
    resp.h_vals.push(arena_push(resp.buf, v));
}

fn static_cache_clear(ms: MiddlewareState&) {
    ms.static_entries.clear();
    ms.static_buf.clear();
    ms.static_bytes = 0;
}

fn static_cache_compact(ms: MiddlewareState&) {
    var nb: u8[>..] = [];
    var nbytes: i64 = 0;
    for i in ms.static_entries.len {
        let e .= ms.static_entries[i];
        if !e.active { continue; }
        let k = arena_push(nb, span_slice(ms.static_buf, e.key));
        let blen = e.body.len;
        let b = arena_push(nb, span_slice(ms.static_buf, e.body));
        let t = arena_push(nb, span_slice(ms.static_buf, e.etag));
        let c = arena_push(nb, span_slice(ms.static_buf, e.ct));
        e.key = k;
        e.body = b;
        e.etag = t;
        e.ct = c;
        nbytes += blen;
    }
    ms.static_buf.clear();
    ms.static_buf.append(nb);
    ms.static_bytes = nbytes;
}

fn static_cache_init_db(db: u64) -> bool {
    return db_exec(db, "CREATE TABLE cached_static (revision INTEGER NOT NULL, cache_key BLOB NOT NULL, body BLOB NOT NULL, etag BLOB NOT NULL, content_type BLOB NOT NULL, touched INTEGER NOT NULL, UNIQUE (revision, cache_key));");
}

fn static_cache_get_shared(
    db: u64, revision: i64, key: const u8[:], body: u8[>..]&, etag: u8[>..]&, ct: u8[>..]&,
) -> bool {
    db_lock(db);
    defer db_unlock(db);
    let stmt = stmt_prepare(db, "UPDATE cached_static SET touched=?1 WHERE revision=?2 AND cache_key=?3 RETURNING body, etag, content_type;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_i64(stmt, 1, clock_ns()) || !stmt_bind_i64(stmt, 2, revision) || !stmt_bind_blob(stmt, 3, key) ||
        stmt_step(stmt) != 1 { return false; }
    body.clear();
    etag.clear();
    ct.clear();
    let copied = stmt_col_blob(stmt, 0, body) && stmt_col_blob(stmt, 1, etag) && stmt_col_blob(stmt, 2, ct);
    let done = stmt_step(stmt) == 0;
    if copied && done { return true; }
    body.clear();
    etag.clear();
    ct.clear();
    return false;
}

fn static_cache_put_shared(
    db: u64, revision: i64, max_bytes: i64, key: const u8[:], body: const u8[:], etag: const u8[:], ct: const u8[:],
) {
    db_lock(db);
    defer db_unlock(db);
    if !db_exec(db, "BEGIN IMMEDIATE;") { return; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    let insert = stmt_prepare(db, "INSERT OR REPLACE INTO cached_static (revision, cache_key, body, etag, content_type, touched) VALUES (?1, ?2, ?3, ?4, ?5, ?6);");
    if insert == 0 { return; }
    defer stmt_finalize(insert);
    if !stmt_bind_i64(insert, 1, revision) || !stmt_bind_blob(insert, 2, key) || !stmt_bind_blob(insert, 3, body) ||
        !stmt_bind_blob(insert, 4, etag) || !stmt_bind_blob(insert, 5, ct) || !stmt_bind_i64(insert, 6, clock_ns()) ||
        stmt_step(insert) != 0 { return; }
    let evict = stmt_prepare(db, "DELETE FROM cached_static WHERE rowid IN (SELECT rowid FROM (SELECT rowid, SUM(LENGTH(body)) OVER recent AS bytes, ROW_NUMBER() OVER recent AS slots FROM cached_static WINDOW recent AS (ORDER BY touched DESC, rowid DESC)) WHERE bytes > ?1 OR slots > 128);");
    if evict == 0 { return; }
    defer stmt_finalize(evict);
    if !stmt_bind_i64(evict, 1, max_bytes) || stmt_step(evict) != 0 { return; }
    committed = db_exec(db, "COMMIT;");
}

fn static_cache_get(
    ms: MiddlewareState&,
    key: const u8[:],
    out_body: u8[>..]&,
    out_etag: u8[>..]&,
    out_ct: u8[>..]&,
) -> bool {
    if ms.static_cache_db != 0 {
        let hit = static_cache_get_shared(ms.static_cache_db, ms.static_cache_revision, key, out_body, out_etag, out_ct);
        if hit { ms.static_hits++; }
        return hit;
    }
    for i in ms.static_entries.len {
        let e .= ms.static_entries[i];
        if e.active && bytes_eq(span_slice(ms.static_buf, e.key), key) {
            ms.static_seq += 1;
            e.last_seq = ms.static_seq;
            ms.static_hits += 1;
            out_body.clear();
            out_body.append(span_slice(ms.static_buf, e.body));
            out_etag.clear();
            out_etag.append(span_slice(ms.static_buf, e.etag));
            out_ct.clear();
            out_ct.append(span_slice(ms.static_buf, e.ct));
            return true;
        }
    }
    return false;
}

fn static_cache_put(
    ms: MiddlewareState&,
    max_bytes: i64,
    key: const u8[:],
    body: const u8[:],
    etag: const u8[:],
    ct: const u8[:],
) {
    if max_bytes <= 0 || body.len > max_bytes { return; }
    if ms.static_cache_db != 0 {
        static_cache_put_shared(ms.static_cache_db, ms.static_cache_revision, max_bytes, key, body, etag, ct);
        return;
    }

    var active_cnt: i64 = 0;
    for i in ms.static_entries.len {
        let e .= ms.static_entries[i];
        if !e.active { continue; }
        if bytes_eq(span_slice(ms.static_buf, e.key), key) {
            ms.static_bytes = max(0, ms.static_bytes - e.body.len);
            e.active = false;
        } else {
            active_cnt++;
        }
    }

    while active_cnt > 0 && (ms.static_bytes + body.len > max_bytes || active_cnt >= 128) {
        var vic_idx: i64 = -1;
        var min_seq: i64 = 9223372036854775807;
        for i in ms.static_entries.len {
            if ms.static_entries[i].active && ms.static_entries[i].last_seq < min_seq {
                min_seq = ms.static_entries[i].last_seq;
                vic_idx = i;
            }
        }
        if vic_idx < 0 { break; }
        ms.static_bytes = max(0, ms.static_bytes - ms.static_entries[vic_idx].body.len);
        ms.static_entries[vic_idx].active = false;
        ms.static_evictions += 1;
        active_cnt--;
    }

    if ms.static_bytes + body.len > max_bytes { return; }
    if ms.static_buf.len > max(max_bytes * 2, 1048576) {
        static_cache_compact(ms);
    }

    ms.static_seq += 1;
    let ks = arena_push(ms.static_buf, key);
    let bs = arena_push(ms.static_buf, body);
    let es = arena_push(ms.static_buf, etag);
    let cs = arena_push(ms.static_buf, ct);
    let ent = StaticCacheEntry {
        active: true,
        key: ks,
        body: bs,
        etag: es,
        ct: cs,
        last_seq: ms.static_seq,
    };
    ms.static_bytes += body.len;
    for i in ms.static_entries.len {
        if !ms.static_entries[i].active {
            ms.static_entries[i] = ent;
            return;
        }
    }
    ms.static_entries.push(ent);
}

// Verifies object SHA-256 digest against optional JSON manifest (`{"files":{"<rel>":{"sha256":"..."}}}`).
// Returns: 1 = verified, 0 = no manifest or path unlisted, -1 = digest mismatch or manifest unreadable.
fn static_manifest_check_node(
    entry: json::Node?,
    body: const u8[:],
    out_ct: u8[>..]&,
) -> i32 {
    if !entry { return 0; }
    let exp_raw, eok = json::as_string(json::member(entry, "sha256"));
    if !eok || exp_raw.len == 0 { return -1; }
    let exp_hex = if starts_with(exp_raw, "sha256:") { exp_raw[7..] } else { exp_raw };
    var got_hex: u8[>..] = [];
    if !sha256_hex(body, got_hex) { return -1; }
    if !ascii_eq_ignore_case(got_hex, exp_hex) { return -1; }
    let mct, cok = json::as_string(json::member(entry, "content_type"));
    if cok && mct.len > 0 {
        out_ct.clear();
        out_ct.append(mct);
    }
    return 1;
}

fn static_manifest_verify(
    manifest_path: const u8[:],
    rel_path: const u8[:],
    body: const u8[:],
    out_ct: u8[>..]&,
) -> i32 {
    if manifest_path.len == 0 { return 0; }
    var mraw: u8[>..] = [];
    if !read_file(manifest_path, mraw) { return -1; }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(mraw, doc, dec);
    if !root { return -1; }
    let files_obj = json::member(root, "files");
    if files_obj {
        let r1 = static_manifest_check_node(json::member(files_obj, rel_path), body, out_ct);
        if r1 != 0 { return r1; }
        var with_slash: u8[>..] = [];
        with_slash.push('/');
        with_slash.append(rel_path);
        return static_manifest_check_node(json::member(files_obj, with_slash), body, out_ct);
    }
    let r1 = static_manifest_check_node(json::member(root, rel_path), body, out_ct);
    if r1 != 0 { return r1; }
    var with_slash: u8[>..] = [];
    with_slash.push('/');
    with_slash.append(rel_path);
    return static_manifest_check_node(json::member(root, with_slash), body, out_ct);
}

fn static_serve_request_ex(
    root_dir: const u8[:],
    spa_fallback: const u8[:],
    manifest_path: const u8[:],
    cache_max_bytes: i64,
    ms: MiddlewareState&,
    req_path: const u8[:],
    req: HttpMessage&,
    out_resp: HttpMessage&,
    precompressed: bool = false,
) -> i32 {
    msg_reset(out_resp);
    let method = msg_str(req, req.method);
    let is_get = bytes_eq(method, "GET");
    let is_head = bytes_eq(method, "HEAD");
    if !is_get && !is_head {
        out_resp.status_code = 405;
        static_push_hdr(out_resp, "content-type", "application/json");
        out_resp.body = arena_push(out_resp.buf, "{\"error\":{\"code\":\"method_not_allowed\",\"message\":\"static service accepts GET and HEAD only\"}}");
        return 405;
    }

    var rel_buf: u8[>..] = [];
    let rel_slice = if req_path.len > 0 && req_path[0] == '/' { req_path[1..] } else { req_path };
    if rel_slice.len > 0 {
        rel_buf.append(rel_slice);
    } else if spa_fallback.len > 0 {
        rel_buf.append(spa_fallback);
    } else {
        rel_buf.append("index.html");
    }

    var norm: u8[>..] = [];
    if !static_normalize_path(rel_buf, norm) {
        out_resp.status_code = 400;
        static_push_hdr(out_resp, "content-type", "application/json");
        out_resp.body = arena_push(out_resp.buf, "{\"error\":{\"code\":\"invalid_static_path\",\"message\":\"illegal static object path\"}}");
        return 400;
    }

    var data: u8[>..] = [];
    var etag_hex: u8[>..] = [];
    var ctype_buf: u8[>..] = [];
    var cache_status: u8[>..] = [];

    let sep = if ends_with(root_dir, "/") { "" } else { "/" };
    var base_path: u8[>..] = [];
    base_path.append(root_dir);
    base_path.append(sep);
    base_path.append(norm);
    var selected_path: u8[>..] = [];
    selected_path.append(base_path);
    var selected_encoding: u8[>..] = [];
    // A static service with precompressed assets varies on Accept-Encoding even
    // when no sidecar exists for the requested object and identity is served.
    // Keep this signal separate from selected_encoding so 200/304 responses
    // retain the cache key's representation contract.
    let _, has_range = msg_header(req, "Range");
    let can_precompress = precompressed && !static_request_no_transform(req) &&
        compression_media_type(static_content_type(norm)) && !has_range;
    let precompression_vary = static_precompression_vary_enabled(
        precompressed, static_request_no_transform(req),
        compression_media_type(static_content_type(norm)), has_range);
    if can_precompress {
        let br_q = compression_quality_for(req, COMPRESSION_BROTLI);
        let gzip_q = compression_quality_for(req, 1);
        let identity_q = compression_quality_for(req, COMPRESSION_IDENTITY);
        let br_path = str(base_path, ".br");
        let gzip_path = str(base_path, ".gz");
        let gzip_available = gzip_q > 0 && file_exists(gzip_path);
        if br_q > 0 && (!gzip_available || br_q >= gzip_q) && br_q >= identity_q && file_exists(br_path) {
            selected_path.clear();
            selected_path.append(br_path);
            selected_encoding.append("br");
        } else if gzip_available && gzip_q >= identity_q {
            selected_path.clear();
            selected_path.append(gzip_path);
            selected_encoding.append("gzip");
        } else if identity_q == 0 {
            out_resp.status_code = 406;
            static_push_hdr(out_resp, "vary", "Accept-Encoding");
            return 406;
        }
    }
    let using_precompressed = selected_encoding.len > 0;

    var cache_key: u8[>..] = [];
    if cache_max_bytes > 0 && !using_precompressed {
        format(cache_key, root_dir, "|", manifest_path, "|", norm);
    }
    var hit = false;
    if cache_max_bytes > 0 && !using_precompressed {
        hit = static_cache_get(ms, cache_key, data, etag_hex, ctype_buf);
    }
    if hit {
        cache_status.append("HIT");
    } else {
        var full_path: u8[>..] = [];
        full_path.append(selected_path);

        if !file_exists(base_path) && spa_fallback.len > 0 {
            var spa_norm: u8[>..] = [];
            if static_normalize_path(spa_fallback, spa_norm) {
                let spa_full = str(root_dir, sep, spa_norm);
                if file_exists(spa_full) {
                    full_path.clear();
                    full_path.append(spa_full);
                    base_path.clear();
                    base_path.append(spa_full);
                    selected_path.clear();
                    selected_path.append(spa_full);
                    norm.clear();
                    norm.append(spa_norm);
                    selected_encoding.clear();
                }
            }
        }

        if !file_exists(full_path) || !read_file(full_path, data) {
            out_resp.status_code = 404;
            static_push_hdr(out_resp, "content-type", "application/json");
            out_resp.body = arena_push(out_resp.buf, "{\"error\":{\"code\":\"not_found\",\"message\":\"static object not found\"}}");
            return 404;
        }

        ctype_buf.append(static_content_type(norm));
        if manifest_path.len > 0 {
            var integrity_data: u8[>..] = [];
            let integrity_ok = if using_precompressed {
                let original = str(base_path);
                read_file(original, integrity_data)
            } else {
                integrity_data.append(data);
                true
            };
            let mrc = if integrity_ok { static_manifest_verify(manifest_path, norm, integrity_data, ctype_buf) } else { -1 };
            if mrc < 0 {
                out_resp.status_code = 502;
                static_push_hdr(out_resp, "content-type", "application/json");
                out_resp.body = arena_push(out_resp.buf, "{\"error\":{\"code\":\"static_integrity_error\",\"message\":\"static object digest verification failed\"}}");
                return 502;
            }
        }
        let _ = sha256_hex(data, etag_hex);
        if cache_max_bytes > 0 && !using_precompressed {
            ms.static_misses += 1;
            let eff_ck = str(root_dir, "|", manifest_path, "|", norm);
            static_cache_put(ms, cache_max_bytes, eff_ck, data, etag_hex, ctype_buf);
            cache_status.append("MISS");
        }
    }

    var etag_quoted: u8[>..] = [];
    etag_quoted.push('"');

    if using_precompressed {
        static_push_hdr(out_resp, "content-encoding", selected_encoding);
    }
    if using_precompressed || precompression_vary {
        static_push_hdr(out_resp, "vary", "Accept-Encoding");
    }
    etag_quoted.append(etag_hex);
    etag_quoted.push('"');

    let inm, has_inm = msg_header(req, "If-None-Match");
    if has_inm && static_etag_matches(inm, etag_hex) {
        out_resp.status_code = 304;
        static_push_hdr(out_resp, "etag", etag_quoted);
        static_push_hdr(out_resp, "cache-control", "public, max-age=60");
        if cache_status.len > 0 { static_push_hdr(out_resp, "x-kense-cache", cache_status); }
        return 304;
    }

    let range_h, has_range = msg_header(req, "Range");
    if has_range {
        var r_start: i64 = 0;
        var r_end: i64 = 0;
        let r_res = static_parse_byte_range(range_h, data.len, r_start, r_end);
        if r_res < 0 {
            out_resp.status_code = 416;
            var cr: u8[>..] = [];
            cr.append("bytes */");
            format(cr, data.len);
            static_push_hdr(out_resp, "content-range", cr);
            static_push_hdr(out_resp, "content-type", "application/json");
            out_resp.body = arena_push(out_resp.buf, "{\"error\":{\"code\":\"range_not_satisfiable\",\"message\":\"requested byte range out of bounds\"}}");
            return 416;
        }
        if r_res > 0 {
            out_resp.status_code = 206;
            var cr: u8[>..] = [];
            cr.append("bytes ");
            format(cr, r_start);
            cr.push('-');
            format(cr, r_end);
            cr.push('/');
            format(cr, data.len);
            static_push_hdr(out_resp, "content-type", ctype_buf);
            static_push_hdr(out_resp, "content-range", cr);
            static_push_hdr(out_resp, "accept-ranges", "bytes");
            static_push_hdr(out_resp, "etag", etag_quoted);
            if cache_status.len > 0 { static_push_hdr(out_resp, "x-kense-cache", cache_status); }
            if !is_head {
                out_resp.body = arena_push(out_resp.buf, data[r_start..r_end + 1]);
            }
            return 206;
        }
    }

    out_resp.status_code = 200;
    static_push_hdr(out_resp, "content-type", ctype_buf);
    static_push_hdr(out_resp, "accept-ranges", "bytes");
    static_push_hdr(out_resp, "etag", etag_quoted);
    if cache_status.len > 0 { static_push_hdr(out_resp, "x-kense-cache", cache_status); }
    if !is_head {
        out_resp.body = arena_push(out_resp.buf, data);
    }
    return 200;
}

fn static_serve_request(
    root_dir: const u8[:],
    spa_fallback: const u8[:],
    req_path: const u8[:],
    req: HttpMessage&,
    out_resp: HttpMessage&,
) -> i32 {
    var dummy_ms = MiddlewareState { .. };
    return static_serve_request_ex(root_dir, spa_fallback, "", 0, dummy_ms, req_path, req, out_resp);
}
