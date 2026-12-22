namespace kgateway;

import std;
import os;
import channel;
import slice_pool;
import slice_pool_internal;

// ============================================================================
// Pure-K RFC 9114 HTTP/3 & RFC 9204 QPACK Engine (over OpenSSL 3.5+ QUIC)
// ============================================================================

let H3_FRAME_DATA: u64 = 0x00;
let H3_FRAME_HEADERS: u64 = 0x01;
let H3_FRAME_CANCEL_PUSH: u64 = 0x03;
let H3_FRAME_SETTINGS: u64 = 0x04;
let H3_FRAME_PUSH_PROMISE: u64 = 0x05;
let H3_FRAME_GOAWAY: u64 = 0x07;
let H3_FRAME_MAX_PUSH_ID: u64 = 0x0d;

let H3_STREAM_TYPE_CONTROL: u64 = 0x00;
let H3_STREAM_TYPE_PUSH: u64 = 0x01;
let H3_STREAM_TYPE_QPACK_ENCODER: u64 = 0x02;
let H3_STREAM_TYPE_QPACK_DECODER: u64 = 0x03;

let H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
let H3_SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
let H3_SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;

let H3_ERR_NO_ERROR: u64 = 0x100;
let H3_ERR_GENERAL_PROTOCOL_ERROR: u64 = 0x101;
let H3_ERR_INTERNAL_ERROR: u64 = 0x102;
let H3_ERR_STREAM_CREATION_ERROR: u64 = 0x103;
let H3_ERR_CLOSED_CRITICAL_STREAM: u64 = 0x104;
let H3_ERR_FRAME_UNEXPECTED: u64 = 0x105;
let H3_ERR_FRAME_ERROR: u64 = 0x106;
let H3_ERR_EXCESSIVE_LOAD: u64 = 0x107;
let H3_ERR_ID_ERROR: u64 = 0x108;
let H3_ERR_SETTINGS_ERROR: u64 = 0x109;
let H3_ERR_MISSING_SETTINGS: u64 = 0x10a;
let H3_ERR_REQUEST_REJECTED: u64 = 0x10b;
let H3_ERR_REQUEST_CANCELLED: u64 = 0x10c;
let H3_ERR_REQUEST_INCOMPLETE: u64 = 0x10d;
let H3_ERR_MESSAGE_ERROR: u64 = 0x10e;
let H3_ERR_QPACK_DECOMPRESSION_FAILED: u64 = 0x200;

let H3_MAX_VARINT: u64 = 4611686018427387903;
let H3_MAX_FIELD_SECTION_SIZE: i64 = 65536;
let H3_MAX_BODY_BYTES: i64 = 16 * 1024 * 1024;
let H3_MAX_CONCURRENT_STREAMS: i64 = 128;
let H3_MAX_CONNECTIONS: i64 = 512;
let H3_IDLE_TIMEOUT_MS: i64 = 30000;

// ============================================================================
// RFC 9000 Section 16: QUIC Variable-Length Integers
// ============================================================================

fn h3_varint_encode(out: u8[>..]&, val: u64) -> bool {
    if val > H3_MAX_VARINT { return false; }
    let enc_len = quic_varint_encoded_len(val as i64);
    if enc_len == 1 {
        out.push((val & 0x3F) as! u8);
        return true;
    }
    if enc_len == 2 {
        out.push((0x40 | ((val >> 8) & 0x3F)) as! u8);
        out.push((val & 0xFF) as! u8);
        return true;
    }
    if enc_len == 4 {
        out.push((0x80 | ((val >> 24) & 0x3F)) as! u8);
        out.push(((val >> 16) & 0xFF) as! u8);
        out.push(((val >> 8) & 0xFF) as! u8);
        out.push((val & 0xFF) as! u8);
        return true;
    }
    if enc_len == 8 {
        out.push((0xC0 | ((val >> 56) & 0x3F)) as! u8);
        out.push(((val >> 48) & 0xFF) as! u8);
        out.push(((val >> 40) & 0xFF) as! u8);
        out.push(((val >> 32) & 0xFF) as! u8);
        out.push(((val >> 24) & 0xFF) as! u8);
        out.push(((val >> 16) & 0xFF) as! u8);
        out.push(((val >> 8) & 0xFF) as! u8);
        out.push((val & 0xFF) as! u8);
        return true;
    }
    return false;
}

// Returns 1 on decoded, 0 on incomplete buffer, -1 on invalid bounds.
fn h3_varint_decode(buf: const u8[:], pos: i64, out_val: u64&, out_next: i64&) -> i32 {
    if pos < 0 || pos > buf.len { return -1; }
    if pos == buf.len { return 0; }
    let b0 = buf[pos] as i64;
    let need = quic_varint_prefix_len(b0);
    if !quic_varint_fits_buf(pos, need, buf.len) { return 0; }
    var v: u64 = buf[pos] & 0x3F;
    var i: i64 = 1;
    while i < need {
        v = (v << 8) | buf[pos + i];
        i++;
    }
    out_val = v;
    out_next = pos + need;
    return 1;
}

fn h3_append_frame(out: u8[>..]&, ftype: u64, payload: const u8[:]) -> bool {
    if !h3_varint_encode(out, ftype) { return false; }
    if !h3_varint_encode(out, payload.len as u64) { return false; }
    out.append(payload);
    return true;
}

// Decode next HTTP/3 frame header + payload bounds.
// Returns 1 on full frame available, 0 on need more bytes, -1 on error.
fn h3_frame_peek(
    buf: const u8[:], pos: i64,
    out_type: u64&, out_payload_off: i64&, out_payload_len: i64&, out_next: i64&,
) -> i32 {
    var ftype: u64 = 0;
    var p1: i64 = 0;
    let r1 = h3_varint_decode(buf, pos, ftype, p1);
    if r1 <= 0 { return r1; }
    var flen: u64 = 0;
    var p2: i64 = 0;
    let r2 = h3_varint_decode(buf, p1, flen, p2);
    if r2 <= 0 { return r2; }
    if flen > (H3_MAX_BODY_BYTES as u64) { return -1; }
    let plen = flen as i64;
    if !h3_frame_payload_fits(p2, plen, buf.len, H3_MAX_BODY_BYTES) { return 0; }
    out_type = ftype;
    out_payload_off = p2;
    out_payload_len = plen;
    out_next = p2 + plen;
    return 1;
}

// ============================================================================
// RFC 9204 Appendix A: QPACK Static Table (99 Entries, indices 0..98)
// ============================================================================

fn h3_qpack_static_name(idx: i64) -> const u8[:] {
    if idx == 0 { return ":authority"; }
    if idx == 1 { return ":path"; }
    if idx == 2 { return "age"; }
    if idx == 3 { return "content-disposition"; }
    if idx == 4 { return "content-length"; }
    if idx == 5 { return "cookie"; }
    if idx == 6 { return "date"; }
    if idx == 7 { return "etag"; }
    if idx == 8 { return "if-modified-since"; }
    if idx == 9 { return "if-none-match"; }
    if idx == 10 { return "last-modified"; }
    if idx == 11 { return "link"; }
    if idx == 12 { return "location"; }
    if idx == 13 { return "referer"; }
    if idx == 14 { return "set-cookie"; }
    if idx >= 15 && idx <= 21 { return ":method"; }
    if idx == 22 || idx == 23 { return ":scheme"; }
    if (idx >= 24 && idx <= 28) || (idx >= 63 && idx <= 71) { return ":status"; }
    if idx == 29 || idx == 30 { return "accept"; }
    if idx == 31 { return "accept-encoding"; }
    if idx == 32 { return "accept-ranges"; }
    if idx == 33 || idx == 34 || idx == 75 { return "access-control-allow-headers"; }
    if idx == 35 { return "access-control-allow-origin"; }
    if idx >= 36 && idx <= 41 { return "cache-control"; }
    if idx == 42 || idx == 43 { return "content-encoding"; }
    if idx >= 44 && idx <= 54 { return "content-type"; }
    if idx == 55 { return "range"; }
    if idx >= 56 && idx <= 58 { return "strict-transport-security"; }
    if idx == 59 || idx == 60 { return "vary"; }
    if idx == 61 { return "x-content-type-options"; }
    if idx == 62 { return "x-xss-protection"; }
    if idx == 72 { return "accept-language"; }
    if idx == 73 || idx == 74 { return "access-control-allow-credentials"; }
    if idx >= 76 && idx <= 78 { return "access-control-allow-methods"; }
    if idx == 79 { return "access-control-expose-headers"; }
    if idx == 80 { return "access-control-request-headers"; }
    if idx == 81 || idx == 82 { return "access-control-request-method"; }
    if idx == 83 { return "alt-svc"; }
    if idx == 84 { return "authorization"; }
    if idx == 85 { return "content-security-policy"; }
    if idx == 86 { return "early-data"; }
    if idx == 87 { return "expect-ct"; }
    if idx == 88 { return "forwarded"; }
    if idx == 89 { return "if-range"; }
    if idx == 90 { return "origin"; }
    if idx == 91 { return "purpose"; }
    if idx == 92 { return "server"; }
    if idx == 93 { return "timing-allow-origin"; }
    if idx == 94 { return "upgrade-insecure-requests"; }
    if idx == 95 { return "user-agent"; }
    if idx == 96 { return "x-forwarded-for"; }
    if idx == 97 || idx == 98 { return "x-frame-options"; }
    return "";
}

fn h3_qpack_static_val(idx: i64) -> const u8[:] {
    if idx == 1 { return "/"; }
    if idx == 2 { return "0"; }
    if idx == 4 { return "0"; }
    if idx == 15 { return "CONNECT"; }
    if idx == 16 { return "DELETE"; }
    if idx == 17 { return "GET"; }
    if idx == 18 { return "HEAD"; }
    if idx == 19 { return "OPTIONS"; }
    if idx == 20 { return "POST"; }
    if idx == 21 { return "PUT"; }
    if idx == 22 { return "http"; }
    if idx == 23 { return "https"; }
    if idx == 24 { return "103"; }
    if idx == 25 { return "200"; }
    if idx == 26 { return "304"; }
    if idx == 27 { return "404"; }
    if idx == 28 { return "503"; }
    if idx == 29 { return "*/*"; }
    if idx == 30 { return "application/dns-message"; }
    if idx == 31 { return "gzip, deflate, br"; }
    if idx == 32 { return "bytes"; }
    if idx == 33 { return "cache-control"; }
    if idx == 34 { return "content-type"; }
    if idx == 35 { return "*"; }
    if idx == 36 { return "max-age=0"; }
    if idx == 37 { return "max-age=2592000"; }
    if idx == 38 { return "max-age=604800"; }
    if idx == 39 { return "no-cache"; }
    if idx == 40 { return "no-store"; }
    if idx == 41 { return "public, max-age=31536000"; }
    if idx == 42 { return "br"; }
    if idx == 43 { return "gzip"; }
    if idx == 44 { return "application/dns-message"; }
    if idx == 45 { return "application/javascript"; }
    if idx == 46 { return "application/json"; }
    if idx == 47 { return "application/x-www-form-urlencoded"; }
    if idx == 48 { return "image/gif"; }
    if idx == 49 { return "image/jpeg"; }
    if idx == 50 { return "image/png"; }
    if idx == 51 { return "text/css"; }
    if idx == 52 { return "text/html; charset=utf-8"; }
    if idx == 53 { return "text/plain"; }
    if idx == 54 { return "text/plain;charset=utf-8"; }
    if idx == 55 { return "bytes=0-"; }
    if idx == 56 { return "max-age=31536000"; }
    if idx == 57 { return "max-age=31536000; includesubdomains"; }
    if idx == 58 { return "max-age=31536000; includesubdomains; preload"; }
    if idx == 59 { return "accept-encoding"; }
    if idx == 60 { return "origin"; }
    if idx == 61 { return "nosniff"; }
    if idx == 62 { return "1; mode=block"; }
    if idx == 63 { return "100"; }
    if idx == 64 { return "204"; }
    if idx == 65 { return "206"; }
    if idx == 66 { return "302"; }
    if idx == 67 { return "400"; }
    if idx == 68 { return "403"; }
    if idx == 69 { return "421"; }
    if idx == 70 { return "425"; }
    if idx == 71 { return "500"; }
    if idx == 73 { return "FALSE"; }
    if idx == 74 { return "TRUE"; }
    if idx == 75 { return "*"; }
    if idx == 76 { return "get"; }
    if idx == 77 { return "get, post, options"; }
    if idx == 78 { return "options"; }
    if idx == 79 { return "content-length"; }
    if idx == 80 { return "content-type"; }
    if idx == 81 { return "get"; }
    if idx == 82 { return "post"; }
    if idx == 83 { return "clear"; }
    if idx == 85 { return "script-src 'none'; object-src 'none'; base-uri 'none'"; }
    if idx == 86 { return "1"; }
    if idx == 91 { return "prefetch"; }
    if idx == 94 { return "1"; }
    if idx == 97 { return "deny"; }
    if idx == 98 { return "sameorigin"; }
    return "";
}

// ============================================================================
// RFC 9204 Section 4.1 / RFC 7541 Section 5.1: Prefix Integer & String Codec
// ============================================================================

fn h3_qpack_encode_prefixed_int(out: u8[>..]&, prefix_bits: u8, nbits: i32, val: i64) {
    let max_pref = (1 << nbits) - 1;
    if val < max_pref {
        out.push(prefix_bits | (val as! u8));
        return;
    }
    out.push(prefix_bits | (max_pref as! u8));
    var rem = val - max_pref;
    while rem >= 128 {
        out.push(((rem & 0x7F) | 0x80) as! u8);
        rem = rem >> 7;
    }
    out.push((rem & 0x7F) as! u8);
}

fn h3_qpack_decode_prefixed_int(
    buf: const u8[:], pos: i64, nbits: i32, out_val: i64&, out_next: i64&,
) -> bool {
    if pos < 0 || pos >= buf.len || nbits < 1 || nbits > 8 { return false; }
    let max_pref: i64 = (1 << nbits) - 1;
    var v: i64 = buf[pos] & max_pref;
    var p = pos + 1;
    if v < max_pref {
        out_val = v;
        out_next = p;
        return true;
    }
    var m: i64 = 0;
    loop {
        if p >= buf.len || m > 56 { return false; }
        let b = buf[p] as i64;
        p++;
        v += (b & 0x7F) << m;
        if v < 0 || v > 1073741824 { return false; }
        if (b & 0x80) == 0 {
            out_val = v;
            out_next = p;
            return true;
        }
        m += 7;
    }
}

fn h3_qpack_decode_string(
    tree: const HpackHuffNode[:], buf: const u8[:], pos: i64, nbits: i32, huff_mask: u8,
    out: u8[>..]&, out_next: i64&,
) -> bool {
    out.clear();
    if pos < 0 || pos >= buf.len { return false; }
    let is_huff = (buf[pos] & huff_mask) != 0;
    var slen: i64 = 0;
    var p: i64 = 0;
    if !h3_qpack_decode_prefixed_int(buf, pos, nbits, slen, p) { return false; }
    if slen < 0 || slen > H3_MAX_FIELD_SECTION_SIZE || p + slen > buf.len { return false; }
    let raw = buf[p..p + slen];
    if is_huff {
        if !hpack_huffman_decode(tree, raw, out) { return false; }
    } else {
        out.append(raw);
    }
    out_next = p + slen;
    return true;
}

fn h3_header_name_valid(name: const u8[:]) -> bool {
    if name.len == 0 { return false; }
    for i in name.len {
        let c = name[i];
        // Reject uppercase letters (RFC 9114 §4.2) and control chars / CR / LF.
        if c >= 'A' && c <= 'Z' { return false; }
        if c <= 0x20 || c == 0x7F { return false; }
    }
    return true;
}

fn h3_qpack_decode_request_headers(
    tree: const HpackHuffNode[:], hdr_block: const u8[:], req: HttpMessage&,
) -> bool {
    msg_reset(req);
    if hdr_block.len < 2 || hdr_block.len > H3_MAX_FIELD_SECTION_SIZE { return false; }
    var ric: i64 = 0;
    var p: i64 = 0;
    if !h3_qpack_decode_prefixed_int(hdr_block, 0, 8, ric, p) { return false; }
    if !h3_qpack_ric_valid(ric, 0) { return false; }
    var delta_base: i64 = 0;
    if !h3_qpack_decode_prefixed_int(hdr_block, p, 7, delta_base, p) { return false; }

    var method_buf: u8[>..] = [];
    var path_buf: u8[>..] = [];
    var auth_buf: u8[>..] = [];
    var scheme_buf: u8[>..] = [];
    var saw_regular = false;
    var saw_host = false;
    var name_buf: u8[>..] = [];
    var val_buf: u8[>..] = [];

    while p < hdr_block.len {
        let b = hdr_block[p];
        name_buf.clear();
        val_buf.clear();
        if (b & 0x80) != 0 {
            // Indexed Field Line (RFC 9204 §4.5.2): 1 | T | Index(6+)
            if (b & 0x40) == 0 { return false; } // Dynamic table forbidden when capacity == 0
            var idx: i64 = 0;
            if !h3_qpack_decode_prefixed_int(hdr_block, p, 6, idx, p) { return false; }
            if !h3_qpack_static_index_valid(idx) { return false; }
            name_buf.append(h3_qpack_static_name(idx));
            val_buf.append(h3_qpack_static_val(idx));
        } else if (b & 0xC0) == 0x40 {
            // Literal Field Line With Name Reference (RFC 9204 §4.5.4): 01 | N | T | NameIdx(4+)
            if (b & 0x10) == 0 { return false; } // Dynamic table forbidden
            var idx: i64 = 0;
            if !h3_qpack_decode_prefixed_int(hdr_block, p, 4, idx, p) { return false; }
            if !h3_qpack_static_index_valid(idx) { return false; }
            name_buf.append(h3_qpack_static_name(idx));
            if !h3_qpack_decode_string(tree, hdr_block, p, 7, 0x80, val_buf, p) { return false; }
        } else if (b & 0xE0) == 0x20 {
            // Literal Field Line With Literal Name (RFC 9204 §4.5.6): 001 | N | H | NameLen(3+)
            if !h3_qpack_decode_string(tree, hdr_block, p, 3, 0x08, name_buf, p) { return false; }
            if !h3_qpack_decode_string(tree, hdr_block, p, 7, 0x80, val_buf, p) { return false; }
        } else {
            // Post-base dynamic representations forbidden when RIC == 0.
            return false;
        }

        if !h3_header_name_valid(name_buf) { return false; }
        if name_buf[0] == ':' {
            if saw_regular { return false; }
            if bytes_eq(name_buf, ":method") {
                if method_buf.len > 0 { return false; }
                method_buf.append(val_buf);
            } else if bytes_eq(name_buf, ":path") {
                if path_buf.len > 0 { return false; }
                path_buf.append(val_buf);
            } else if bytes_eq(name_buf, ":authority") {
                if auth_buf.len > 0 { return false; }
                auth_buf.append(val_buf);
            } else if bytes_eq(name_buf, ":scheme") {
                if scheme_buf.len > 0 { return false; }
                scheme_buf.append(val_buf);
            } else {
                return false;
            }
        } else {
            saw_regular = true;
            // RFC 9114 §4.2: connection-specific headers are malformed in HTTP/3.
            if bytes_eq(name_buf, "connection") || bytes_eq(name_buf, "keep-alive") ||
                bytes_eq(name_buf, "proxy-connection") || bytes_eq(name_buf, "transfer-encoding") ||
                bytes_eq(name_buf, "upgrade") {
                return false;
            }
            if bytes_eq(name_buf, "te") && !bytes_eq(val_buf, "trailers") { return false; }
            if bytes_eq(name_buf, "host") {
                saw_host = true;
                req.host_hdr_idx = req.h_names.len as! i32;
            }
            req.h_names.push(arena_push(req.buf, name_buf));
            req.h_vals.push(arena_push(req.buf, val_buf));
        }
    }

    if method_buf.len == 0 || path_buf.len == 0 { return false; }
    req.method = arena_push(req.buf, method_buf);
    req.target = arena_push(req.buf, path_buf);
    let qpos = find_byte(path_buf, '?');
    if qpos >= 0 {
        req.path = arena_push(req.buf, path_buf[..qpos]);
        req.query = arena_push(req.buf, path_buf[qpos + 1..]);
    } else {
        req.path = arena_push(req.buf, path_buf);
    }
    req.version = arena_push(req.buf, "HTTP/3");
    if !saw_host && auth_buf.len > 0 {
        req.host_hdr_idx = req.h_names.len as! i32;
        req.h_names.push(arena_push(req.buf, "host"));
        req.h_vals.push(arena_push(req.buf, auth_buf));
    }
    req.keep_alive = true;
    req.is_http3 = true;
    return true;
}

fn h3_qpack_encode_literal(out: u8[>..]&, name: const u8[:], val: const u8[:]) {
    // 001 | N=0 | H=0 | NameLen(3+)
    h3_qpack_encode_prefixed_int(out, 0x20, 3, name.len);
    out.append(name);
    // H=0 | ValLen(7+)
    h3_qpack_encode_prefixed_int(out, 0x00, 7, val.len);
    out.append(val);
}

fn h3_qpack_encode_status(out: u8[>..]&, status: i32) {
    if status == 200 { out.push(0xC0 | 25); return; }
    if status == 304 { out.push(0xC0 | 26); return; }
    if status == 404 { out.push(0xC0 | 27); return; }
    if status == 503 { out.push(0xC0 | 28); return; }
    if status == 204 { h3_qpack_encode_prefixed_int(out, 0xC0, 6, 64); return; }
    if status == 206 { h3_qpack_encode_prefixed_int(out, 0xC0, 6, 65); return; }
    if status == 302 { h3_qpack_encode_prefixed_int(out, 0xC0, 6, 66); return; }
    if status == 400 { h3_qpack_encode_prefixed_int(out, 0xC0, 6, 67); return; }
    if status == 403 { h3_qpack_encode_prefixed_int(out, 0xC0, 6, 68); return; }
    if status == 500 { h3_qpack_encode_prefixed_int(out, 0xC0, 6, 71); return; }
    // Literal with static name ref :status (idx 25)
    h3_qpack_encode_prefixed_int(out, 0x50, 4, 25);
    var st_buf: u8[>..] = [];
    format(st_buf, status);
    h3_qpack_encode_prefixed_int(out, 0x00, 7, st_buf.len);
    out.append(st_buf);
}

fn h3_qpack_encode_response(
    resp: HttpMessage&, extra_hdrs: const u8[:], out_block: u8[>..]&,
    include_cl: bool = true, response_length: i64 = -1,
) {
    out_block.clear();
    // QPACK Encoded Field Section Prefix: RIC=0, DeltaBase=0
    out_block.push(0x00);
    out_block.push(0x00);
    h3_qpack_encode_status(out_block, resp.status_code);

    let body = msg_str(resp, resp.body);
    var lname: u8[>..] = [];

    for i in resp.h_names.len {
        let raw_n = msg_str(resp, resp.h_names[i]);
        let val = msg_str(resp, resp.h_vals[i]);
        if hpack_is_hop_by_hop(raw_n) { continue; }
        if ascii_eq_ignore_case(raw_n, "content-length") { continue; }
        lname.clear();
        append_ascii_lower(lname, raw_n);
        if lname.len > 0 { h3_qpack_encode_literal(out_block, lname, val); }
    }

    if include_cl || response_length >= 0 {
        let cl = if response_length >= 0 { response_length } else { body.len };
        if cl == 0 {
            out_block.push(0xC0 | 4); // static idx 4: content-length: 0
        } else {
            h3_qpack_encode_prefixed_int(out_block, 0x50, 4, 4); // static name ref content-length
            var cl_buf: u8[>..] = [];
            format(cl_buf, cl);
            h3_qpack_encode_prefixed_int(out_block, 0x00, 7, cl_buf.len);
            out_block.append(cl_buf);
        }
    }

    // Extra response headers ("Name: Value\r\n" lines)
    var p: i64 = 0;
    while p < extra_hdrs.len {
        var eol = find_bytes(extra_hdrs, "\r\n", p);
        if eol < 0 { eol = extra_hdrs.len; }
        let line = extra_hdrs[p..eol];
        p = eol + 2;
        if line.len == 0 { continue; }
        let colon = find_byte(line, ':');
        if colon <= 0 { continue; }
        let kn = trim_ascii(line[..colon]);
        let kv = trim_ascii(line[colon + 1..]);
        if hpack_is_hop_by_hop(kn) { continue; }
        lname.clear();
        append_ascii_lower(lname, kn);
        if lname.len > 0 { h3_qpack_encode_literal(out_block, lname, kv); }
    }
}

// ============================================================================
// RFC 9114 Control Stream & Settings Helpers
// ============================================================================

fn h3_build_server_control_prelude(out: u8[>..]&) {
    out.clear();
    // Unidirectional stream type 0x00 = Control Stream
    let _ = h3_varint_encode(out, H3_STREAM_TYPE_CONTROL);
    var settings_payload: u8[>..] = [];
    let _ = h3_varint_encode(settings_payload, H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY);
    let _ = h3_varint_encode(settings_payload, 0);
    let _ = h3_varint_encode(settings_payload, H3_SETTINGS_MAX_FIELD_SECTION_SIZE);
    let _ = h3_varint_encode(settings_payload, H3_MAX_FIELD_SECTION_SIZE as u64);
    let _ = h3_varint_encode(settings_payload, H3_SETTINGS_QPACK_BLOCKED_STREAMS);
    let _ = h3_varint_encode(settings_payload, 0);
    let _ = h3_append_frame(out, H3_FRAME_SETTINGS, settings_payload);
}

fn h3_validate_settings_payload(payload: const u8[:]) -> bool {
    var seen_ids: u64[..64] = [];
    var pos: i64 = 0;
    while pos < payload.len {
        var sid: u64 = 0;
        var p1: i64 = 0;
        if h3_varint_decode(payload, pos, sid, p1) != 1 { return false; }
        var sval: u64 = 0;
        var p2: i64 = 0;
        if h3_varint_decode(payload, p1, sval, p2) != 1 { return false; }
        if sid <= 0xFF && h3_setting_id_is_reserved_h2(sid as i64) { return false; }
        for si in seen_ids.len {
            if seen_ids[si] == sid { return false; }
        }
        if seen_ids.len < 64 { seen_ids.push(sid); }
        pos = p2;
    }
    return true;
}

fn h3_append_goaway(out: u8[>..]&, next_stream_id: u64) -> bool {
    var payload: u8[>..] = [];
    if !h3_varint_encode(payload, next_stream_id) { return false; }
    return h3_append_frame(out, H3_FRAME_GOAWAY, payload);
}

// ============================================================================
// Non-Blocking HTTP/3 QUIC Worker Event Loop
// ============================================================================

struct H3ProxyArgs {
    quic_listener: u64,
    entrypoint: u8[],
    updates: channel::ByteChannel,
    shared_stats: u64,
    shared_runtime_db: u64,
}

struct H3UniStream {
    conn_id: u64 = 0,
    handle: u64 = 0,
    stream_id: u64 = 0,
    kind_known: bool = false,
    kind: u64 = 0,
    rx: Span = Span { .. },
    rx_len: i64 = 0,
    rx_off: i64 = 0,
}

struct H3BidiStream {
    conn_id: u64 = 0,
    handle: u64 = 0,
    stream_id: u64 = 0,
    rx: Span = Span { .. },
    rx_len: i64 = 0,
    rx_off: i64 = 0,
    hdr_block: Span = Span { .. },
    hdr_len: i64 = 0,
    req_body: Span = Span { .. },
    req_body_len: i64 = 0,
    headers_seen: bool = false,
    trailers_seen: bool = false,
    fin_received: bool = false,
    dispatched: bool = false,
    tx: Span = Span { .. },
    tx_len: i64 = 0,
    tx_off: i64 = 0,
}

struct H3Conn {
    id: u64 = 0,
    handle: u64 = 0,
    ctrl_out: u64 = 0,
    ctrl_tx: u8[..64] = [],
    ctrl_tx_off: i64 = 0,
    peer_ctrl_seen: bool = false,
    peer_settings_seen: bool = false,
    peer_qpack_enc_seen: bool = false,
    peer_qpack_dec_seen: bool = false,
    active_unis: i64 = 0,
    active_bidis: i64 = 0,
    last_bidi_id: i64 = -4,
    goaway_sent: bool = false,
    last_active_ms: i64 = 0,
}

root struct H3WorkerState {
    pool: slice_pool<u8>&,
    conns: H3Conn[>..] = [],
    unis: H3UniStream[>..] = [],
    bidis: H3BidiStream[>..] = [],
    next_conn_id: u64 = 1,
}

fn h3_pool_free(pool: slice_pool<u8>&, span: Span&, used: i64&) {
    if span.len > 0 {
        free_slice(pool, pool.items[span.off..span.off + span.len]);
    }
    span = Span { .. };
    used = 0;
}

fn h3_pool_append(pool: slice_pool<u8>&, span: Span&, used: i64&, data: const u8[:]) {
    if data.len == 0 { return; }
    let required = used + data.len;
    if required > span.len {
        var cap = max(required, if span.len == 0 { 256 } else { span.len * 2 });
        if cap < required { cap = required; }
        let storage = if span.len == 0 { alloc_slice(pool, cap) }
            else { realloc_slice(pool, pool.items[span.off..span.off + span.len], cap) };
        span = Span { off: pool.items.range_index(storage), len: cap };
    }
    copy_from(pool.items[span.off + used..span.off + required], data);
    used = required;
}

fn h3_pool_compact(pool: slice_pool<u8>&, span: Span&, used: i64&, off: i64&) {
    if off <= 0 { return; }
    if off >= used {
        h3_pool_free(pool, span, used);
        off = 0;
        return;
    }
    if off >= 4096 {
        let rem_len = used - off;
        for i in rem_len {
            pool.items[span.off + i] = pool.items[span.off + off + i];
        }
        used = rem_len;
        off = 0;
    }
}

fn h3_find_conn(ws: H3WorkerState&, conn_id: u64) -> i64 {
    for i in ws.conns.len {
        if ws.conns[i].id == conn_id { return i; }
    }
    return -1;
}

fn h3_remove_uni(ws: H3WorkerState&, idx: i64) {
    let cid = ws.unis[idx].conn_id;
    if ws.unis[idx].handle != 0 {
        quic_stream_free(ws.unis[idx].handle);
        ws.unis[idx].handle = 0;
    }
    h3_pool_free(ws.pool, ws.unis[idx].rx, ws.unis[idx].rx_len);
    let last = ws.unis.len - 1;
    if idx != last { ws.unis[idx] = ws.unis[last]; }
    let _ = ws.unis.pop();
    let ci = h3_find_conn(ws, cid);
    if ci >= 0 && ws.conns[ci].active_unis > 0 { ws.conns[ci].active_unis--; }
}

fn h3_remove_bidi(ws: H3WorkerState&, idx: i64) {
    let cid = ws.bidis[idx].conn_id;
    if ws.bidis[idx].handle != 0 {
        quic_stream_free(ws.bidis[idx].handle);
        ws.bidis[idx].handle = 0;
    }
    h3_pool_free(ws.pool, ws.bidis[idx].rx, ws.bidis[idx].rx_len);
    h3_pool_free(ws.pool, ws.bidis[idx].hdr_block, ws.bidis[idx].hdr_len);
    h3_pool_free(ws.pool, ws.bidis[idx].req_body, ws.bidis[idx].req_body_len);
    h3_pool_free(ws.pool, ws.bidis[idx].tx, ws.bidis[idx].tx_len);
    let last = ws.bidis.len - 1;
    if idx != last { ws.bidis[idx] = ws.bidis[last]; }
    let _ = ws.bidis.pop();
    let ci = h3_find_conn(ws, cid);
    if ci >= 0 && ws.conns[ci].active_bidis > 0 { ws.conns[ci].active_bidis--; }
}

fn h3_close_conn(ws: H3WorkerState&, ci: i64, app_err: u64) {
    let cid = ws.conns[ci].id;
    var bi = ws.bidis.len;
    while bi > 0 {
        bi--;
        if ws.bidis[bi].conn_id == cid { h3_remove_bidi(ws, bi); }
    }
    var ui = ws.unis.len;
    while ui > 0 {
        ui--;
        if ws.unis[ui].conn_id == cid { h3_remove_uni(ws, ui); }
    }
    if ws.conns[ci].ctrl_out != 0 {
        quic_stream_free(ws.conns[ci].ctrl_out);
        ws.conns[ci].ctrl_out = 0;
    }
    if ws.conns[ci].handle != 0 {
        quic_conn_close(ws.conns[ci].handle, app_err);
        ws.conns[ci].handle = 0;
    }
    let last = ws.conns.len - 1;
    if ci != last { ws.conns[ci] = ws.conns[last]; }
    let _ = ws.conns.pop();
}

// Returns 0 = ok, >0 = HTTP/3 connection error code.
fn h3_drive_uni_stream(ws: H3WorkerState&, ui: i64, ci: i64, io_scratch: u8[>..]&, out_done: bool&) -> u64 {
    out_done = false;
    var read_eof = false;
    for _ in 8 {
        io_scratch.clear();
        let n = quic_stream_read(ws.unis[ui].handle, io_scratch, 8192);
        if n > 0 {
            h3_pool_append(ws.pool, ws.unis[ui].rx, ws.unis[ui].rx_len, io_scratch);
            continue;
        }
        if n == 0 { read_eof = true; break; }
        if n == -2 { break; }
        return H3_ERR_GENERAL_PROTOCOL_ERROR;
    }

    if !ws.unis[ui].kind_known {
        var stype: u64 = 0;
        var next_p: i64 = 0;
        let view = span_slice(ws.pool.items, Span { off: ws.unis[ui].rx.off, len: ws.unis[ui].rx_len });
        let rc = h3_varint_decode(view, ws.unis[ui].rx_off, stype, next_p);
        if rc < 0 { return H3_ERR_GENERAL_PROTOCOL_ERROR; }
        if rc == 0 {
            if read_eof { out_done = true; }
            return 0;
        }
        ws.unis[ui].kind_known = true;
        ws.unis[ui].kind = stype;
        ws.unis[ui].rx_off = next_p;
        if stype == H3_STREAM_TYPE_CONTROL {
            if ws.conns[ci].peer_ctrl_seen { return H3_ERR_STREAM_CREATION_ERROR; }
            ws.conns[ci].peer_ctrl_seen = true;
        } else if stype == H3_STREAM_TYPE_PUSH {
            return H3_ERR_STREAM_CREATION_ERROR;
        } else if stype == H3_STREAM_TYPE_QPACK_ENCODER {
            if ws.conns[ci].peer_qpack_enc_seen { return H3_ERR_STREAM_CREATION_ERROR; }
            ws.conns[ci].peer_qpack_enc_seen = true;
        } else if stype == H3_STREAM_TYPE_QPACK_DECODER {
            if ws.conns[ci].peer_qpack_dec_seen { return H3_ERR_STREAM_CREATION_ERROR; }
            ws.conns[ci].peer_qpack_dec_seen = true;
        }
    }

    let kind = ws.unis[ui].kind;
    if kind == H3_STREAM_TYPE_CONTROL {
        loop {
            var ftype: u64 = 0;
            var poff: i64 = 0;
            var plen: i64 = 0;
            var next_p: i64 = 0;
            let view = span_slice(ws.pool.items, Span { off: ws.unis[ui].rx.off, len: ws.unis[ui].rx_len });
            let rc = h3_frame_peek(view, ws.unis[ui].rx_off, ftype, poff, plen, next_p);
            if rc < 0 { return H3_ERR_FRAME_ERROR; }
            if rc == 0 { break; }
            if ftype <= 0xFF && h3_frame_type_is_reserved_h2(ftype as i64) {
                return H3_ERR_FRAME_UNEXPECTED;
            }
            if !ws.conns[ci].peer_settings_seen {
                if ftype != H3_FRAME_SETTINGS { return H3_ERR_MISSING_SETTINGS; }
                if !h3_validate_settings_payload(view[poff..poff + plen]) {
                    return H3_ERR_SETTINGS_ERROR;
                }
                ws.conns[ci].peer_settings_seen = true;
            } else {
                if ftype == H3_FRAME_SETTINGS { return H3_ERR_FRAME_UNEXPECTED; }
                if ftype <= 0xFF && !h3_control_frame_allowed(ftype as i64, true) {
                    return H3_ERR_FRAME_UNEXPECTED;
                }
            }
            ws.unis[ui].rx_off = next_p;
        }
        h3_pool_compact(ws.pool, ws.unis[ui].rx, ws.unis[ui].rx_len, ws.unis[ui].rx_off);
        if read_eof { return H3_ERR_CLOSED_CRITICAL_STREAM; }
        return 0;
    }

    if kind == H3_STREAM_TYPE_QPACK_ENCODER || kind == H3_STREAM_TYPE_QPACK_DECODER {
        h3_pool_free(ws.pool, ws.unis[ui].rx, ws.unis[ui].rx_len);
        ws.unis[ui].rx_off = 0;
        if read_eof { return H3_ERR_CLOSED_CRITICAL_STREAM; }
        return 0;
    }

    // Unknown or GREASE unidirectional stream: ignore and drain cleanly per RFC 9114 §6.2.
    h3_pool_free(ws.pool, ws.unis[ui].rx, ws.unis[ui].rx_len);
    ws.unis[ui].rx_off = 0;
    if read_eof { out_done = true; }
    return 0;
}

// Returns 0 = ok, >0 = HTTP/3 connection error code.
fn h3_drive_bidi_stream(
    ws: H3WorkerState&, bi: i64, ci: i64, huff_tree: const HpackHuffNode[:], entrypoint: const u8[:],
    cfg: GatewayConfig&, balancer: BalancerPool&, mw_state: MiddlewareState&,
    pa: PlatformAdmission&, spool: UsageSpool&, stats: GatewayRuntimeStats&,
    up_pool: UpstreamPool&, req_scratch: HttpMessage&, resp_scratch: HttpMessage&,
    io_scratch: u8[>..]&, extra_resp_hdrs: u8[>..]&, hblock_scratch: u8[>..]&,
    out_done: bool&, out_wrote: bool&,
) -> u64 {
    out_done = false;
    out_wrote = false;
    if !ws.bidis[bi].fin_received {
        for _ in 16 {
            io_scratch.clear();
            let n = quic_stream_read(ws.bidis[bi].handle, io_scratch, 16384);
            if n > 0 {
                h3_pool_append(ws.pool, ws.bidis[bi].rx, ws.bidis[bi].rx_len, io_scratch);
                continue;
            }
            if n == 0 { ws.bidis[bi].fin_received = true; break; }
            if n == -2 { break; }
            out_done = true;
            return 0;
        }
        loop {
            var ftype: u64 = 0;
            var poff: i64 = 0;
            var plen: i64 = 0;
            var next_p: i64 = 0;
            let rc = h3_frame_peek(
                span_slice(ws.pool.items, Span { off: ws.bidis[bi].rx.off, len: ws.bidis[bi].rx_len }),
                ws.bidis[bi].rx_off, ftype, poff, plen, next_p,
            );
            if rc < 0 { return H3_ERR_FRAME_ERROR; }
            if rc == 0 { break; }
            if ftype <= 0xFF && h3_frame_type_is_reserved_h2(ftype as i64) {
                return H3_ERR_FRAME_UNEXPECTED;
            }
            if ftype <= 0xFF && !h3_request_frame_allowed(ftype as i64) {
                return H3_ERR_FRAME_UNEXPECTED;
            }
            if ftype == H3_FRAME_HEADERS {
                if !ws.bidis[bi].headers_seen {
                    if plen > H3_MAX_FIELD_SECTION_SIZE {
                        let _ = quic_stream_reset(ws.bidis[bi].handle, H3_ERR_MESSAGE_ERROR);
                        out_done = true;
                        return 0;
                    }
                    io_scratch.clear();
                    io_scratch.append(span_slice(ws.pool.items, Span { off: ws.bidis[bi].rx.off + poff, len: plen }));
                    h3_pool_free(ws.pool, ws.bidis[bi].hdr_block, ws.bidis[bi].hdr_len);
                    h3_pool_append(ws.pool, ws.bidis[bi].hdr_block, ws.bidis[bi].hdr_len, io_scratch);
                    ws.bidis[bi].headers_seen = true;
                } else if !ws.bidis[bi].trailers_seen {
                    ws.bidis[bi].trailers_seen = true;
                } else {
                    return H3_ERR_FRAME_UNEXPECTED;
                }
            } else if ftype == H3_FRAME_DATA {
                if !ws.bidis[bi].headers_seen || ws.bidis[bi].trailers_seen {
                    return H3_ERR_FRAME_UNEXPECTED;
                }
                if ws.bidis[bi].req_body_len + plen > H3_MAX_BODY_BYTES {
                    let _ = quic_stream_reset(ws.bidis[bi].handle, H3_ERR_EXCESSIVE_LOAD);
                    out_done = true;
                    return 0;
                }
                io_scratch.clear();
                io_scratch.append(span_slice(ws.pool.items, Span { off: ws.bidis[bi].rx.off + poff, len: plen }));
                h3_pool_append(ws.pool, ws.bidis[bi].req_body, ws.bidis[bi].req_body_len, io_scratch);
            }
            ws.bidis[bi].rx_off = next_p;
        }
        h3_pool_compact(ws.pool, ws.bidis[bi].rx, ws.bidis[bi].rx_len, ws.bidis[bi].rx_off);
    }

    if ws.bidis[bi].fin_received && !ws.bidis[bi].dispatched {
        if !ws.bidis[bi].headers_seen || ws.bidis[bi].rx_off < ws.bidis[bi].rx_len {
            let _ = quic_stream_reset(ws.bidis[bi].handle, H3_ERR_REQUEST_INCOMPLETE);
            out_done = true;
            return 0;
        }
        ws.bidis[bi].dispatched = true;
        let hslice = span_slice(ws.pool.items, Span { off: ws.bidis[bi].hdr_block.off, len: ws.bidis[bi].hdr_len });
        if !h3_qpack_decode_request_headers(huff_tree, hslice, req_scratch) {
            let _ = quic_stream_reset(ws.bidis[bi].handle, H3_ERR_MESSAGE_ERROR);
            out_done = true;
            return 0;
        }
        if entrypoint.len > 0 {
            req_scratch.ep_name = arena_push(req_scratch.buf, entrypoint);
        }
        if ws.bidis[bi].req_body_len > 0 {
            let bslice = span_slice(ws.pool.items, Span { off: ws.bidis[bi].req_body.off, len: ws.bidis[bi].req_body_len });
            req_scratch.body = arena_push(req_scratch.buf, bslice);
            req_scratch.content_length = ws.bidis[bi].req_body_len;
        } else {
            req_scratch.content_length = 0;
        }
        h3_pool_free(ws.pool, ws.bidis[bi].rx, ws.bidis[bi].rx_len);
        h3_pool_free(ws.pool, ws.bidis[bi].hdr_block, ws.bidis[bi].hdr_len);
        h3_pool_free(ws.pool, ws.bidis[bi].req_body, ws.bidis[bi].req_body_len);

        msg_reset(resp_scratch);
        extra_resp_hdrs.clear();
        var streamed = false;
        let dummy_t = Transport { .. };
        let _ = execute_edge_request_ex(
            dummy_t, true, req_scratch, cfg, balancer, mw_state, pa, spool, stats,
            resp_scratch, extra_resp_hdrs, 0, streamed, up_pool, null,
        );

        let is_head = bytes_eq(msg_str(req_scratch, req_scratch.method), "HEAD");
        let resp_body = msg_str(resp_scratch, resp_scratch.body);
        hblock_scratch.clear();
        h3_qpack_encode_response(
            resp_scratch, extra_resp_hdrs, hblock_scratch,
            !is_head && resp_scratch.status_code != 204 && resp_scratch.status_code != 304,
            if is_head || resp_scratch.status_code == 304 { resp_scratch.content_length } else { -1 },
        );
        io_scratch.clear();
        let _ = h3_append_frame(io_scratch, H3_FRAME_HEADERS, hblock_scratch);
        if !is_head && resp_scratch.status_code != 204 && resp_scratch.status_code != 304 && resp_body.len > 0 {
            let _ = h3_append_frame(io_scratch, H3_FRAME_DATA, resp_body);
        }
        // Fast path: try immediate single-shot write + conclude without pool copy!
        let fast_w = quic_stream_write(ws.bidis[bi].handle, io_scratch);
        if fast_w == io_scratch.len {
            let _ = quic_stream_conclude(ws.bidis[bi].handle);
            out_wrote = true;
            out_done = true;
            return 0;
        }
        let rem_off = if fast_w > 0 { out_wrote = true; fast_w } else { 0 };
        h3_pool_free(ws.pool, ws.bidis[bi].tx, ws.bidis[bi].tx_len);
        h3_pool_append(ws.pool, ws.bidis[bi].tx, ws.bidis[bi].tx_len, io_scratch[rem_off..]);
        ws.bidis[bi].tx_off = 0;
    }

    if ws.bidis[bi].dispatched {
        while ws.bidis[bi].tx_off < ws.bidis[bi].tx_len {
            let rem = span_slice(ws.pool.items, Span {
                off: ws.bidis[bi].tx.off + ws.bidis[bi].tx_off,
                len: ws.bidis[bi].tx_len - ws.bidis[bi].tx_off,
            });
            let w = quic_stream_write(ws.bidis[bi].handle, rem);
            if w > 0 {
                ws.bidis[bi].tx_off += w;
                out_wrote = true;
            } else if w == -2 {
                break;
            } else {
                out_done = true;
                return 0;
            }
        }
        if ws.bidis[bi].tx_off >= ws.bidis[bi].tx_len {
            let _ = quic_stream_conclude(ws.bidis[bi].handle);
            out_wrote = true;
            out_done = true;
        }
    }
    return 0;
}

thread_fn h3_proxy_worker(args: H3ProxyArgs) {
    defer tls_thread_stop();
    defer quic_listener_free(args.quic_listener);

    var cfg = GatewayConfig { .. };
    var balancer = BalancerPool { .. };
    var mw_state = MiddlewareState {
        volatile_policy_db: args.shared_runtime_db,
        static_cache_db: args.shared_runtime_db,
        ..
    };
    var pa = PlatformAdmission { .. };
    var spool = UsageSpool { .. };
    var stats = GatewayRuntimeStats { .. };
    var up_pool = UpstreamPool { .. };
    defer upstream_pool_close_all(up_pool);

    var huff_tree: HpackHuffNode[>..] = [];
    hpack_huff_tree_init(huff_tree);
    var req_scratch = HttpMessage { .. };
    var resp_scratch = HttpMessage { .. };
    var io_scratch: u8[>..] = [];
    var extra_hdr_scratch: u8[>..] = [];
    var hblock_scratch: u8[>..] = [];

    var byte_pool = slice_pool<u8> { .. };
    var ws = H3WorkerState { pool: byte_pool, .. };
    defer {
        while ws.conns.len > 0 {
            h3_close_conn(ws, ws.conns.len - 1, H3_ERR_NO_ERROR);
        }
    }

    var config_text: u8[>..] = [];
    var activated = false;
    var check_ticks: i64 = 0;
    var ep_max_conns: i64 = 0;
    var did_work = false;
    defer {
        if stats.total_requests > 0 {
            edge_stats_publish_local(args.shared_stats, stats, 0, cfg.metrics_enabled);
        }
    }

    while !stop_requested() {
        if !activated || check_ticks == 0 {
            config_text.clear();
            let urc = channel::try_recv(args.updates, config_text);
            if urc < 0 { break; }
            if urc > 0 {
                var err: u8[>..] = [];
                gateway_config_reset(cfg);
                if parse_and_validate_gateway_config(config_text, cfg, err) {
                    balancer_sync_with_config(balancer, cfg);
                    let ep_i = find_entrypoint_index(cfg, args.entrypoint);
                    ep_max_conns = if ep_i >= 0 { cfg.entrypoints[ep_i].max_connections } else { 0 };
                    activated = true;
                }
            }
            if !activated {
                sleep_ms(5);
                continue;
            }
        }

        let wait_ms: i32 = if did_work { 0 } else if ws.conns.len > 0 { 1 } else { 10 };
        let poll_rc = quic_listener_poll(args.quic_listener, wait_ms);
        did_work = poll_rc > 0;
        let now_ms = clock_ns() / 1000000;
        check_ticks++;
        if check_ticks >= 32 { check_ticks = 0; }

        // Accept newly established QUIC connections.
        for _ in 32 {
            let ch = quic_listener_accept(args.quic_listener);
            if ch == 0 { break; }
            did_work = true;
            if !h3_conn_admit_cap(ws.conns.len, ep_max_conns, H3_MAX_CONNECTIONS) {
                stats.rejected_requests += 1;
                quic_conn_close(ch, H3_ERR_EXCESSIVE_LOAD);
                continue;
            }
            let ctrl = quic_conn_open_uni_stream(ch);
            if ctrl == 0 {
                quic_conn_close(ch, H3_ERR_INTERNAL_ERROR);
                continue;
            }
            var nc = H3Conn { id: ws.next_conn_id, handle: ch, ctrl_out: ctrl, last_active_ms: now_ms, .. };
            ws.next_conn_id++;
            io_scratch.clear();
            h3_build_server_control_prelude(io_scratch);
            nc.ctrl_tx.append(io_scratch);
            let w = quic_stream_write(nc.ctrl_out, nc.ctrl_tx);
            if w > 0 { nc.ctrl_tx_off = w; }
            ws.conns.push(nc);
        }
        if did_work { let _ = quic_listener_poll(args.quic_listener, 0); }

        // Tick connections, flush control streams, and accept incoming streams.
        var ci = ws.conns.len;
        while ci > 0 {
            ci--;
            var drop_conn = false;
            var drop_err: u64 = H3_ERR_NO_ERROR;

            if quic_conn_tick(ws.conns[ci].handle) == 0 {
                drop_conn = true;
            }

            if !drop_conn && ws.conns[ci].ctrl_out != 0 && ws.conns[ci].ctrl_tx_off < ws.conns[ci].ctrl_tx.len {
                let w = quic_stream_write(ws.conns[ci].ctrl_out, ws.conns[ci].ctrl_tx[ws.conns[ci].ctrl_tx_off..]);
                if w > 0 {
                    ws.conns[ci].ctrl_tx_off += w;
                    ws.conns[ci].last_active_ms = now_ms;
                    did_work = true;
                } else if w != -2 {
                    drop_conn = true;
                    drop_err = H3_ERR_INTERNAL_ERROR;
                }
            }

            if !drop_conn {
                for _ in 64 {
                    var is_uni: u8 = 0;
                    var sid: u64 = 0;
                    let sh = quic_conn_accept_stream(ws.conns[ci].handle, is_uni, sid);
                    if sh == 0 { break; }
                    did_work = true;
                    ws.conns[ci].last_active_ms = now_ms;
                    if is_uni != 0 {
                        if ws.conns[ci].active_unis >= 32 {
                            quic_stream_free(sh);
                            drop_conn = true;
                            drop_err = H3_ERR_EXCESSIVE_LOAD;
                            break;
                        }
                        ws.conns[ci].active_unis++;
                        ws.unis.push(H3UniStream { conn_id: ws.conns[ci].id, handle: sh, stream_id: sid, .. });
                    } else {
                        if !h3_active_streams_can_admit(ws.conns[ci].active_bidis, H3_MAX_CONCURRENT_STREAMS) {
                            let _ = quic_stream_reset(sh, H3_ERR_REQUEST_REJECTED);
                            quic_stream_free(sh);
                            continue;
                        }
                        if (sid as i64) > ws.conns[ci].last_bidi_id && h3_stream_id_is_client_bidi(sid as i64) {
                            ws.conns[ci].last_bidi_id = sid as i64;
                        }
                        ws.conns[ci].active_bidis++;
                        ws.bidis.push(H3BidiStream { conn_id: ws.conns[ci].id, handle: sh, stream_id: sid, .. });
                    }
                }
            }

            if !drop_conn && ws.conns[ci].active_bidis == 0 && (now_ms - ws.conns[ci].last_active_ms) > H3_IDLE_TIMEOUT_MS {
                drop_conn = true;
                drop_err = H3_ERR_NO_ERROR;
            }

            if drop_conn {
                h3_close_conn(ws, ci, drop_err);
            }
        }

        // Drive unidirectional streams only when UDP packets arrived or periodically
        // (after initial SETTINGS, client control/QPACK uni streams are idle).
        if poll_rc > 0 || check_ticks == 0 {
            var ui = ws.unis.len;
            while ui > 0 {
                ui--;
                let ci = h3_find_conn(ws, ws.unis[ui].conn_id);
                if ci < 0 { h3_remove_uni(ws, ui); continue; }
                var u_done = false;
                let u_err = h3_drive_uni_stream(ws, ui, ci, io_scratch, u_done);
                if u_err != 0 {
                    h3_close_conn(ws, ci, u_err);
                    if ui > ws.unis.len { ui = ws.unis.len; }
                } else if u_done {
                    did_work = true;
                    h3_remove_uni(ws, ui);
                }
            }
        }

        // Drive bidirectional HTTP/3 request streams.
        var any_wrote = false;
        var bi = ws.bidis.len;
        while bi > 0 {
            bi--;
            let ci = h3_find_conn(ws, ws.bidis[bi].conn_id);
            if ci < 0 { h3_remove_bidi(ws, bi); continue; }
            var b_done = false;
            var b_wrote = false;
            let b_err = h3_drive_bidi_stream(
                ws, bi, ci, huff_tree, args.entrypoint,
                cfg, balancer, mw_state, pa, spool, stats, up_pool,
                req_scratch, resp_scratch, io_scratch, extra_hdr_scratch, hblock_scratch,
                b_done, b_wrote,
            );
            if b_wrote { any_wrote = true; did_work = true; }
            if b_err != 0 {
                h3_close_conn(ws, ci, b_err);
                if bi > ws.bidis.len { bi = ws.bidis.len; }
            } else if b_done {
                did_work = true;
                ws.conns[ci].last_active_ms = now_ms;
                h3_remove_bidi(ws, bi);
            }
        }
        if any_wrote {
            let _ = quic_listener_poll(args.quic_listener, 0);
        }

        if stats.total_requests >= 64 || (!did_work && stats.total_requests > 0) {
            edge_stats_publish_local(args.shared_stats, stats, 0, cfg.metrics_enabled);
            edge_stats_reset_local(stats);
        }
    }

    // RFC 9114 §5.2 graceful shutdown: send GOAWAY(last_bidi + 4) on all live connections
    // and drain in-flight streams briefly before teardown.
    for ci in ws.conns.len {
        if ws.conns[ci].ctrl_out != 0 && !ws.conns[ci].goaway_sent {
            let next_sid = h3_goaway_next_stream_id(ws.conns[ci].last_bidi_id) as u64;
            io_scratch.clear();
            let _ = h3_append_goaway(io_scratch, next_sid);
            let _ = quic_stream_write(ws.conns[ci].ctrl_out, io_scratch);
            ws.conns[ci].goaway_sent = true;
        }
    }
    let _ = quic_listener_poll(args.quic_listener, 0);
    if ws.bidis.len > 0 {
        let drain_end_ms = clock_ns() / 1000000 + 200;
        while ws.bidis.len > 0 && (clock_ns() / 1000000) < drain_end_ms {
            let _ = quic_listener_poll(args.quic_listener, 2);
            var bi = ws.bidis.len;
            while bi > 0 {
                bi--;
                let ci = h3_find_conn(ws, ws.bidis[bi].conn_id);
                if ci < 0 { h3_remove_bidi(ws, bi); continue; }
                var b_done = false;
                var b_wrote = false;
                let b_err = h3_drive_bidi_stream(
                    ws, bi, ci, huff_tree, args.entrypoint,
                    cfg, balancer, mw_state, pa, spool, stats, up_pool,
                    req_scratch, resp_scratch, io_scratch, extra_hdr_scratch, hblock_scratch,
                    b_done, b_wrote,
                );
                if b_wrote { let _ = quic_conn_tick(ws.conns[ci].handle); }
                if b_err != 0 || b_done {
                    h3_remove_bidi(ws, bi);
                }
            }
        }
    }
}
