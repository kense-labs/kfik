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

root struct H3HeaderScratch {
    method_buf: u8[>..] = [],
    path_buf: u8[>..] = [],
    auth_buf: u8[>..] = [],
    scheme_buf: u8[>..] = [],
    name_buf: u8[>..] = [],
    val_buf: u8[>..] = [],
}

fn h3_qpack_decode_request_headers(
    tree: const HpackHuffNode[:], hdr_block: const u8[:], req: HttpMessage&,
) -> bool {
    var scratch = H3HeaderScratch { .. };
    return h3_decode_fields(tree, hdr_block, req, scratch);
}

fn h3_decode_fields(
    tree: const HpackHuffNode[:], hdr_block: const u8[:], req: HttpMessage&, scratch: H3HeaderScratch&,
) -> bool {
    msg_reset(req);
    if hdr_block.len < 2 || hdr_block.len > H3_MAX_FIELD_SECTION_SIZE { return false; }
    var ric: i64 = 0;
    var p: i64 = 0;
    if !h3_qpack_decode_prefixed_int(hdr_block, 0, 8, ric, p) { return false; }
    if !h3_qpack_ric_valid(ric, 0) { return false; }
    var delta_base: i64 = 0;
    if !h3_qpack_decode_prefixed_int(hdr_block, p, 7, delta_base, p) { return false; }

    scratch.method_buf.clear();
    scratch.path_buf.clear();
    scratch.auth_buf.clear();
    scratch.scheme_buf.clear();
    var saw_regular = false;
    var saw_host = false;
    scratch.name_buf.clear();
    scratch.val_buf.clear();

    while p < hdr_block.len {
        let b = hdr_block[p];
        scratch.name_buf.clear();
        scratch.val_buf.clear();
        if (b & 0x80) != 0 {
            // Indexed Field Line (RFC 9204 §4.5.2): 1 | T | Index(6+)
            if (b & 0x40) == 0 { return false; } // Dynamic table forbidden when capacity == 0
            var idx: i64 = 0;
            if !h3_qpack_decode_prefixed_int(hdr_block, p, 6, idx, p) { return false; }
            if !h3_qpack_static_index_valid(idx) { return false; }
            scratch.name_buf.append(h3_qpack_static_name(idx));
            scratch.val_buf.append(h3_qpack_static_val(idx));
        } else if (b & 0xC0) == 0x40 {
            // Literal Field Line With Name Reference (RFC 9204 §4.5.4): 01 | N | T | NameIdx(4+)
            if (b & 0x10) == 0 { return false; } // Dynamic table forbidden
            var idx: i64 = 0;
            if !h3_qpack_decode_prefixed_int(hdr_block, p, 4, idx, p) { return false; }
            if !h3_qpack_static_index_valid(idx) { return false; }
            scratch.name_buf.append(h3_qpack_static_name(idx));
            if !h3_qpack_decode_string(tree, hdr_block, p, 7, 0x80, scratch.val_buf, p) { return false; }
        } else if (b & 0xE0) == 0x20 {
            // Literal Field Line With Literal Name (RFC 9204 §4.5.6): 001 | N | H | NameLen(3+)
            if !h3_qpack_decode_string(tree, hdr_block, p, 3, 0x08, scratch.name_buf, p) { return false; }
            if !h3_qpack_decode_string(tree, hdr_block, p, 7, 0x80, scratch.val_buf, p) { return false; }
        } else {
            // Post-base dynamic representations forbidden when RIC == 0.
            return false;
        }

        if !h3_header_name_valid(scratch.name_buf) { return false; }
        if scratch.name_buf[0] == ':' {
            if saw_regular { return false; }
            if bytes_eq(scratch.name_buf, ":method") {
                if scratch.method_buf.len > 0 { return false; }
                scratch.method_buf.append(scratch.val_buf);
            } else if bytes_eq(scratch.name_buf, ":path") {
                if scratch.path_buf.len > 0 { return false; }
                scratch.path_buf.append(scratch.val_buf);
            } else if bytes_eq(scratch.name_buf, ":authority") {
                if scratch.auth_buf.len > 0 { return false; }
                scratch.auth_buf.append(scratch.val_buf);
            } else if bytes_eq(scratch.name_buf, ":scheme") {
                if scratch.scheme_buf.len > 0 { return false; }
                scratch.scheme_buf.append(scratch.val_buf);
            } else {
                return false;
            }
        } else {
            saw_regular = true;
            // RFC 9114 §4.2: connection-specific headers are malformed in HTTP/3.
            if bytes_eq(scratch.name_buf, "connection") || bytes_eq(scratch.name_buf, "keep-alive") ||
                bytes_eq(scratch.name_buf, "proxy-connection") || bytes_eq(scratch.name_buf, "transfer-encoding") ||
                bytes_eq(scratch.name_buf, "upgrade") {
                return false;
            }
            if bytes_eq(scratch.name_buf, "te") && !bytes_eq(scratch.val_buf, "trailers") { return false; }
            if bytes_eq(scratch.name_buf, "host") {
                saw_host = true;
                req.host_hdr_idx = req.h_names.len as! i32;
            }
            req.h_names.push(arena_push(req.buf, scratch.name_buf));
            req.h_vals.push(arena_push(req.buf, scratch.val_buf));
        }
    }

    if scratch.method_buf.len == 0 || scratch.path_buf.len == 0 { return false; }
    req.method = arena_push(req.buf, scratch.method_buf);
    req.target = arena_push(req.buf, scratch.path_buf);
    let qpos = find_byte(scratch.path_buf, '?');
    if qpos >= 0 {
        req.path = arena_push(req.buf, scratch.path_buf[..qpos]);
        req.query = arena_push(req.buf, scratch.path_buf[qpos + 1..]);
    } else {
        req.path = req.target;
    }
    req.version = arena_push(req.buf, "HTTP/3");
    if !saw_host && scratch.auth_buf.len > 0 {
        req.host_hdr_idx = req.h_names.len as! i32;
        req.h_names.push(arena_push(req.buf, "host"));
        req.h_vals.push(arena_push(req.buf, scratch.auth_buf));
    }
    req.keep_alive = true;
    req.is_http3 = true;
    return true;
}

fn h3_qpack_encode_literal(out: u8[>..]&, name: const u8[:], val: const u8[:], lowercase: bool = false) {
    // 001 | N=0 | H=0 | NameLen(3+)
    h3_qpack_encode_prefixed_int(out, 0x20, 3, name.len);
    if lowercase { append_ascii_lower(out, name); } else { out.append(name); }
    // H=0 | ValLen(7+)
    h3_qpack_encode_prefixed_int(out, 0x00, 7, val.len);
    out.append(val);
}

// The decimal representation of an i64 fits a one-byte QPACK string
// prefix. Reserve the length byte and format directly into the field section.
fn h3_qpack_encode_decimal(out: u8[>..]&, value: i64) {
    let start = out.len;
    out.push(0);
    format(out, value);
    out[start] = (out.len - start - 1) as! u8;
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
    h3_qpack_encode_decimal(out, status);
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

    for i in resp.h_names.len {
        let raw_n = msg_str(resp, resp.h_names[i]);
        let val = msg_str(resp, resp.h_vals[i]);
        if hpack_is_hop_by_hop(raw_n) { continue; }
        if ascii_eq_ignore_case(raw_n, "content-length") { continue; }
        if raw_n.len > 0 { h3_qpack_encode_literal(out_block, raw_n, val, true); }
    }

    if include_cl || response_length >= 0 {
        let cl = if response_length >= 0 { response_length } else { body.len };
        if cl == 0 {
            out_block.push(0xC0 | 4); // static idx 4: content-length: 0
        } else {
            h3_qpack_encode_prefixed_int(out_block, 0x50, 4, 4); // static name ref content-length
            h3_qpack_encode_decimal(out_block, cl);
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
        if hpack_is_hop_by_hop(kn) || ascii_eq_ignore_case(kn, "content-length") { continue; }
        if kn.len > 0 { h3_qpack_encode_literal(out_block, kn, kv, true); }
    }
}

fn h3_qpack_encode_trailers(raw: const u8[:], out_block: u8[>..]&)
    requires raw.len <= 65536 && distinct(out_block, raw) {
    out_block.clear();
    // QPACK Encoded Field Section Prefix: RIC=0, DeltaBase=0
    out_block.push(0x00);
    out_block.push(0x00);
    var p: i64 = 0;
    while p < raw.len {
        var eol = find_bytes(raw, "\r\n", p);
        if eol < 0 { eol = raw.len; }
        let line = raw[p..eol];
        p = if eol < raw.len { eol + 2 } else { raw.len };
        let colon = find_byte(line, ':');
        if colon <= 0 { continue; }
        let name = trim_ascii(line[..colon]);
        let value = trim_ascii(line[colon + 1..]);
        if name.len > 0 && !hpack_is_hop_by_hop(name) && !ascii_eq_ignore_case(name, "content-length") {
            h3_qpack_encode_literal(out_block, name, value, true);
        }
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

struct H3WorkerUpdate {
    config: EdgeJobConfig,
    policy_reader: u64,
    runtime_db_path: u8[],
}

struct H3UniStream {
    conn_id: u64 = 0,
    conn_index: i64 = -1,
    handle: u64 = 0,
    stream_id: u64 = 0,
    kind_known: bool = false,
    kind: u64 = 0,
    rx: Span = Span { .. },
    rx_len: i64 = 0,
    rx_off: i64 = 0,
}

struct H3BidiStream {
    relay_slot: i64 = -1,
    conn_id: u64 = 0,
    conn_index: i64 = -1,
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
    peer_ip: u8[..46] = [],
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
    goaway_queued: bool = false,
    last_active_ms: i64 = 0,
}

// Only requests with a pending origin or client write need a slot.
// After response headers, metadata stays in the pool until settlement.
struct H3RelaySlot {
    blocked: bool = false,
    revision: i64,
    labels: RelayLabels,
    state: Http1RelayState,
    metadata: Span,
    request: Span,
    replay_request: Span,
    send: Span,
    wire: Span,
    output: Span,
    tail: Span,
    response_trailers: Span,
}

root struct H3WorkerState {
    pool: slice_pool<u8>&,
    conns: H3Conn[>..] = [],
    unis: H3UniStream[>..] = [],
    bidis: H3BidiStream[>..] = [],
    revision: i64 = 0,
    relays: H3RelaySlot[>..] = [],
    free_relays: i64[>..] = [],
    poll_handles: i64[>..] = [],
    poll_interests: u8[>..] = [],
    poll_ready: u8[>..] = [],
    poll_slots: i64[>..] = [],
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
        pool.items[span.off..span.off + rem_len].move_from(pool.items[span.off + off..span.off + used]);
        used = rem_len;
        off = 0;
    }
}

// Connections are swap-removed. An index is only a hint, always checked
// against the stable ID before touching counters or stream state.
fn h3_find_conn(ws: H3WorkerState&, conn_id: u64, hint: i64) -> i64 {
    if hint >= 0 && hint < ws.conns.len && ws.conns[hint].id == conn_id { return hint; }
    for i in ws.conns.len {
        if ws.conns[i].id == conn_id { return i; }
    }
    return -1;
}

fn h3_remove_uni(ws: H3WorkerState&, idx: i64) {
    let ci = h3_find_conn(ws, ws.unis[idx].conn_id, ws.unis[idx].conn_index);
    if ws.unis[idx].handle != 0 {
        quic_stream_free(ws.unis[idx].handle);
        ws.unis[idx].handle = 0;
    }
    h3_pool_free(ws.pool, ws.unis[idx].rx, ws.unis[idx].rx_len);
    let last = ws.unis.len - 1;
    if idx != last { ws.unis[idx] = ws.unis[last]; }
    let _ = ws.unis.pop();
    if ci >= 0 && ws.conns[ci].active_unis > 0 { ws.conns[ci].active_unis--; }
}

fn h3_save_relay(ws: H3WorkerState&, slot: i64, relay: Http1Relay&) {
    ws.relays[slot].state = relay.state;
    if relay.metadata.len > 0 { ws.relays[slot].metadata = edge_local_save_buf(ws.pool, relay.metadata); }
    ws.relays[slot].request = edge_local_save_buf(ws.pool, relay.request);
    ws.relays[slot].replay_request = edge_local_save_buf(ws.pool, relay.replay_request);
    ws.relays[slot].send = edge_local_save_buf(ws.pool, relay.send);
    let offset = if relay.state.http.phase == 0 && !relay.state.finishing { relay.state.body.offset } else { 0 };
    ws.relays[slot].wire = edge_local_save_buf(ws.pool, relay.wire[offset..]);
    if offset > 0 { ws.relays[slot].state.body.offset = 0; }
    ws.relays[slot].output = edge_local_save_buf(ws.pool, relay.output);
    ws.relays[slot].tail = edge_local_save_buf(ws.pool, relay.tail);
    ws.relays[slot].response_trailers = edge_local_save_buf(ws.pool, relay.response_trailers);
    http1_reset_relay(relay);
}

fn h3_start_relay(ws: H3WorkerState&, bi: i64, relay: Http1Relay&, cfg: GatewayConfig&) {
    var slot = ws.relays.len;
    if ws.free_relays.len > 0 {
        slot = ws.free_relays[ws.free_relays.len - 1];
        let _ = ws.free_relays.pop();
    } else {
        ws.relays.push(H3RelaySlot { .. });
    }
    let f = relay.state.account.forwarding;
    var labels = RelayLabels { captured: true, .. };
    if !relay.state.account.inference.active && relay.state.account.platform.gateway_id.len == 0 {
        labels.service = arena_push(relay.metadata, cfg_str(cfg, cfg.services[f.service].name));
        labels.route = arena_push(relay.metadata, cfg_str(cfg, cfg.routers[f.route].name));
        if f.circuit_breaker >= 0 {
            labels.circuit = arena_push(relay.metadata, cfg_str(cfg, cfg.middlewares[f.circuit_breaker].name));
        }
    }
    ws.bidis[bi].relay_slot = slot;
    ws.relays[slot].blocked = false;
    ws.relays[slot].revision = ws.revision;
    ws.relays[slot].labels = labels;
}

fn h3_take_buf(pool: slice_pool<u8>&, saved: Span&, out: u8[>..]&) {
    if saved.len == 0 { return; }
    out.append(span_slice(pool.items, saved));
    edge_local_free_buf(pool, saved);
}

fn h3_restore_relay(ws: H3WorkerState&, slot: i64, relay: Http1Relay&) {
    http1_reset_relay(relay);
    relay.state = ws.relays[slot].state;
    relay.h3_retired = ws.relays[slot].revision != ws.revision;
    if relay.state.http.phase != 0 { h3_take_buf(ws.pool, ws.relays[slot].metadata, relay.metadata); }
    h3_take_buf(ws.pool, ws.relays[slot].request, relay.request);
    h3_take_buf(ws.pool, ws.relays[slot].replay_request, relay.replay_request);
    h3_take_buf(ws.pool, ws.relays[slot].send, relay.send);
    h3_take_buf(ws.pool, ws.relays[slot].wire, relay.wire);
    h3_take_buf(ws.pool, ws.relays[slot].output, relay.output);
    h3_take_buf(ws.pool, ws.relays[slot].tail, relay.tail);
    h3_take_buf(ws.pool, ws.relays[slot].response_trailers, relay.response_trailers);
}

fn h3_finish_origin(ws: H3WorkerState&, bi: i64, relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&,
    mw_state: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&, up_pool: UpstreamPool&,
    complete: bool, cancelled: bool,
) {
    let slot = ws.bidis[bi].relay_slot;
    if relay.state.dial.worker > 0 { edge_cancel_origin_dial(relay.state.dial); }
    // Buffered responses have already released their origin lease.
    if relay.state.origin.service >= 0 {
        if complete && relay.state.reused { stats.upstream_pool_hits++; }
        if ws.relays[slot].revision == ws.revision {
            finish_http_upstream(cfg, balancer, up_pool, relay.state.origin, complete, relay.state.origin_reusable, cancelled);
        } else {
            // The old balancer was discarded on reload. Never charge a new
            // backend at the same numeric index or reuse its predecessor's fd.
            upstream_close_raw(relay.state.origin.transport, relay.state.origin.tls_ctx);
        }
    }
    h3_take_buf(ws.pool, ws.relays[slot].metadata, relay.metadata);
    h3_take_buf(ws.pool, ws.relays[slot].response_trailers, relay.response_trailers);
    http1_settle_relay(relay, Transport { nonblocking: true, .. }, complete, cfg, mw_state, spool, stats, ws.relays[slot].labels, cancelled);
    ws.free_relays.push(slot);
    ws.bidis[bi].relay_slot = -1;
    http1_reset_relay(relay);
}

fn h3_remove_bidi(ws: H3WorkerState&, idx: i64,
    relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&, mw_state: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&, up_pool: UpstreamPool&,
) {
    let slot = ws.bidis[idx].relay_slot;
    if slot >= 0 {
        h3_restore_relay(ws, slot, relay);
        h3_finish_origin(ws, idx, relay, cfg, balancer, mw_state, spool, stats, up_pool, false, true);
    }
    let ci = h3_find_conn(ws, ws.bidis[idx].conn_id, ws.bidis[idx].conn_index);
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
    if ci >= 0 && ws.conns[ci].active_bidis > 0 { ws.conns[ci].active_bidis--; }
}

fn h3_close_conn(ws: H3WorkerState&, ci: i64, app_err: u64,
    relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&, mw_state: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&, up_pool: UpstreamPool&,
) {
    let cid = ws.conns[ci].id;
    var bi = ws.bidis.len;
    while bi > 0 {
        bi--;
        if ws.bidis[bi].conn_id == cid { h3_remove_bidi(ws, bi, relay, cfg, balancer, mw_state, spool, stats, up_pool); }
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
fn h3_format_response(resp: HttpMessage&, headers: const u8[:], is_head: bool, header_block: u8[>..]&, out: u8[>..]&) {
    let body = msg_str(resp, resp.body);
    let send_body = !is_head && resp.status_code != 204 && resp.status_code != 304;
    header_block.clear();
    h3_qpack_encode_response(resp, headers, header_block, send_body,
        if is_head || resp.status_code == 304 { resp.content_length } else { -1 });
    out.clear();
    let _ = h3_append_frame(out, H3_FRAME_HEADERS, header_block);
    if send_body && body.len > 0 { let _ = h3_append_frame(out, H3_FRAME_DATA, body); }
}

fn h3_drive_relay(ws: H3WorkerState&, bi: i64, relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&,
    mw_state: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&, up_pool: UpstreamPool&,
    resp: HttpMessage&, out_done: bool&, out_wrote: bool&,
) {
    let handle = ws.bidis[bi].handle;
    let cancelled = quic_stream_cancelled(handle);
    relay.h3_stream = handle;
    let before = relay.state.transmitted;
    let had_output = relay.output.len > 0;
    let waiting_head = relay.state.http.phase != 0;
    let client = Transport { nonblocking: true, .. };
    var rc: i32 = -1;
    if !cancelled {
        rc = if relay.state.http.phase == 0 { HTTP1_UPSTREAM_RESPONSE_READY }
            else { http1_drive_upstream(relay, client, cfg, balancer, mw_state, up_pool, stats, false, resp) };
        if rc == HTTP1_UPSTREAM_RESPONSE_READY { rc = http1_drive_relay(relay, client); }
    }
    out_wrote = relay.state.transmitted > before || (had_output && relay.output.len == 0) ||
        (waiting_head && relay.state.http.phase == 0 && relay.output.len == 0);
    if rc == 0 {
        h3_save_relay(ws, ws.bidis[bi].relay_slot, relay);
        return;
    }
    let complete = rc > 0 && quic_stream_conclude(handle);
    if !complete {
        let _ = quic_stream_reset(handle, if cancelled { H3_ERR_REQUEST_CANCELLED } else { H3_ERR_INTERNAL_ERROR });
    }
    h3_finish_origin(ws, bi, relay, cfg, balancer, mw_state, spool, stats, up_pool, complete, cancelled);
    out_done = true;
    out_wrote = true;
}

fn h3_drive_bidi_stream(
    ws: H3WorkerState&, bi: i64, ci: i64, huff_tree: const HpackHuffNode[:], entrypoint: const u8[:],
    cfg: GatewayConfig&, balancer: BalancerPool&, mw_state: MiddlewareState&,
    pa: PlatformAdmission&, spool: UsageSpool&, stats: GatewayRuntimeStats&,
    up_pool: UpstreamPool&, req_scratch: HttpMessage&, resp_scratch: HttpMessage&,
    io_scratch: u8[>..]&, extra_resp_hdrs: u8[>..]&, hblock_scratch: u8[>..]&,
    fields: H3HeaderScratch&, relay: Http1Relay&, out_done: bool&, out_wrote: bool&,
) -> u64 {
    out_done = false;
    out_wrote = false;
    if ws.bidis[bi].relay_slot >= 0 {
        let slot = ws.bidis[bi].relay_slot;
        if ws.relays[slot].blocked && !quic_stream_cancelled(ws.bidis[bi].handle) { return 0; }
        h3_restore_relay(ws, slot, relay);
        h3_drive_relay(ws, bi, relay, cfg, balancer, mw_state, spool, stats, up_pool, resp_scratch, out_done, out_wrote);
        return 0;
    }
    var decoded = false;
    if !ws.bidis[bi].fin_received {
        io_scratch.clear();
        for _ in 16 {
            let n = quic_stream_read(ws.bidis[bi].handle, io_scratch, 16384);
            if n > 0 { continue; }
            if n == 0 { ws.bidis[bi].fin_received = true; break; }
            if n == -2 { break; }
            out_done = true;
            return 0;
        }
        // A complete, single HEADERS frame can be decoded before the worker
        // reuses its read buffer. Fragmented requests retain per-stream storage.
        if ws.bidis[bi].fin_received && !ws.bidis[bi].headers_seen && ws.bidis[bi].rx_len == 0 {
            var kind: u64 = 0;
            var start: i64 = 0;
            var size: i64 = 0;
            var end_pos: i64 = 0;
            if h3_frame_peek(io_scratch, 0, kind, start, size, end_pos) == 1 &&
                kind == H3_FRAME_HEADERS && end_pos == io_scratch.len {
                if !h3_decode_fields(huff_tree, io_scratch[start..], req_scratch, fields) {
                    let _ = quic_stream_reset(ws.bidis[bi].handle, H3_ERR_MESSAGE_ERROR);
                    out_done = true;
                    return 0;
                }
                ws.bidis[bi].headers_seen = true;
                decoded = true;
            }
        }
        if !decoded {
            h3_pool_append(ws.pool, ws.bidis[bi].rx, ws.bidis[bi].rx_len, io_scratch);
        }
        while ws.bidis[bi].rx_off < ws.bidis[bi].rx_len {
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
        if !decoded && !h3_decode_fields(huff_tree, hslice, req_scratch, fields) {
            let _ = quic_stream_reset(ws.bidis[bi].handle, H3_ERR_MESSAGE_ERROR);
            out_done = true;
            return 0;
        }
        if entrypoint.len > 0 {
            req_scratch.ep_name = arena_push(req_scratch.buf, entrypoint);
        }
        let peer .= ws.conns[ws.bidis[bi].conn_index];
        if peer.peer_ip.len == 0 {
            io_scratch.clear();
            if quic_conn_peer_ip(peer.handle, io_scratch) && io_scratch.len <= 46 {
                peer.peer_ip.append(io_scratch);
            }
        }
        req_scratch.client_ip = arena_push(req_scratch.buf, peer.peer_ip);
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
        let dummy_t = Transport { nonblocking: true, .. };
        relay.h3_stream = ws.bidis[bi].handle;
        let _ = execute_edge_request_ex(
            dummy_t, true, req_scratch, cfg, balancer, mw_state, pa, spool, stats,
            resp_scratch, extra_resp_hdrs, 0, streamed, up_pool, null, relay,
        );
        if relay.state.active {
            h3_start_relay(ws, bi, relay, cfg);
            h3_drive_relay(ws, bi, relay, cfg, balancer, mw_state, spool, stats, up_pool, resp_scratch, out_done, out_wrote);
            return 0;
        }
        relay.h3_stream = 0;

        let is_head = bytes_eq(msg_str(req_scratch, req_scratch.method), "HEAD");
        h3_format_response(resp_scratch, extra_resp_hdrs, is_head, hblock_scratch, io_scratch);
        // Fast path: try immediate single-shot write + conclude without pool copy!
        let fast_w = quic_stream_write(ws.bidis[bi].handle, io_scratch);
        if fast_w == io_scratch.len {
            if !quic_stream_conclude(ws.bidis[bi].handle) {
                let _ = quic_stream_reset(ws.bidis[bi].handle, H3_ERR_INTERNAL_ERROR);
            }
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
            if !quic_stream_conclude(ws.bidis[bi].handle) {
                let _ = quic_stream_reset(ws.bidis[bi].handle, H3_ERR_INTERNAL_ERROR);
            }
            out_wrote = true;
            out_done = true;
        }
    }
    return 0;
}

// Wait for the shared UDP socket and pending origins in one poll. A stream
// blocked on an origin keeps its buffers in the pool, including while sibling
// requests run. Check QUIC cancellation even when the origin is silent.
fn h3_wait_io(ws: H3WorkerState&, listener: u64, busy: bool) -> i32 {
    var wait_ms: i32 = if busy { 0 } else { 10 };
    if ws.bidis.len == 0 { return quic_listener_poll(listener, wait_ms); }
    let udp = quic_listener_wait_fd(listener, wait_ms);
    if udp <= 0 { return -1; }
    ws.poll_handles.clear();
    ws.poll_interests.clear();
    ws.poll_slots.clear();
    ws.poll_handles.push(udp);
    ws.poll_interests.push(1);
    let now = clock_ns();
    for stream in ws.bidis {
        let slot = stream.relay_slot;
        if slot < 0 {
            if wait_ms > 1 { wait_ms = 1; }
            continue;
        }
        let saved .= ws.relays[slot];
        saved.blocked = false;
        let state .= saved.state;
        let handle = if state.dial.worker > 0 { state.dial.wakeup.reader } else { state.origin.transport.net_fd };
        if state.origin_events == 0 || handle <= 0 {
            if saved.output.len == 0 { wait_ms = 0; }
            else if wait_ms > 1 { wait_ms = 1; }
            continue;
        }
        let deadline = if state.dial.worker > 0 { state.http.timings.first_deadline_ns } else { state.wake_at };
        if deadline <= now {
            wait_ms = 0;
            continue;
        }
        if wait_ms > 0 {
            let remaining = (deadline - now) / 1000000;
            if remaining < wait_ms { wait_ms = remaining as! i32; }
        }
        ws.poll_slots.push(slot);
        ws.poll_handles.push(handle);
        ws.poll_interests.push(state.origin_events);
    }
    if ws.poll_slots.len == 0 { return quic_listener_poll(listener, wait_ms); }
    ws.poll_ready.clear();
    ws.poll_ready.resize(ws.poll_handles.len, 0);
    let rc = socket_poll_wait(ws.poll_handles, ws.poll_interests, ws.poll_ready, wait_ms);
    if quic_listener_poll(listener, 0) < 0 || rc < 0 { return -1; }
    if rc > 0 {
        for i in ws.poll_slots.len {
            ws.relays[ws.poll_slots[i]].blocked = ws.poll_ready[i + 1] == 0;
        }
    }
    return ws.poll_ready[0] as i32;
}

fn h3_install_snapshot(update: const H3WorkerUpdate&, cfg: GatewayConfig&, mw: MiddlewareState&,
    pa: PlatformAdmission&, spool: UsageSpool&, initial: bool,
) -> bool {
    let saved = update.config;
    var next = GatewayConfig { .. };
    var err: u8[>..] = [];
    if !parse_and_validate_gateway_config(saved.cfg_text, next, err) { return false; }
    if saved.managed_snapshot_generation > 0 && !normalize_managed_node_config(next, err) { return false; }
    if initial {
        pa.policy_reader = update.policy_reader;
        if update.runtime_db_path.len > 0 {
            mw.volatile_policy_db = 0;
            if !middleware_open_rl_db(mw, update.runtime_db_path) ||
                !admission_open_budget_db(pa, update.runtime_db_path) { return false; }
        } else {
            pa.budget_db = mw.volatile_policy_db;
            pa.shared_budget_db = true;
        }
    }
    if !usage_spool_init(spool, saved.usage_dir) { return false; }
    admission_set_signer(pa, saved.signing_priv, saved.signing_kid, saved.issuer);
    mw.static_cache_revision = saved.cfg_version;
    next.managed_snapshot_generation = saved.managed_snapshot_generation;
    next.managed_snapshot_expiry = saved.managed_snapshot_expiry;
    const for <Name, Field> in fields<GatewayConfig> {
        cfg.Field = copy(next.Field);
    }
    return true;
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
    var pa = PlatformAdmission { policy_revision: -1, .. };
    defer middleware_close_rl_db(mw_state);
    defer if !pa.shared_budget_db { admission_close_budget_db(pa); };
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

    var fields = H3HeaderScratch { .. };
    var relay = Http1Relay { .. };
    var byte_pool = slice_pool<u8> { .. };
    var ws = H3WorkerState { pool: byte_pool, .. };
    var config_text: u8[>..] = [];
    var activated = false;
    var check_ticks: i64 = 0;
    var ep_max_conns: i64 = 0;
    var did_work = false;
    defer edge_stats_publish_local(args.shared_stats, stats, spool.recorded_count, cfg.metrics_enabled);

    while !stop_requested() {
        if !activated || check_ticks == 0 || cfg.managed_snapshot_generation != snapshot_generation_get() {
            config_text.clear();
            let urc = channel::try_recv(args.updates, config_text);
            if urc < 0 { break; }
            if urc > 0 {
                let rows, valid = from_bytes<H3WorkerUpdate[>..]>(config_text);
                var installed = false;
                if valid && rows.len == 1 {
                    for update in rows {
                        installed = h3_install_snapshot(update, cfg, mw_state, pa, spool, !activated);
                        if installed { ws.revision = update.config.cfg_version; }
                    }
                }
                if !installed {
                    write_stderr("kgateway: HTTP/3 configuration unavailable\n");
                    break;
                }
                upstream_pool_close_all(up_pool);
                balancer_sync_with_config(balancer, cfg);
                let ep_i = find_entrypoint_index(cfg, args.entrypoint);
                ep_max_conns = if ep_i >= 0 { cfg.entrypoints[ep_i].max_connections } else { 0 };
                activated = true;
            }
            if !activated {
                sleep_ms(5);
                continue;
            }
        }

        let generation = cfg.managed_snapshot_generation;
        let poll_rc = h3_wait_io(ws, args.quic_listener, did_work);
        if stop_requested() { break; }
        did_work = poll_rc > 0;
        if generation != snapshot_generation_get() && check_ticks != 0 {
            check_ticks = 0;
            did_work = true;
            continue;
        }
        let now_ms = clock_ns() / 1000000;
        check_ticks++;
        if check_ticks >= 32 { check_ticks = 0; }

        // Accept newly established QUIC connections.
        for _ in 32 {
            if stop_requested() { break; }
            let ch = quic_listener_accept(args.quic_listener);
            if ch == 0 { break; }
            did_work = true;
            if !h3_conn_admit_cap(ws.conns.len, ep_max_conns, H3_MAX_CONNECTIONS) {
                stats.rejected_requests += 1;
                quic_conn_close(ch, H3_ERR_EXCESSIVE_LOAD);
                continue;
            }
            var nc = H3Conn { id: ws.next_conn_id, handle: ch, last_active_ms: now_ms, .. };
            ws.next_conn_id++;
            io_scratch.clear();
            h3_build_server_control_prelude(io_scratch);
            nc.ctrl_tx.append(io_scratch);
            ws.conns.push(nc);
        }

        // Tick connections, flush control streams, and accept incoming streams.
        var ci = ws.conns.len;
        while ci > 0 {
            ci--;
            var drop_conn = false;
            var drop_err: u64 = H3_ERR_NO_ERROR;

            // A listener can yield a connection before handshake completion.
            // Delay the control stream until OpenSSL has applied peer limits.
            let phase = quic_conn_tick(ws.conns[ci].handle);
            if phase == 0 { drop_conn = true; }
            if phase == 2 && ws.conns[ci].ctrl_out == 0 {
                ws.conns[ci].ctrl_out = quic_conn_open_uni_stream(ws.conns[ci].handle);
                if ws.conns[ci].ctrl_out == 0 {
                    drop_conn = true;
                    drop_err = H3_ERR_INTERNAL_ERROR;
                }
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
                    if stop_requested() { break; }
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
                        ws.unis.push(H3UniStream { conn_id: ws.conns[ci].id, conn_index: ci, handle: sh, stream_id: sid, .. });
                    } else {
                        // Reserve one representable successor for GOAWAY.
                        if sid > 4611686018427387899 || !h3_active_streams_can_admit(ws.conns[ci].active_bidis, H3_MAX_CONCURRENT_STREAMS) {
                            let _ = quic_stream_reset(sh, H3_ERR_REQUEST_REJECTED);
                            quic_stream_free(sh);
                            continue;
                        }
                        if (sid as i64) > ws.conns[ci].last_bidi_id && h3_stream_id_is_client_bidi(sid as i64) {
                            ws.conns[ci].last_bidi_id = sid as i64;
                        }
                        ws.conns[ci].active_bidis++;
                        ws.bidis.push(H3BidiStream { conn_id: ws.conns[ci].id, conn_index: ci, handle: sh, stream_id: sid, .. });
                    }
                }
            }

            if !drop_conn && ws.conns[ci].active_bidis == 0 && (now_ms - ws.conns[ci].last_active_ms) > H3_IDLE_TIMEOUT_MS {
                drop_conn = true;
                drop_err = H3_ERR_NO_ERROR;
            }

            if drop_conn {
                h3_close_conn(ws, ci, drop_err, relay, cfg, balancer, mw_state, spool, stats, up_pool);
            }
        }

        // Drive unidirectional streams only when UDP packets arrived or periodically
        // (after initial SETTINGS, client control/QPACK uni streams are idle).
        if poll_rc > 0 || check_ticks == 0 {
            var ui = ws.unis.len;
            while ui > 0 {
                ui--;
                let ci = h3_find_conn(ws, ws.unis[ui].conn_id, ws.unis[ui].conn_index);
                if ci < 0 { h3_remove_uni(ws, ui); continue; }
                ws.unis[ui].conn_index = ci;
                var u_done = false;
                let u_err = h3_drive_uni_stream(ws, ui, ci, io_scratch, u_done);
                if u_err != 0 {
                    h3_close_conn(ws, ci, u_err, relay, cfg, balancer, mw_state, spool, stats, up_pool);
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
            let ci = h3_find_conn(ws, ws.bidis[bi].conn_id, ws.bidis[bi].conn_index);
            if ci < 0 { h3_remove_bidi(ws, bi, relay, cfg, balancer, mw_state, spool, stats, up_pool); continue; }
            ws.bidis[bi].conn_index = ci;
            var b_done = false;
            var b_wrote = false;
            let b_err = h3_drive_bidi_stream(
                ws, bi, ci, huff_tree, args.entrypoint,
                cfg, balancer, mw_state, pa, spool, stats, up_pool,
                req_scratch, resp_scratch, io_scratch, extra_hdr_scratch, hblock_scratch,
                fields, relay, b_done, b_wrote,
            );
            if b_wrote { any_wrote = true; did_work = true; }
            if b_err != 0 {
                h3_close_conn(ws, ci, b_err, relay, cfg, balancer, mw_state, spool, stats, up_pool);
                if bi > ws.bidis.len { bi = ws.bidis.len; }
            } else if b_done {
                did_work = true;
                ws.conns[ci].last_active_ms = now_ms;
                h3_remove_bidi(ws, bi, relay, cfg, balancer, mw_state, spool, stats, up_pool);
            }
        }
        if any_wrote {
            let _ = quic_listener_poll(args.quic_listener, 0);
        }

        // Completions can arrive long after the dispatch counters were flushed.
        let settled = stats.proxied_requests + stats.rejected_requests + stats.upstream_errors;
        if settled >= 64 || (!did_work && (settled > 0 || spool.recorded_count > 0)) {
            edge_stats_publish_local(args.shared_stats, stats, spool.recorded_count, cfg.metrics_enabled);
            spool.recorded_count = 0;
            edge_stats_reset_local(stats);
        }
    }

    // RFC 9114 §5.2. Stop accepting streams. Preserve a pending SETTINGS
    // write across WANT_WRITE and only reuse its storage once it completes.
    let reload_end_ns = clock_ns() + 200000000;
    var pending_control = ws.conns.len > 0;
    while h3_drain_open(pending_control || ws.bidis.len > 0, stop_requested(), stream_drain_deadline(), reload_end_ns, clock_ns()) {
        let _ = h3_wait_io(ws, args.quic_listener, false);
        pending_control = false;
        for &conn in ws.conns {
            if quic_conn_tick(conn.handle) == 0 || conn.ctrl_out == 0 { continue; }
            if !conn.goaway_queued && conn.ctrl_tx_off == conn.ctrl_tx.len {
                io_scratch.clear();
                let next_sid = h3_goaway_next_stream_id(conn.last_bidi_id) as u64;
                if !h3_append_goaway(io_scratch, next_sid) { continue; }
                conn.ctrl_tx.clear();
                conn.ctrl_tx.append(io_scratch);
                conn.ctrl_tx_off = 0;
                conn.goaway_queued = true;
            }
            if conn.ctrl_tx_off < conn.ctrl_tx.len {
                let w = quic_stream_write(conn.ctrl_out, conn.ctrl_tx[conn.ctrl_tx_off..]);
                if w > 0 { conn.ctrl_tx_off += w; }
                else if w != -2 { continue; }
                if !h3_goaway_complete(conn.goaway_queued, conn.ctrl_tx_off, conn.ctrl_tx.len) {
                    pending_control = true;
                }
            }
        }
        var bi = ws.bidis.len;
        while bi > 0 {
            bi--;
            let ci = h3_find_conn(ws, ws.bidis[bi].conn_id, ws.bidis[bi].conn_index);
            if ci < 0 { h3_remove_bidi(ws, bi, relay, cfg, balancer, mw_state, spool, stats, up_pool); continue; }
            ws.bidis[bi].conn_index = ci;
            var b_done = false;
            var b_wrote = false;
            let b_err = h3_drive_bidi_stream(
                ws, bi, ci, huff_tree, args.entrypoint,
                cfg, balancer, mw_state, pa, spool, stats, up_pool,
                req_scratch, resp_scratch, io_scratch, extra_hdr_scratch, hblock_scratch,
                fields, relay, b_done, b_wrote,
            );
            if b_wrote { let _ = quic_conn_tick(ws.conns[ci].handle); }
            if b_err != 0 || b_done {
                h3_remove_bidi(ws, bi, relay, cfg, balancer, mw_state, spool, stats, up_pool);
            }
        }
        let _ = quic_listener_poll(args.quic_listener, 0);
    }
    // A successful stream conclude only queues FIN. Let QUIC deliver its
    // last flight before rapid close, within the same shutdown budget.
    let flush_end_ns = clock_ns() + 50000000;
    while h3_drain_open(ws.conns.len > 0 && clock_ns() < flush_end_ns, stop_requested(), stream_drain_deadline(), reload_end_ns, clock_ns()) {
        let _ = quic_listener_poll(args.quic_listener, 2);
        for conn in ws.conns { let _ = quic_conn_tick(conn.handle); }
    }
    while ws.conns.len > 0 {
        h3_close_conn(ws, ws.conns.len - 1, H3_ERR_NO_ERROR, relay, cfg, balancer, mw_state, spool, stats, up_pool);
    }
}
