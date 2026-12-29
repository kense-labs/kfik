namespace kgateway;

import std;
import net;
import os;
import channel;
import slice_pool;
import slice_pool_internal;
import slot_pool;

// ============================================================================
// Pure-K RFC 9113 HTTP/2 & RFC 7541 HPACK Engine
// ============================================================================

let H2_PREFACE: const u8[:] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

let H2_FRAME_DATA: u8 = 0x0;
let H2_FRAME_HEADERS: u8 = 0x1;
let H2_FRAME_PRIORITY: u8 = 0x2;
let H2_FRAME_RST_STREAM: u8 = 0x3;
let H2_FRAME_SETTINGS: u8 = 0x4;
let H2_FRAME_PUSH_PROMISE: u8 = 0x5;
let H2_FRAME_PING: u8 = 0x6;
let H2_FRAME_GOAWAY: u8 = 0x7;
let H2_FRAME_WINDOW_UPDATE: u8 = 0x8;
let H2_FRAME_CONTINUATION: u8 = 0x9;

let H2_FLAG_END_STREAM: u8 = 0x1;
let H2_FLAG_ACK: u8 = 0x1;
let H2_FLAG_END_HEADERS: u8 = 0x4;
let H2_FLAG_PADDED: u8 = 0x8;
let H2_FLAG_PRIORITY: u8 = 0x20;

let H2_DEFAULT_MAX_FRAME_SIZE: i64 = 16384;
let H2_RELAY_INPUT_STEPS = 8;
let H2_DEFAULT_WINDOW_SIZE: i64 = 65535;
let H2_MAX_WINDOW_SIZE: i64 = 2147483647;
let H2_MAX_REQUEST_BYTES: i64 = 64 * 1024 * 1024;
let H2_ERR_NO_ERROR: u32 = 0x0;
let H2_ERR_PROTOCOL_ERROR: u32 = 0x1;
let H2_ERR_INTERNAL_ERROR: u32 = 0x2;
let H2_ERR_FLOW_CONTROL_ERROR: u32 = 0x3;
let H2_ERR_STREAM_CLOSED: u32 = 0x5;
let H2_ERR_REFUSED_STREAM: u32 = 0x7;
let H2_ERR_FRAME_SIZE_ERROR: u32 = 0x6;
let H2_ERR_COMPRESSION_ERROR: u32 = 0x9;
let H2_ERR_ENHANCE_YOUR_CALM: u32 = 0xb;

struct HpackHuffNode {
    left: i32 = -1,
    right: i32 = -1,
    sym: i32 = -1,
}

fn hpack_huff_tree_init(tree: HpackHuffNode[>..]&) {
    tree.clear();
    tree.push(HpackHuffNode { .. });

    // RFC 7541 Appendix B canonical Huffman codes & bit lengths (symbols 0..255).
    let codes: u32[256] = [
        0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
        0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec,
        0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
        0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
        0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa,
        0x16, 0x17, 0x18, 0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb,
        0x7ffc, 0x20, 0xffb, 0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64,
        0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc,
        0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5,
        0x25, 0x26, 0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9,
        0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6,
        0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda,
        0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7,
        0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3, 0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5,
        0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc,
        0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf,
        0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee,
        0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
        0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
        0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
        0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
        0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
        0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3, 0x3fffea,
        0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
        0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
        0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
    ];
    let lens: u8[256] = [
        13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
        28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
        6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
        5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
        13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
        15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
        6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
        20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
        24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
        22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
        21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
        26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
        19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
        20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
        26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
    ];

    for sym in 256 {
        let code = codes[sym];
        let clen = lens[sym] as i32;
        var cur: i32 = 0;
        var b = clen - 1;
        while b >= 0 {
            let bit = ((code >> b) & 1) as i32;
            if bit == 0 {
                if tree[cur].left < 0 {
                    let ni = tree.len as i32;
                    tree[cur].left = ni;
                    tree.push(HpackHuffNode { .. });
                }
                cur = tree[cur].left;
            } else {
                if tree[cur].right < 0 {
                    let ni = tree.len as i32;
                    tree[cur].right = ni;
                    tree.push(HpackHuffNode { .. });
                }
                cur = tree[cur].right;
            }
            b--;
        }
        tree[cur].sym = sym as i32;
    }
}

fn hpack_huffman_decode(tree: const HpackHuffNode[:], src: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if tree.len == 0 { return false; }
    var cur: i32 = 0;
    var depth: i32 = 0;
    var all_ones = true;

    for i in src.len {
        let byte = src[i];
        var b: i32 = 7;
        while b >= 0 {
            let bit = ((byte >> b) & 1) as i32;
            if bit == 0 {
                all_ones = false;
                cur = tree[cur].left;
            } else {
                cur = tree[cur].right;
            }
            if cur < 0 { return false; }
            depth++;
            let sym = tree[cur].sym;
            if sym >= 0 {
                out.push(sym as! u8);
                cur = 0;
                depth = 0;
                all_ones = true;
            }
            b--;
        }
    }
    if cur != 0 {
        if !all_ones || depth > 7 { return false; }
    }
    return true;
}

fn hpack_static_entry(idx: i64, out_name: u8[>..]&, out_val: u8[>..]&) -> bool {
    out_name.clear();
    out_val.clear();
    if idx < 1 || idx > 61 { return false; }
    let names: (const u8[:])[61] = [
        ":authority", ":method", ":method", ":path", ":path",
        ":scheme", ":scheme", ":status", ":status", ":status",
        ":status", ":status", ":status", ":status", "accept-charset",
        "accept-encoding", "accept-language", "accept-ranges", "accept", "access-control-allow-origin",
        "age", "allow", "authorization", "cache-control", "content-disposition",
        "content-encoding", "content-language", "content-length", "content-location", "content-range",
        "content-type", "cookie", "date", "etag", "expect",
        "expires", "from", "host", "if-match", "if-modified-since",
        "if-none-match", "if-range", "if-unmodified-since", "last-modified", "link",
        "location", "max-forwards", "proxy-authenticate", "proxy-authorization", "range",
        "referer", "refresh", "retry-after", "server", "set-cookie",
        "strict-transport-security", "transfer-encoding", "user-agent", "vary", "via",
        "www-authenticate",
    ];
    let vals: (const u8[:])[16] = [
        "", "GET", "POST", "/", "/index.html",
        "http", "https", "200", "204", "206",
        "304", "400", "404", "500", "", "gzip, deflate",
    ];
    out_name.append(names[idx - 1]);
    if idx <= 16 {
        out_val.append(vals[idx - 1]);
    }
    return true;
}

root struct HpackDynTable {
    arena: u8[>..<] = [],
    n_spans: Span[>..] = [],
    v_spans: Span[>..] = [],
    head: i64 = 0,
    byte_size: i64 = 0,
    max_size: i64 = 4096,
    max_allowed_size: i64 = 4096,
    huff_tree: HpackHuffNode[>..] = [],
}

fn hpack_init(dt: HpackDynTable&) {
    dt.arena.clear();
    dt.n_spans.clear();
    dt.v_spans.clear();
    dt.head = 0;
    dt.byte_size = 0;
    dt.max_size = 4096;
    dt.max_allowed_size = 4096;
}

fn hpack_evict_to_fit(dt: HpackDynTable&, incoming_sz: i64) {
    while dt.head < dt.n_spans.len && dt.byte_size + incoming_sz > dt.max_size {
        let ns = dt.n_spans[dt.head];
        let vs = dt.v_spans[dt.head];
        dt.byte_size -= (ns.len + vs.len + 32);
        dt.head += 1;
    }
    if dt.head == dt.n_spans.len {
        dt.arena.clear();
        dt.n_spans.clear();
        dt.v_spans.clear();
        dt.head = 0;
        dt.byte_size = 0;
    }
}

fn hpack_store(dt: HpackDynTable&, value: const u8[:]) -> Span {
    let off = dt.arena.len;
    dt.arena.append(value);
    return Span { off: off, len: value.len };
}

fn hpack_dyn_add(dt: HpackDynTable&, name: const u8[:], val: const u8[:]) {
    let entry_sz = name.len + val.len + 32;
    if entry_sz > dt.max_size {
        dt.arena.clear();
        dt.n_spans.clear();
        dt.v_spans.clear();
        dt.head = 0;
        dt.byte_size = 0;
        return;
    }
    hpack_evict_to_fit(dt, entry_sz);
    dt.n_spans.push(hpack_store(dt, name));
    dt.v_spans.push(hpack_store(dt, val));
    dt.byte_size += entry_sz;

    if dt.head > 64 {
        var new_arena: u8[>..] = [];
        var new_n: Span[>..] = [];
        var new_v: Span[>..] = [];
        var i = dt.head;
        while i < dt.n_spans.len {
            new_n.push(arena_push(new_arena, span_slice(dt.arena, dt.n_spans[i])));
            new_v.push(arena_push(new_arena, span_slice(dt.arena, dt.v_spans[i])));
            i++;
        }
        dt.arena.clear();
        dt.arena.append(new_arena);
        dt.n_spans.clear();
        for sp in new_n { dt.n_spans.push(sp); }
        dt.v_spans.clear();
        for sp in new_v { dt.v_spans.push(sp); }
        dt.head = 0;
    }
}

fn hpack_lookup(dt: HpackDynTable&, idx: i64, out_name: u8[>..]&, out_val: u8[>..]&) -> bool {
    if idx <= 0 { return false; }
    if idx <= 61 {
        return hpack_static_entry(idx, out_name, out_val);
    }
    let rev_i = idx - 62;
    let live = dt.n_spans.len - dt.head;
    if rev_i < 0 || rev_i >= live { return false; }
    let slot_i = dt.n_spans.len - 1 - rev_i;
    out_name.clear();
    out_val.clear();
    out_name.append(span_slice(dt.arena, dt.n_spans[slot_i]));
    out_val.append(span_slice(dt.arena, dt.v_spans[slot_i]));
    return true;
}

fn hpack_decode_int(src: const u8[:], pos: i64&, prefix_bits: u8) -> i64, bool {
    if pos >= src.len || prefix_bits == 0 || prefix_bits > 8 { return 0, false; }
    let mask = ((1 as i64) << prefix_bits) - 1;
    var val = (src[pos] & mask);
    pos += 1;
    if val < mask { return val, true; }
    var shift: i64 = 0;
    loop {
        if pos >= src.len || shift > 56 { return 0, false; }
        let b = src[pos] as i64;
        pos += 1;
        val += (b & 0x7F) << shift;
        if (b & 0x80) == 0 { break; }
        shift += 7;
    }
    return val, true;
}

fn hpack_decode_str(dt: HpackDynTable&, src: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    if pos >= src.len { return false; }
    let huff = (src[pos] & 0x80) != 0;
    let slen, ok = hpack_decode_int(src, pos, 7);
    if !ok || slen < 0 || pos + slen > src.len { return false; }
    let raw = src[pos..pos + slen];
    pos += slen;
    if huff {
        if dt.huff_tree.len == 0 { hpack_huff_tree_init(dt.huff_tree); }
        return hpack_huffman_decode(dt.huff_tree, raw, out);
    }
    out.append(raw);
    return true;
}

fn hpack_encode_int(dst: u8[>..]&, prefix_bits: u8, first_mask: u8, value: i64) {
    let max_prefix = ((1 as i64) << prefix_bits) - 1;
    if value < max_prefix {
        dst.push(first_mask | (value as! u8));
        return;
    }
    dst.push(first_mask | (max_prefix as! u8));
    var rem = value - max_prefix;
    while rem >= 128 {
        dst.push(((rem & 0x7F) | 0x80) as! u8);
        rem = rem >> 7;
    }
    dst.push(rem as! u8);
}

fn hpack_encode_raw_str(dst: u8[>..]&, s: const u8[:]) {
    hpack_encode_int(dst, 7, 0x00, s.len);
    dst.append(s);
}

fn hpack_is_hop_by_hop(name: const u8[:]) -> bool {
    return ascii_eq_ignore_case(name, "connection") ||
           ascii_eq_ignore_case(name, "keep-alive") ||
           ascii_eq_ignore_case(name, "transfer-encoding") ||
           ascii_eq_ignore_case(name, "upgrade") ||
           ascii_eq_ignore_case(name, "proxy-connection") ||
           ascii_eq_ignore_case(name, "te");
}

fn append_ascii_lower(dst: u8[>..]&, s: const u8[:]) {
    for c in s {
        if c >= 'A' && c <= 'Z' {
            dst.push(c + 32);
        } else {
            dst.push(c);
        }
    }
}

fn hpack_encode_response(
    resp: HttpMessage&, extra_hdrs: const u8[:], out_block: u8[>..]&, include_cl: bool = true,
    response_length: i64 = -1,
) {
    out_block.clear();
    let st = resp.status_code;
    if st == 200 { out_block.push(0x88); }
    else if st == 204 { out_block.push(0x89); }
    else if st == 206 { out_block.push(0x8a); }
    else if st == 304 { out_block.push(0x8b); }
    else if st == 400 { out_block.push(0x8c); }
    else if st == 404 { out_block.push(0x8d); }
    else if st == 500 { out_block.push(0x8e); }
    else {
        out_block.push(0x08);
        var st_buf: u8[>..] = [];
        format(st_buf, st);
        hpack_encode_raw_str(out_block, st_buf);
    }

    let body = msg_str(resp, resp.body);
    var lname: u8[>..] = [];

    for i in resp.h_names.len {
        let raw_n = msg_str(resp, resp.h_names[i]);
        let val = msg_str(resp, resp.h_vals[i]);
        if hpack_is_hop_by_hop(raw_n) { continue; }
        if ascii_eq_ignore_case(raw_n, "content-length") { continue; }
        lname.clear();
        append_ascii_lower(lname, raw_n);
        out_block.push(0x00);
        hpack_encode_raw_str(out_block, lname);
        hpack_encode_raw_str(out_block, val);
    }

    if include_cl || response_length >= 0 {
        out_block.push(0x0f);
        out_block.push(0x0d); // static index 28 (content-length) without indexing
        var cl_buf: u8[>..] = [];
        format(cl_buf, if response_length >= 0 { response_length } else { body.len });
        hpack_encode_raw_str(out_block, cl_buf);
    }

    // Extra response headers (e.g. CORS), stored as "Name: Value\r\n" lines.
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
        out_block.push(0x00);
        hpack_encode_raw_str(out_block, lname);
        hpack_encode_raw_str(out_block, kv);
    }
}

// ============================================================================
// HTTP/2 Framing & Connection Multiplexing Engine
// ============================================================================

struct H2RequestHeader {
    name: Span,
    value: Span,
    next: i64 = -1,
}

struct H2StreamSlot {
    stream_id: u64 = 0,
    active: bool = false,
    headers_done: bool = false,
    end_stream: bool = false,
    wait_for_body: bool = false,
    method: Span,
    raw_path: Span,
    authority: Span,
    scheme: Span,
    first_hdr: i64 = -1,
    last_hdr: i64 = -1,
    first_trailer: i64 = -1,
    body: Span,
    body_len: i64 = 0,
    win_delta: i64 = 0,
}

root struct H2ConnState {
    request_bytes: slice_pool<u8>&,
    request_headers: slot_pool<H2RequestHeader>&,
    slots: H2StreamSlot[>..] = [],
    buffered_bytes: i64 = 0,
    relay_retry_bytes: i64 = 0,
    conn_send_window: i64 = 65535,
    peer_init_stream_window: i64 = 65535,
    peer_max_frame_size: i64 = 16384,
}

root struct H2Connection {
    state: H2ConnState&,
    decoder: HpackDynTable&,
    rx: u8[>..] = [],
    rx_offset: i64 = 0,
    header_block: u8[>..] = [],
    header_stream: u64 = 0,
    header_end_stream: bool = false,
    header_cont_count: i64 = 0,
    rst_stream_count: i64 = 0,
    last_stream: u64 = 0,
    drain_notified: bool = false,
    response_stream: u64 = 0,
    response_window: i64 = 0,
    response_cancelled: bool = false,
    request_streaming: bool = false,
    request_ended: bool = false,
    request_window: i64 = H2_DEFAULT_WINDOW_SIZE,
    request_data: u8[>..] = [],
    request_offset: i64 = 0,
    request_has_trailers: bool = false,
    request_trailers: u8[>..] = [],
    relay_streams: H2RelayStream[>..] = [],
    relay_count: i64 = 0,
    admission_count: i64 = 0,
    admission_probes: i64 = 0,
    relay_started: bool = false,
    preface_pending: bool = true,
    closed: bool = false,
    scheduler: bool = false,
    wakeup: H2Wakeup = H2Wakeup { .. },
    direct_grpc_enabled: bool = false,
}

struct H2Wakeup {
    reader: i64 = 0,
    writer: i64 = 0,
}

root struct H2Park {
    image: u8[>..] = [],
    wakeup: H2Wakeup = H2Wakeup { .. },
    active: bool = false,
    waiting_input: bool = false,
    next_wake_ns: i64 = 0,
    close_only: bool = false,
    direct_count: i64 = 0,
    direct_fds: i64[16] = [0; 16],
    direct_events: u8[16] = [0; 16],
}

fn relay_wakeup(conn: H2Connection&) -> i64 {
    if conn.scheduler && conn.wakeup.writer == 0 {
        let _ = edge_wakeup_open(conn.wakeup.reader, conn.wakeup.writer);
    }
    return conn.wakeup.writer;
}

struct H2ParkedBox {
    service: i64,
    endpoints: u8[],
}

// The flat image owns the data and allocator metadata behind every saved span.
// Channel and socket identifiers transfer with the image; only its owner drives them.
struct H2SessionState {
    preface_pending: bool,
    settings_pending: bool,
    last_stream: u64,
    drain_notified: bool,
    conn_send_window: i64,
    peer_init_stream_window: i64,
    peer_max_frame_size: i64,
    header_stream: u64,
    header_end_stream: bool,
    hpack_max_size: i64,
    hpack_max_allowed_size: i64,
    hpack_byte_size: i64,
    unread: u8[],
    header_block: u8[],
    hpack_arena: u8[],
    hpack_names: Span[],
    hpack_values: Span[],
    buffered_bytes: i64,
    relay_retry_bytes: i64,
    relay_count: i64,
    admission_count: i64,
    admission_probes: i64,
    request_bytes: u8[],
    free_runs: slice_pool_detail::node[],
    free_tree: slice_pool_detail::tree,
    headers: H2RequestHeader[],
    free_headers: i64[],
    slots: H2StreamSlot[],
    relays: H2RelayStream[],
    balancer: ServiceBalancerState[],
    box_endpoints: H2ParkedBox[],
}

// Fixed-size worker-local H2 & Direct-gRPC session state stored in per-worker
// slice pools to eliminate per-wakeup to_bytes/from_bytes serialization and
// keep multiplexed direct_grpc origin connections alive under other_conns > 0.
struct EdgeLocalDirectGrpc {
    has_state: bool = false,
    fd: i64 = 0,
    revision: i64 = -1,
    service: i64 = -1,
    backend: i64 = -1,
    backend_generation: i64 = 0,
    host: u8[..255] = [],
    port: i32 = 0,
    dial: EdgeOriginDial = EdgeOriginDial { .. },
    dial_revision: i64 = -1,
    dial_service: i64 = -1,
    dial_backend: i64 = -1,
    dial_generation: i64 = 0,
    dial_host: u8[..255] = [],
    dial_port: i32 = 0,
    received_settings: bool = false,
    goaway_received: bool = false,
    no_reuse: bool = false,
    goaway_last_stream: u64 = 0,
    next_stream_id: u64 = 1,
    conn_send_window: i64 = H2_DEFAULT_WINDOW_SIZE,
    peer_init_stream_window: i64 = H2_DEFAULT_WINDOW_SIZE,
    peer_max_frame_size: i64 = H2_DEFAULT_MAX_FRAME_SIZE,
    peer_max_concurrent_streams: i64 = 1,
    recv_consumed: i64 = 0,
    rx: Span = Span { .. },
    tx: Span = Span { .. },
    hblock_acc: Span = Span { .. },
    hblock_sid: u64 = 0,
    hblock_end_stream: bool = false,
    streams: Span = Span { .. },
    active_count: i64 = 0,
    hpack_max_size: i64 = 4096,
    hpack_max_allowed_size: i64 = 4096,
    hpack_byte_size: i64 = 0,
    hpack_arena: Span = Span { .. },
    hpack_names: Span = Span { .. },
    hpack_values: Span = Span { .. },
}

struct EdgeLocalH2 {
    initialized: bool = false,
    preface_pending: bool = true,
    settings_pending: bool = true,
    last_stream: u64 = 0,
    drain_notified: bool = false,
    conn_send_window: i64 = 65535,
    peer_init_stream_window: i64 = 65535,
    peer_max_frame_size: i64 = 16384,
    header_stream: u64 = 0,
    header_end_stream: bool = false,
    hpack_max_size: i64 = 4096,
    hpack_max_allowed_size: i64 = 4096,
    hpack_byte_size: i64 = 0,
    unread: Span = Span { .. },
    header_block: Span = Span { .. },
    hpack_arena: Span = Span { .. },
    hpack_names: Span = Span { .. },
    hpack_values: Span = Span { .. },
    buffered_bytes: i64 = 0,
    relay_retry_bytes: i64 = 0,
    relay_count: i64 = 0,
    admission_count: i64 = 0,
    admission_probes: i64 = 0,
    request_bytes: Span = Span { .. },
    free_runs: Span = Span { .. },
    free_tree: slice_pool_detail::tree = slice_pool_detail::tree { root: 0, height: 0, chain: 0 },
    headers: Span = Span { .. },
    free_headers: Span = Span { .. },
    slots: Span = Span { .. },
    relays: Span = Span { .. },
    dg: EdgeLocalDirectGrpc = EdgeLocalDirectGrpc { .. },
}

root struct EdgeLocalH2Pools {
    bytes: slice_pool<u8>&,
    spans: slice_pool<Span>&,
    slots: slice_pool<H2StreamSlot>&,
    relays: slice_pool<H2RelayStream>&,
    dg_streams: slice_pool<H2DirectGrpcStream>&,
    headers: slice_pool<H2RequestHeader>&,
    free_headers: slice_pool<i64>&,
    runs: slice_pool<slice_pool_detail::node>&,
}

fn h2_pool_save_u8(pool: slice_pool<u8>&, data: const u8[:]) -> Span {
    if data.len == 0 { return Span { .. }; }
    let s = alloc_copy(pool, data);
    return Span { off: pool.items.range_index(s), len: s.len };
}

fn h2_pool_free_u8(pool: slice_pool<u8>&, sp: Span&) {
    if sp.len > 0 {
        free_slice(pool, pool.items[sp.off..sp.off + sp.len]);
        sp = Span { .. };
    }
}

fn h2_pool_save_spans(pool: slice_pool<Span>&, data: const Span[:]) -> Span {
    if data.len == 0 { return Span { .. }; }
    let s = alloc_slice(pool, data.len);
    copy_from(s, data);
    return Span { off: pool.items.range_index(s), len: s.len };
}

fn h2_pool_free_spans(pool: slice_pool<Span>&, sp: Span&) {
    if sp.len > 0 {
        free_slice(pool, pool.items[sp.off..sp.off + sp.len]);
        sp = Span { .. };
    }
}

fn h2_local_free_storage(pools: EdgeLocalH2Pools&, local: EdgeLocalH2&) {
    h2_pool_free_u8(pools.bytes, local.unread);
    h2_pool_free_u8(pools.bytes, local.header_block);
    h2_pool_free_u8(pools.bytes, local.hpack_arena);
    h2_pool_free_spans(pools.spans, local.hpack_names);
    h2_pool_free_spans(pools.spans, local.hpack_values);
    h2_pool_free_u8(pools.bytes, local.request_bytes);
    if local.free_runs.len > 0 {
        free_slice(pools.runs, pools.runs.items[local.free_runs.off..local.free_runs.off + local.free_runs.len]);
        local.free_runs = Span { .. };
    }
    if local.headers.len > 0 {
        free_slice(pools.headers, pools.headers.items[local.headers.off..local.headers.off + local.headers.len]);
        local.headers = Span { .. };
    }
    if local.free_headers.len > 0 {
        free_slice(pools.free_headers, pools.free_headers.items[local.free_headers.off..local.free_headers.off + local.free_headers.len]);
        local.free_headers = Span { .. };
    }
    if local.slots.len > 0 {
        free_slice(pools.slots, pools.slots.items[local.slots.off..local.slots.off + local.slots.len]);
        local.slots = Span { .. };
    }
    if local.relays.len > 0 {
        free_slice(pools.relays, pools.relays.items[local.relays.off..local.relays.off + local.relays.len]);
        local.relays = Span { .. };
    }
    h2_local_free_origin_storage(pools, local);
}

fn h2_local_free_origin_storage(pools: EdgeLocalH2Pools&, local: EdgeLocalH2&) {
    h2_pool_free_u8(pools.bytes, local.dg.rx);
    h2_pool_free_u8(pools.bytes, local.dg.tx);
    h2_pool_free_u8(pools.bytes, local.dg.hblock_acc);
    h2_pool_free_u8(pools.bytes, local.dg.hpack_arena);
    h2_pool_free_spans(pools.spans, local.dg.hpack_names);
    h2_pool_free_spans(pools.spans, local.dg.hpack_values);
    if local.dg.streams.len > 0 {
        free_slice(pools.dg_streams, pools.dg_streams.items[local.dg.streams.off..local.dg.streams.off + local.dg.streams.len]);
        local.dg.streams = Span { .. };
    }
}

fn h2_local_close_idle(pools: EdgeLocalH2Pools&, local: EdgeLocalH2&) {
    if local.dg.dial.worker > 0 || local.dg.dial.cancel != 0 {
        edge_cancel_origin_dial(local.dg.dial);
    }
    if local.dg.fd > 0 {
        net_close(local.dg.fd);
        local.dg.fd = 0;
    }
    h2_local_free_storage(pools, local);
    local = EdgeLocalH2 { .. };
}

fn h2_has_admitted_work(conn: H2Connection&) -> bool {
    if conn.relay_count > 0 || conn.admission_count > 0 || conn.header_stream != 0 { return true; }
    for slot in conn.state.slots {
        if slot.active { return true; }
    }
    return false;
}

fn h2_local_save(conn: H2Connection&, dg: H2DirectGrpc&, settings_pending: bool,
    pools: EdgeLocalH2Pools&, local: EdgeLocalH2&, park: H2Park&,
) {
    h2_local_free_storage(pools, local);
    local.initialized = true;
    local.preface_pending = conn.preface_pending;
    local.settings_pending = settings_pending;
    local.last_stream = conn.last_stream;
    local.drain_notified = conn.drain_notified;
    local.conn_send_window = conn.state.conn_send_window;
    local.peer_init_stream_window = conn.state.peer_init_stream_window;
    local.peer_max_frame_size = conn.state.peer_max_frame_size;
    local.header_stream = conn.header_stream;
    local.header_end_stream = conn.header_end_stream;
    local.unread = h2_pool_save_u8(pools.bytes, conn.rx[conn.rx_offset..]);
    if conn.header_stream != 0 {
        local.header_block = h2_pool_save_u8(pools.bytes, conn.header_block);
    }
    let decoder .= conn.decoder;
    local.hpack_max_size = decoder.max_size;
    local.hpack_max_allowed_size = decoder.max_allowed_size;
    local.hpack_byte_size = decoder.byte_size;
    if decoder.head < decoder.n_spans.len {
        if decoder.head == 0 {
            local.hpack_arena = h2_pool_save_u8(pools.bytes, decoder.arena);
            local.hpack_names = h2_pool_save_spans(pools.spans, decoder.n_spans);
            local.hpack_values = h2_pool_save_spans(pools.spans, decoder.v_spans);
        } else {
            var h_arena: u8[>..] = [];
            var h_names: Span[>..] = [];
            var h_vals: Span[>..] = [];
            for i in decoder.head..decoder.n_spans.len {
                h_names.push(arena_push(h_arena, span_slice(decoder.arena, decoder.n_spans[i])));
                h_vals.push(arena_push(h_arena, span_slice(decoder.arena, decoder.v_spans[i])));
            }
            local.hpack_arena = h2_pool_save_u8(pools.bytes, h_arena);
            local.hpack_names = h2_pool_save_spans(pools.spans, h_names);
            local.hpack_values = h2_pool_save_spans(pools.spans, h_vals);
        }
    }
    let active = h2_has_admitted_work(conn);
    local.buffered_bytes = conn.state.buffered_bytes;
    local.relay_retry_bytes = conn.state.relay_retry_bytes;
    local.relay_count = conn.relay_count;
    local.admission_count = conn.admission_count;
    local.admission_probes = conn.admission_probes;
    if active {
        local.request_bytes = h2_pool_save_u8(pools.bytes, conn.state.request_bytes.items);
        if conn.state.request_bytes.nodes.len > 0 {
            let rs = alloc_slice(pools.runs, conn.state.request_bytes.nodes.len);
            copy_from(rs, conn.state.request_bytes.nodes);
            local.free_runs = Span { off: pools.runs.items.range_index(rs), len: rs.len };
        }
        local.free_tree = conn.state.request_bytes.tree;
        if conn.state.request_headers.items.len > 0 {
            let hs = alloc_slice(pools.headers, conn.state.request_headers.items.len);
            copy_from(hs, conn.state.request_headers.items);
            local.headers = Span { off: pools.headers.items.range_index(hs), len: hs.len };
        }
        if conn.state.request_headers.free_slots.len > 0 {
            let fhs = alloc_slice(pools.free_headers, conn.state.request_headers.free_slots.len);
            copy_from(fhs, conn.state.request_headers.free_slots);
            local.free_headers = Span { off: pools.free_headers.items.range_index(fhs), len: fhs.len };
        }
        if conn.state.slots.len > 0 {
            let ss = alloc_slice(pools.slots, conn.state.slots.len);
            copy_from(ss, conn.state.slots);
            local.slots = Span { off: pools.slots.items.range_index(ss), len: ss.len };
        }
        if conn.relay_streams.len > 0 {
            let rls = alloc_slice(pools.relays, conn.relay_streams.len);
            copy_from(rls, conn.relay_streams);
            local.relays = Span { off: pools.relays.items.range_index(rls), len: rls.len };
        }
    }
    let has_dg = dg.fd > 0 || dg.dial.worker > 0 || dg.active_count > 0;
    local.dg = EdgeLocalDirectGrpc { .. };
    if has_dg {
        local.dg.has_state = true;
        local.dg.fd = dg.fd;
        local.dg.revision = dg.revision;
        local.dg.service = dg.service;
        local.dg.backend = dg.backend;
        local.dg.backend_generation = dg.backend_generation;
        if dg.host.len <= 255 { local.dg.host.append(dg.host); }
        local.dg.port = dg.port;
        local.dg.dial = dg.dial;
        local.dg.dial_revision = dg.dial_revision;
        local.dg.dial_service = dg.dial_service;
        local.dg.dial_backend = dg.dial_backend;
        local.dg.dial_generation = dg.dial_generation;
        if dg.dial_host.len <= 255 { local.dg.dial_host.append(dg.dial_host); }
        local.dg.dial_port = dg.dial_port;
        local.dg.received_settings = dg.received_settings;
        local.dg.goaway_received = dg.goaway_received;
        local.dg.no_reuse = dg.no_reuse;
        local.dg.goaway_last_stream = dg.goaway_last_stream;
        local.dg.next_stream_id = dg.next_stream_id;
        local.dg.conn_send_window = dg.conn_send_window;
        local.dg.peer_init_stream_window = dg.peer_init_stream_window;
        local.dg.peer_max_frame_size = dg.peer_max_frame_size;
        local.dg.peer_max_concurrent_streams = dg.peer_max_concurrent_streams;
        local.dg.recv_consumed = dg.recv_consumed;
        if dg.rx_off < dg.rx.len { local.dg.rx = h2_pool_save_u8(pools.bytes, dg.rx[dg.rx_off..]); }
        if dg.tx_off < dg.tx.len { local.dg.tx = h2_pool_save_u8(pools.bytes, dg.tx[dg.tx_off..]); }
        if dg.hblock_sid != 0 { local.dg.hblock_acc = h2_pool_save_u8(pools.bytes, dg.hblock_acc); }
        local.dg.hblock_sid = dg.hblock_sid;
        local.dg.hblock_end_stream = dg.hblock_end_stream;
        local.dg.active_count = dg.active_count;
        if dg.streams.len > 0 && (dg.active_count > 0 || active) {
            let dss = alloc_slice(pools.dg_streams, dg.streams.len);
            copy_from(dss, dg.streams);
            local.dg.streams = Span { off: pools.dg_streams.items.range_index(dss), len: dss.len };
        }
        let ddec .= dg.decoder;
        local.dg.hpack_max_size = ddec.max_size;
        local.dg.hpack_max_allowed_size = ddec.max_allowed_size;
        local.dg.hpack_byte_size = ddec.byte_size;
        if ddec.head < ddec.n_spans.len {
            if ddec.head == 0 {
                local.dg.hpack_arena = h2_pool_save_u8(pools.bytes, ddec.arena);
                local.dg.hpack_names = h2_pool_save_spans(pools.spans, ddec.n_spans);
                local.dg.hpack_values = h2_pool_save_spans(pools.spans, ddec.v_spans);
            } else {
                var da: u8[>..] = [];
                var dn: Span[>..] = [];
                var dv: Span[>..] = [];
                for i in ddec.head..ddec.n_spans.len {
                    dn.push(arena_push(da, span_slice(ddec.arena, ddec.n_spans[i])));
                    dv.push(arena_push(da, span_slice(ddec.arena, ddec.v_spans[i])));
                }
                local.dg.hpack_arena = h2_pool_save_u8(pools.bytes, da);
                local.dg.hpack_names = h2_pool_save_spans(pools.spans, dn);
                local.dg.hpack_values = h2_pool_save_spans(pools.spans, dv);
            }
        }
    }
    park.image.clear();
    park.wakeup = conn.wakeup;
    park.active = active;
    park.waiting_input = active && conn.relay_count == 0 && conn.admission_count == 0;
    park.next_wake_ns = if active || has_dg { h2_relay_next_wake(conn, dg) } else { 0 };
    park.direct_count = 0;
    if dg.dial.worker > 0 && dg.dial.wakeup.reader > 0 && h2_direct_fd_can_register(park.direct_count, 16) {
        park.direct_fds[park.direct_count] = dg.dial.wakeup.reader;
        park.direct_events[park.direct_count] = 1;
        park.direct_count++;
    }
    if dg.fd > 0 && h2_direct_fd_can_register(park.direct_count, 16) {
        park.direct_fds[park.direct_count] = dg.fd;
        park.direct_events[park.direct_count] = if dg.tx_off < dg.tx.len { 3 } else { 1 };
        park.direct_count++;
    }
    if active {
        for s in conn.relay_streams {
            if s.id != 0 && !s.cancelled && s.direct.phase > 0 && !s.direct.result_done && s.direct.events != 0 &&
                s.http_upstream.transport.net_fd > 0 && h2_direct_fd_can_register(park.direct_count, 16) {
                park.direct_fds[park.direct_count] = s.http_upstream.transport.net_fd;
                park.direct_events[park.direct_count] = s.direct.events;
                park.direct_count++;
            }
        }
    }
}

fn h2_local_restore(conn: H2Connection&, dg: H2DirectGrpc&, settings_pending: bool&,
    pools: EdgeLocalH2Pools&, local: EdgeLocalH2&,
) {
    conn.preface_pending = local.preface_pending;
    settings_pending = local.settings_pending;
    conn.last_stream = local.last_stream;
    conn.drain_notified = local.drain_notified;
    conn.state.conn_send_window = local.conn_send_window;
    conn.state.peer_init_stream_window = local.peer_init_stream_window;
    conn.state.peer_max_frame_size = local.peer_max_frame_size;
    conn.header_stream = local.header_stream;
    conn.header_end_stream = local.header_end_stream;
    if local.unread.len > 0 { conn.rx.append(span_slice(pools.bytes.items, local.unread)); }
    if local.header_block.len > 0 { conn.header_block.append(span_slice(pools.bytes.items, local.header_block)); }
    conn.decoder.max_size = local.hpack_max_size;
    conn.decoder.max_allowed_size = local.hpack_max_allowed_size;
    conn.decoder.byte_size = local.hpack_byte_size;
    if local.hpack_arena.len > 0 { conn.decoder.arena.append(span_slice(pools.bytes.items, local.hpack_arena)); }
    if local.hpack_names.len > 0 {
        conn.decoder.n_spans.append(pools.spans.items[local.hpack_names.off..local.hpack_names.off + local.hpack_names.len]);
    }
    if local.hpack_values.len > 0 {
        conn.decoder.v_spans.append(pools.spans.items[local.hpack_values.off..local.hpack_values.off + local.hpack_values.len]);
    }
    conn.state.buffered_bytes = local.buffered_bytes;
    conn.state.relay_retry_bytes = local.relay_retry_bytes;
    conn.relay_count = local.relay_count;
    conn.admission_count = local.admission_count;
    conn.admission_probes = local.admission_probes;
    if local.relay_count > 0 || local.slots.len > 0 {
        if local.request_bytes.len > 0 {
            conn.state.request_bytes.items.append(span_slice(pools.bytes.items, local.request_bytes));
        }
        if local.free_runs.len > 0 {
            conn.state.request_bytes.nodes.append(pools.runs.items[local.free_runs.off..local.free_runs.off + local.free_runs.len]);
        }
        conn.state.request_bytes.tree = local.free_tree;
        if local.headers.len > 0 {
            conn.state.request_headers.items.append(pools.headers.items[local.headers.off..local.headers.off + local.headers.len]);
        }
        if local.free_headers.len > 0 {
            conn.state.request_headers.free_slots.append(pools.free_headers.items[local.free_headers.off..local.free_headers.off + local.free_headers.len]);
        }
        if local.slots.len > 0 {
            conn.state.slots.append(pools.slots.items[local.slots.off..local.slots.off + local.slots.len]);
        }
        if local.relays.len > 0 {
            conn.relay_streams.append(pools.relays.items[local.relays.off..local.relays.off + local.relays.len]);
        }
    }
    if local.dg.has_state {
        dg.fd = local.dg.fd;
        dg.revision = local.dg.revision;
        dg.service = local.dg.service;
        dg.backend = local.dg.backend;
        dg.backend_generation = local.dg.backend_generation;
        dg.host.append(local.dg.host);
        dg.port = local.dg.port;
        dg.dial = local.dg.dial;
        dg.dial_revision = local.dg.dial_revision;
        dg.dial_service = local.dg.dial_service;
        dg.dial_backend = local.dg.dial_backend;
        dg.dial_generation = local.dg.dial_generation;
        dg.dial_host.append(local.dg.dial_host);
        dg.dial_port = local.dg.dial_port;
        dg.received_settings = local.dg.received_settings;
        dg.goaway_received = local.dg.goaway_received;
        dg.no_reuse = local.dg.no_reuse;
        dg.goaway_last_stream = local.dg.goaway_last_stream;
        dg.next_stream_id = local.dg.next_stream_id;
        dg.conn_send_window = local.dg.conn_send_window;
        dg.peer_init_stream_window = local.dg.peer_init_stream_window;
        dg.peer_max_frame_size = local.dg.peer_max_frame_size;
        dg.peer_max_concurrent_streams = local.dg.peer_max_concurrent_streams;
        dg.recv_consumed = local.dg.recv_consumed;
        if local.dg.rx.len > 0 { dg.rx.append(span_slice(pools.bytes.items, local.dg.rx)); }
        if local.dg.tx.len > 0 { dg.tx.append(span_slice(pools.bytes.items, local.dg.tx)); }
        if local.dg.hblock_acc.len > 0 { dg.hblock_acc.append(span_slice(pools.bytes.items, local.dg.hblock_acc)); }
        dg.hblock_sid = local.dg.hblock_sid;
        dg.hblock_end_stream = local.dg.hblock_end_stream;
        dg.active_count = local.dg.active_count;
        if local.dg.streams.len > 0 {
            dg.streams.append(pools.dg_streams.items[local.dg.streams.off..local.dg.streams.off + local.dg.streams.len]);
        }
        hpack_init(dg.decoder);
        dg.decoder.max_size = local.dg.hpack_max_size;
        dg.decoder.max_allowed_size = local.dg.hpack_max_allowed_size;
        dg.decoder.byte_size = local.dg.hpack_byte_size;
        if local.dg.hpack_arena.len > 0 { dg.decoder.arena.append(span_slice(pools.bytes.items, local.dg.hpack_arena)); }
        if local.dg.hpack_names.len > 0 {
            dg.decoder.n_spans.append(pools.spans.items[local.dg.hpack_names.off..local.dg.hpack_names.off + local.dg.hpack_names.len]);
        }
        if local.dg.hpack_values.len > 0 {
            dg.decoder.v_spans.append(pools.spans.items[local.dg.hpack_values.off..local.dg.hpack_values.off + local.dg.hpack_values.len]);
        }
        // Transfer ownership of dg.fd and dg.dial to the active H2DirectGrpc so
        // h2_local_free_storage or double-close can never close live handles.
        local.dg.fd = 0;
        local.dg.dial = EdgeOriginDial { .. };
    }
    h2_local_free_storage(pools, local);
}

fn h2_save_session(conn: H2Connection&, settings_pending: bool, cfg: GatewayConfig&, balancer: BalancerPool&, park: H2Park&) {
    var unread: u8[>..] = [];
    unread.append(conn.rx[conn.rx_offset..]);
    var header_block: u8[>..] = [];
    if conn.header_stream != 0 { header_block.append(conn.header_block); }
    var hpack_arena: u8[>..] = [];
    var hpack_names: Span[>..] = [];
    var hpack_values: Span[>..] = [];
    let decoder .= conn.decoder;
    for i in decoder.head..decoder.n_spans.len {
        hpack_names.push(arena_push(hpack_arena, span_slice(decoder.arena, decoder.n_spans[i])));
        hpack_values.push(arena_push(hpack_arena, span_slice(decoder.arena, decoder.v_spans[i])));
    }
    let active = h2_has_admitted_work(conn);
    var saved_box: H2ParkedBox[>..] = [];
    var saved_balancer: ServiceBalancerState[>..] = [];
    var relays: H2RelayStream[>..] = [];
    var slots: H2StreamSlot[>..] = [];
    var saved_bytes: u8[>..] = [];
    var saved_runs: slice_pool_detail::node[>..] = [];
    var saved_tree = slice_pool_detail::tree { root: 0, height: 0, chain: 0 };
    var saved_headers: H2RequestHeader[>..] = [];
    var saved_free_headers: i64[>..] = [];
    if active {
        saved_balancer.append(balancer.services);
        relays.append(conn.relay_streams);
        slots.append(conn.state.slots);
        saved_bytes.append(conn.state.request_bytes.items);
        saved_runs.append(conn.state.request_bytes.nodes);
        saved_tree = conn.state.request_bytes.tree;
        saved_headers.append(conn.state.request_headers.items);
        saved_free_headers.append(conn.state.request_headers.free_slots);
        for service in cfg.services.len {
            if box_scale_active(cfg, service) {
                var endpoints: u8[>..] = [];
                endpoints.append(cfg_str(cfg, cfg.services[service].box_endpoints));
                saved_box.push(H2ParkedBox { service: service, endpoints: copy(endpoints) });
            }
        }
    }
    var snapshot: H2SessionState[>..] = [H2SessionState {
        preface_pending: conn.preface_pending,
        settings_pending: settings_pending,
        last_stream: conn.last_stream,
        drain_notified: conn.drain_notified,
        conn_send_window: conn.state.conn_send_window,
        peer_init_stream_window: conn.state.peer_init_stream_window,
        peer_max_frame_size: conn.state.peer_max_frame_size,
        header_stream: conn.header_stream,
        header_end_stream: conn.header_end_stream,
        hpack_max_size: decoder.max_size,
        hpack_max_allowed_size: decoder.max_allowed_size,
        hpack_byte_size: decoder.byte_size,
        unread: copy(unread),
        header_block: copy(header_block),
        hpack_arena: copy(hpack_arena),
        hpack_names: copy(hpack_names),
        hpack_values: copy(hpack_values),
        buffered_bytes: conn.state.buffered_bytes,
        relay_retry_bytes: conn.state.relay_retry_bytes,
        relay_count: conn.relay_count,
        admission_count: conn.admission_count,
        admission_probes: conn.admission_probes,
        request_bytes: copy(saved_bytes),
        free_runs: copy(saved_runs),
        free_tree: saved_tree,
        headers: copy(saved_headers),
        free_headers: copy(saved_free_headers),
        slots: copy(slots),
        relays: copy(relays),
        balancer: copy(saved_balancer),
        box_endpoints: copy(saved_box),
    }];
    park.image.clear();
    park.image.append(to_bytes(snapshot));
    park.wakeup = conn.wakeup;
    park.active = active;
    park.waiting_input = active && conn.relay_count == 0 && conn.admission_count == 0;
    park.next_wake_ns = if active { h2_relay_next_wake(conn) } else { 0 };
    park.direct_count = 0;
    if active {
        for s in conn.relay_streams {
            if s.id != 0 && !s.cancelled && s.direct.phase > 0 && !s.direct.result_done && s.direct.events != 0 &&
                s.http_upstream.transport.net_fd > 0 && park.direct_count < 16 {
                park.direct_fds[park.direct_count] = s.http_upstream.transport.net_fd;
                park.direct_events[park.direct_count] = s.direct.events;
                park.direct_count++;
            }
        }
    }
}

fn h2_restore_session(conn: H2Connection&, image: const u8[:], settings_pending: bool&, cfg: GatewayConfig&, balancer: BalancerPool&) -> bool {
    let snapshot, ok = from_bytes<H2SessionState[>..]>(image);
    if !ok || snapshot.len != 1 { return false; }
    for saved in snapshot {
        conn.preface_pending = saved.preface_pending;
        settings_pending = saved.settings_pending;
        conn.last_stream = saved.last_stream;
        conn.drain_notified = saved.drain_notified;
        conn.state.conn_send_window = saved.conn_send_window;
        conn.state.peer_init_stream_window = saved.peer_init_stream_window;
        conn.state.peer_max_frame_size = saved.peer_max_frame_size;
        conn.header_stream = saved.header_stream;
        conn.header_end_stream = saved.header_end_stream;
        conn.rx.append(saved.unread);
        conn.header_block.append(saved.header_block);
        conn.decoder.max_size = saved.hpack_max_size;
        conn.decoder.max_allowed_size = saved.hpack_max_allowed_size;
        conn.decoder.byte_size = saved.hpack_byte_size;
        conn.decoder.arena.append(saved.hpack_arena);
        conn.decoder.n_spans.append(saved.hpack_names);
        conn.decoder.v_spans.append(saved.hpack_values);
        conn.state.buffered_bytes = saved.buffered_bytes;
        conn.state.relay_retry_bytes = saved.relay_retry_bytes;
        conn.relay_count = saved.relay_count;
        conn.admission_count = saved.admission_count;
        conn.admission_probes = saved.admission_probes;
        if saved.relay_count > 0 || saved.slots.len > 0 {
            conn.state.request_bytes.items.append(saved.request_bytes);
            conn.state.request_bytes.nodes.append(saved.free_runs);
            conn.state.request_bytes.tree = saved.free_tree;
            conn.state.request_headers.items.append(saved.headers);
            conn.state.request_headers.free_slots.append(saved.free_headers);
            conn.state.slots.append(saved.slots);
            conn.relay_streams.append(saved.relays);
            for box in saved.box_endpoints { let _ = box_set_backends(cfg, balancer, box.service, box.endpoints); }
            balancer.services.clear();
            balancer.services.append(saved.balancer);
        }
    }
    return true;
}

fn h2_conn_init(cs: H2ConnState&, dt: HpackDynTable&) {
    hpack_init(dt);
    recycle_all(cs.request_bytes);
    recycle_all(cs.request_headers);
    cs.slots.clear();
    cs.buffered_bytes = 0;
    cs.relay_retry_bytes = 0;
    cs.conn_send_window = 65535;
    cs.peer_init_stream_window = 65535;
    cs.peer_max_frame_size = 16384;
}

fn h2_find_or_alloc_slot(cs: H2ConnState&, stream_id: u64) -> i64 {
    var free_idx: i64 = -1;
    for i in cs.slots.len {
        if cs.slots[i].active {
            if cs.slots[i].stream_id == stream_id { return i; }
        } else if free_idx < 0 {
            free_idx = i;
        }
    }
    if free_idx >= 0 {
        cs.slots[free_idx] = H2StreamSlot { stream_id: stream_id, active: true, .. };
        return free_idx;
    }
    if cs.slots.len >= 128 { return -1; }
    let idx = cs.slots.len;
    cs.slots.push(H2StreamSlot { stream_id: stream_id, active: true, .. });
    return idx;
}

fn h2_store_request_bytes(cs: H2ConnState&, bytes: const u8[:]) -> Span {
    if bytes.len == 0 { return Span { .. }; }
    let stored = alloc_slice(cs.request_bytes, bytes.len);
    copy_from(stored, bytes);
    cs.buffered_bytes += bytes.len;
    return Span { off: cs.request_bytes.items.range_index(stored), len: bytes.len };
}

fn h2_free_request_bytes(cs: H2ConnState&, span: Span) {
    if span.len == 0 { return; }
    free_slice(cs.request_bytes, cs.request_bytes.items[span.off..span.off + span.len]);
    cs.buffered_bytes -= span.len;
}

fn h2_release_slot(cs: H2ConnState&, slot_idx: i64) {
    if slot_idx < 0 || slot_idx >= cs.slots.len || !cs.slots[slot_idx].active { return; }
    let slot = cs.slots[slot_idx];
    h2_free_request_bytes(cs, slot.method);
    h2_free_request_bytes(cs, slot.raw_path);
    h2_free_request_bytes(cs, slot.authority);
    h2_free_request_bytes(cs, slot.scheme);
    h2_free_request_bytes(cs, slot.body);
    var hi = slot.first_hdr;
    while hi >= 0 {
        let header = cs.request_headers.items[hi];
        h2_free_request_bytes(cs, header.name);
        h2_free_request_bytes(cs, header.value);
        free(cs.request_headers, hi);
        hi = header.next;
    }
    cs.slots[slot_idx] = H2StreamSlot { .. };
}

fn h2_set_pseudo_header(cs: H2ConnState&, target: Span&, value: const u8[:]) -> bool {
    if cs.buffered_bytes - target.len + value.len > H2_MAX_REQUEST_BYTES { return false; }
    h2_free_request_bytes(cs, target);
    let stored = h2_store_request_bytes(cs, value);
    target.off = stored.off;
    target.len = stored.len;
    return true;
}

fn h2_slot_add_hdr(cs: H2ConnState&, slot_idx: i64, name: const u8[:], val: const u8[:], trailer: bool = false) -> bool {
    let slot: H2StreamSlot& = cs.slots[slot_idx];
    if bytes_eq(name, ":method") { return h2_set_pseudo_header(cs, slot.method, val); }
    if bytes_eq(name, ":path") { return h2_set_pseudo_header(cs, slot.raw_path, val); }
    if bytes_eq(name, ":authority") { return h2_set_pseudo_header(cs, slot.authority, val); }
    if bytes_eq(name, ":scheme") { return h2_set_pseudo_header(cs, slot.scheme, val); }
    if starts_with(name, ":") { return true; }
    if cs.buffered_bytes + name.len + val.len > H2_MAX_REQUEST_BYTES { return false; }
    let field = H2RequestHeader {
        name: h2_store_request_bytes(cs, name), value: h2_store_request_bytes(cs, val), ..
    };
    let hi = alloc_index(cs.request_headers, field);
    let prev = slot.last_hdr;
    if prev < 0 { slot.first_hdr = hi; }
    else { cs.request_headers.items[prev].next = hi; }
    slot.last_hdr = hi;
    if trailer && slot.first_trailer < 0 { slot.first_trailer = hi; }
    return true;
}

fn h2_slot_add_data(cs: H2ConnState&, slot_idx: i64, data: const u8[:]) -> bool {
    if data.len == 0 { return true; }
    let slot: H2StreamSlot& = cs.slots[slot_idx];
    let required = slot.body_len + data.len;
    if required > slot.body.len {
        let available = H2_MAX_REQUEST_BYTES - cs.buffered_bytes + slot.body.len;
        if required > available { return false; }
        let capacity = min(available, max(required, slot.body.len * 2));
        let previous = slot.body;
        let storage = if previous.len == 0 { alloc_slice(cs.request_bytes, capacity) }
            else { realloc_slice(cs.request_bytes, cs.request_bytes.items[previous.off..previous.off + previous.len], capacity) };
        cs.buffered_bytes += capacity - previous.len;
        slot.body = Span { off: cs.request_bytes.items.range_index(storage), len: capacity };
    }
    copy_from(cs.request_bytes.items[slot.body.off + slot.body_len..slot.body.off + required], data);
    slot.body_len = required;
    return true;
}

fn h2_decode_header_block(cs: H2ConnState&, dt: HpackDynTable&, slot_idx: i64, hblock: const u8[:], trailers: bool = false) -> bool {
    var pos: i64 = 0;
    var name_buf: u8[>..] = [];
    var val_buf: u8[>..] = [];
    var allow_dyn_resize = true;

    while pos < hblock.len {
        let first = hblock[pos];
        if (first & 0x80) != 0 {
            // Indexed Header Field
            allow_dyn_resize = false;
            let idx, ok = hpack_decode_int(hblock, pos, 7);
            if !ok || idx == 0 { return false; }
            if !hpack_lookup(dt, idx, name_buf, val_buf) { return false; }
        } else if (first & 0x40) != 0 {
            // Literal Header Field with Incremental Indexing
            allow_dyn_resize = false;
            let idx, ok = hpack_decode_int(hblock, pos, 6);
            if !ok { return false; }
            name_buf.clear();
            val_buf.clear();
            if idx == 0 {
                if !hpack_decode_str(dt, hblock, pos, name_buf) { return false; }
            } else {
                var unused: u8[>..] = [];
                if !hpack_lookup(dt, idx, name_buf, unused) { return false; }
            }
            if !hpack_decode_str(dt, hblock, pos, val_buf) { return false; }
            hpack_dyn_add(dt, name_buf, val_buf);
        } else if (first & 0x20) != 0 {
            // Dynamic Table Size Update
            if !allow_dyn_resize { return false; }
            let new_sz, ok = hpack_decode_int(hblock, pos, 5);
            if !ok || new_sz > dt.max_allowed_size { return false; }
            dt.max_size = new_sz;
            hpack_evict_to_fit(dt, 0);
            continue;
        } else {
            // Literal Header Field Without Indexing (0000) or Never Indexed (0001)
            allow_dyn_resize = false;
            let idx, ok = hpack_decode_int(hblock, pos, 4);
            if !ok { return false; }
            name_buf.clear();
            val_buf.clear();
            if idx == 0 {
                if !hpack_decode_str(dt, hblock, pos, name_buf) { return false; }
            } else {
                var unused: u8[>..] = [];
                if !hpack_lookup(dt, idx, name_buf, unused) { return false; }
            }
            if !hpack_decode_str(dt, hblock, pos, val_buf) { return false; }
        }
        if trailers && starts_with(name_buf, ":") { return false; }
        if !h2_slot_add_hdr(cs, slot_idx, name_buf, val_buf, trailers) { return false; }
    }
    return true;
}

fn h2_slot_to_http_msg(cs: H2ConnState&, slot_idx: i64, req: HttpMessage&) -> bool {
    msg_reset(req);
    let slot = cs.slots[slot_idx];
    let bytes = cs.request_bytes.items;
    let method = span_slice(bytes, slot.method);
    let raw_target = span_slice(bytes, slot.raw_path);
    if method.len == 0 || raw_target.len == 0 { return false; }

    req.method = arena_push(req.buf, method);
    req.target = arena_push(req.buf, raw_target);
    let qpos = find_byte(raw_target, '?');
    if qpos >= 0 {
        req.path = arena_push(req.buf, raw_target[..qpos]);
        req.query = arena_push(req.buf, raw_target[qpos + 1..]);
    } else {
        req.path = arena_push(req.buf, raw_target);
    }
    req.version = arena_push(req.buf, "HTTP/2.0");

    var saw_host = false;
    var hi = slot.first_hdr;
    while hi >= 0 && hi != slot.first_trailer {
        let header = cs.request_headers.items[hi];
        let kn = span_slice(bytes, header.name);
        let kv = span_slice(bytes, header.value);
        if ascii_eq_ignore_case(kn, "host") { saw_host = true; }
        req.h_names.push(arena_push(req.buf, kn));
        req.h_vals.push(arena_push(req.buf, kv));
        hi = header.next;
    }
    let auth = span_slice(bytes, slot.authority);
    if !saw_host && auth.len > 0 {
        req.h_names.push(arena_push(req.buf, "host"));
        req.h_vals.push(arena_push(req.buf, auth));
    }

    req.body = arena_push(req.buf, span_slice(bytes, Span { off: slot.body.off, len: slot.body_len }));
    req.content_length = slot.body_len;
    req.keep_alive = true;
    return true;
}

fn h2_encode_request_trailers(cs: H2ConnState&, slot_idx: i64, out: u8[>..]&) {
    var hi = cs.slots[slot_idx].first_trailer;
    while hi >= 0 {
        let header = cs.request_headers.items[hi];
        let name = span_slice(cs.request_bytes.items, header.name);
        if !hpack_is_hop_by_hop(name) && !ascii_eq_ignore_case(name, "content-length") && !ascii_eq_ignore_case(name, "host") {
            out.push(0);
            hpack_encode_raw_str(out, name);
            hpack_encode_raw_str(out, span_slice(cs.request_bytes.items, header.value));
        }
        hi = header.next;
    }
}

fn h2_frame_header(ftype: u8, flags: u8, stream_id: u64, plen: i64) -> u8[9] {
    var hdr: u8[9] = [0; 9];
    hdr[0] = ((plen >> 16) & 0xFF) as! u8;
    hdr[1] = ((plen >> 8) & 0xFF) as! u8;
    hdr[2] = (plen & 0xFF) as! u8;
    hdr[3] = ftype;
    hdr[4] = flags;
    hdr[5] = ((stream_id >> 24) & 0x7F) as! u8;
    hdr[6] = ((stream_id >> 16) & 0xFF) as! u8;
    hdr[7] = ((stream_id >> 8) & 0xFF) as! u8;
    hdr[8] = (stream_id & 0xFF) as! u8;
    return hdr;
}

fn h2_append_wire_frame(frame: u8[>..]&, ftype: u8, flags: u8, stream_id: u64, payload: const u8[:]) {
    frame.append(h2_frame_header(ftype, flags, stream_id, payload.len));
    frame.append(payload);
}

fn h2_write_frame(
    t: Transport, ftype: u8, flags: u8, stream_id: u64, payload: const u8[:], deadline_ns: i64 = 0,
    already_nonblocking: bool = false,
) -> bool {
    var frame: u8[>..] = [];
    h2_append_wire_frame(frame, ftype, flags, stream_id, payload);
    if h2_has_output_relay(t) {
        loop {
            let closed = if t.h2_worker_inbox != 0 { (worker_inbox_events(t.h2_worker_inbox) & H2_WORKER_INPUT_CLOSED) != 0 }
                else { channel::is_closed(t.h2_relay_in) };
            if closed || (stop_requested() && !drain_relay_open(true, stream_drain_deadline(), clock_ns())) || (deadline_ns > 0 && clock_ns() >= deadline_ns) { return false; }
            let sent = if t.h2_worker_inbox != 0 { worker_inbox_send_output(t.h2_worker_inbox, frame, t.relay_wakeup) }
                else { channel::try_send(t.h2_relay_out, frame) };
            if sent != 0 {
                if sent > 0 && t.h2_worker_inbox == 0 { edge_wakeup_notify(t.relay_wakeup); }
                return sent > 0;
            }
            sleep_ms(1);
        }
    }
    return h2_write_wire(t, frame, deadline_ns, already_nonblocking);
}

fn h2_write_wire(t: Transport, frame: const u8[:], deadline_ns: i64, already_nonblocking: bool = false) -> bool {
    if t.h2_tls_nonblocking {
        let expires = if deadline_ns > 0 { deadline_ns } else { timeout_deadline_ns(clock_ns(), t.io_timeout_ms) };
        return upstream_write_until(t, frame, expires) > 0;
    }
    if deadline_ns > 0 {
        let socket_fd = (t.net_fd - 1) as! u64;
        if clock_ns() >= deadline_ns || (!already_nonblocking && !net_raw_set_nonblock(socket_fd, true)) { return false; }
        defer if !already_nonblocking { let _ = net_raw_set_nonblock(socket_fd, false); };
        return upstream_write_until(t, frame, deadline_ns) > 0;
    }
    return transport_write_all(t, frame);
}

fn h2_send_server_settings(t: Transport) -> bool {
    // 3 settings * 6 bytes = 18 bytes:
    // SETTINGS_MAX_CONCURRENT_STREAMS (3) = 128
    // SETTINGS_INITIAL_WINDOW_SIZE (4) = 65535
    // SETTINGS_MAX_FRAME_SIZE (5) = 16384
    let payload: u8[18] = [
        0x00, 0x03, 0x00, 0x00, 0x00, 0x80,
        0x00, 0x04, 0x00, 0x00, 0xFF, 0xFF,
        0x00, 0x05, 0x00, 0x00, 0x40, 0x00,
    ];
    return h2_write_frame(t, H2_FRAME_SETTINGS, 0, 0, payload);
}

fn h2_send_window_update(t: Transport, stream_id: u64, inc: i64, deadline_ns: i64 = 0, already_nonblocking: bool = false) -> bool {
    if inc <= 0 { return true; }
    let v = inc as u64;
    let payload: u8[4] = [
        ((v >> 24) & 0x7F) as! u8,
        ((v >> 16) & 0xFF) as! u8,
        ((v >> 8) & 0xFF) as! u8,
        (v & 0xFF) as! u8,
    ];
    return h2_write_frame(t, H2_FRAME_WINDOW_UPDATE, 0, stream_id, payload, deadline_ns, already_nonblocking);
}

fn h2_send_goaway(t: Transport, last_stream_id: u64, err_code: u32) {
    let payload: u8[8] = [
        ((last_stream_id >> 24) & 0x7F) as! u8,
        ((last_stream_id >> 16) & 0xFF) as! u8,
        ((last_stream_id >> 8) & 0xFF) as! u8,
        (last_stream_id & 0xFF) as! u8,
        ((err_code >> 24) & 0xFF) as! u8,
        ((err_code >> 16) & 0xFF) as! u8,
        ((err_code >> 8) & 0xFF) as! u8,
        (err_code & 0xFF) as! u8,
    ];
    let _ = h2_write_frame(t, H2_FRAME_GOAWAY, 0, 0, payload);
}

fn h2_send_sse_headers(t: Transport, stream_id: u64, resp: HttpMessage&, extra_hdrs: const u8[:]) -> bool {
    var hblock: u8[>..] = [];
    hpack_encode_response(resp, extra_hdrs, hblock, false);
    return h2_write_frame(t, H2_FRAME_HEADERS, H2_FLAG_END_HEADERS, stream_id, hblock);
}

fn h2_write_data_chunks(t: Transport, stream_id: u64, data: const u8[:], end_stream: bool) -> bool {
    if data.len == 0 {
        if end_stream {
            return h2_write_frame(t, H2_FRAME_DATA, H2_FLAG_END_STREAM, stream_id, "");
        }
        return true;
    }
    var off: i64 = 0;
    while off < data.len {
        let take = min(H2_DEFAULT_MAX_FRAME_SIZE, data.len - off);
        let is_last = (off + take) == data.len;
        let d_flags: u8 = if is_last && end_stream { H2_FLAG_END_STREAM } else { 0 };
        if !h2_write_frame(t, H2_FRAME_DATA, d_flags, stream_id, data[off..off + take]) {
            return false;
        }
        off += take;
    }
    return true;
}

fn h2_parse_window_inc(payload: const u8[:]) -> i64 {
    if payload.len != 4 { return 0; }
    return (((payload[0] & 0x7F) as i64) << 24) |
           ((payload[1] as i64) << 16) |
           ((payload[2] as i64) << 8) |
           payload[3];
}

fn h2_apply_settings(conn: H2Connection&, payload: const u8[:]) -> u32 {
    if payload.len > 16777215 || !h2_settings_frame_len_valid(payload.len) { return H2_ERR_FRAME_SIZE_ERROR; }
    var p: i64 = 0;
    while p < payload.len {
        let id = ((payload[p] as i64) << 8) | payload[p + 1];
        let value = ((payload[p + 2] as i64) << 24) |
                    ((payload[p + 3] as i64) << 16) |
                    ((payload[p + 4] as i64) << 8) | payload[p + 5];
        if id == 4 {
            if value > H2_MAX_WINDOW_SIZE { return H2_ERR_FLOW_CONTROL_ERROR; }
            if conn.response_stream > 0 {
                let next = conn.response_window + value - conn.state.peer_init_stream_window;
                if next > H2_MAX_WINDOW_SIZE { return H2_ERR_FLOW_CONTROL_ERROR; }
                conn.response_window = next;
            }
            for slot in conn.state.slots {
                if slot.active && value + slot.win_delta > H2_MAX_WINDOW_SIZE {
                    return H2_ERR_FLOW_CONTROL_ERROR;
                }
            }
            for i in conn.relay_streams.len {
                let stream: H2RelayStream& = conn.relay_streams[i];
                if stream.id == 0 || stream.cancelled { continue; }
                let next = stream.response_window + value - conn.state.peer_init_stream_window;
                if next > H2_MAX_WINDOW_SIZE { return H2_ERR_FLOW_CONTROL_ERROR; }
                stream.response_window = next;
            }
            conn.state.peer_init_stream_window = value;
        } else if id == 5 {
            if value < H2_DEFAULT_MAX_FRAME_SIZE || value > 16777215 { return H2_ERR_PROTOCOL_ERROR; }
            conn.state.peer_max_frame_size = value;
        }
        p += 6;
    }
    return H2_ERR_NO_ERROR;
}

fn h2_read_at_least(t: Transport, rx: u8[>..]&, off: i64, need: i64, deadline_ns: i64, try_read: bool = false) -> i32 {
    while rx.len - off < need {
        if t.h2_relay_in.id != 0 {
            let read = channel::try_recv(t.h2_relay_in, rx);
            if read < 0 || (stop_requested() && !drain_relay_open(true, stream_drain_deadline(), clock_ns())) { return -1; }
            if read > 0 {
                edge_wakeup_notify(t.relay_wakeup);
                continue;
            }
            if deadline_ns > 0 && clock_ns() >= deadline_ns { return -4; }
            sleep_ms(1);
            continue;
        }
        let n = if try_read {
            if t.tls_ssl != 0 { tls_read(t.tls_ssl, rx, 8192) } else { net_read_some(t.net_fd, rx, 8192) }
        } else {
            upstream_read_until(t, rx, 8192, deadline_ns)
        };
        if try_read && (n == -2 || n == -3) { return n as! i32; }
        if n <= 0 { return if n == -4 { -4 } else { -1 }; }
    }
    return 1;
}

fn h2_compact_rx(rx: u8[>..]&, off: i64&) {
    if off <= 0 { return; }
    if off >= rx.len {
        rx.clear();
        off = 0;
        return;
    }
    if off > 65536 {
        var tail: u8[>..] = [];
        tail.append(rx[off..]);
        rx.clear();
        rx.append(tail);
        off = 0;
    }
}

// Leave the offset at the start of an incomplete frame, including after a timeout.
fn h2_read_frame_until(
    t: Transport, rx: u8[>..]&, off: i64&, out_type: u8&, out_flags: u8&,
    out_stream: u64&, out_payload: u8[>..]&, deadline_ns: i64 = 0, try_read: bool = false,
) -> i32 {
    out_payload.clear();
    let header = h2_read_at_least(t, rx, off, 9, deadline_ns, try_read);
    if header < 0 { return header; }
    let flen = ((rx[off] as i64) << 16) | ((rx[off + 1] as i64) << 8) | rx[off + 2];
    if flen > H2_DEFAULT_MAX_FRAME_SIZE && t.h2_relay_in.id == 0 { return -6; }
    let frame = h2_read_at_least(t, rx, off, 9 + flen, deadline_ns, try_read);
    if frame < 0 { return frame; }
    out_type = rx[off + 3];
    out_flags = rx[off + 4];
    out_stream = (((rx[off + 5] & 0x7F) as u64) << 24) |
                 ((rx[off + 6] as u64) << 16) |
                 ((rx[off + 7] as u64) << 8) |
                 rx[off + 8];
    out_payload.append(rx[off + 9..off + 9 + flen]);
    off += 9 + flen;
    h2_compact_rx(rx, off);
    return 1;
}

fn h2_read_next_frame(
    t: Transport, rx: u8[>..]&, off: i64&, out_type: u8&, out_flags: u8&,
    out_stream: u64&, out_payload: u8[>..]&,
) -> bool {
    let result = h2_read_frame_until(t, rx, off, out_type, out_flags, out_stream, out_payload);
    if result == -6 { h2_send_goaway(t, 0, H2_ERR_FRAME_SIZE_ERROR); }
    return result > 0;
}

fn h2_fail_connection(t: Transport, conn: H2Connection&, code: u32) -> i32 {
    conn.closed = true;
    h2_send_goaway(t, conn.last_stream, code);
    return -1;
}

fn h2_reset_stream(t: Transport, stream_id: u64, code: u32, deadline_ns: i64 = 0) -> bool {
    let payload: u8[4] = [
        ((code >> 24) & 0xFF) as! u8, ((code >> 16) & 0xFF) as! u8,
        ((code >> 8) & 0xFF) as! u8, (code & 0xFF) as! u8,
    ];
    return h2_write_frame(t, H2_FRAME_RST_STREAM, 0, stream_id, payload, deadline_ns);
}

fn h2_find_pending_slot(cs: H2ConnState&, stream_id: u64) -> i64 {
    for i in cs.slots.len {
        if cs.slots[i].active && cs.slots[i].stream_id == stream_id { return i; }
    }
    return -1;
}

fn h2_apply_window(t: Transport, conn: H2Connection&, stream_id: u64, payload: const u8[:], deadline_ns: i64) -> i32 {
    if payload.len != 4 { return h2_fail_connection(t, conn, H2_ERR_FRAME_SIZE_ERROR); }
    let inc = h2_parse_window_inc(payload);
    if stream_id == 0 {
        if inc == 0 { return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR); }
        if conn.state.conn_send_window + inc > H2_MAX_WINDOW_SIZE {
            return h2_fail_connection(t, conn, H2_ERR_FLOW_CONTROL_ERROR);
        }
        conn.state.conn_send_window += inc;
        return 1;
    }
    let grpc = h2_find_relay_stream(conn, stream_id);
    if grpc >= 0 {
        let stream: H2RelayStream& = conn.relay_streams[grpc];
        if stream.cancelled { return 1; }
        if inc == 0 || stream.response_window + inc > H2_MAX_WINDOW_SIZE {
            let code = if inc == 0 { H2_ERR_PROTOCOL_ERROR } else { H2_ERR_FLOW_CONTROL_ERROR };
            h2_cancel_relay_stream(stream);
            return if h2_reset_stream(t, stream_id, code, deadline_ns) { 1 } else { -1 };
        }
        stream.response_window += inc;
        return 1;
    }
    let slot = h2_find_pending_slot(conn.state, stream_id);
    if stream_id != conn.response_stream && slot < 0 { return 1; }
    let current = if slot >= 0 { conn.state.peer_init_stream_window + conn.state.slots[slot].win_delta }
        else { conn.response_window };
    if inc == 0 || current + inc > H2_MAX_WINDOW_SIZE {
        let code = if inc == 0 { H2_ERR_PROTOCOL_ERROR } else { H2_ERR_FLOW_CONTROL_ERROR };
        if slot >= 0 { h2_release_slot(conn.state, slot); }
        else { conn.response_cancelled = true; }
        return if h2_reset_stream(t, stream_id, code, deadline_ns) { 1 } else { -1 };
    }
    if slot >= 0 { conn.state.slots[slot].win_delta += inc; }
    else { conn.response_window += inc; }
    return 1;
}

fn h2_accept_header_frame(
    t: Transport, conn: H2Connection&, kind: u8, flags: u8, stream_id: u64, payload: const u8[:],
) -> i32 {
    var begin = 0;
    var end = payload.len;
    let grpc = h2_find_relay_stream(conn, stream_id);
    let live_request = grpc >= 0 || (conn.request_streaming && stream_id == conn.response_stream);
    let pending_slot = h2_find_pending_slot(conn.state, stream_id);
    let buffered_trailers = pending_slot >= 0 && conn.state.slots[pending_slot].headers_done;
    if kind == H2_FRAME_HEADERS {
        if stream_id == 0 || (stream_id & 1) == 0 || (stream_id == conn.response_stream && !live_request) {
            return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR);
        }
        let ended = if grpc >= 0 { conn.relay_streams[grpc].request_ended } else { conn.request_ended };
        if live_request && (ended || (flags & H2_FLAG_END_STREAM) == 0) {
            return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR);
        }
        if buffered_trailers && (conn.state.slots[pending_slot].end_stream || (flags & H2_FLAG_END_STREAM) == 0) {
            return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR);
        }
        if !live_request && stream_id <= conn.last_stream && pending_slot < 0 {
            return h2_fail_connection(t, conn, H2_ERR_STREAM_CLOSED);
        }
        if !conn.drain_notified { conn.last_stream = max(conn.last_stream, stream_id); }
        if (flags & H2_FLAG_PADDED) != 0 {
            if payload.len < 1 { return h2_fail_connection(t, conn, H2_ERR_FRAME_SIZE_ERROR); }
            begin++;
            end -= payload[0];
        }
        if (flags & H2_FLAG_PRIORITY) != 0 { begin += 5; }
        if begin > end { return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR); }
        conn.header_block.clear();
        conn.header_stream = stream_id;
        conn.header_end_stream = (flags & H2_FLAG_END_STREAM) != 0;
        conn.header_cont_count = 0;
    } else {
        if !h2_continuation_flood_ok(conn.header_cont_count, 32) {
            return h2_fail_connection(t, conn, H2_ERR_ENHANCE_YOUR_CALM);
        }
        conn.header_cont_count += 1;
    }
    let add_len = end - begin;
    if add_len > 1048576 || conn.header_block.len > 1048576 || !h2_header_list_size_ok(conn.header_block.len, add_len, 65536) {
        return h2_fail_connection(t, conn, H2_ERR_COMPRESSION_ERROR);
    }
    conn.header_block.append(payload[begin..end]);
    if (flags & H2_FLAG_END_HEADERS) == 0 { return 1; }

    let slot = h2_find_or_alloc_slot(conn.state, stream_id);
    if slot < 0 { return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR); }
    if !h2_decode_header_block(conn.state, conn.decoder, slot, conn.header_block, live_request || buffered_trailers) {
        return h2_fail_connection(t, conn, H2_ERR_COMPRESSION_ERROR);
    }
    conn.header_stream = 0;
    // Keep HPACK synchronized even for a stream racing the GOAWAY cutoff.
    if conn.drain_notified && stream_id > conn.last_stream {
        h2_release_slot(conn.state, slot);
        return if h2_reset_stream(t, stream_id, H2_ERR_REFUSED_STREAM) { 1 } else { -1 };
    }
    if live_request {
        if grpc >= 0 {
            let stream: H2RelayStream& = conn.relay_streams[grpc];
            var trailers: u8[>..] = [];
            h2_encode_request_trailers(conn.state, slot, trailers);
            if conn.state.buffered_bytes + trailers.len > H2_MAX_REQUEST_BYTES {
                h2_release_slot(conn.state, slot);
                h2_cancel_relay_stream(stream);
                return if h2_reset_stream(t, stream_id, H2_ERR_FLOW_CONTROL_ERROR) { 1 } else { -1 };
            }
            stream.request_trailers = h2_store_request_bytes(conn.state, trailers);
            stream.request_has_trailers = true;
            stream.request_ended = true;
        } else {
            conn.request_ended = true;
            conn.request_has_trailers = true;
            h2_encode_request_trailers(conn.state, slot, conn.request_trailers);
        }
        h2_release_slot(conn.state, slot);
        return 1;
    }
    conn.state.slots[slot].headers_done = true;
    conn.state.slots[slot].end_stream = conn.header_end_stream;
    return 1;
}

fn h2_ack_request_bytes(t: Transport, conn: H2Connection&, count: i64, deadline_ns: i64) -> bool {
    if count == 0 || conn.request_ended { return true; }
    if !h2_send_window_update(t, conn.response_stream, count, deadline_ns) { return false; }
    conn.request_window += count;
    return true;
}

fn h2_accept_data_frame(
    t: Transport, conn: H2Connection&, flags: u8, stream_id: u64, payload: const u8[:], deadline_ns: i64,
) -> i32 {
    if conn.drain_notified && stream_id > conn.last_stream {
        return if payload.len == 0 || h2_send_window_update(t, 0, payload.len, deadline_ns) { 1 } else { -1 };
    }
    if stream_id == 0 || stream_id > conn.last_stream {
        return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR);
    }
    var begin = 0;
    var end = payload.len;
    if (flags & H2_FLAG_PADDED) != 0 {
        if payload.len < 1 { return h2_fail_connection(t, conn, H2_ERR_FRAME_SIZE_ERROR); }
        begin++;
        end -= payload[0];
    }
    if begin > end { return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR); }
    if payload.len > 0 && !h2_send_window_update(t, 0, payload.len, deadline_ns) { return -1; }

    let grpc = h2_find_relay_stream(conn, stream_id);
    if grpc >= 0 {
        return h2_relay_accept_data(t, conn.state, conn.relay_streams[grpc], flags, payload, begin, end, deadline_ns);
    }

    if conn.request_streaming && stream_id == conn.response_stream {
        if conn.request_ended || payload.len > conn.request_window {
            let code = if conn.request_ended { H2_ERR_STREAM_CLOSED } else { H2_ERR_FLOW_CONTROL_ERROR };
            conn.response_cancelled = true;
            return if h2_reset_stream(t, stream_id, code, deadline_ns) { 1 } else { -1 };
        }
        conn.request_window -= payload.len;
        conn.request_data.append(payload[begin..end]);
        conn.request_ended = (flags & H2_FLAG_END_STREAM) != 0;
        // Padding consumes flow control credit but is never forwarded.
        return if h2_ack_request_bytes(t, conn, payload.len - (end - begin), deadline_ns) { 1 } else { -1 };
    }

    let slot = h2_find_pending_slot(conn.state, stream_id);
    if slot < 0 { return 1; }
    let ended = conn.state.slots[slot].end_stream;
    if ended || !h2_slot_add_data(conn.state, slot, payload[begin..end]) {
        let code = if ended { H2_ERR_STREAM_CLOSED } else { H2_ERR_FLOW_CONTROL_ERROR };
        h2_release_slot(conn.state, slot);
        return if h2_reset_stream(t, stream_id, code, deadline_ns) { 1 } else { -1 };
    }
    conn.state.slots[slot].end_stream = (flags & H2_FLAG_END_STREAM) != 0;
    if payload.len > 0 && !h2_send_window_update(t, stream_id, payload.len, deadline_ns) { return -1; }
    return 1;
}

fn h2_process_frame(
    t: Transport, conn: H2Connection&, kind: u8, flags: u8, stream_id: u64, payload: const u8[:], deadline_ns: i64,
) -> i32 {
    if conn.header_stream > 0 {
        if kind != H2_FRAME_CONTINUATION || stream_id != conn.header_stream {
            return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR);
        }
        return h2_accept_header_frame(t, conn, kind, flags, stream_id, payload);
    }
    if kind == H2_FRAME_HEADERS { return h2_accept_header_frame(t, conn, kind, flags, stream_id, payload); }
    if kind == H2_FRAME_DATA { return h2_accept_data_frame(t, conn, flags, stream_id, payload, deadline_ns); }
    if kind == H2_FRAME_WINDOW_UPDATE { return h2_apply_window(t, conn, stream_id, payload, deadline_ns); }
    if kind == H2_FRAME_SETTINGS {
        if stream_id != 0 { return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR); }
        if (flags & H2_FLAG_ACK) != 0 {
            if payload.len != 0 { return h2_fail_connection(t, conn, H2_ERR_FRAME_SIZE_ERROR); }
            return 1;
        }
        let error = h2_apply_settings(conn, payload);
        if error != H2_ERR_NO_ERROR { return h2_fail_connection(t, conn, error); }
        return if h2_write_frame(t, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, "", deadline_ns) { 1 } else { -1 };
    }
    if kind == H2_FRAME_PING {
        if stream_id != 0 { return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR); }
        if payload.len != 8 { return h2_fail_connection(t, conn, H2_ERR_FRAME_SIZE_ERROR); }
        if (flags & H2_FLAG_ACK) == 0 && !h2_write_frame(t, H2_FRAME_PING, H2_FLAG_ACK, 0, payload, deadline_ns) {
            return -1;
        }
    } else if kind == H2_FRAME_RST_STREAM {
        if stream_id == 0 { return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR); }
        if payload.len != 4 { return h2_fail_connection(t, conn, H2_ERR_FRAME_SIZE_ERROR); }
        if !h2_rst_stream_budget_ok(conn.rst_stream_count, 100) {
            return h2_fail_connection(t, conn, H2_ERR_ENHANCE_YOUR_CALM);
        }
        conn.rst_stream_count += 1;
        if stream_id == conn.response_stream { conn.response_cancelled = true; }
        let grpc = h2_find_relay_stream(conn, stream_id);
        if grpc >= 0 { h2_cancel_relay_stream(conn.relay_streams[grpc]); }
        let slot = h2_find_pending_slot(conn.state, stream_id);
        if slot >= 0 { h2_release_slot(conn.state, slot); }
    } else if kind == H2_FRAME_GOAWAY {
        conn.closed = true;
        return -1;
    } else if kind == H2_FRAME_CONTINUATION || kind == H2_FRAME_PUSH_PROMISE {
        return h2_fail_connection(t, conn, H2_ERR_PROTOCOL_ERROR);
    }
    return 1;
}

fn h2_receive_preface(t: Transport, conn: H2Connection&, deadline_ns: i64, try_read: bool) -> i32 {
    let tls_nonblocking = (deadline_ns > 0 || try_read) && t.tls_ssl != 0 && !t.h2_tls_nonblocking;
    let socket_fd = (t.net_fd - 1) as! u64;
    if tls_nonblocking && !net_raw_set_nonblock(socket_fd, true) { return -1; }
    defer if tls_nonblocking { let _ = net_raw_set_nonblock(socket_fd, false); };
    let result = h2_read_at_least(t, conn.rx, conn.rx_offset, H2_PREFACE.len, deadline_ns, try_read);
    if result < 0 { return result; }
    if !bytes_eq(conn.rx[conn.rx_offset..conn.rx_offset + H2_PREFACE.len], H2_PREFACE) { return -1; }
    conn.rx_offset += H2_PREFACE.len;
    conn.preface_pending = false;
    return 1;
}

fn h2_receive_wire_frame(
    t: Transport, conn: H2Connection&, kind: u8&, flags: u8&, stream_id: u64&, payload: u8[>..]&, deadline_ns: i64,
    try_read: bool = false,
) -> i32 {
    if conn.preface_pending {
        let result = h2_receive_preface(t, conn, deadline_ns, try_read);
        if result < 0 { return result; }
    }
    let tls_nonblocking = (deadline_ns > 0 || try_read) && t.tls_ssl != 0 && !t.h2_tls_nonblocking;
    let socket_fd = (t.net_fd - 1) as! u64;
    if tls_nonblocking && !net_raw_set_nonblock(socket_fd, true) { return -1; }
    defer if tls_nonblocking { let _ = net_raw_set_nonblock(socket_fd, false); };
    return h2_read_frame_until(t, conn.rx, conn.rx_offset, kind, flags, stream_id, payload, deadline_ns, try_read);
}

fn h2_receive_worker_credit(t: Transport, conn: H2Connection&) -> i32 {
    let credit = worker_inbox_take_credit(t.h2_worker_inbox);
    if credit < 0 || (stop_requested() && !drain_relay_open(true, stream_drain_deadline(), clock_ns())) {
        conn.closed = true;
        return -1;
    }
    if credit == 0 { return 0; }
    // The worker's connection and stream windows track the same single response.
    conn.state.conn_send_window += credit;
    conn.response_window += credit;
    return 1;
}

fn h2_receive(t: Transport, conn: H2Connection&, read_deadline_ns: i64 = 0, write_deadline_ns: i64 = 0, try_read: bool = false) -> i32 {
    if t.h2_worker_inbox != 0 {
        loop {
            let received = h2_receive_worker_credit(t, conn);
            if received != 0 { return received; }
            if try_read { return -2; }
            if read_deadline_ns > 0 && clock_ns() >= read_deadline_ns { return -4; }
            sleep_ms(1);
        }
    }
    var kind: u8 = 0;
    var flags: u8 = 0;
    var stream_id: u64 = 0;
    var payload: u8[>..] = [];
    let result = h2_receive_wire_frame(t, conn, kind, flags, stream_id, payload, read_deadline_ns, try_read);
    if try_read && (result == -2 || result == -3) { return result; }
    if result == -4 { return -4; }
    if result == -6 { return h2_fail_connection(t, conn, H2_ERR_FRAME_SIZE_ERROR); }
    if result < 0 {
        conn.closed = true;
        return -1;
    }
    let processed = h2_process_frame(t, conn, kind, flags, stream_id, payload, write_deadline_ns);
    if processed < 0 { conn.closed = true; }
    return processed;
}

fn h2_frame_ready(t: Transport, rx: const u8[:]) -> bool {
    if rx.len >= 9 {
        let payload_size = ((rx[0] as i64) << 16) | ((rx[1] as i64) << 8) | rx[2];
        if payload_size > H2_DEFAULT_MAX_FRAME_SIZE || rx.len >= 9 + payload_size { return true; }
    }
    return tls_has_pending(t.tls_ssl) || transport_poll_read(t, 0) > 0;
}

fn h2_input_ready(t: Transport, conn: H2Connection&) -> bool {
    let unread = conn.rx[conn.rx_offset..];
    if t.h2_relay_in.id != 0 {
        return unread.len > 0 || channel::len(t.h2_relay_in) > 0 || channel::is_closed(t.h2_relay_in);
    }
    if conn.preface_pending { return unread.len >= H2_PREFACE.len || tls_has_pending(t.tls_ssl) || transport_poll_read(t, 0) > 0; }
    return h2_frame_ready(t, unread);
}

fn h2_service_controls(t: Transport, conn: H2Connection&, deadline_ns: i64) -> bool {
    if t.h2_worker_inbox != 0 {
        if conn.closed || conn.response_cancelled || h2_receive_worker_credit(t, conn) < 0 { return false; }
        if conn.request_streaming && !conn.request_ended {
            var frame: u8[>..] = [];
            for _ in 8 {
                frame.clear();
                if worker_upload_recv(t.h2_worker_inbox, frame) == 0 { break; }
                edge_wakeup_notify(t.relay_wakeup);
                // Each inbox record holds one complete, locally framed upload
                // for the worker's single synthetic downstream stream.
                if frame.len < 9 || h2_process_frame(t, conn, frame[3], frame[4], 1, frame[9..], deadline_ns) < 0 {
                    conn.closed = true;
                    return false;
                }
                if conn.request_ended { break; }
            }
        }
        return true;
    }
    if conn.relay_count > 0 && !h2_relay_drive(t, conn) {
        conn.closed = true;
        return false;
    }
    if !conn.response_cancelled && !conn.closed && h2_input_ready(t, conn) {
        let now = clock_ns();
        let poll_until = if deadline_ns > 0 { min(deadline_ns, now + 1000000) } else { now + 1000000 };
        while !conn.response_cancelled && !conn.closed && clock_ns() < poll_until && h2_input_ready(t, conn) {
            let result = h2_receive(t, conn, poll_until, deadline_ns);
            if result < 0 { break; }
        }
    }
    return !conn.closed && !conn.response_cancelled;
}

fn h2_send_data_fc(t: Transport, conn: H2Connection&, data: const u8[:], end_stream: bool, deadline_ns: i64 = 0) -> bool {
    if !h2_service_controls(t, conn, deadline_ns) { return false; }
    if data.len == 0 {
        if !end_stream { return true; }
        let sent = h2_write_frame(t, H2_FRAME_DATA, H2_FLAG_END_STREAM, conn.response_stream, "", deadline_ns);
        if !sent { conn.closed = true; }
        return sent;
    }
    var offset = 0;
    while offset < data.len {
        while conn.state.conn_send_window <= 0 || conn.response_window <= 0 {
            var read_deadline = deadline_ns;
            let relaying = conn.relay_count > 0;
            if relaying {
                let next_poll = clock_ns() + 2000000;
                read_deadline = if deadline_ns > 0 { min(deadline_ns, next_poll) } else { next_poll };
            }
            let received = h2_receive(t, conn, read_deadline, deadline_ns);
            let poll_elapsed = relaying && received == -4 && (deadline_ns <= 0 || clock_ns() < deadline_ns);
            if (received < 0 && !poll_elapsed) || conn.response_cancelled { return false; }
            if relaying && !h2_relay_drive(t, conn) {
                conn.closed = true;
                return false;
            }
        }
        if deadline_ns > 0 && clock_ns() >= deadline_ns { return false; }
        let credit = min(conn.state.conn_send_window, conn.response_window);
        let take = min(min(conn.state.peer_max_frame_size, data.len - offset), credit);
        let flags: u8 = if end_stream && offset + take == data.len { H2_FLAG_END_STREAM } else { 0 };
        if !h2_write_frame(t, H2_FRAME_DATA, flags, conn.response_stream, data[offset..offset + take], deadline_ns) {
            conn.closed = true;
            return false;
        }
        conn.state.conn_send_window -= take;
        conn.response_window -= take;
        offset += take;
    }
    return true;
}

fn h2_send_header_block_fc(
    t: Transport, conn: H2Connection&, block_bytes: const u8[:], end_stream: bool, deadline_ns: i64 = 0,
) -> bool {
    if !h2_service_controls(t, conn, deadline_ns) { return false; }
    if deadline_ns > 0 && clock_ns() >= deadline_ns { return false; }
    let frame_size = if h2_has_output_relay(t) { max(1, block_bytes.len) } else { conn.state.peer_max_frame_size };
    let sent = h2_write_header_block(t, conn.response_stream, frame_size, block_bytes, end_stream, deadline_ns);
    if !sent { conn.closed = true; }
    return sent;
}

fn h2_write_header_block(t: Transport, sid: u64, frame_size: i64, block_bytes: const u8[:],
    end_stream: bool, deadline_ns: i64,
) -> bool {
    var pos = 0;
    loop {
        let take = min(block_bytes.len - pos, frame_size);
        let kind = if pos == 0 { H2_FRAME_HEADERS } else { H2_FRAME_CONTINUATION };
        var flags: u8 = if pos == 0 && end_stream { H2_FLAG_END_STREAM } else { 0 };
        if pos + take == block_bytes.len { flags = flags | H2_FLAG_END_HEADERS; }
        if !h2_write_frame(t, kind, flags, sid, block_bytes[pos..pos + take], deadline_ns) { return false; }
        pos += take;
        if pos == block_bytes.len { return true; }
    }
}

fn h2_abort_response(t: Transport, stream_id: u64, conn: H2Connection?, code: u32 = H2_ERR_INTERNAL_ERROR) {
    if conn {
        if conn.closed || conn.response_cancelled { return; }
        if h2_reset_stream(t, stream_id, code) { conn.response_cancelled = true; }
        else { conn.closed = true; }
    } else {
        let _ = h2_reset_stream(t, stream_id, code);
    }
}

fn h2_send_response_fc(t: Transport, conn: H2Connection&, resp: HttpMessage&, extra_hdrs: const u8[:], is_head: bool,
    deadline: i64 = 0,
) -> bool {
    var hblock: u8[>..] = [];
    let body = if is_head || resp.status_code == 304 || resp.status_code == 204 { "" } else { msg_str(resp, resp.body) };
    hpack_encode_response(resp, extra_hdrs, hblock, !is_head && resp.status_code != 204 && resp.status_code != 304,
        if is_head || resp.status_code == 304 { resp.content_length } else { -1 });
    if !h2_has_output_relay(t) && body.len > 0 && hblock.len <= 16777215 && body.len <= 16777215 &&
        conn.state.peer_max_frame_size >= 16384 && conn.state.peer_max_frame_size <= 16777215 &&
        conn.state.conn_send_window >= 0 && conn.state.conn_send_window <= 2147483647 &&
        conn.response_window >= 0 && conn.response_window <= 2147483647 &&
        h2_can_coalesce_response_frames(hblock.len, body.len, conn.state.peer_max_frame_size,
            conn.state.conn_send_window, conn.response_window) {
        if !h2_service_controls(t, conn, deadline) { return false; }
        if deadline > 0 && clock_ns() >= deadline { return false; }
        let cwin = conn.state.conn_send_window;
        let swin = conn.response_window;
        if conn.state.peer_max_frame_size >= 16384 && conn.state.peer_max_frame_size <= 16777215 &&
            cwin >= 0 && cwin <= 2147483647 &&
            swin >= 0 && swin <= 2147483647 &&
            h2_can_coalesce_response_frames(hblock.len, body.len, conn.state.peer_max_frame_size, cwin, swin) {
            var wire: u8[>..] = [];
            h2_append_wire_frame(wire, H2_FRAME_HEADERS, H2_FLAG_END_HEADERS, conn.response_stream, hblock);
            h2_append_wire_frame(wire, H2_FRAME_DATA, H2_FLAG_END_STREAM, conn.response_stream, body);
            if !h2_write_wire(t, wire, deadline) {
                conn.closed = true;
                return false;
            }
            conn.state.conn_send_window = h2_window_consume(H2FlowWindow { avail: cwin }, body.len).avail;
            conn.response_window = h2_window_consume(H2FlowWindow { avail: swin }, body.len).avail;
            return true;
        }
    }
    if !h2_send_header_block_fc(t, conn, hblock, body.len == 0, deadline) { return false; }
    return body.len == 0 || h2_send_data_fc(t, conn, body, true, deadline) || conn.response_cancelled;
}

fn h2_dispatch_response_with_scratch(
    t: Transport, conn: H2Connection&, req: HttpMessage&, resp: HttpMessage&, stream_id: u64, initial_window: i64,
    cfg: GatewayConfig&, balancer: BalancerPool&, mw_state: MiddlewareState&, pa: PlatformAdmission&,
    spool: UsageSpool&, stats: GatewayRuntimeStats&, up_pool: UpstreamPool&, stream_request: bool = false,
    request_trailers: const u8[:] = "",
) -> bool {
    defer msg_reset(resp);
    conn.response_stream = stream_id;
    conn.response_window = initial_window;
    conn.response_cancelled = false;
    conn.relay_started = false;
    conn.request_streaming = stream_request;
    conn.request_ended = false;
    conn.request_window = H2_DEFAULT_WINDOW_SIZE;
    conn.request_offset = 0;
    conn.request_has_trailers = request_trailers.len > 0;
    conn.request_trailers.append(request_trailers);
    defer {
        conn.response_stream = 0;
        conn.request_streaming = false;
        conn.request_data.clear();
        conn.request_trailers.clear();
    }
    var extra_resp_hdrs: u8[>..] = [];
    var streamed = false;
    let _ = execute_edge_request_ex(
        t, true, req, cfg, balancer, mw_state, pa, spool, stats, resp, extra_resp_hdrs, stream_id, streamed, up_pool, conn,
    );
    return h2_complete_dispatch(t, conn, req, resp, extra_resp_hdrs, streamed);
}

fn h2_dispatch_response(
    t: Transport, conn: H2Connection&, req: HttpMessage&, stream_id: u64, initial_window: i64,
    cfg: GatewayConfig&, balancer: BalancerPool&, mw_state: MiddlewareState&, pa: PlatformAdmission&,
    spool: UsageSpool&, stats: GatewayRuntimeStats&, up_pool: UpstreamPool&, stream_request: bool = false,
    request_trailers: const u8[:] = "",
) -> bool {
    var resp = HttpMessage { .. };
    return h2_dispatch_response_with_scratch(t, conn, req, resp, stream_id, initial_window, cfg, balancer, mw_state, pa,
        spool, stats, up_pool, stream_request, request_trailers);
}

fn h2_complete_dispatch(t: Transport, conn: H2Connection&, req: HttpMessage&, resp: HttpMessage&,
    headers: const u8[:], streamed: bool,
) -> bool {
    if conn.closed { return false; }
    if conn.relay_started || conn.response_cancelled { return true; }
    if !streamed && !h2_send_response_fc(t, conn, resp, headers, bytes_eq(msg_str(req, req.method), "HEAD")) { return false; }
    if conn.request_streaming && !conn.request_ended && !conn.response_cancelled {
        return h2_reset_stream(t, conn.response_stream, H2_ERR_NO_ERROR);
    }
    return true;
}

fn h2_slot_is_grpc(state: H2ConnState&, slot: i64) -> bool {
    var hi = state.slots[slot].first_hdr;
    while hi >= 0 && hi != state.slots[slot].first_trailer {
        let header = state.request_headers.items[hi];
        if ascii_eq_ignore_case(span_slice(state.request_bytes.items, header.name), "content-type") {
            return grpc_media_type(span_slice(state.request_bytes.items, header.value));
        }
        hi = header.next;
    }
    return false;
}

// Consume only complete, already buffered frames up to the final DATA frame for
// the same stream. A streaming client must never wait for a body before dispatch.
fn h2_buffered_final_data(rx: const u8[:], sid: u64) -> bool {
    var pos: i64 = 0;
    for _ in 16 {
        if rx.len - pos < 9 { return false; }
        let length = ((rx[pos] as i64) << 16) | ((rx[pos + 1] as i64) << 8) | rx[pos + 2];
        if length > H2_DEFAULT_MAX_FRAME_SIZE || rx.len - pos < 9 + length { return false; }
        let kind = rx[pos + 3];
        let flags = rx[pos + 4];
        let stream = (((rx[pos + 5] & 0x7F) as u64) << 24) | ((rx[pos + 6] as u64) << 16) | ((rx[pos + 7] as u64) << 8) | rx[pos + 8];
        if stream == sid && kind == H2_FRAME_DATA && (flags & H2_FLAG_END_STREAM) != 0 { return true; }
        pos += 9 + length;
    }
    return false;
}

fn h2_dispatch_stream_ep(
    t: Transport, conn: H2Connection&, slot_idx: i64, cfg: GatewayConfig&, balancer: BalancerPool&,
    mw_state: MiddlewareState&, pa: PlatformAdmission&, spool: UsageSpool&, stats: GatewayRuntimeStats&,
    up_pool: UpstreamPool&, ep_name: const u8[:], req: HttpMessage&, resp: HttpMessage&,
    cached_peer_ip: const u8[:] = "",
) -> bool {
    let sid = conn.state.slots[slot_idx].stream_id;
    var drain_steps = 0;
    while !conn.state.slots[slot_idx].end_stream && drain_steps < 16 && h2_buffered_final_data(conn.rx[conn.rx_offset..], sid) {
        let before = conn.rx_offset;
        if h2_receive(t, conn, 0, 0, true) < 0 { return false; }
        if !conn.state.slots[slot_idx].active { return true; }
        if conn.rx_offset == before { break; }
        drain_steps++;
    }
    let window = conn.state.peer_init_stream_window + conn.state.slots[slot_idx].win_delta;
    let stream_request = !conn.state.slots[slot_idx].end_stream;
    if stream_request && !h2_slot_is_grpc(conn.state, slot_idx) {
        conn.state.slots[slot_idx].wait_for_body = true;
        return true;
    }
    defer msg_reset(req);
    let ok = h2_slot_to_http_msg(conn.state, slot_idx, req);
    if !ok {
        h2_release_slot(conn.state, slot_idx);
        defer msg_reset(resp);
        set_json_msg(resp, 400, "{\"error\":{\"code\":\"bad_request\",\"message\":\"missing http2 pseudo-headers\"}}");
        conn.response_stream = sid;
        conn.response_window = window;
        conn.response_cancelled = false;
        defer { conn.response_stream = 0; }
        return h2_send_response_fc(t, conn, resp, "", false);
    }
    if cached_peer_ip.len > 0 {
        req.client_ip = arena_push(req.buf, cached_peer_ip);
    } else if t.net_fd > 0 {
        var pip: u8[>..] = [];
        if peer_ip(t.net_fd, pip) && pip.len > 0 { req.client_ip = arena_push(req.buf, pip); }
    }
    if ep_name.len > 0 { req.ep_name = arena_push(req.buf, ep_name); }
    let can_stream = (stream_request || conn.state.slots[slot_idx].first_trailer >= 0) && edge_can_stream_grpc_request(req, cfg);
    if stream_request && !can_stream {
        conn.state.slots[slot_idx].wait_for_body = true;
        return true;
    }
    // Dispatch that requires body collection uses DATA only, as in Rust.
    // A streaming route can have its trailers queued while another stream runs.
    var trailers: u8[>..] = [];
    if !stream_request && can_stream { h2_encode_request_trailers(conn.state, slot_idx, trailers); }
    h2_release_slot(conn.state, slot_idx);
    return h2_dispatch_response_with_scratch(t, conn, req, resp, sid, window, cfg, balancer, mw_state, pa, spool, stats, up_pool, stream_request, trailers);
}

// Return the next socket poll interest: 0 closes, 1 waits for read, 2 waits for write.
fn serve_h2_connection_ep(
    client: Transport, pre_read: const u8[:], send_initial_settings: bool, cfg: GatewayConfig&,
    balancer: BalancerPool&, mw_state: MiddlewareState&, pa: PlatformAdmission&,
    spool: UsageSpool&, stats: GatewayRuntimeStats&, up_pool: UpstreamPool&, ep_name: const u8[:],
    upgraded_req: HttpMessage? = null,
    resume_from: const u8[:] = "",
    park_state: H2Park? = null,
) -> i32 {
    var decoder = HpackDynTable { .. };
    var request = HttpMessage { .. };
    var response = HttpMessage { .. };
    var grpc_origin_decoder = HpackDynTable { .. };
    var direct_grpc = H2DirectGrpc { decoder: grpc_origin_decoder, .. };
    return h2_serve_with_scratch(client, pre_read, send_initial_settings, cfg, balancer, mw_state, pa,
        spool, stats, up_pool, ep_name, decoder, direct_grpc, request, response, upgraded_req, resume_from, park_state);
}

// A worker retains the immutable Huffman tree. h2_conn_init resets every
// connection-specific entry before restoring the parked peer's dynamic table.
fn h2_serve_with_scratch(
    client: Transport, pre_read: const u8[:], send_initial_settings: bool, cfg: GatewayConfig&,
    balancer: BalancerPool&, mw_state: MiddlewareState&, pa: PlatformAdmission&,
    spool: UsageSpool&, stats: GatewayRuntimeStats&, up_pool: UpstreamPool&, ep_name: const u8[:],
    decoder: HpackDynTable&, direct_grpc: H2DirectGrpc&, request: HttpMessage&, response: HttpMessage&,
    upgraded_req: HttpMessage? = null,
    resume_from: const u8[:] = "",
    park_state: H2Park? = null,
    cached_peer_ip: const u8[:] = "",
    inbox_reader: i64 = 0,
    other_conns: bool = true,
    conn_cancel: u64 = 0,
    shared_stats: u64 = 0,
    local_h2: EdgeLocalH2? = null,
    local_pools: EdgeLocalH2Pools? = null,
) -> i32 {
    var t = client;
    var restore_h2_nonblock = false;
    if t.tls_ssl != 0 && t.net_fd > 0 && t.io_timeout_ms > 0 {
        // Keep timed TLS I/O nonblocking for this invocation, including relay writes.
        if t.nonblocking {
            t.h2_tls_nonblocking = true;
        } else {
            t.h2_tls_nonblocking = net_raw_set_nonblock((t.net_fd - 1) as! u64, true);
            restore_h2_nonblock = t.h2_tls_nonblocking;
        }
    }
    defer if restore_h2_nonblock { let _ = net_raw_set_nonblock((t.net_fd - 1) as! u64, false); };
    let use_local = local_h2 != null && local_pools != null;
    let resuming_local = local_h2 != null && local_pools != null && local_h2.initialized;
    let has_resume = resume_from.len > 0;
    // Consecutive control, HEADERS and DATA frames must not wait on delayed ACKs.
    if !has_resume && !resuming_local && t.net_fd > 0 {
        let _ = net_raw_set_nodelay((t.net_fd - 1) as! u64, true);
    }
    var ep_local: u8[..64] = [];
    if ep_name.len <= 64 { ep_local.append(ep_name); }
    var peer_local: u8[..64] = [];
    if cached_peer_ip.len > 0 && cached_peer_ip.len <= 64 {
        peer_local.append(cached_peer_ip);
    } else if cached_peer_ip.len == 0 && t.net_fd > 0 {
        var tmp_ip: u8[>..] = [];
        if peer_ip(t.net_fd, tmp_ip) && tmp_ip.len <= 64 { peer_local.append(tmp_ip); }
    }
    var request_bytes = slice_pool<u8> { .. };
    var request_headers = slot_pool<H2RequestHeader> { .. };
    var state = H2ConnState { request_bytes: request_bytes, request_headers: request_headers, .. };
    h2_conn_init(state, decoder);
    var conn = H2Connection { state: state, decoder: decoder, scheduler: park_state != null,
        wakeup: if park_state { park_state.wakeup } else { H2Wakeup { .. } }, .. };
    var settings_pending = send_initial_settings;
    if !(local_h2 && local_pools && local_h2.initialized) {
        if resume_from.len > 0 {
            if !h2_restore_session(conn, resume_from, settings_pending, cfg, balancer) { return 0; }
        } else {
            conn.rx.append(pre_read);
        }
        h2_direct_grpc_reset_scratch(direct_grpc);
    } else {
        h2_direct_grpc_reset_scratch(direct_grpc);
        h2_local_restore(conn, direct_grpc, settings_pending, local_pools, local_h2);
    }
    // With worker-local H2 state, direct_grpc stays alive and multiplexed across
    // epoll wakeups even when other_conns == true.
    direct_grpc.enabled = park_state != null && inbox_reader > 0 && (use_local || !other_conns);
    conn.direct_grpc_enabled = direct_grpc.enabled;
    var suspended = false;
    defer if !suspended {
        h2_direct_grpc_close_streams(conn, direct_grpc, cfg, balancer, mw_state, spool, stats, up_pool);
        h2_admission_close(conn, cfg, mw_state);
        h2_relay_close(conn, cfg, balancer, mw_state, spool, stats, up_pool);
        if conn.wakeup.reader > 0 { net_close(conn.wakeup.reader); }
        if conn.wakeup.writer > 0 { net_close(conn.wakeup.writer); }
        if park_state { park_state.wakeup = H2Wakeup { .. }; }
        if local_h2 && local_pools {
            local_h2.initialized = false;
            local_h2.dg = EdgeLocalDirectGrpc { .. };
        }
    };
    if park_state && park_state.close_only { return 0; }
    if !upgraded_req && conn.preface_pending && ((!has_resume && !resuming_local) || settings_pending) {
        let preface = h2_receive_preface(t, conn, 0, park_state != null);
        if park_state && (preface == -2 || preface == -3) {
            if local_h2 && local_pools {
                h2_local_save(conn, direct_grpc, settings_pending, local_pools, local_h2, park_state);
            } else {
                h2_save_session(conn, settings_pending, cfg, balancer, park_state);
            }
            suspended = true;
            return if preface == -3 { 2 } else { 1 };
        }
        if preface < 0 { return 0; }
    }
    if settings_pending && !h2_send_server_settings(t) { return 0; }
    if upgraded_req {
        let settings, present = msg_header(upgraded_req, "HTTP2-Settings");
        var binary_settings: u8[>..] = [];
        if !present || !b64url_decode(settings, binary_settings) { return 0; }
        let error = h2_apply_settings(conn, binary_settings);
        if error != H2_ERR_NO_ERROR {
            let _ = h2_fail_connection(t, conn, error);
            return 0;
        }
        conn.last_stream = 1;
        let window = conn.state.peer_init_stream_window;
        if !h2_dispatch_response_with_scratch(t, conn, upgraded_req, response, 1, window, cfg, balancer, mw_state, pa, spool, stats, up_pool) { return 0; }
    }

    var input_steps = 0;
    var idle_deadline: i64 = 0;
    var direct_ready_mask: u64 = 0xffffffffffffffff;
    var client_read_ready = true;
    var wakeup_ready = true;
    var dg_read_ready = true;
    var poll_handles: i64[>..<] = [];
    var poll_interests: u8[>..<] = [];
    var poll_ready: u8[>..<] = [];
    var direct_slot_idx: i64[>..<] = [];
    while !conn.closed && (conn_cancel == 0 || !dial_cancel_requested(conn_cancel)) {
        if stop_requested() {
            if !conn.drain_notified {
                h2_send_goaway(t, conn.last_stream, H2_ERR_NO_ERROR);
                conn.drain_notified = true;
            }
            if !drain_relay_open(h2_has_admitted_work(conn), stream_drain_deadline(), clock_ns()) { break; }
        }
        // Let ready input amortize the relay scan, then revisit it before waiting.
        if conn.relay_count == 0 || input_steps == 0 || input_steps >= H2_RELAY_INPUT_STEPS {
            input_steps = 0;
            if wakeup_ready && conn.wakeup.reader > 0 {
                edge_wakeup_drain(conn.wakeup.reader);
                wakeup_ready = false;
            }
            if (conn.relay_count > 0 || direct_grpc.dial.worker > 0 || (direct_grpc.fd > 0 && dg_read_ready)) &&
                (!h2_direct_grpc_start_pending(t, conn, direct_grpc, cfg, balancer, up_pool.http_workers) ||
                !h2_relay_drive_with_resp(t, conn, response, direct_ready_mask, direct_grpc, dg_read_ready) ||
                !h2_relay_reap(t, conn, cfg, balancer, mw_state, spool, stats, up_pool, direct_grpc) ||
                !h2_admission_poll(t, conn, cfg, balancer, mw_state, spool, stats, up_pool)) {
                conn.closed = true;
                break;
            }
            direct_ready_mask = 0;
            dg_read_ready = false;
        }
        if conn.drain_notified && !h2_has_admitted_work(conn) { break; }
        var ready: i64 = -1;
        var can_park = park_state != null && (conn.relay_count == 0 || conn.wakeup.reader > 0);
        if h2_relay_has_capacity(conn) {
            for slot in conn.state.slots.len {
                let pending = conn.state.slots[slot]; // bce:elide
                if !pending.active { continue; }
                if pending.headers_done && (pending.end_stream || !pending.wait_for_body) {
                    ready = slot;
                    break;
                }
            }
        }
        if ready >= 0 {
            idle_deadline = 0;
            if !h2_dispatch_stream_ep(t, conn, ready, cfg, balancer, mw_state, pa, spool, stats, up_pool, ep_local, request, response, peer_local) { break; }
            input_steps++;
        } else {
            let has_local_input = conn.rx.len > 0 || tls_has_pending(t.tls_ssl);
            let input_ready = (input_steps > 0 || conn.relay_count > 0) &&
                (if can_park { has_local_input || client_read_ready } else { h2_input_ready(t, conn) });
            if !input_ready && (input_steps > 0 || (conn.relay_count > 0 && h2_relay_runnable(conn, direct_grpc))) {
                input_steps = 0;
                continue;
            }
            let deadline = if conn.relay_count > 0 { clock_ns() + 2000000 } else { 0 };
            let received = if can_park && !client_read_ready && !has_local_input { -2 }
                else { h2_receive(t, conn, deadline, 0, can_park) };
            if received == -2 || received == -3 { client_read_ready = false; }
            if park_state && can_park && (received == -2 || received == -3) {
                if input_steps > 0 || (conn.relay_count > 0 && h2_relay_runnable(conn, direct_grpc)) {
                    input_steps = 0;
                    continue;
                }
                if !other_conns && inbox_reader > 0 && !stop_requested() &&
                    (conn_cancel == 0 || !dial_cancel_requested(conn_cancel)) {
                    if shared_stats != 0 && (stats.proxied_requests != 0 || stats.rejected_requests != 0 ||
                        stats.upstream_errors != 0 || spool.recorded_count != 0) {
                        edge_stats_publish_local(shared_stats, stats, spool.recorded_count, cfg.metrics_enabled);
                        edge_stats_reset_local(stats);
                        spool.recorded_count = 0;
                    }
                    let now = clock_ns();
                    var poll_ms: i64 = 50;
                    if conn.relay_count > 0 {
                        idle_deadline = 0;
                        let nw = h2_relay_next_wake(conn, direct_grpc);
                        if nw > 0 { poll_ms = min(poll_ms, max(0, nw - now + 999999) / 1000000); }
                    } else {
                        if idle_deadline == 0 { idle_deadline = now + 30000000000; }
                        if now >= idle_deadline { break; }
                        poll_ms = min(poll_ms, max(0, idle_deadline - now + 999999) / 1000000);
                    }
                    poll_handles.clear();
                    poll_interests.clear();
                    poll_ready.clear();
                    direct_slot_idx.clear();
                    poll_handles.push(t.net_fd);
                    poll_interests.push(if received == -3 { 2 } else { 1 });
                    poll_handles.push(inbox_reader);
                    poll_interests.push(1);
                    var wakeup_poll_idx: i64 = -1;
                    if conn.wakeup.reader > 0 {
                        wakeup_poll_idx = poll_handles.len;
                        poll_handles.push(conn.wakeup.reader);
                        poll_interests.push(1);
                    }
                    if direct_grpc.dial.worker > 0 && direct_grpc.dial.wakeup.reader > 0 {
                        poll_handles.push(direct_grpc.dial.wakeup.reader);
                        poll_interests.push(1);
                    }
                    var dg_poll_idx: i64 = -1;
                    if direct_grpc.fd > 0 {
                        dg_poll_idx = poll_handles.len;
                        poll_handles.push(direct_grpc.fd);
                        poll_interests.push(if direct_grpc.tx_off < direct_grpc.tx.len { 3 } else { 1 });
                    }
                    let direct_poll_start = poll_handles.len;
                    for si in conn.relay_streams.len {
                        let s = conn.relay_streams[si];
                        if s.id != 0 && !s.cancelled && s.direct.phase > 0 && !s.direct.result_done &&
                            s.direct.events != 0 && s.http_upstream.transport.net_fd > 0 {
                            poll_handles.push(s.http_upstream.transport.net_fd);
                            poll_interests.push(s.direct.events);
                            direct_slot_idx.push(si);
                        }
                    }
                    poll_ready.clear();
                    poll_ready.resize(poll_handles.len, 0);
                    let polled = socket_poll_wait(poll_handles, poll_interests, poll_ready, poll_ms as! i32);
                    if conn_cancel != 0 && dial_cancel_requested(conn_cancel) { break; }
                    if stop_requested() && !conn.drain_notified { continue; }
                    if polled < 0 {
                        sleep_ms(1);
                        input_steps = 0;
                        direct_ready_mask = 0xffffffffffffffff;
                        client_read_ready = true;
                        wakeup_ready = true;
                        dg_read_ready = true;
                        continue;
                    }
                    if poll_ready[1] == 0 {
                        if polled > 0 {
                            client_read_ready = poll_ready[0] != 0;
                            wakeup_ready = wakeup_poll_idx >= 0 && poll_ready[wakeup_poll_idx] != 0;
                            dg_read_ready = dg_poll_idx >= 0 && poll_ready[dg_poll_idx] != 0;
                            var mask: u64 = 0;
                            for k in direct_slot_idx.len {
                                if poll_ready[direct_poll_start + k] != 0 {
                                    let si = direct_slot_idx[k];
                                    if si < 64 { mask = mask | ((1 as u64) << (si as u64)); }
                                }
                            }
                            direct_ready_mask = mask;
                        } else {
                            direct_ready_mask = 0xffffffffffffffff;
                            client_read_ready = true;
                            wakeup_ready = true;
                            dg_read_ready = true;
                        }
                        input_steps = 0;
                        continue;
                    }
                    if !use_local && direct_grpc.active_count > 0 {
                        direct_grpc.enabled = false;
                        conn.direct_grpc_enabled = false;
                        direct_ready_mask = 0xffffffffffffffff;
                        client_read_ready = true;
                        wakeup_ready = true;
                        dg_read_ready = true;
                        input_steps = 0;
                        continue;
                    }
                }
                if local_h2 && local_pools {
                    h2_local_save(conn, direct_grpc, false, local_pools, local_h2, park_state);
                } else {
                    h2_direct_grpc_close(conn.state, direct_grpc);
                    h2_save_session(conn, false, cfg, balancer, park_state);
                }
                suspended = true;
                return if received == -3 { 2 } else { 1 };
            }
            if received < 0 && received != -4 { break; }
            if received > 0 { idle_deadline = 0; }
            input_steps = if received > 0 { input_steps + 1 } else { 0 };
        }
    }
    if !conn.closed && !conn.drain_notified { h2_send_goaway(t, conn.last_stream, H2_ERR_NO_ERROR); }
    return 0;
}

fn serve_h2_connection_ex(
    t: Transport,
    pre_read: const u8[:],
    send_initial_settings: bool,
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    mw_state: MiddlewareState&,
    pa: PlatformAdmission&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    up_pool: UpstreamPool&,
) {
    let _ = serve_h2_connection_ep(t, pre_read, send_initial_settings, cfg, balancer, mw_state, pa, spool, stats, up_pool, "");
}

fn serve_h2_connection(
    t: Transport,
    pre_read: const u8[:],
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    mw_state: MiddlewareState&,
    pa: PlatformAdmission&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
) {
    var dummy_pool = UpstreamPool { .. };
    defer upstream_pool_close_all(dummy_pool);
    serve_h2_connection_ex(t, pre_read, true, cfg, balancer, mw_state, pa, spool, stats, dummy_pool);
}
