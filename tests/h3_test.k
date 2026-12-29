import kgateway from "..";
import std;
import slice_pool;

fn test_quic_varint_roundtrip() {
    let vals: u64[10] = [
        0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824, 999999999999, 4611686018427387903,
    ];
    let expected_lens: i64[10] = [1, 1, 1, 2, 2, 4, 4, 8, 8, 8];
    for i in 10 {
        var buf: u8[>..] = [];
        assert(kgateway::h3_varint_encode(buf, vals[i]));
        assert(buf.len == expected_lens[i]);
        // Truncated buffer returns 0 (need more bytes).
        if buf.len > 1 {
            var tv: u64 = 0;
            var tn: i64 = 0;
            assert(kgateway::h3_varint_decode(buf[..buf.len - 1], 0, tv, tn) == 0);
        }
        var dec: u64 = 0;
        var next_p: i64 = 0;
        assert(kgateway::h3_varint_decode(buf, 0, dec, next_p) == 1);
        assert(dec == vals[i]);
        assert(next_p == expected_lens[i]);
    }
    var over: u8[>..] = [];
    assert(!kgateway::h3_varint_encode(over, 4611686018427387904));
}

fn test_h3_frame_and_settings_validation() {
    var wire: u8[>..] = [];
    kgateway::h3_build_server_control_prelude(wire);
    // Stream type 0x00 (control)
    var stype: u64 = 99;
    var p: i64 = 0;
    assert(kgateway::h3_varint_decode(wire, 0, stype, p) == 1);
    assert(stype == 0);
    // First frame MUST be SETTINGS (0x04) with valid payload
    var ftype: u64 = 0;
    var poff: i64 = 0;
    var plen: i64 = 0;
    var next_p: i64 = 0;
    assert(kgateway::h3_frame_peek(wire, p, ftype, poff, plen, next_p) == 1);
    assert(ftype == 4);
    assert(next_p == wire.len);
    assert(kgateway::h3_validate_settings_payload(wire[poff..poff + plen]));
    // Truncated frame returns 0
    assert(kgateway::h3_frame_peek(wire[..wire.len - 1], p, ftype, poff, plen, next_p) == 0);

    // Reserved HTTP/2 setting ID 0x02 (ENABLE_PUSH) must fail
    var bad_h2: u8[>..] = [];
    assert(kgateway::h3_varint_encode(bad_h2, 0x02));
    assert(kgateway::h3_varint_encode(bad_h2, 0));
    assert(!kgateway::h3_validate_settings_payload(bad_h2));

    // Duplicate setting ID must fail
    var dup: u8[>..] = [];
    assert(kgateway::h3_varint_encode(dup, 0x06));
    assert(kgateway::h3_varint_encode(dup, 1024));
    assert(kgateway::h3_varint_encode(dup, 0x06));
    assert(kgateway::h3_varint_encode(dup, 2048));
    assert(!kgateway::h3_validate_settings_payload(dup));

    // GREASE setting ID (0x21 = 33) is valid
    var grease_s: u8[>..] = [];
    assert(kgateway::h3_varint_encode(grease_s, 0x21));
    assert(kgateway::h3_varint_encode(grease_s, 42));
    assert(kgateway::h3_validate_settings_payload(grease_s));

    // GOAWAY frame encoding + next client bidi stream ID monotonicity
    var goaway: u8[>..] = [];
    let next_sid = kgateway::h3_goaway_next_stream_id(12);
    assert(next_sid == 16);
    assert(kgateway::h3_append_goaway(goaway, next_sid as u64));
    assert(kgateway::h3_frame_peek(goaway, 0, ftype, poff, plen, next_p) == 1);
    assert(ftype == 7 && next_p == goaway.len);
    var go_sid: u64 = 0;
    var go_next: i64 = 0;
    assert(kgateway::h3_varint_decode(goaway[poff..poff + plen], 0, go_sid, go_next) == 1);
    assert(go_sid == 16);
    assert(kgateway::h3_conn_admit_cap(0, 4, 512) && !kgateway::h3_conn_admit_cap(4, 4, 512));
}

fn test_qpack_request_decode_and_reject() {
    var huff: kgateway::HpackHuffNode[>..] = [];
    kgateway::hpack_huff_tree_init(huff);
    var req = kgateway::HttpMessage { .. };

    // Valid QPACK request:
    // Prefix: RIC=0, DeltaBase=0
    // Static indexed: :method=POST (idx 20), :scheme=https (idx 23)
    // Literal w/ static name ref: :authority (idx 0) = "api.example.com", :path (idx 1) = "/v1/echo?x=1"
    // Literal w/ literal name (>7 bytes to test 3-bit prefix continuation): "x-kfik-h3-test" = "ok"
    var blk: u8[>..] = [];
    blk.push(0x00);
    blk.push(0x00);
    blk.push(0xC0 | 20); // :method POST
    blk.push(0xC0 | 23); // :scheme https
    kgateway::h3_qpack_encode_prefixed_int(blk, 0x50, 4, 0); // :authority
    kgateway::h3_qpack_encode_prefixed_int(blk, 0x00, 7, 15);
    blk.append("api.example.com");
    kgateway::h3_qpack_encode_prefixed_int(blk, 0x50, 4, 1); // :path
    kgateway::h3_qpack_encode_prefixed_int(blk, 0x00, 7, 12);
    blk.append("/v1/echo?x=1");
    kgateway::h3_qpack_encode_literal(blk, "x-kfik-h3-test", "ok");

    assert(kgateway::h3_qpack_decode_request_headers(huff, blk, req));
    assert(kgateway::bytes_eq(kgateway::msg_str(req, req.method), "POST"));
    assert(kgateway::bytes_eq(kgateway::msg_str(req, req.path), "/v1/echo"));
    assert(kgateway::bytes_eq(kgateway::msg_str(req, req.query), "x=1"));
    assert(kgateway::bytes_eq(kgateway::msg_str(req, req.version), "HTTP/3"));
    assert(req.is_http3);
    let h_host, has_host = kgateway::msg_header(req, "host");
    assert(has_host && kgateway::bytes_eq(h_host, "api.example.com"));
    let h_custom, has_custom = kgateway::msg_header(req, "x-kfik-h3-test");
    assert(has_custom && kgateway::bytes_eq(h_custom, "ok"));

    // Reject RIC > 0 when dynamic table capacity == 0
    var bad_ric: u8[>..] = [];
    bad_ric.push(0x01);
    bad_ric.push(0x00);
    bad_ric.push(0xC0 | 17);
    bad_ric.push(0xC0 | 1);
    assert(!kgateway::h3_qpack_decode_request_headers(huff, bad_ric, req));

    // Reject uppercase header name (RFC 9114 §4.2)
    var bad_upper: u8[>..] = [];
    bad_upper.push(0x00);
    bad_upper.push(0x00);
    bad_upper.push(0xC0 | 17);
    bad_upper.push(0xC0 | 1);
    kgateway::h3_qpack_encode_literal(bad_upper, "X-Bad", "1");
    assert(!kgateway::h3_qpack_decode_request_headers(huff, bad_upper, req));

    // Reject connection-specific header in HTTP/3
    var bad_conn: u8[>..] = [];
    bad_conn.push(0x00);
    bad_conn.push(0x00);
    bad_conn.push(0xC0 | 17);
    bad_conn.push(0xC0 | 1);
    kgateway::h3_qpack_encode_literal(bad_conn, "connection", "keep-alive");
    assert(!kgateway::h3_qpack_decode_request_headers(huff, bad_conn, req));
}

fn test_qpack_response_encode() {
    var resp = kgateway::HttpMessage { .. };
    resp.status_code = 200;
    resp.h_names.push(kgateway::arena_push(resp.buf, "Content-Type"));
    resp.h_vals.push(kgateway::arena_push(resp.buf, "application/json"));
    resp.h_names.push(kgateway::arena_push(resp.buf, "Connection"));
    resp.h_vals.push(kgateway::arena_push(resp.buf, "keep-alive"));
    resp.body = kgateway::arena_push(resp.buf, "{\"ok\":true}");

    var out: u8[>..] = [];
    kgateway::h3_qpack_encode_response(resp, "x-request-id: req-1\r\n", out, true, -1);
    assert(out.len > 6);
    assert(out[0] == 0x00 && out[1] == 0x00); // RIC=0, DeltaBase=0
    assert(out[2] == (0xC0 | 25)); // static :status 200
    // Hop-by-hop "connection" must be stripped
    assert(kgateway::find_bytes(out, "connection", 0) < 0);
    assert(kgateway::find_bytes(out, "content-type", 0) >= 0);
    assert(kgateway::find_bytes(out, "x-request-id", 0) >= 0);

    // Non-static status code (e.g. 429) must encode via static name ref + literal "429"
    resp.status_code = 429;
    kgateway::h3_qpack_encode_response(resp, "", out, true, -1);
    assert(kgateway::find_bytes(out, "429", 0) >= 0);
    assert(kgateway::find_bytes(out, "\x03429", 0) >= 0);
    kgateway::h3_qpack_encode_response(resp, "Content-Length: 999\r\n", out, false, 4194304);
    assert(kgateway::find_bytes(out, "999", 0) < 0);
    assert(kgateway::find_bytes(out, "\x54\x074194304", 0) >= 0);
    out.clear();
    kgateway::h3_qpack_encode_decimal(out, 9223372036854775807);
    assert(out.len == 20 && out[0] == 19 && kgateway::bytes_eq(out[1..], "9223372036854775807"));

    var trailers: u8[>..] = [];
    kgateway::h3_qpack_encode_trailers("grpc-status: 0\r\ngrpc-message: ok\r\n", trailers);
    assert(trailers.len > 2 && trailers[0] == 0x00 && trailers[1] == 0x00);
    assert(kgateway::find_bytes(trailers, "grpc-status", 0) >= 0);
    assert(kgateway::find_bytes(trailers, "grpc-message", 0) >= 0);
}

fn test_h3_config_validation() {
    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];

    // Fail-closed: protocol = "http3" without TLS cert/key must fail
    let no_tls_h3 = "entrypoints \"h3\" { address = \"127.0.0.1:8443\" protocol = \"http3\" }\nservices \"s\" { load_balancer { servers = [{ url = \"http://127.0.0.1:9001\" }] } }\nrouters \"r\" { rule = \"PathPrefix(`/`)\" service = \"s\" entrypoints = [\"h3\"] }\n";
    assert(!kgateway::parse_and_validate_gateway_config(no_tls_h3, cfg, err));
    assert(kgateway::find_bytes(err, "TLS", 0) >= 0);

    // Fail-closed: http3 = true without TLS must fail
    kgateway::gateway_config_reset(cfg);
    err.clear();
    let no_tls_dual = "entrypoints \"web\" { address = \"127.0.0.1:8443\" http3 = true }\nservices \"s\" { load_balancer { servers = [{ url = \"http://127.0.0.1:9001\" }] } }\nrouters \"r\" { rule = \"PathPrefix(`/`)\" service = \"s\" entrypoints = [\"web\"] }\n";
    assert(!kgateway::parse_and_validate_gateway_config(no_tls_dual, cfg, err));

    // Fail-closed: udp + http3 = true must fail
    kgateway::gateway_config_reset(cfg);
    err.clear();
    let bad_udp_h3 = "entrypoints \"u\" { address = \"127.0.0.1:8443\" protocol = \"udp\" http3 = true tls { cert_file = \"a.crt\" key_file = \"a.key\" } }\nservices \"s\" { load_balancer { servers = [{ url = \"http://127.0.0.1:9001\" }] } }\n";
    assert(!kgateway::parse_and_validate_gateway_config(bad_udp_h3, cfg, err));

    // Valid standalone HTTP/3 with TLS
    kgateway::gateway_config_reset(cfg);
    err.clear();
    let ok_h3 = "entrypoints \"h3\" { address = \"127.0.0.1:8443\" protocol = \"http3\" tls { cert_file = \"a.crt\" key_file = \"a.key\" } }\nservices \"s\" { load_balancer { servers = [{ url = \"http://127.0.0.1:9001\" }] } }\nrouters \"r\" { rule = \"PathPrefix(`/`)\" service = \"s\" entrypoints = [\"h3\"] }\n";
    assert(kgateway::parse_and_validate_gateway_config(ok_h3, cfg, err));
    assert(cfg.entrypoints.len == 1);
    assert(kgateway::bytes_eq(kgateway::cfg_str(cfg, cfg.entrypoints[0].protocol), "http3"));

    // Valid dual-stack HTTPS + HTTP/3 in ACL and JSON
    kgateway::gateway_config_reset(cfg);
    err.clear();
    let ok_dual = "entrypoints \"web\" { address = \"127.0.0.1:8443\" http3 = true tls { cert_file = \"a.crt\" key_file = \"a.key\" } }\nservices \"s\" { load_balancer { servers = [{ url = \"http://127.0.0.1:9001\" }] } }\nrouters \"r\" { rule = \"PathPrefix(`/`)\" service = \"s\" entrypoints = [\"web\"] }\n";
    assert(kgateway::parse_and_validate_gateway_config(ok_dual, cfg, err));
    assert(cfg.entrypoints[0].http3);

    kgateway::gateway_config_reset(cfg);
    err.clear();
    let ok_json = "{\"entrypoints\":{\"web\":{\"address\":\"127.0.0.1:8443\",\"http3\":true,\"tls\":{\"cert_file\":\"a.crt\",\"key_file\":\"a.key\"}}},\"services\":{\"s\":{\"servers\":[{\"url\":\"http://127.0.0.1:9001\"}]}},\"routers\":{\"r\":{\"rule\":\"PathPrefix(`/`)\",\"service\":\"s\",\"entrypoints\":[\"web\"]}}}";
    assert(kgateway::parse_and_validate_gateway_config(ok_json, cfg, err));
    assert(cfg.entrypoints[0].http3);
}

fn test_h3_connection_hints() {
    var pool = slice_pool<u8> { .. };
    var ws = kgateway::H3WorkerState { pool: pool, .. };
    ws.conns.push(kgateway::H3Conn { id: 5, .. });
    ws.conns.push(kgateway::H3Conn { id: 9, .. });
    ws.conns.push(kgateway::H3Conn { id: 12, .. });
    assert(kgateway::h3_find_conn(ws, 9, 1) == 1);
    assert(kgateway::h3_find_conn(ws, 12, 0) == 2);
    assert(kgateway::h3_find_conn(ws, 5, -1) == 0);
    ws.conns[1] = ws.conns[2];
    let _ = ws.conns.pop();
    assert(kgateway::h3_find_conn(ws, 12, 2) == 1);
    assert(kgateway::h3_find_conn(ws, 9, 1) == -1);
}

fn test_streamed_origin_splits() {
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let chunks = "5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Note: end\r\n\r\n";
    for cut in (chunks.len + 1) {
        var wire: u8[>..] = [];
        wire.append(head);
        wire.append(chunks[..cut]);
        var decoder = kgateway::StreamBodyDecoder { offset: head.len, chunked: true, remaining: 0, .. };
        var output: u8[>..] = [];
        var trailers: u8[>..] = [];
        var finished = false;
        var resumed = false;
        for _ in 8 {
            var data = kgateway::Span { .. };
            let step = kgateway::stream_body_next_capture(decoder, wire, resumed, data, trailers);
            if step == kgateway::STREAM_BODY_END {
                finished = true;
                break;
            }
            if step == kgateway::STREAM_BODY_MORE {
                assert(!resumed);
                kgateway::stream_body_compact(decoder, wire);
                assert(decoder.offset == 0);
                wire.append(chunks[cut..]);
                resumed = true;
                continue;
            }
            assert(step == kgateway::STREAM_BODY_DATA && data.len > 0);
            output.append(kgateway::span_slice(wire, data));
        }
        assert(finished && decoder.offset == wire.len);
        assert(kgateway::bytes_eq(output, "hello world"));
        assert(kgateway::bytes_eq(trailers, "X-Note: end\r\n"));
        kgateway::stream_body_compact(decoder, wire);
        assert(decoder.offset == 0 && wire.len == 0);
    }
    var wire: u8[>..] = [];
    wire.append("abc0123456789");
    var decoder = kgateway::StreamBodyDecoder { offset: 3, .. };
    kgateway::stream_body_compact(decoder, wire);
    assert(kgateway::bytes_eq(wire, "0123456789"));
}

fn main() {
    test_streamed_origin_splits();
    test_h3_connection_hints();
    test_quic_varint_roundtrip();
    test_h3_frame_and_settings_validation();
    test_qpack_request_decode_and_reject();
    test_qpack_response_encode();
    test_h3_config_validation();
    print("PASS: h3_test");
}
