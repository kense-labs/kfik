import kgateway from "..";
import std;
import os;

fn main() {
    // 1. Hex, Base64, Base64URL, Bech32
    var hx: u8[>..] = [];
    kgateway::hex_encode("\x0f\xa5\xff", hx);
    assert(kgateway::bytes_eq(hx, "0fa5ff"));
    var hdec: u8[>..] = [];
    assert(kgateway::hex_decode("0FA5ff", hdec) && hdec.len == 3 && hdec[1] == 0xa5);

    var b64: u8[>..] = [];
    kgateway::b64_encode("hello!", b64);
    assert(kgateway::bytes_eq(b64, "aGVsbG8h"));
    var b64d: u8[>..] = [];
    assert(kgateway::b64_decode("aGVsbG8h", b64d) && kgateway::bytes_eq(b64d, "hello!"));

    var b64u: u8[>..] = [];
    kgateway::b64url_encode("\xfb\xff\x00", b64u);
    assert(kgateway::bytes_eq(b64u, "-_8A"));
    var b64ud: u8[>..] = [];
    assert(kgateway::b64url_decode("-_8A", b64ud) && b64ud.len == 3 && b64ud[0] == 0xfb);

    // Bech32 roundtrip using exact age identity from Rust age_v1.rs test
    var sec_raw: u8[>..] = [];
    assert(kgateway::bech32_decode(
        "AGE-SECRET-KEY-1R7G7V8J5PZHXRESCP9GP8TMW2A3QJAKNL02P8L7SX92PMEAAEQHQ5EH0U8",
        "AGE-SECRET-KEY-", true, false, sec_raw));
    assert(sec_raw.len == 32);
    var re_sec: u8[>..] = [];
    assert(kgateway::bech32_encode("age-secret-key-", sec_raw, true, re_sec));
    assert(kgateway::bytes_eq(re_sec, "AGE-SECRET-KEY-1R7G7V8J5PZHXRESCP9GP8TMW2A3QJAKNL02P8L7SX92PMEAAEQHQ5EH0U8"));
    // Mixed case must be rejected
    var bad_b32: u8[>..] = [];
    assert(!kgateway::bech32_decode(
        "age-SECRET-KEY-1R7G7V8J5PZHXRESCP9GP8TMW2A3QJAKNL02P8L7SX92PMEAAEQHQ5EH0U8",
        "AGE-SECRET-KEY-", true, false, bad_b32));

    // 2. Domain validators
    assert(kgateway::valid_id("maas.chat.create"));
    assert(!kgateway::valid_id("bad/id"));
    assert(kgateway::valid_urn("urn:plat:maas:model:test-model"));
    assert(!kgateway::valid_urn("not-a-urn"));
    assert(kgateway::valid_sha256_digest("sha256:b1a151a72b85b58226ec034cc9dc0e6287880ab7c62856a7834fc6a615abed5a"));
    assert(!kgateway::valid_sha256_digest("sha256:ABCD"));
    assert(kgateway::valid_secret_ref("urn:plat:vault:secret:openai-prod"));
    assert(!kgateway::valid_secret_ref("urn:plat:vault:secret:bad/slash"));
    assert(kgateway::valid_route_path("/v1/batches/{id}"));
    assert(!kgateway::valid_route_path("/v1//bad"));
    assert(!kgateway::valid_route_path("//"));
    assert(!kgateway::valid_route_path("/v1//"));
    assert(kgateway::valid_route_path("/v1/"));
    var uuid_norm: u8[>..] = [];
    assert(kgateway::canonical_uuid_str("1D4E2DB7-ECA6-40AD-9823-46102325729A", uuid_norm));
    assert(kgateway::bytes_eq(uuid_norm, "1d4e2db7-eca6-40ad-9823-46102325729a"));
    var uuid_nil: u8[>..] = [];
    assert(!kgateway::canonical_uuid_str("00000000-0000-0000-0000-000000000000", uuid_nil));

    // 3. Canonical JSON parity with src/control_plane/json.rs unit tests
    var c1: u8[>..] = [];
    assert(kgateway::canonicalize_json("{\"z\": [1, true], \"a\": \"Kense😀\\n\"}", c1));
    assert(kgateway::bytes_eq(c1, "{\"a\":\"Kense\\ud83d\\ude00\\n\",\"z\":[1,true]}"));

    var d1: u8[>..] = [];
    assert(kgateway::default_sorted_json("{\"b\": 2, \"a\": [1, 2]}", d1));
    assert(kgateway::bytes_eq(d1, "{\"a\": [1, 2], \"b\": 2}"));

    var p1: u8[>..] = [];
    assert(kgateway::pretty_json("{\"a\": [1]}", p1));
    assert(kgateway::bytes_eq(p1, "{\n  \"a\": [\n    1\n  ]\n}\n"));

    // 4. Domain events
    let ev = kgateway::DomainEvent {
        kind: kgateway::DomainEventKind.VaultProviderRegistered,
        aggregate_type: "vault_provider",
        aggregate_id: "vp-1",
        actor: "admin-key",
        occurred_at: "2026-12-05T00:00:00+00:00",
        detail_json: "{\"tenant\":\"t1\",\"status\":\"active\"}",
    };
    var ev_json: u8[>..] = [];
    assert(kgateway::domain_event_to_audit_json(ev, ev_json));
    assert(kgateway::find_bytes(ev_json, "\"event_type\":\"vault.provider.registered\"") >= 0);

    // 5. Formally verified kernel invariants (domain/verified_kernel.k)
    let w0 = kgateway::H2FlowWindow { avail: 65535 };
    let w1 = kgateway::h2_window_consume(w0, 16384);
    assert(w1.avail == 49151);
    let w2 = kgateway::h2_window_replenish(w1, 16384);
    assert(w2.avail == 65535);
    assert(kgateway::h2_next_odd_stream_id(1) == 3);
    assert(kgateway::h2_next_odd_stream_id(2147483645) == 2147483647);

    let loads_small: i64[4] = [30, 32, 0, 0];
    assert(kgateway::tunnel_select_worker(loads_small[..], 0, 48) == 0);
    let loads_full: i64[4] = [48, 48, 48, 48];
    assert(kgateway::tunnel_select_worker(loads_full[..], 2, 48) == 2);
    let loads_skew: i64[4] = [64, 64, 48, 49];
    assert(kgateway::tunnel_select_worker(loads_skew[..], 0, 48) == 2);

    assert(kgateway::pool_shard_for_hash(12345) == (12345 & 15));
    assert(kgateway::udp_can_admit_session(63, 64));
    assert(!kgateway::udp_can_admit_session(64, 64));
    assert(kgateway::tunnel_adaptive_spin(32, 0, true, true) == 8);
    assert(kgateway::tunnel_adaptive_spin(64, 0, true, true) == 2);
    assert(kgateway::tunnel_adaptive_spin(32, 1, true, true) == -6);
    assert(kgateway::pool_local_can_admit(127, 128));
    assert(!kgateway::pool_local_can_admit(128, 128));
    assert(kgateway::edge_accept_batch_cap(100, 64) == 64);
    assert(kgateway::edge_accept_batch_cap(12, 64) == 12);
    assert(kgateway::udp_effective_timeout_ms(0, 1000, 300000) == 1000);
    assert(kgateway::udp_effective_timeout_ms(500000, 1000, 300000) == 300000);
    assert(kgateway::udp_effective_timeout_ms(30000, 1000, 300000) == 30000);
    assert(kgateway::drain_udp_tail_open(100, 0, 1000000099, 2000000000));
    assert(!kgateway::drain_udp_tail_open(100, 0, 2000000100, 2000000000));
    assert(!kgateway::drain_udp_tail_open(100, 1000000100, 1000000100, 2000000000));
    assert(kgateway::drain_udp_tail_open(100, 1000000100, 1000000099, 2000000000));
    assert(kgateway::splice_pending_after_flush(65536, 16384) == 49152);
    let rem_ok, ok_debit = kgateway::budget_debit_checked(1000, 400);
    assert(ok_debit && rem_ok == 600);
    let rem_no, no_debit = kgateway::budget_debit_checked(1000, 1001);
    assert(!no_debit && rem_no == 1000);
    assert(kgateway::revocation_advance_gen(41) == 42);
    assert(kgateway::h2_direct_fd_can_register(15, 16));
    assert(!kgateway::h2_direct_fd_can_register(16, 16));

    // V21-V24 expanded verified contracts (router, balancer, HTTP/1.1 framing, H2/gRPC, tunnel/UDP, resilience)
    assert(kgateway::router_is_better_match(10, 5, 5, 100));
    assert(kgateway::router_is_better_match(10, 20, 10, 15));
    assert(!kgateway::router_is_better_match(10, 15, 10, 20));
    let d1, vm1 = kgateway::router_vm_stack_after_op(0, 0, 32);
    assert(vm1 && d1 == 1);
    let d2, vm2 = kgateway::router_vm_stack_after_op(1, 2, 32);
    assert(!vm2 && d2 == 1);
    let d3, vm3 = kgateway::router_vm_stack_after_op(2, 2, 32);
    assert(vm3 && d3 == 1);
    assert(kgateway::router_fast_kind_valid(4) && !kgateway::router_fast_kind_valid(9));
    assert(kgateway::router_order_index_valid(0, 1) && !kgateway::router_order_index_valid(1, 1));
    assert(kgateway::router_max_ops_admit(10, 5, 64));

    assert(kgateway::balancer_next_rr_cursor(0, 3) == 1);
    assert(kgateway::balancer_next_rr_cursor(2, 3) == 0);
    assert(kgateway::balancer_should_eject(3, 3) && !kgateway::balancer_should_eject(2, 3));
    assert(kgateway::balancer_can_recover(false, 1000, 1000) && !kgateway::balancer_can_recover(false, 1000, 999));
    assert(kgateway::balancer_strategy_code_valid(2) && !kgateway::balancer_strategy_code_valid(3));
    assert(kgateway::balancer_weight_effective(0) == 1 && kgateway::balancer_weight_effective(5) == 5);

    assert(kgateway::http1_framing_is_safe(true, false, 128, false, false, false));
    assert(!kgateway::http1_framing_is_safe(true, false, 128, true, false, true));   // CL+TE smuggling rejected
    assert(!kgateway::http1_framing_is_safe(true, true, 128, false, false, false));  // duplicate CL rejected
    assert(!kgateway::http1_framing_is_safe(false, false, 0, true, false, false));   // non-chunked TE rejected
    let csz, cok = kgateway::http1_chunk_accum_checked(16, 10, 65536);
    assert(cok && csz == 266);
    assert(kgateway::http1_single_shot_complete(64, 128, false, 64));
    assert(!kgateway::http1_single_shot_complete(64, 127, false, 64));
    assert(kgateway::http1_stats_should_flush(64, 100, 64, 5000000, false));
    assert(!kgateway::http1_stats_should_flush(10, 100, 64, 5000000, false));

    assert(kgateway::h2_peer_max_streams_clamped(250, 64) == 64);
    assert(kgateway::h2_peer_max_streams_clamped(0, 64) == 1);
    assert(kgateway::h2_frame_payload_in_bounds(0, 16, 25, 16384));
    assert(!kgateway::h2_frame_payload_in_bounds(0, 16, 24, 16384));
    assert(kgateway::h2_direct_grpc_can_fast_send(128, 256, 65535, 65535, 16384));
    assert(kgateway::h2_local_slot_valid(0, 8) && !kgateway::h2_local_slot_valid(8, 8));

    assert(kgateway::tunnel_batch_limit(300, 256) == 256);
    assert(kgateway::tunnel_worker_core_parity(3) == 1 && kgateway::tunnel_worker_core_parity(2) == 0);
    assert(kgateway::udp_batch_limit(100, 64) == 64);
    assert(kgateway::tunnel_fast_buf_fits(4096, 8192) && !kgateway::tunnel_fast_buf_fits(8193, 8192));

    assert(kgateway::token_bucket_refill_checked(80, 50, 100) == 100);
    let tb_rem, tb_ok = kgateway::token_bucket_take_checked(100, 40);
    assert(tb_ok && tb_rem == 60);
    assert(kgateway::retry_backoff_bounded(50, 4, 300) == 200);
    assert(kgateway::retry_backoff_bounded(500, 4, 1000) == 1000);
    assert(kgateway::tpm_budget_can_admit(900, 100, 1000) && !kgateway::tpm_budget_can_admit(901, 100, 1000));

    // Phase 5 v4 verified kernels: TLS SNI, H2 coalescing, resilience, inference, budgets, delegation, tunnel & balancer
    assert(kgateway::sni_record_limit(100, 50) == 55 && kgateway::sni_record_limit(50, 100) == 50);
    assert(kgateway::sni_handshake_len_valid(34) && !kgateway::sni_handshake_len_valid(33));
    let sn_next, sn_ok = kgateway::sni_field_advance_safe(43, 1, 32, 100);
    assert(sn_ok && sn_next == 76);
    let sn_bad_next, sn_bad_ok = kgateway::sni_field_advance_safe(90, 2, 20, 100);
    assert(!sn_bad_ok && sn_bad_next == 90);
    assert(kgateway::sni_ext_bounds_valid(80, 20, 100) && !kgateway::sni_ext_bounds_valid(81, 20, 100));
    assert(kgateway::sni_name_entry_valid(84, 11, 100) && !kgateway::sni_name_entry_valid(84, 0, 100));
    assert(kgateway::hostsni_route_is_better(10, 1, 5, 5, 3, 20));
    assert(kgateway::hostsni_route_is_better(10, 3, 5, 10, 2, 20));
    assert(!kgateway::hostsni_route_is_better(10, 2, 5, 10, 2, 5));

    assert(kgateway::h2_can_coalesce_response_frames(64, 512, 16384, 65535, 65535));
    assert(!kgateway::h2_can_coalesce_response_frames(64, 0, 16384, 65535, 65535));
    assert(!kgateway::h2_can_coalesce_response_frames(64, 16385, 16384, 65535, 65535));
    assert(kgateway::h2_coalesced_wire_len(64, 512) == 594);
    let pad_len, pad_ok = kgateway::h2_padded_payload_len(100, 9);
    assert(pad_ok && pad_len == 90);
    let _, pad_bad = kgateway::h2_padded_payload_len(5, 5);
    assert(!pad_bad);
    assert(kgateway::h2_stream_id_is_client_odd(1) && !kgateway::h2_stream_id_is_client_odd(2));
    assert(kgateway::h2_window_update_should_send(16384, 16384, false));
    assert(!kgateway::h2_window_update_should_send(16384, 16384, true));
    assert(kgateway::grpc_frame_bounds_valid(0, 100, 105, 4194304) && !kgateway::grpc_frame_bounds_valid(0, 100, 104, 4194304));
    assert(kgateway::hpack_dyn_entry_fits(2000, 2096, 4096) && !kgateway::hpack_dyn_entry_fits(2001, 2096, 4096));

    assert(kgateway::edge_conn_can_admit(10, 0) && kgateway::edge_conn_can_admit(9, 10) && !kgateway::edge_conn_can_admit(10, 10));
    assert(kgateway::scale_buffer_timeout_ms_checked(0) == 1 && kgateway::scale_buffer_timeout_ms_checked(30) == 30000);
    assert(kgateway::cb_is_open(5000, 4999) && !kgateway::cb_is_open(5000, 5000));
    assert(kgateway::cb_should_trip(3, 3) && !kgateway::cb_should_trip(2, 3));
    assert(kgateway::cb_open_until_checked(1000000, 5000) == 6000000);
    let rl_n1, rl_a1 = kgateway::rl_fixed_window_admit(9, 10, true);
    assert(rl_a1 && rl_n1 == 10);
    let rl_n2, rl_a2 = kgateway::rl_fixed_window_admit(10, 10, true);
    assert(!rl_a2 && rl_n2 == 10);
    let rl_n3, rl_a3 = kgateway::rl_fixed_window_admit(10, 10, false);
    assert(rl_a3 && rl_n3 == 1);
    assert(kgateway::ipv4_cidr_prefix_valid(24) && !kgateway::ipv4_cidr_prefix_valid(33));

    assert(kgateway::inference_inflight_can_admit(5, 10) && !kgateway::inference_inflight_can_admit(10, 10));
    assert(kgateway::inference_pressure_bp_clamped(50) == 5000 && kgateway::inference_pressure_bp_clamped(150) == 10000);
    assert(kgateway::inference_cand_score_better(100, 2, 5, 100, 3, 1));
    assert(kgateway::budget_tier_can_reserve(90, 10, 100) && !kgateway::budget_tier_can_reserve(91, 10, 100));
    assert(kgateway::budget_refund_checked(50, 20) == 30 && kgateway::budget_refund_checked(50, 80) == 0);
    assert(kgateway::delegation_depth_valid(3, 3) && !kgateway::delegation_depth_valid(4, 3));
    assert(kgateway::delegation_ttl_valid(900, 900) && !kgateway::delegation_ttl_valid(901, 900));
    assert(kgateway::delegation_child_narrowed(3, 2, 1000, 900) && !kgateway::delegation_child_narrowed(2, 2, 1000, 900));
    assert(kgateway::tunnel_should_unpin_affinity(64, 48) && !kgateway::tunnel_should_unpin_affinity(32, 48));
    assert(kgateway::tunnel_reply_first_enabled(32, 24) && !kgateway::tunnel_reply_first_enabled(24, 24));
    assert(kgateway::http1_header_count_valid(63, 64) && !kgateway::http1_header_count_valid(64, 64));
    assert(kgateway::edge_balancer_fast_skip_safe(1, false, false) && !kgateway::edge_balancer_fast_skip_safe(2, false, false));

    assert(kgateway::h2_settings_frame_len_valid(18) && !kgateway::h2_settings_frame_len_valid(7));
    assert(kgateway::h2_continuation_flood_ok(31, 32) && !kgateway::h2_continuation_flood_ok(32, 32));
    assert(kgateway::h2_rst_stream_budget_ok(99, 100) && !kgateway::h2_rst_stream_budget_ok(100, 100));
    assert(kgateway::h2_header_list_size_ok(60000, 5536, 65536) && !kgateway::h2_header_list_size_ok(60000, 5537, 65536));
    assert(kgateway::h2_goaway_stream_admissible(5, 5, true) && !kgateway::h2_goaway_stream_admissible(7, 5, true));
    assert(kgateway::hpack_int_prefix_mask(5) == 31 && kgateway::hpack_int_prefix_mask(8) == 255);
    assert(kgateway::hpack_ring_slot_index(14, 5, 16) == 3);

    assert(kgateway::ws_control_frame_len_valid(0x9, 125) && !kgateway::ws_control_frame_len_valid(0x9, 126));
    assert(kgateway::ws_close_code_valid(1000) && !kgateway::ws_close_code_valid(1005));
    assert(kgateway::ws_frame_header_bytes(100, true) == 6 && kgateway::ws_frame_header_bytes(70000, false) == 10);
    let wsf_n, wsf_ok = kgateway::ws_fragment_accum_ok(1000, 500, 2000);
    assert(wsf_ok && wsf_n == 1500);
    let _, wsf_bad = kgateway::ws_fragment_accum_ok(1500, 501, 2000);
    assert(!wsf_bad);
    assert(kgateway::ws_mask_key_offset(7) == 3);

    assert(kgateway::openai_total_tokens_checked(120, 45) == 165);
    assert(kgateway::openai_tpm_settle_delta(100, 60) == -40);
    assert(kgateway::openai_kv_affinity_slot(12345, 4) == 1);
    assert(kgateway::openai_sse_chunk_within_cap(1024, 512, 4096) && !kgateway::openai_sse_chunk_within_cap(4000, 100, 4096));
    assert(kgateway::openai_retry_after_clamped(0) == 1 && kgateway::openai_retry_after_clamped(9999) == 3600);

    assert(kgateway::health_hysteresis_next(true, 0, 2, 2, 3) && !kgateway::health_hysteresis_next(true, 0, 3, 2, 3));
    assert(kgateway::health_hysteresis_next(false, 2, 0, 2, 3) && !kgateway::health_hysteresis_next(false, 1, 0, 2, 3));
    assert(kgateway::reload_gen_advance(41) == 42);
    assert(kgateway::reload_drain_deadline_checked(1000, 50) == 50001000);
    assert(kgateway::weighted_revision_slot(105, 100) == 5);
    assert(kgateway::weighted_revision_select_two(19, 20, 80) == 0 && kgateway::weighted_revision_select_two(20, 20, 80) == 1);

    assert(kgateway::audit_chain_seq_next(10, 11) && !kgateway::audit_chain_seq_next(10, 12));
    assert(kgateway::revocation_freshness_ok(5000, 4000, 1000) && !kgateway::revocation_freshness_ok(5001, 4000, 1000));
    assert(kgateway::http1_header_bytes_ok(65532, 4, 65536) && !kgateway::http1_header_bytes_ok(65533, 4, 65536));
    assert(kgateway::http1_uri_len_valid(1024, 16384) && !kgateway::http1_uri_len_valid(0, 16384));
    assert(kgateway::http1_body_limit_ok(100, 100) && !kgateway::http1_body_limit_ok(101, 100));
    assert(kgateway::http1_keepalive_requests_ok(999, 1000) && !kgateway::http1_keepalive_requests_ok(1000, 1000));

    assert(kgateway::quic_varint_encoded_len(63) == 1 && kgateway::quic_varint_encoded_len(64) == 2);
    assert(kgateway::quic_varint_encoded_len(16384) == 4 && kgateway::quic_varint_encoded_len(1073741824) == 8);
    assert(kgateway::quic_varint_prefix_len(0x3f) == 1 && kgateway::quic_varint_prefix_len(0x40) == 2);
    assert(kgateway::quic_varint_prefix_len(0x80) == 4 && kgateway::quic_varint_prefix_len(0xc0) == 8);
    assert(kgateway::quic_varint_fits_buf(10, 4, 14) && !kgateway::quic_varint_fits_buf(11, 4, 14));
    assert(kgateway::h3_frame_payload_fits(2, 100, 102, 65536) && !kgateway::h3_frame_payload_fits(2, 100, 101, 65536));
    assert(kgateway::h3_frame_type_is_reserved_h2(2) && kgateway::h3_frame_type_is_reserved_h2(9) && !kgateway::h3_frame_type_is_reserved_h2(4));
    assert(kgateway::h3_grease_frame_type(0) == 33 && kgateway::h3_grease_frame_type(1) == 64 && kgateway::h3_grease_frame_type(2) == 95);
    assert(kgateway::h3_setting_id_is_reserved_h2(2) && kgateway::h3_setting_id_is_reserved_h2(5) && !kgateway::h3_setting_id_is_reserved_h2(6));
    assert(kgateway::h3_control_frame_allowed(4, false) && !kgateway::h3_control_frame_allowed(7, false));
    assert(kgateway::h3_control_frame_allowed(7, true) && !kgateway::h3_control_frame_allowed(4, true) && !kgateway::h3_control_frame_allowed(0, true));
    assert(kgateway::h3_request_frame_allowed(0) && kgateway::h3_request_frame_allowed(1) && !kgateway::h3_request_frame_allowed(4));
    assert(kgateway::h3_qpack_static_index_valid(0) && kgateway::h3_qpack_static_index_valid(98) && !kgateway::h3_qpack_static_index_valid(99));
    assert(kgateway::h3_qpack_ric_valid(0, 0) && !kgateway::h3_qpack_ric_valid(1, 0) && kgateway::h3_qpack_ric_valid(5, 4096));
    assert(kgateway::h3_stream_id_is_client_bidi(0) && kgateway::h3_stream_id_is_client_bidi(4) && !kgateway::h3_stream_id_is_client_bidi(2));
    assert(kgateway::h3_stream_id_is_client_uni(2) && kgateway::h3_stream_id_is_client_uni(6) && !kgateway::h3_stream_id_is_client_uni(0));
    assert(kgateway::h3_active_streams_can_admit(63, 64) && !kgateway::h3_active_streams_can_admit(64, 64));
    assert(kgateway::h3_goaway_next_stream_id(-4) == 0 && kgateway::h3_goaway_next_stream_id(0) == 4 && kgateway::h3_goaway_next_stream_id(8) == 12);
    assert(kgateway::h3_conn_admit_cap(0, 0, 512) && kgateway::h3_conn_admit_cap(9, 10, 512) && !kgateway::h3_conn_admit_cap(10, 10, 512));

    print("PASS: domain_test");
}
