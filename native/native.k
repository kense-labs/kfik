namespace kgateway;

// Error reporting
extern fn native_last_error(out: u8[>..]&) = "kgw_last_error";

// Platform / clock / signal / UUID utilities
extern fn openssl_version_num() -> i64 = "kgw_openssl_version_num";
extern fn sqlite_version_num() -> i32 = "kgw_sqlite_version_num";
extern fn linux_musl() -> bool = "kgw_linux_musl";
extern fn install_signal_handlers() = "kgw_install_signal_handlers";
extern fn stop_requested() -> bool = "kgw_stop_requested";
extern fn reload_requested() -> bool = "kgw_reload_requested";
extern fn peer_ip(net_handle: i64, out: u8[>..]&) -> bool = "kgw_peer_ip";
extern fn now_unix_us() -> i64 = "kgw_now_unix_us";
extern fn format_rfc3339(unix_us: i64, out: u8[>..]&) = "kgw_format_rfc3339";
extern fn uuid_v4(out: u8[>..]&) -> bool = "kgw_uuid_v4";
extern fn uuid_v5(namespace_uuid: const u8[:], name: const u8[:], out: u8[>..]&) -> bool = "kgw_uuid_v5";
extern fn chmod_private(path: const u8[:]) -> bool = "kgw_chmod_private";
extern fn hard_link(src: const u8[:], dst: const u8[:]) -> bool = "kgw_hard_link";
extern fn sync_path(path: const u8[:]) -> bool = "kgw_sync_path";
extern fn kubeconfig_json(raw: const u8[:], out: u8[>..]&) -> bool = "kgw_kubeconfig_json";
extern fn make_private_temp_dir(parent: const u8[:], out: u8[>..]&) -> bool = "kgw_make_private_temp_dir";
extern fn private_writer_open(path: const u8[:]) -> i64 = "kgw_private_writer_open";
extern fn private_writer_write(handle: i64, data: const u8[:]) -> bool = "kgw_private_writer_write";
extern fn private_writer_close(handle: i64, durable: bool) -> bool = "kgw_private_writer_close";
extern fn read_private_state(path: const u8[:], limit: i64, out: u8[>..]&) -> i32 = "kgw_read_private_state";
extern fn write_private_state(path: const u8[:], data: const u8[:]) -> i32 = "kgw_write_private_state";
extern fn append_private_state(path: const u8[:], offset: i64, data: const u8[:]) -> i32 = "kgw_append_private_state";
extern fn snapshot_generation_get() -> i64 = "kgw_snapshot_generation_get";
extern fn snapshot_generation_publish(generation: i64) = "kgw_snapshot_generation_publish";
extern fn stream_drain_deadline() -> i64 = "kgw_stream_drain_deadline";
extern fn stream_drain_publish(deadline_ns: i64) = "kgw_stream_drain_publish";
extern fn socket_peer_closed(net_handle: i64) -> bool = "kgw_socket_peer_closed";
extern fn tcp_quick_ack(net_handle: i64) = "kgw_tcp_quick_ack";
extern fn dial_cancel_new() -> u64 = "kgw_dial_cancel_new";
extern fn dial_cancel_attach(cancel: u64, socket_handle: i64) -> bool = "kgw_dial_cancel_attach";
extern fn dial_cancel_attach_borrowed(cancel: u64, socket_handle: i64) -> bool = "kgw_dial_cancel_attach_borrowed";
extern fn dial_cancel_request(cancel: u64) = "kgw_dial_cancel_request";
extern fn dial_cancel_requested(cancel: u64) -> bool = "kgw_dial_cancel_requested";
extern fn dial_cancel_detach(cancel: u64) = "kgw_dial_cancel_detach";
extern fn dial_cancel_free(cancel: u64) = "kgw_dial_cancel_free";
extern fn tcp_connect_cancellable(host: const u8[:], port: i32, connect_timeout_ms: i64, deadline_ns: i64,
    cancel: u64,
) -> i64 = "kgw_tcp_connect_cancellable";
extern fn tcp_connect_until(host: const u8[:], port: i32, connect_timeout_ms: i64, request_deadline_ns: i64) -> i64 = "kgw_tcp_connect_until";
extern fn tcp_connect_interruptible(host: const u8[:], port: i32) -> i64 = "kgw_tcp_connect_interruptible";
extern fn platform_budget_enter() = "kgw_platform_budget_enter";
extern fn platform_budget_leave() = "kgw_platform_budget_leave";
extern fn platform_budget_available() -> bool = "kgw_platform_budget_available";
extern fn platform_budget_disable() = "kgw_platform_budget_disable";
extern fn ip_rule_valid(rule: const u8[:]) -> bool = "kgw_ip_rule_valid";
extern fn ip_rule_matches(peer: const u8[:], rule: const u8[:]) -> bool = "kgw_ip_rule_matches";
extern fn zlib_compress(data: const u8[:], is_gzip: bool, level: i32, out: u8[>..]&) -> bool = "kgw_zlib_compress";
extern fn brotli_compress(data: const u8[:], quality: i32, out: u8[>..]&) -> bool = "kgw_brotli_compress";
extern fn zlib_decompress(data: const u8[:], is_gzip: bool, out: u8[>..]&) -> bool = "kgw_zlib_decompress";

// Crypto primitives (OpenSSL 4)
extern fn sha256_raw(data: const u8[:], out: u8[>..]&) -> bool = "kgw_sha256_raw";
extern fn wire_available() -> bool = "kgw_wire_available";
extern fn wire_open(config: const u8[:], error: u8[>..]&) -> u64 = "kgw_wire_open";
extern fn wire_close(engine: u64) = "kgw_wire_close";
extern fn wire_upstream(url: const u8[:], out: u8[>..]&) -> bool = "kgw_wire_upstream";
extern fn wire_inspect(engine: u64, prior: u64, agent: const u8[:], path: const u8[:], body: const u8[:],
    output: u8[>..]&, reason: u8[>..]&, trace: u8[>..]&, blocked: bool&) -> u64 = "kgw_wire_inspect";
extern fn wire_result_free(result: u64) = "kgw_wire_result_free";
extern fn acme_account_keygen(out: u8[>..]&) -> bool = "kgw_acme_account_keygen";
extern fn acme_account_open(der: const u8[:], xy: u8[>..]&) -> u64 = "kgw_acme_account_open";
extern fn acme_account_close(handle: u64) = "kgw_acme_account_close";
extern fn acme_account_sign(handle: u64, data: const u8[:], out: u8[>..]&) -> bool = "kgw_acme_account_sign";
extern fn acme_csr(domains: const u8[:], der: u8[>..]&, key: u8[>..]&) -> bool = "kgw_acme_csr";
extern fn acme_certificate_expiry(cert: const u8[:], key: const u8[:], domains: const u8[:]) -> i64 = "kgw_acme_certificate_expiry";
extern fn tls_thread_stop() = "kgw_tls_thread_stop";
extern fn tls_server_ctx_from_pem(cert: const u8[:], key: const u8[:], ca: const u8[:]) -> u64 = "kgw_tls_server_ctx_from_pem";
extern fn acme_challenges_new() -> u64 = "kgw_acme_challenges_new";
extern fn acme_challenges_free(handle: u64) = "kgw_acme_challenges_free";
extern fn acme_challenges_reset(handle: u64, epoch: i64) = "kgw_acme_challenges_reset";
extern fn acme_challenges_epoch(handle: u64) -> i64 = "kgw_acme_challenges_epoch";
extern fn acme_challenge_set(handle: u64, epoch: i64, token: const u8[:], authorization: const u8[:]) -> bool = "kgw_acme_challenge_set";
extern fn acme_challenge_get(handle: u64, token: const u8[:], out: u8[>..]&) -> i32 = "kgw_acme_challenge_get";
extern fn acme_read_state(path: const u8[:], limit: i64, out: u8[>..]&) -> i32 = "kgw_acme_read_state";
extern fn acme_write_state(path: const u8[:], data: const u8[:]) -> i32 = "kgw_acme_write_state";
extern fn sha256_hex(data: const u8[:], out: u8[>..]&) -> bool = "kgw_sha256_hex";
extern fn file_sha256_hex(path: const u8[:], out: u8[>..]&) -> bool = "kgw_file_sha256_hex";
extern fn hmac_sha256(key: const u8[:], data: const u8[:], out: u8[>..]&) -> bool = "kgw_hmac_sha256";
extern fn hkdf_sha256_32(ikm: const u8[:], salt: const u8[:], info: const u8[:], out: u8[>..]&) -> bool = "kgw_hkdf_sha256_32";
extern fn random_bytes(n: i64, out: u8[>..]&) -> bool = "kgw_random_bytes";
extern fn ct_eq(a: const u8[:], b: const u8[:]) -> bool = "kgw_ct_eq";

extern fn ed25519_keygen(out_priv_pem: u8[>..]&, out_pub_pem: u8[>..]&) -> bool = "kgw_ed25519_keygen";
extern fn ed25519_pubkey_from_priv_pem(priv_pem: const u8[:], out_pub_pem: u8[>..]&) -> bool = "kgw_ed25519_pubkey_from_priv_pem";
extern fn ed25519_pubkey_from_der(spki_der: const u8[:], out_pub_pem: u8[>..]&) -> bool = "kgw_ed25519_pubkey_from_der";
extern fn ed25519_sign_pem(priv_pem: const u8[:], msg: const u8[:], out_sig: u8[>..]&) -> bool = "kgw_ed25519_sign_pem";
extern fn ed25519_verify_pem(pub_pem: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool = "kgw_ed25519_verify_pem";
extern fn ed25519_validate_public_pem(pub_pem: const u8[:]) -> bool = "kgw_ed25519_validate_public_pem";

extern fn x25519_keygen(out_secret32: u8[>..]&, out_pub32: u8[>..]&) -> bool = "kgw_x25519_keygen";
extern fn x25519_pub(secret32: const u8[:], out_pub32: u8[>..]&) -> bool = "kgw_x25519_pub";
extern fn x25519_dh(secret32: const u8[:], peer_pub32: const u8[:], out_shared32: u8[>..]&) -> bool = "kgw_x25519_dh";

extern fn chacha20_poly1305_seal(key32: const u8[:], nonce12: const u8[:], pt: const u8[:], out: u8[>..]&) -> bool = "kgw_chacha20_poly1305_seal";
extern fn chacha20_poly1305_open(key32: const u8[:], nonce12: const u8[:], ct: const u8[:], out: u8[>..]&) -> bool = "kgw_chacha20_poly1305_open";

extern fn argon2id_hash(password: const u8[:], out_phc: u8[>..]&) -> bool = "kgw_argon2id_hash";
extern fn argon2id_verify(password: const u8[:], phc: const u8[:]) -> bool = "kgw_argon2id_verify";
extern fn verify_managed_inference_key(token: const u8[:], phc: const u8[:]) -> i32 = "kgw_verify_managed_inference_key";

// TLS / mTLS handles
extern fn tls_server_ctx_new(cert_path: const u8[:], key_path: const u8[:], client_ca_path: const u8[:]) -> u64 = "kgw_tls_server_ctx_new";
extern fn tls_server_ctx_add_sni(parent_ctx: u64, server_name: const u8[:], cert_path: const u8[:], key_path: const u8[:]) -> bool = "kgw_tls_server_ctx_add_sni";
extern fn tls_ctx_enable_h2_alpn(ctx: u64) = "kgw_tls_ctx_enable_h2_alpn";
extern fn tls_ctx_require_tls13(ctx: u64) -> bool = "kgw_tls_ctx_require_tls13";
extern fn tls_has_pending(ssl: u64) -> bool = "kgw_tls_has_pending";
extern fn tls_client_ctx_new(ca_path: const u8[:], client_cert_path: const u8[:], client_key_path: const u8[:]) -> u64 = "kgw_tls_client_ctx_new";
extern fn tls_client_ctx_for_kube(ca_path: const u8[:], client_cert_path: const u8[:], client_key_path: const u8[:], insecure: bool) -> u64 = "kgw_tls_client_ctx_for_kube";
extern fn tls_ctx_retain(ctx: u64) -> bool = "kgw_tls_ctx_retain";
extern fn tls_ctx_free(ctx: u64) = "kgw_tls_ctx_free";
extern fn tls_accept(ctx: u64, net_handle: i64) -> u64 = "kgw_tls_accept";
extern fn tls_server_prepare(ctx: u64, net_handle: i64) -> u64 = "kgw_tls_server_prepare";
extern fn tls_server_handshake_step(ssl: u64) -> i32 = "kgw_tls_server_handshake_step";
extern fn tls_connect(ctx: u64, net_handle: i64, sni_host: const u8[:]) -> u64 = "kgw_tls_connect";
extern fn tls_client_prepare(ctx: u64, net_handle: i64, sni_host: const u8[:], h2: bool) -> u64 = "kgw_tls_client_prepare";
extern fn tls_client_handshake_step(ssl: u64) -> i32 = "kgw_tls_client_handshake_step";
extern fn tls_read(ssl: u64, out: u8[>..]&, max_bytes: i64) -> i64 = "kgw_tls_read";
extern fn tls_resume_writes(ssl: u64) = "kgw_tls_resume_writes";
extern fn tls_write_some(ssl: u64, data: const u8[:]) -> i64 = "kgw_tls_write_some";
extern fn tls_write(ssl: u64, data: const u8[:]) -> i64 = "kgw_tls_write";
extern fn tls_shutdown_write(ssl: u64) -> i32 = "kgw_tls_shutdown_write";
extern fn tls_close(ssl: u64) = "kgw_tls_close";
extern fn tls_discard(ssl: u64) = "kgw_tls_discard";
extern fn tls_alpn_proto(ssl: u64, out: u8[>..]&) -> bool = "kgw_tls_alpn_proto";

// SQLite3 + locking handles
extern fn db_open(path: const u8[:]) -> u64 = "kgw_db_open";
extern fn db_open_readonly(path: const u8[:]) -> u64 = "kgw_db_open_readonly";
extern fn db_open_memory() -> u64 = "kgw_db_open_memory";
extern fn db_lock(handle: u64) = "kgw_db_lock";
extern fn db_unlock(handle: u64) = "kgw_db_unlock";
extern fn db_close(db: u64) = "kgw_db_close";
extern fn db_exec(db: u64, sql: const u8[:]) -> bool = "kgw_db_exec";
extern fn db_changes(db: u64) -> i64 = "kgw_db_changes";
extern fn stmt_prepare(db: u64, sql: const u8[:]) -> u64 = "kgw_stmt_prepare";
extern fn stmt_bind_text(stmt: u64, idx: i32, val: const u8[:]) -> bool = "kgw_stmt_bind_text";
extern fn stmt_bind_i64(stmt: u64, idx: i32, val: i64) -> bool = "kgw_stmt_bind_i64";
extern fn stmt_bind_blob(stmt: u64, idx: i32, val: const u8[:]) -> bool = "kgw_stmt_bind_blob";
extern fn stmt_bind_null(stmt: u64, idx: i32) -> bool = "kgw_stmt_bind_null";
extern fn stmt_step(stmt: u64) -> i32 = "kgw_stmt_step";
extern fn stmt_col_text(stmt: u64, col: i32, out: u8[>..]&) -> bool = "kgw_stmt_col_text";
extern fn stmt_col_blob(stmt: u64, col: i32, out: u8[>..]&) -> bool = "kgw_stmt_col_blob";
extern fn stmt_col_i64(stmt: u64, col: i32) -> i64 = "kgw_stmt_col_i64";
extern fn stmt_col_is_null(stmt: u64, col: i32) -> bool = "kgw_stmt_col_is_null";
extern fn stmt_finalize(stmt: u64) = "kgw_stmt_finalize";
extern fn db_backup(src_path: const u8[:], dst_path: const u8[:]) -> bool = "kgw_db_backup";
extern fn flock_open(lock_path: const u8[:]) -> i64 = "kgw_flock_open";
extern fn flock_close(handle: i64) = "kgw_flock_close";

// POSIX UDP datagram helpers
extern fn udp_bind(host: const u8[:], port: i32) -> i64 = "kgw_udp_bind";
extern fn udp_local_port(handle: i64) -> i32 = "kgw_udp_local_port";
extern fn udp_open(ipv6: bool) -> i64 = "kgw_udp_open";
extern fn udp_connect(host: const u8[:], port: i32) -> i64 = "kgw_udp_connect";
extern fn udp_poll_read(handle: i64, timeout_ms: i32) -> i32 = "kgw_udp_poll_read";
extern fn socket_poll_read_ready(handles: const i64[:], ready: u8[:], timeout_ms: i32) -> i32 = "kgw_socket_poll_read_ready";
extern fn socket_poll_wait(handles: const i64[:], interests: const u8[:], ready: u8[:], timeout_ms: i32) -> i32 = "kgw_socket_poll_wait";
extern fn edge_wakeup_open(reader: i64&, writer: i64&) -> bool = "kgw_edge_wakeup_open";
extern fn edge_wakeup_notify(writer: i64) = "kgw_edge_wakeup_notify";
extern fn edge_wakeup_drain(reader: i64) = "kgw_edge_wakeup_drain";
extern fn worker_inbox_open() -> u64 = "kgw_worker_inbox_open";
extern fn worker_inbox_send(handle: u64, data: const u8[:]) -> bool = "kgw_worker_inbox_send";
extern fn worker_inbox_recv(handle: u64, data: u8[>..]&) -> bool = "kgw_worker_inbox_recv";
extern fn worker_inbox_events(handle: u64) -> u32 = "kgw_worker_inbox_events";
extern fn worker_inbox_take_output(handle: u64) -> bool = "kgw_worker_inbox_take_output";
extern fn worker_upload_writable(handle: u64) -> bool = "kgw_worker_upload_writable";
extern fn worker_upload_send(handle: u64, data: const u8[:]) -> i32 = "kgw_worker_upload_send";
extern fn worker_upload_recv(handle: u64, data: u8[>..]&) -> i32 = "kgw_worker_upload_recv";
extern fn worker_inbox_send_output(handle: u64, data: const u8[:], wakeup: i64) -> i32 = "kgw_worker_inbox_send_output";
extern fn worker_inbox_recv_output(handle: u64, data: u8[>..]&) -> i32 = "kgw_worker_inbox_recv_output";
extern fn worker_inbox_notify_completion(handle: u64, wakeup: i64) = "kgw_worker_inbox_notify_completion";
extern fn worker_inbox_grant_credit(handle: u64, credit: i64) = "kgw_worker_inbox_grant_credit";
extern fn worker_inbox_take_credit(handle: u64) -> i64 = "kgw_worker_inbox_take_credit";
extern fn worker_inbox_send_result(handle: u64, data: const u8[:]) -> bool = "kgw_worker_inbox_send_result";
extern fn worker_inbox_take_result(handle: u64, data: u8[>..]&) -> bool = "kgw_worker_inbox_take_result";
extern fn worker_inbox_close_input(handle: u64) = "kgw_worker_inbox_close_input";
extern fn worker_inbox_close(handle: u64) = "kgw_worker_inbox_close";
extern fn worker_inbox_free(handle: u64) = "kgw_worker_inbox_free";
extern fn edge_parking_lock() = "kgw_edge_parking_lock";
extern fn edge_parking_unlock() = "kgw_edge_parking_unlock";
extern fn upstream_cache_new(capacity: i32) -> u64 = "kgw_upstream_cache_new";
extern fn upstream_cache_take(cache: u64, revision: i64, service: i64, url_hash: u64, now: i64,
    socket: i64&, ssl: u64&, ctx: u64&) -> bool = "kgw_upstream_cache_take";
extern fn upstream_cache_put(cache: u64, revision: i64, service: i64, url_hash: u64,
    socket: i64, ssl: u64, ctx: u64, now: i64) = "kgw_upstream_cache_put";
extern fn upstream_cache_remove_before(cache: u64, cutoff_us: i64) = "kgw_upstream_cache_remove_before";
extern fn upstream_cache_purge(cache: u64, revision: i64) = "kgw_upstream_cache_purge";
extern fn upstream_cache_free(cache: u64) = "kgw_upstream_cache_free";
extern fn udp_recvfrom(handle: i64, out_data: u8[>..]&, max_bytes: i64, out_peer_ip: u8[>..]&, out_peer_port: i32&) -> i64 = "kgw_udp_recvfrom";
extern fn udp_recv(handle: i64, out_data: u8[>..]&) -> i64 = "kgw_udp_recv";
extern fn udp_send(handle: i64, data: const u8[:]) -> i64 = "kgw_udp_send";
extern fn udp_sendto(handle: i64, host: const u8[:], port: i32, data: const u8[:]) -> i64 = "kgw_udp_sendto";
extern fn udp_close(handle: i64) = "kgw_udp_close";
extern fn udp_batch_new() -> u64 = "kgw_udp_batch_new";
extern fn udp_batch_free(handle: u64) = "kgw_udp_batch_free";
extern fn udp_batch_recv(batch: u64, listener: i64) -> i32 = "kgw_udp_batch_recv";
extern fn udp_batch_key(batch: u64, idx: i32, out_key: u8[>..]&) -> bool = "kgw_udp_batch_key";
extern fn udp_batch_send(batch: u64, idx: i32, upstream: i64) -> i32 = "kgw_udp_batch_send";
extern fn udp_relay_reply_batch(batch: u64, listener: i64, upstream: i64, key: const u8[:]) -> i32 = "kgw_udp_relay_reply_batch";

fn last_error() -> u8[>..] {
    var out: u8[>..] = [];
    native_last_error(out);
    return out;
}

extern fn policy_open() -> u64 = "kgw_policy_open";
extern fn policy_close(handle: u64) = "kgw_policy_close";
extern fn policy_publish(handle: u64, revision: i64, data: const u8[:]) -> bool = "kgw_policy_publish";
extern fn policy_revision(handle: u64) -> i64 = "kgw_policy_revision";
extern fn policy_read(handle: u64, out: u8[>..]&) -> i64 = "kgw_policy_read";
extern fn available_cpus() -> i64 = "kgw_available_cpus";
extern fn edge_stats_new() -> u64 = "kgw_edge_stats_new";
extern fn edge_stats_free(handle: u64) = "kgw_edge_stats_free";
extern fn edge_stats_add(handle: u64, deltas: const i64[:]) = "kgw_edge_stats_add";
extern fn edge_stats_drain(handle: u64, out: i64[:]) = "kgw_edge_stats_drain";
extern fn raw_buf_new(size: i64) -> u64 = "kgw_raw_buf_new";
extern fn raw_buf_free(handle: u64) = "kgw_raw_buf_free";
extern fn tcp_forward_chunk(src: i64, dst: i64, buf: u64, max_bytes: i64, overflow: u8[>..]&, out_written: i32&) -> i32 = "kgw_tcp_forward_chunk";
extern fn splice_pipe_open(r_handle: i64&, w_handle: i64&) -> bool = "kgw_splice_pipe_open";
extern fn tcp_splice_chunk(src: i64, dst: i64, pipe_r: i64, pipe_w: i64, buf: u64, max_bytes: i64, overflow: u8[>..]&, out_written: i32&) -> i32 = "kgw_tcp_splice_chunk";
extern fn epoll_new() -> i64 = "kgw_epoll_new";
extern fn epoll_close(ep: i64) = "kgw_epoll_close";
extern fn epoll_ctl(ep: i64, op: i32, fd: i64, events: u32, data: i64) -> bool = "kgw_epoll_ctl";
extern fn epoll_wait(ep: i64, out_data: i64[:], out_events: u8[:], timeout_ms: i32) -> i32 = "kgw_epoll_wait";
extern fn splice_in_out(src: i64, dst: i64, pipe_r: i64, pipe_w: i64, pipe_pending: i64&, max_bytes: i64, out_moved: i32&) -> i32 = "kgw_splice_in_out";
extern fn splice_flush(dst: i64, pipe_r: i64, pipe_pending: i64&, out_sent: i32&) -> i32 = "kgw_splice_flush";
extern fn counter_new() -> u64 = "kgw_counter_new";
extern fn counter_free(handle: u64) = "kgw_counter_free";
extern fn counter_add(handle: u64, delta: i64) -> i64 = "kgw_counter_add";
extern fn counter_get(handle: u64) -> i64 = "kgw_counter_get";
extern fn raw_buf_slice(handle: u64, off: i64, len: i64, out: u8[>..]&) = "kgw_raw_buf_slice";
extern fn tunnel_forward_batch(count: i32, src_fds: const i64[:], dst_fds: const i64[:], dirs: const u8[:], reply_first: bool,
    buf_handle: u64, out_rc: u8[:], out_lens: i64[:]) = "kgw_tunnel_forward_batch";
extern fn epoll_wait_fast(ep: i64, out_data: i64[:], out_events: u8[:], timeout_ms: i32, spin_iters: i32) -> i32 = "kgw_epoll_wait_fast";
extern fn pin_tunnel_worker_pair(worker_idx: i32) = "kgw_pin_tunnel_worker_pair";
extern fn set_listener_nonblock(handle: i64) -> bool = "kgw_set_listener_nonblock";
extern fn accept_nonblock(listen_handle: i64) -> i64 = "kgw_accept_nonblock";

// OpenSSL 3.5+ RFC 9000 QUIC server transport bindings (for pure-K HTTP/3)
extern fn quic_supported() -> bool = "kgw_quic_supported";
extern fn quic_ctx_replace(parent: u64, replacement: u64) = "kgw_quic_ctx_replace";
extern fn quic_server_ctx_new(cert_path: const u8[:], key_path: const u8[:], client_ca_path: const u8[:]) -> u64 = "kgw_quic_server_ctx_new";
extern fn quic_server_ctx_from_pem(cert_pem: const u8[:], key_pem: const u8[:], client_ca_path: const u8[:]) -> u64 = "kgw_quic_server_ctx_from_pem";
extern fn quic_server_ctx_add_sni(parent_ctx: u64, server_name: const u8[:], cert_path: const u8[:], key_path: const u8[:]) -> bool = "kgw_quic_server_ctx_add_sni";
extern fn quic_listener_new(ctx: u64, host: const u8[:], port: i32) -> u64 = "kgw_quic_listener_new";
extern fn quic_listener_port(listener: u64) -> i32 = "kgw_quic_listener_port";
extern fn quic_listener_wait_fd(listener: u64, timeout_ms: i32&) -> i64 = "kgw_quic_listener_wait_fd";
extern fn quic_listener_poll(listener: u64, timeout_ms: i32) -> i32 = "kgw_quic_listener_poll";
extern fn quic_listener_accept(listener: u64) -> u64 = "kgw_quic_listener_accept";
extern fn quic_listener_free(listener: u64) = "kgw_quic_listener_free";
extern fn quic_conn_peer_ip(conn: u64, out: u8[>..]&) -> bool = "kgw_quic_conn_peer_ip";
extern fn quic_conn_tick(conn: u64) -> i32 = "kgw_quic_conn_tick";
extern fn quic_conn_accept_stream(conn: u64, out_is_uni: u8&, out_stream_id: u64&) -> u64 = "kgw_quic_conn_accept_stream";
extern fn quic_conn_open_uni_stream(conn: u64) -> u64 = "kgw_quic_conn_open_uni_stream";
extern fn quic_stream_read(stream: u64, out: u8[>..]&, max_bytes: i64) -> i64 = "kgw_quic_stream_read";
extern fn quic_stream_write(stream: u64, data: const u8[:]) -> i64 = "kgw_quic_stream_write";
extern fn quic_stream_conclude(stream: u64) -> bool = "kgw_quic_stream_conclude";
extern fn quic_stream_cancelled(stream: u64) -> bool = "kgw_quic_stream_cancelled";
extern fn quic_stream_reset(stream: u64, app_err: u64) -> bool = "kgw_quic_stream_reset";
extern fn quic_stream_free(stream: u64) = "kgw_quic_stream_free";
extern fn quic_conn_close(conn: u64, app_err: u64) = "kgw_quic_conn_close";

// Unified cross-platform TCP/socket primitives (POSIX fd+1 and Windows SOCKET+1)
extern fn net_listen_tcp(host: const u8[:], port: i32) -> i64 = "kgw_net_listen_tcp";
extern fn net_accept(listener: i64, timeout_ms: i32) -> i64 = "kgw_net_accept";
extern fn net_connect_tcp(host: const u8[:], port: i32, timeout_ms: i32) -> i64 = "kgw_net_connect_tcp";
extern fn net_connect_unix(path: const u8[:]) -> i64 = "kgw_net_connect_unix";
extern fn net_local_port(handle: i64) -> i32 = "kgw_net_local_port";
extern fn net_read(handle: i64, out: u8[>..]&, max_bytes: i64) -> i64 = "kgw_net_read";
extern fn net_read_some(handle: i64, out: u8[>..]&, max_bytes: i64) -> i64 = "kgw_net_read_some";
extern fn net_write(handle: i64, data: const u8[:]) -> i64 = "kgw_net_write";
extern fn net_write_some(handle: i64, data: const u8[:]) -> i64 = "kgw_net_write_some";
extern fn net_poll_read(handle: i64, timeout_ms: i32) -> i32 = "kgw_net_poll_read";
extern fn net_set_timeout(handle: i64, read_ms: i32, write_ms: i32) -> bool = "kgw_net_set_timeout";
extern fn net_shutdown_write(handle: i64) -> bool = "kgw_net_shutdown_write";
extern fn net_close(handle: i64) = "kgw_net_close";
extern fn net_raw_set_nonblock(raw: u64, on: bool) -> bool = "kgw_net_raw_set_nonblock";
extern fn net_raw_set_nodelay(raw: u64, on: bool) -> bool = "kgw_net_raw_set_nodelay";
extern fn net_raw_poll(raw: u64, events: i32, timeout_ms: i32, out_eintr: i32&) -> i32 = "kgw_net_raw_poll";
extern fn net_connect_loopback_fast(host: const u8[:], port: i32, timeout_ms: i32) -> i64 = "kgw_net_connect_loopback_fast";
