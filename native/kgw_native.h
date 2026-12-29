#ifndef KGW_NATIVE_H
#define KGW_NATIVE_H

#include <klang.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *data;
    int64_t len;
} kgw_slice;

int32_t kgw_gcp_unicode_property(kgw_slice name);
uint8_t kgw_gcp_unicode_contains(int32_t id, uint32_t rune, uint8_t fold);
uint8_t kgw_gcp_unicode_folded_range(uint32_t lo, uint32_t hi, uint32_t rune);

uint8_t kgw_wire_available(void);
uint64_t kgw_wire_open(kgw_slice config, k_rref error);
void kgw_wire_close(uint64_t engine);
uint8_t kgw_wire_upstream(kgw_slice url, k_rref out);
uint64_t kgw_wire_inspect(uint64_t engine, uint64_t prior, kgw_slice agent, kgw_slice path, kgw_slice body,
                          k_rref output, k_rref reason, k_rref trace, uint8_t *blocked);
void kgw_wire_result_free(uint64_t result);

uint8_t kgw_acme_account_keygen(k_rref der);
uint64_t kgw_acme_account_open(kgw_slice der, k_rref coordinates);
void kgw_acme_account_close(uint64_t handle);
uint8_t kgw_acme_account_sign(uint64_t handle, kgw_slice data, k_rref out);
uint8_t kgw_acme_csr(kgw_slice domains, k_rref der, k_rref key);
int64_t kgw_acme_certificate_expiry(kgw_slice cert, kgw_slice key, kgw_slice domains);
uint64_t kgw_acme_challenges_new(void);
void kgw_tls_thread_stop(void);
uint64_t kgw_tls_server_ctx_from_pem(kgw_slice cert, kgw_slice key, kgw_slice ca_path);
void kgw_acme_challenges_free(uint64_t handle);
void kgw_acme_challenges_reset(uint64_t handle, int64_t epoch);
int64_t kgw_acme_challenges_epoch(uint64_t handle);
uint8_t kgw_acme_challenge_set(uint64_t handle, int64_t epoch, kgw_slice token, kgw_slice authorization);
int32_t kgw_acme_challenge_get(uint64_t handle, kgw_slice token, k_rref out);
int32_t kgw_acme_read_state(kgw_slice path, int64_t limit, k_rref out);
int32_t kgw_acme_write_state(kgw_slice path, kgw_slice data);

/* Error state (thread-local so concurrent workers don't clobber each other). */
void kgw_set_error(const char *msg);
void kgw_last_error(k_rref out);

/* Platform / clock / signal / UUID utilities (`kgw_sys.c`) */
int64_t kgw_openssl_version_num(void);
int32_t kgw_sqlite_version_num(void);
uint8_t kgw_linux_musl(void);
uint8_t kgw_kubeconfig_json(kgw_slice input, k_rref output);
void kgw_install_signal_handlers(void);
uint8_t kgw_stop_requested(void);
uint64_t kgw_policy_open(void);
void kgw_policy_close(uint64_t handle);
uint8_t kgw_policy_publish(uint64_t handle, int64_t revision, kgw_slice json);
int64_t kgw_policy_revision(uint64_t handle);
int64_t kgw_policy_read(uint64_t handle, k_rref out);
uint8_t kgw_reload_requested(void);
uint8_t kgw_peer_ip(int64_t net_handle, k_rref out);
int64_t kgw_now_unix_us(void);
void kgw_format_rfc3339(int64_t unix_us, k_rref out);
int32_t kgw_read_private_state(kgw_slice path, int64_t limit, k_rref out);
int32_t kgw_write_private_state(kgw_slice path, kgw_slice data);
int32_t kgw_append_private_state(kgw_slice path, int64_t offset, kgw_slice data);
int64_t kgw_snapshot_generation_get(void);
void kgw_snapshot_generation_publish(int64_t generation);
int64_t kgw_stream_drain_deadline(void);
void kgw_stream_drain_publish(int64_t deadline_ns);
uint8_t kgw_socket_peer_closed(int64_t handle);
void kgw_tcp_quick_ack(int64_t handle);
uint64_t kgw_dial_cancel_new(void);
uint8_t kgw_dial_cancel_attach(uint64_t handle, int64_t socket_handle);
uint8_t kgw_dial_cancel_attach_borrowed(uint64_t handle, int64_t socket_handle);
void kgw_dial_cancel_request(uint64_t handle);
uint8_t kgw_dial_cancel_requested(uint64_t handle);
void kgw_dial_cancel_detach(uint64_t handle);
void kgw_dial_cancel_free(uint64_t handle);
int64_t kgw_tcp_connect_cancellable(kgw_slice host, int32_t port, int64_t connect_timeout_ms,
                                    int64_t request_deadline_ns, uint64_t cancel_handle);
int64_t kgw_tcp_connect_until(kgw_slice host, int32_t port, int64_t connect_timeout_ms, int64_t request_deadline_ns);
int64_t kgw_tcp_connect_interruptible(kgw_slice host, int32_t port);
void kgw_platform_budget_enter(void);
void kgw_platform_budget_leave(void);
uint8_t kgw_platform_budget_available(void);
void kgw_platform_budget_disable(void);
uint8_t kgw_ip_rule_valid(kgw_slice rule);
uint8_t kgw_ip_rule_matches(kgw_slice peer, kgw_slice rule);
uint8_t kgw_uuid_v4(k_rref out);
uint8_t kgw_uuid_v5(kgw_slice namespace_uuid, kgw_slice name, k_rref out);
uint8_t kgw_chmod_private(kgw_slice path);
uint8_t kgw_hard_link(kgw_slice src, kgw_slice dst);
uint8_t kgw_sync_path(kgw_slice path);
uint8_t kgw_make_private_temp_dir(kgw_slice parent, k_rref out);
int64_t kgw_private_writer_open(kgw_slice path);
uint8_t kgw_private_writer_write(int64_t handle, kgw_slice data);
uint8_t kgw_private_writer_close(int64_t handle, uint8_t durable);
uint8_t kgw_file_sha256_hex(kgw_slice path, k_rref out);
uint8_t kgw_zlib_compress(kgw_slice data, uint8_t is_gzip, int32_t level, k_rref out);
uint8_t kgw_brotli_compress(kgw_slice data, int32_t quality, k_rref out);
uint8_t kgw_zlib_decompress(kgw_slice data, uint8_t is_gzip, k_rref out);

/* Crypto primitives (`kgw_crypto.c`) */
uint8_t kgw_sha256_raw(kgw_slice data, k_rref out);
uint8_t kgw_sha256_hex(kgw_slice data, k_rref out);
uint8_t kgw_hmac_sha256(kgw_slice key, kgw_slice data, k_rref out);
uint8_t kgw_hkdf_sha256_32(kgw_slice ikm, kgw_slice salt, kgw_slice info, k_rref out);
uint8_t kgw_random_bytes(int64_t n, k_rref out);
uint8_t kgw_ct_eq(kgw_slice a, kgw_slice b);

uint8_t kgw_ed25519_keygen(k_rref out_priv_pem, k_rref out_pub_pem);
uint8_t kgw_ed25519_pubkey_from_priv_pem(kgw_slice priv_pem, k_rref out_pub_pem);
uint8_t kgw_ed25519_validate_public_pem(kgw_slice pub_pem);
uint8_t kgw_ed25519_pubkey_from_der(kgw_slice spki_der, k_rref out_pub_pem);
uint8_t kgw_ed25519_sign_pem(kgw_slice priv_pem, kgw_slice msg, k_rref out_sig);
uint8_t kgw_ed25519_verify_pem(kgw_slice pub_pem, kgw_slice msg, kgw_slice sig);

uint8_t kgw_x25519_keygen(k_rref out_secret32, k_rref out_pub32);
uint8_t kgw_x25519_pub(kgw_slice secret32, k_rref out_pub32);
uint8_t kgw_x25519_dh(kgw_slice secret32, kgw_slice peer_pub32, k_rref out_shared32);

uint8_t kgw_chacha20_poly1305_seal(kgw_slice key32, kgw_slice nonce12, kgw_slice pt, k_rref out);
uint8_t kgw_chacha20_poly1305_open(kgw_slice key32, kgw_slice nonce12, kgw_slice ct, k_rref out);

uint8_t kgw_argon2id_hash(kgw_slice password, k_rref out_phc);
uint8_t kgw_argon2id_verify(kgw_slice password, kgw_slice phc);
int32_t kgw_verify_managed_inference_key(kgw_slice token, kgw_slice phc);

/* TLS / mTLS handles (`kgw_tls.c`) */
uint64_t kgw_tls_server_ctx_new(kgw_slice cert_path, kgw_slice key_path, kgw_slice client_ca_path);
uint8_t kgw_tls_server_ctx_add_sni(uint64_t parent_ctx, kgw_slice server_name, kgw_slice cert_path, kgw_slice key_path);
void kgw_tls_ctx_enable_h2_alpn(uint64_t ctx);
uint8_t kgw_tls_ctx_require_tls13(uint64_t ctx);
uint8_t kgw_tls_has_pending(uint64_t ssl);
uint64_t kgw_tls_client_ctx_new(kgw_slice ca_path, kgw_slice client_cert_path, kgw_slice client_key_path);
uint64_t kgw_tls_client_ctx_for_kube(kgw_slice ca_path, kgw_slice client_cert_path, kgw_slice client_key_path, uint8_t insecure);
uint8_t kgw_tls_ctx_retain(uint64_t ctx_h);
void kgw_tls_ctx_free(uint64_t ctx);
uint64_t kgw_tls_accept(uint64_t ctx, int64_t net_handle);
uint64_t kgw_tls_server_prepare(uint64_t ctx, int64_t net_handle);
int32_t kgw_tls_server_handshake_step(uint64_t ssl);
uint64_t kgw_tls_connect(uint64_t ctx, int64_t net_handle, kgw_slice sni_host);
uint64_t kgw_tls_client_prepare(uint64_t ctx, int64_t net_handle, kgw_slice sni_host, uint8_t h2);
int32_t kgw_tls_client_handshake_step(uint64_t ssl);
int64_t kgw_tls_read(uint64_t ssl, k_rref out, int64_t max_bytes);
void kgw_tls_resume_writes(uint64_t ssl_h);
int64_t kgw_tls_write_some(uint64_t ssl, kgw_slice data);
int64_t kgw_tls_write(uint64_t ssl, kgw_slice data);
int32_t kgw_tls_shutdown_write(uint64_t ssl);
void kgw_tls_close(uint64_t ssl);
void kgw_tls_discard(uint64_t ssl);
uint8_t kgw_tls_alpn_proto(uint64_t ssl, k_rref out);

/* SQLite3 + locking handles (`kgw_sqlite.c`) */
uint64_t kgw_db_open(kgw_slice path);
uint64_t kgw_db_open_readonly(kgw_slice path);
uint64_t kgw_db_open_memory(void);
void kgw_db_lock(uint64_t handle);
void kgw_db_unlock(uint64_t handle);
void kgw_db_close(uint64_t db);
uint8_t kgw_db_exec(uint64_t db, kgw_slice sql);
int64_t kgw_db_changes(uint64_t db);
uint64_t kgw_stmt_prepare(uint64_t db, kgw_slice sql);
uint8_t kgw_stmt_bind_text(uint64_t stmt, int32_t idx, kgw_slice val);
uint8_t kgw_stmt_bind_i64(uint64_t stmt, int32_t idx, int64_t val);
uint8_t kgw_stmt_bind_blob(uint64_t stmt, int32_t idx, kgw_slice val);
uint8_t kgw_stmt_bind_null(uint64_t stmt, int32_t idx);
int32_t kgw_stmt_step(uint64_t stmt);
uint8_t kgw_stmt_col_text(uint64_t stmt, int32_t col, k_rref out);
uint8_t kgw_stmt_col_blob(uint64_t stmt, int32_t col, k_rref out);
int64_t kgw_stmt_col_i64(uint64_t stmt, int32_t col);
uint8_t kgw_stmt_col_is_null(uint64_t stmt, int32_t col);
void kgw_stmt_finalize(uint64_t stmt);
uint8_t kgw_db_backup(kgw_slice src_path, kgw_slice dst_path);
int64_t kgw_flock_open(kgw_slice lock_path);
void kgw_flock_close(int64_t handle);

typedef struct {
    const int64_t *data;
    int64_t len;
} kgw_socket_handles;

typedef struct {
    int64_t *data;
    int64_t len;
} kgw_i64_mut;

typedef struct {
    uint8_t *data;
    int64_t len;
} kgw_socket_events;

int64_t kgw_available_cpus(void);
uint64_t kgw_edge_stats_new(void);
void kgw_edge_stats_free(uint64_t handle);
void kgw_edge_stats_add(uint64_t handle, kgw_socket_handles deltas);
void kgw_edge_stats_drain(uint64_t handle, kgw_i64_mut out);
uint64_t kgw_raw_buf_new(int64_t size);
void kgw_raw_buf_free(uint64_t handle);
int32_t kgw_tcp_forward_chunk(int64_t src_handle, int64_t dst_handle, uint64_t buf_handle, int64_t max_bytes, k_rref overflow, int32_t *out_written);
uint8_t kgw_splice_pipe_open(int64_t *r_handle, int64_t *w_handle);
int32_t kgw_tcp_splice_chunk(int64_t src_handle, int64_t dst_handle, int64_t pipe_r, int64_t pipe_w, uint64_t buf_handle, int64_t max_bytes, k_rref overflow, int32_t *out_written);
int64_t kgw_epoll_new(void);
void kgw_epoll_close(int64_t ep_handle);
uint8_t kgw_epoll_ctl(int64_t ep_handle, int32_t op, int64_t fd_handle, uint32_t events, int64_t data);
int32_t kgw_epoll_wait(int64_t ep_handle, kgw_i64_mut out_data, kgw_socket_events out_events, int32_t timeout_ms);

int32_t kgw_socket_poll_read_ready(kgw_socket_handles handles, kgw_socket_events ready, int32_t timeout_ms);
int32_t kgw_socket_poll_wait(kgw_socket_handles handles, kgw_slice interests, kgw_socket_events ready, int32_t timeout_ms);
uint8_t kgw_edge_wakeup_open(int64_t *reader, int64_t *writer);
void kgw_edge_wakeup_notify(int64_t writer);
void kgw_edge_wakeup_drain(int64_t reader);

uint64_t kgw_worker_inbox_open(void);
uint8_t kgw_worker_inbox_send(uint64_t handle, kgw_slice data);
uint8_t kgw_worker_inbox_recv(uint64_t handle, k_rref out);
uint32_t kgw_worker_inbox_events(uint64_t handle);
uint8_t kgw_worker_inbox_take_output(uint64_t handle);
uint8_t kgw_worker_upload_writable(uint64_t handle);
int32_t kgw_worker_upload_send(uint64_t handle, kgw_slice data);
int32_t kgw_worker_upload_recv(uint64_t handle, k_rref out);
int32_t kgw_worker_inbox_send_output(uint64_t handle, kgw_slice data, int64_t wakeup);
int32_t kgw_worker_inbox_recv_output(uint64_t handle, k_rref out);
void kgw_worker_inbox_notify_completion(uint64_t handle, int64_t wakeup);
void kgw_worker_inbox_grant_credit(uint64_t handle, int64_t credit);
int64_t kgw_worker_inbox_take_credit(uint64_t handle);
uint8_t kgw_worker_inbox_send_result(uint64_t handle, kgw_slice data);
uint8_t kgw_worker_inbox_take_result(uint64_t handle, k_rref out);
void kgw_worker_inbox_close_input(uint64_t handle);
void kgw_worker_inbox_close(uint64_t handle);
void kgw_worker_inbox_free(uint64_t handle);
void kgw_edge_parking_lock(void);
void kgw_edge_parking_unlock(void);

uint64_t kgw_upstream_cache_new(int32_t capacity);
uint8_t kgw_upstream_cache_take(uint64_t cache, int64_t revision, int64_t service, uint64_t url_hash, int64_t now,
                                int64_t *socket, uint64_t *ssl, uint64_t *ctx);
void kgw_upstream_cache_put(uint64_t cache, int64_t revision, int64_t service, uint64_t url_hash,
                            int64_t socket, uint64_t ssl, uint64_t ctx, int64_t now);
void kgw_upstream_cache_remove_before(uint64_t cache, int64_t cutoff_us);
void kgw_upstream_cache_purge(uint64_t cache, int64_t revision);
void kgw_upstream_cache_free(uint64_t cache);

/* POSIX UDP datagram helpers (`kgw_sys.c`) */
int64_t kgw_udp_bind(kgw_slice host, int32_t port);
int32_t kgw_udp_local_port(int64_t handle);
int64_t kgw_udp_open(uint8_t ipv6);
int64_t kgw_udp_connect(kgw_slice host, int32_t port);
int32_t kgw_udp_poll_read(int64_t handle, int32_t timeout_ms);
int64_t kgw_udp_recvfrom(int64_t handle, k_rref out_data, int64_t max_bytes, k_rref out_peer_ip, int32_t *out_peer_port);
int64_t kgw_udp_recv(int64_t handle, k_rref out_data);
int64_t kgw_udp_send(int64_t handle, kgw_slice data);
int64_t kgw_udp_sendto(int64_t handle, kgw_slice host, int32_t port, kgw_slice data);
void kgw_udp_close(int64_t handle);
uint64_t kgw_udp_batch_new(void);
void kgw_udp_batch_free(uint64_t handle);
int32_t kgw_udp_batch_recv(uint64_t batch_handle, int64_t listener_handle);
uint8_t kgw_udp_batch_key(uint64_t batch_handle, int32_t idx, k_rref out_key);
int32_t kgw_udp_batch_send(uint64_t batch_handle, int32_t idx, int64_t upstream_handle);
int32_t kgw_udp_relay_reply_batch(uint64_t batch_handle, int64_t listener_handle, int64_t upstream_handle, kgw_slice key);

int32_t kgw_splice_in_out(int64_t src_handle, int64_t dst_handle, int64_t pipe_r, int64_t pipe_w,
                          int64_t *pipe_pending, int64_t max_bytes, int32_t *out_moved);
int32_t kgw_splice_flush(int64_t dst_handle, int64_t pipe_r, int64_t *pipe_pending, int32_t *out_sent);
uint64_t kgw_counter_new(void);
void kgw_counter_free(uint64_t handle);
int64_t kgw_counter_add(uint64_t handle, int64_t delta);
int64_t kgw_counter_get(uint64_t handle);
void kgw_raw_buf_slice(uint64_t handle, int64_t off, int64_t len, k_rref out);
void kgw_tunnel_forward_batch(int32_t count, kgw_socket_handles src_fds, kgw_socket_handles dst_fds,
                              kgw_slice dirs, uint8_t reply_first, uint64_t buf_handle,
                              kgw_socket_events out_rc, kgw_i64_mut out_lens);
int32_t kgw_epoll_wait_fast(int64_t ep_handle, kgw_i64_mut out_data, kgw_socket_events out_events,
                            int32_t timeout_ms, int32_t spin_iters);
void kgw_pin_tunnel_worker_pair(int32_t worker_idx);
uint8_t kgw_set_listener_nonblock(int64_t handle);
int64_t kgw_accept_nonblock(int64_t listen_handle);

/* OpenSSL 3.5+ RFC 9000 QUIC server transport shims (`kgw_tls.c`) */
uint8_t kgw_quic_supported(void);
void kgw_quic_ctx_replace(uint64_t parent, uint64_t replacement);
uint64_t kgw_quic_server_ctx_new(kgw_slice cert_path, kgw_slice key_path, kgw_slice client_ca_path);
uint64_t kgw_quic_server_ctx_from_pem(kgw_slice cert_pem, kgw_slice key_pem, kgw_slice client_ca_path);
uint8_t kgw_quic_server_ctx_add_sni(uint64_t parent_h, kgw_slice server_name, kgw_slice cert_path, kgw_slice key_path);
uint64_t kgw_quic_listener_new(uint64_t ctx_h, kgw_slice host_s, int32_t port);
int32_t kgw_quic_listener_port(uint64_t listener_h);
int64_t kgw_quic_listener_wait_fd(uint64_t listener_h, int32_t *timeout_ms);
int32_t kgw_quic_listener_poll(uint64_t listener_h, int32_t timeout_ms);
uint64_t kgw_quic_listener_accept(uint64_t listener_h);
void kgw_quic_listener_free(uint64_t listener_h);
uint8_t kgw_quic_conn_peer_ip(uint64_t conn_h, k_rref out);
int32_t kgw_quic_conn_tick(uint64_t conn_h);
uint64_t kgw_quic_conn_accept_stream(uint64_t conn_h, uint8_t *out_is_uni, uint64_t *out_stream_id);
uint64_t kgw_quic_conn_open_uni_stream(uint64_t conn_h);
int64_t kgw_quic_stream_read(uint64_t st_h, k_rref out, int64_t max_bytes);
int64_t kgw_quic_stream_write(uint64_t st_h, kgw_slice data);
uint8_t kgw_quic_stream_conclude(uint64_t st_h);
uint8_t kgw_quic_stream_cancelled(uint64_t st_h);
uint8_t kgw_quic_stream_reset(uint64_t st_h, uint64_t app_err);
void kgw_quic_stream_free(uint64_t st_h);
void kgw_quic_conn_close(uint64_t conn_h, uint64_t app_err);

/* Unified cross-platform TCP/socket primitives (`kgw_sys.c`) so POSIX and Windows share one handle space */
int64_t kgw_net_listen_tcp(kgw_slice host, int32_t port);
int64_t kgw_net_accept(int64_t listener, int32_t timeout_ms);
int64_t kgw_net_connect_tcp(kgw_slice host, int32_t port, int32_t timeout_ms);
int64_t kgw_net_connect_unix(kgw_slice path);
int32_t kgw_net_local_port(int64_t handle);
int64_t kgw_net_read(int64_t handle, k_rref out, int64_t max_bytes);
int64_t kgw_net_read_some(int64_t handle, k_rref out, int64_t max_bytes);
int64_t kgw_net_write(int64_t handle, kgw_slice data);
int64_t kgw_net_write_some(int64_t handle, kgw_slice data);
int32_t kgw_net_poll_read(int64_t handle, int32_t timeout_ms);
uint8_t kgw_net_set_timeout(int64_t handle, int32_t read_ms, int32_t write_ms);
uint8_t kgw_net_shutdown_write(int64_t handle);
void kgw_net_close(int64_t handle);
uint8_t kgw_net_raw_set_nonblock(uint64_t raw, uint8_t on);
uint8_t kgw_net_raw_set_nodelay(uint64_t raw, uint8_t on);
int32_t kgw_net_raw_poll(uint64_t raw, int32_t events, int32_t timeout_ms, int32_t *out_eintr);
int64_t kgw_net_connect_loopback_fast(kgw_slice host, int32_t port, int32_t timeout_ms);

#endif
