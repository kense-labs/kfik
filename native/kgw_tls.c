#include "kgw_native.h"
#include "kgw_compat.h"

#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x30500000L
#include <openssl/quic.h>
#define KGW_HAVE_OSSL_QUIC 1
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// K detached workers publish completion before pthread TLS destructors run.
// Release OpenSSL thread state before the main thread can begin process cleanup.
void kgw_tls_thread_stop(void) {
    OPENSSL_thread_stop();
}

typedef struct {
    char *server_name;
    SSL_CTX *ctx;
} kgw_sni_entry;

typedef struct {
    kgw_sni_entry entries[32];
    int count;
    uint8_t h2_alpn;
    CRYPTO_RWLOCK *quic_lock;
    SSL_CTX *quic_replacement;
} kgw_sni_table;

static CRYPTO_ONCE kgw_sni_once = CRYPTO_ONCE_STATIC_INIT;
static int kgw_sni_ex_idx = -1;

static void kgw_sni_table_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx, long argl, void *argp) {
    (void)parent;
    (void)ad;
    (void)idx;
    (void)argl;
    (void)argp;
    kgw_sni_table *tbl = (kgw_sni_table *)ptr;
    if (!tbl) return;
    for (int i = 0; i < tbl->count; i++) {
        free(tbl->entries[i].server_name);
        if (tbl->entries[i].ctx) SSL_CTX_free(tbl->entries[i].ctx);
    }
    SSL_CTX_free(tbl->quic_replacement);
    if (tbl->quic_lock) CRYPTO_THREAD_lock_free(tbl->quic_lock);
    free(tbl);
}

static void kgw_init_sni_ex_idx(void) {
    kgw_sni_ex_idx = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, kgw_sni_table_free);
}

static kgw_sni_table *kgw_ensure_sni_table(SSL_CTX *parent) {
    CRYPTO_THREAD_run_once(&kgw_sni_once, kgw_init_sni_ex_idx);
    if (kgw_sni_ex_idx < 0) return NULL;
    kgw_sni_table *tbl = (kgw_sni_table *)SSL_CTX_get_ex_data(parent, kgw_sni_ex_idx);
    if (!tbl) {
        tbl = (kgw_sni_table *)calloc(1, sizeof(kgw_sni_table));
        if (!tbl) return NULL;
        if (SSL_CTX_set_ex_data(parent, kgw_sni_ex_idx, tbl) != 1) {
            free(tbl);
            return NULL;
        }
    }
    return tbl;
}

static char kgw_ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static int kgw_ascii_casecmp(const char *a, const char *b) {
    while (*a && *b) {
        char ca = kgw_ascii_lower(*a++);
        char cb = kgw_ascii_lower(*b++);
        if (ca != cb) return (int)(unsigned char)ca - (int)(unsigned char)cb;
    }
    return (int)(unsigned char)kgw_ascii_lower(*a) - (int)(unsigned char)kgw_ascii_lower(*b);
}

static void kgw_sni_apply_ctx(SSL *ssl, SSL_CTX *child) {
    if (!ssl || !child) return;
    if (SSL_set_SSL_CTX(ssl, child) != NULL) return;
    // OpenSSL 3.5 QUIC rejects SSL_set_SSL_CTX on QUIC SSL objects; apply the
    // pre-loaded leaf certificate, intermediate chain, and private key directly.
    X509 *cert = SSL_CTX_get0_certificate(child);
    EVP_PKEY *pkey = SSL_CTX_get0_privatekey(child);
    if (cert) (void)SSL_use_certificate(ssl, cert);
    STACK_OF(X509) *chain = NULL;
    if (SSL_CTX_get0_chain_certs(child, &chain) == 1 && chain) {
        (void)SSL_set1_chain(ssl, chain);
    } else {
        (void)SSL_clear_chain_certs(ssl);
    }
    if (pkey) (void)SSL_use_PrivateKey(ssl, pkey);
}

static int kgw_sni_cb(SSL *ssl, int *ad, void *arg) {
    (void)ad;
    kgw_sni_table *tbl = (kgw_sni_table *)arg;
    if (!tbl) return SSL_TLSEXT_ERR_NOACK;
    const char *sn = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!sn || sn[0] == '\0') return SSL_TLSEXT_ERR_NOACK;

    for (int i = 0; i < tbl->count; i++) {
        const char *pat = tbl->entries[i].server_name;
        if (pat && kgw_ascii_casecmp(pat, sn) == 0) {
            kgw_sni_apply_ctx(ssl, tbl->entries[i].ctx);
            return SSL_TLSEXT_ERR_OK;
        }
    }
    const char *dot = strchr(sn, '.');
    if (dot && dot > sn) {
        for (int i = 0; i < tbl->count; i++) {
            const char *pat = tbl->entries[i].server_name;
            if (pat && pat[0] == '*' && pat[1] == '.' && kgw_ascii_casecmp(pat + 1, dot) == 0) {
                kgw_sni_apply_ctx(ssl, tbl->entries[i].ctx);
                return SSL_TLSEXT_ERR_OK;
            }
        }
    }
    return SSL_TLSEXT_ERR_OK;
}

static uint8_t kgw_copy_path(kgw_slice s, char *buf, size_t cap) {
    if (s.len < 0 || (size_t)s.len >= cap) {
        kgw_set_error("TLS file path exceeds buffer limit");
        return 0;
    }
    for (int64_t i = 0; i < s.len; i++) {
        if (s.data[i] == '\0') return 0;
    }
    if (s.len > 0) memcpy(buf, s.data, (size_t)s.len);
    buf[s.len] = '\0';
    return 1;
}

static int kgw_alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                              const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    static const unsigned char srv_protos[] = "\x02h2\x08http/1.1";
    if (SSL_select_next_proto((unsigned char **)out, outlen,
                              srv_protos, (unsigned int)(sizeof(srv_protos) - 1),
                              in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static SSL_CTX *kgw_tls_server_ctx_base(kgw_slice client_ca_path) {
    char ca[4096];
    if (!kgw_copy_path(client_ca_path, ca, sizeof(ca))) return NULL;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
    SSL_CTX_sess_set_cache_size(ctx, 20480);
    if (ca[0] != '\0') {
        if (SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1) {
            kgw_set_error("failed to load TLS client CA");
            SSL_CTX_free(ctx);
            return NULL;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    }
    return ctx;
}

uint64_t kgw_tls_server_ctx_new(kgw_slice cert_path, kgw_slice key_path, kgw_slice client_ca_path) {
    char cert[4096], key[4096];
    if (!kgw_copy_path(cert_path, cert, sizeof(cert)) || !kgw_copy_path(key_path, key, sizeof(key))) return 0;
    SSL_CTX *ctx = kgw_tls_server_ctx_base(client_ca_path);
    if (!ctx) return 0;
    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        kgw_set_error("failed to load TLS server certificate or key");
        SSL_CTX_free(ctx);
        return 0;
    }
    return (uint64_t)(uintptr_t)ctx;
}

uint64_t kgw_tls_server_ctx_from_pem(kgw_slice cert_pem, kgw_slice key_pem, kgw_slice client_ca_path) {
    if (cert_pem.len <= 0 || cert_pem.len > INT_MAX || key_pem.len <= 0 || key_pem.len > INT_MAX) return 0;
    SSL_CTX *ctx = kgw_tls_server_ctx_base(client_ca_path);
    if (!ctx) return 0;
    BIO *cert_bio = BIO_new_mem_buf(cert_pem.data, (int)cert_pem.len);
    BIO *key_bio = BIO_new_mem_buf(key_pem.data, (int)key_pem.len);
    STACK_OF(X509_INFO) *certs = cert_bio ? PEM_X509_INFO_read_bio(cert_bio, NULL, NULL, NULL) : NULL;
    EVP_PKEY *key = key_bio ? PEM_read_bio_PrivateKey(key_bio, NULL, NULL, NULL) : NULL;
    int ok = key && certs && sk_X509_INFO_num(certs) > 0;
    for (int i = 0; ok && i < sk_X509_INFO_num(certs); i++) {
        X509 *cert = sk_X509_INFO_value(certs, i)->x509;
        ok = cert && (i == 0 ? SSL_CTX_use_certificate(ctx, cert) : SSL_CTX_add1_chain_cert(ctx, cert)) == 1;
    }
    ok = ok && SSL_CTX_use_PrivateKey(ctx, key) == 1 && SSL_CTX_check_private_key(ctx) == 1;
    EVP_PKEY_free(key);
    sk_X509_INFO_pop_free(certs, X509_INFO_free);
    BIO_free(cert_bio);
    BIO_free(key_bio);
    if (!ok) {
        kgw_set_error("invalid TLS certificate chain or key");
        SSL_CTX_free(ctx);
        return 0;
    }
    return (uint64_t)(uintptr_t)ctx;
}

uint8_t kgw_tls_ctx_require_tls13(uint64_t handle) {
    if (!handle) return 0;
    return SSL_CTX_set_min_proto_version((SSL_CTX *)(uintptr_t)handle, TLS1_3_VERSION) == 1;
}

uint8_t kgw_tls_has_pending(uint64_t handle) {
    return handle && SSL_pending((SSL *)(uintptr_t)handle) > 0;
}

uint8_t kgw_tls_server_ctx_add_sni(uint64_t parent_h, kgw_slice server_name, kgw_slice cert_path, kgw_slice key_path) {
    if (!parent_h || server_name.len <= 0 || server_name.len > 511) return 0;
    char sname[512], cert[4096], key[4096];
    if (!kgw_copy_path(server_name, sname, sizeof(sname)) ||
        !kgw_copy_path(cert_path, cert, sizeof(cert)) ||
        !kgw_copy_path(key_path, key, sizeof(key))) {
        return 0;
    }
    SSL_CTX *parent = (SSL_CTX *)(uintptr_t)parent_h;
    kgw_sni_table *tbl = kgw_ensure_sni_table(parent);
    if (!tbl || tbl->count >= 32) {
        kgw_set_error("SNI certificate table capacity exceeded");
        return 0;
    }

    SSL_CTX *child = SSL_CTX_new(TLS_server_method());
    if (!child) return 0;
    SSL_CTX_set_min_proto_version(child, TLS1_2_VERSION);
    SSL_CTX_set_mode(child, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_options(child, SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_session_cache_mode(child, SSL_SESS_CACHE_SERVER);
    SSL_CTX_sess_set_cache_size(child, 20480);
    if (SSL_CTX_use_certificate_chain_file(child, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(child, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(child) != 1) {
        kgw_set_error("failed to load SNI TLS certificate or key");
        SSL_CTX_free(child);
        return 0;
    }
    if (tbl->h2_alpn) {
        SSL_CTX_set_alpn_select_cb(child, kgw_alpn_select_cb, NULL);
    }

    char *sn_copy = (char *)malloc((size_t)server_name.len + 1);
    if (!sn_copy) {
        SSL_CTX_free(child);
        return 0;
    }
    memcpy(sn_copy, sname, (size_t)server_name.len + 1);

    tbl->entries[tbl->count].server_name = sn_copy;
    tbl->entries[tbl->count].ctx = child;
    tbl->count++;
    SSL_CTX_set_tlsext_servername_callback(parent, kgw_sni_cb);
    SSL_CTX_set_tlsext_servername_arg(parent, tbl);
    return 1;
}

void kgw_tls_ctx_enable_h2_alpn(uint64_t ctx_h) {
    if (!ctx_h) return;
    SSL_CTX *ctx = (SSL_CTX *)(uintptr_t)ctx_h;
    SSL_CTX_set_alpn_select_cb(ctx, kgw_alpn_select_cb, NULL);
    kgw_sni_table *tbl = kgw_ensure_sni_table(ctx);
    if (tbl) {
        tbl->h2_alpn = 1;
        for (int i = 0; i < tbl->count; i++) {
            if (tbl->entries[i].ctx) {
                SSL_CTX_set_alpn_select_cb(tbl->entries[i].ctx, kgw_alpn_select_cb, NULL);
            }
        }
    }
}

uint64_t kgw_tls_client_ctx_for_kube(kgw_slice ca_path, kgw_slice client_cert_path, kgw_slice client_key_path, uint8_t insecure) {
    char ca[4096], cert[4096], key[4096];
    if (!kgw_copy_path(ca_path, ca, sizeof(ca)) ||
        !kgw_copy_path(client_cert_path, cert, sizeof(cert)) ||
        !kgw_copy_path(client_key_path, key, sizeof(key))) {
        return 0;
    }
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 0;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (insecure) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else if (ca[0] != '\0') {
        if (SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1) {
            kgw_set_error("failed to load TLS CA");
            SSL_CTX_free(ctx);
            return 0;
        }
    } else {
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            kgw_set_error("failed to load system TLS trust store");
            SSL_CTX_free(ctx);
            return 0;
        }
    }
    if (!insecure) SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (cert[0] != '\0') {
        const char *key_p = (key[0] != '\0') ? key : cert;
        if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx, key_p, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ctx) != 1) {
            kgw_set_error("failed to load TLS client identity");
            SSL_CTX_free(ctx);
            return 0;
        }
    }
    return (uint64_t)(uintptr_t)ctx;
}

uint64_t kgw_tls_client_ctx_new(kgw_slice ca_path, kgw_slice client_cert_path, kgw_slice client_key_path) {
    return kgw_tls_client_ctx_for_kube(ca_path, client_cert_path, client_key_path, 0);
}

uint8_t kgw_tls_ctx_retain(uint64_t ctx_h) {
    return ctx_h == 0 || SSL_CTX_up_ref((SSL_CTX *)(uintptr_t)ctx_h) == 1;
}

void kgw_tls_ctx_free(uint64_t ctx_h) {
    if (ctx_h) {
        SSL_CTX_free((SSL_CTX *)(uintptr_t)ctx_h);
    }
}

uint64_t kgw_tls_server_prepare(uint64_t ctx_h, int64_t net_handle) {
    if (!ctx_h || net_handle <= 0) return 0;
    SSL_CTX *ctx = (SSL_CTX *)(uintptr_t)ctx_h;
    SSL *ssl = SSL_new(ctx);
    if (!ssl) return 0;
    if (SSL_set_fd(ssl, (int)(net_handle - 1)) != 1) {
        SSL_free(ssl);
        return 0;
    }
    return (uint64_t)(uintptr_t)ssl;
}

uint64_t kgw_tls_accept(uint64_t ctx_h, int64_t net_handle) {
    uint64_t handle = kgw_tls_server_prepare(ctx_h, net_handle);
    if (!handle) return 0;
    if (kgw_tls_server_handshake_step(handle) != 1) {
        kgw_set_error("TLS handshake failed");
        SSL_free((SSL *)(uintptr_t)handle);
        return 0;
    }
    return handle;
}

uint64_t kgw_tls_client_prepare(uint64_t ctx_h, int64_t net_handle, kgw_slice sni_host, uint8_t h2) {
    if (!ctx_h || net_handle <= 0) return 0;
    char host[512];
    if (!kgw_copy_path(sni_host, host, sizeof(host))) return 0;
    SSL_CTX *ctx = (SSL_CTX *)(uintptr_t)ctx_h;
    SSL *ssl = SSL_new(ctx);
    if (!ssl) return 0;
    if (SSL_set_fd(ssl, (int)(net_handle - 1)) != 1) {
        SSL_free(ssl);
        return 0;
    }
    const unsigned char h2_protocol[] = {2, 'h', '2'};
    if (h2 && SSL_set_alpn_protos(ssl, h2_protocol, sizeof(h2_protocol)) != 0) {
        SSL_free(ssl);
        return 0;
    }
    if (host[0] != '\0') {
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        if (X509_VERIFY_PARAM_set1_ip_asc(param, host) != 1 &&
            (SSL_set_tlsext_host_name(ssl, host) != 1 || X509_VERIFY_PARAM_set1_host(param, host, 0) != 1)) {
            SSL_free(ssl);
            return 0;
        }
    }
    return (uint64_t)(uintptr_t)ssl;
}

static int32_t kgw_tls_result(SSL *ssl, int status) {
    if (status > 0) return status;
    int error = SSL_get_error(ssl, status);
    if (error == SSL_ERROR_ZERO_RETURN) return 0;
    if (error == SSL_ERROR_WANT_READ) return -2;
    if (error == SSL_ERROR_WANT_WRITE) return -3;
    return -1;
}

int32_t kgw_tls_server_handshake_step(uint64_t ssl_h) {
    if (!ssl_h) return -1;
    SSL *ssl = (SSL *)(uintptr_t)ssl_h;
    ERR_clear_error();
    int status = SSL_accept(ssl);
    return kgw_tls_result(ssl, status);
}

int32_t kgw_tls_client_handshake_step(uint64_t ssl_h) {
    if (!ssl_h) return -1;
    SSL *ssl = (SSL *)(uintptr_t)ssl_h;
    ERR_clear_error();
    int status = SSL_connect(ssl);
    return kgw_tls_result(ssl, status);
}

uint64_t kgw_tls_connect(uint64_t ctx_h, int64_t net_handle, kgw_slice sni_host) {
    uint64_t handle = kgw_tls_client_prepare(ctx_h, net_handle, sni_host, 0);
    if (!handle) return 0;
    if (kgw_tls_client_handshake_step(handle) != 1) {
        kgw_set_error("TLS client connect failed");
        SSL_free((SSL *)(uintptr_t)handle);
        return 0;
    }
    return handle;
}

int64_t kgw_tls_read(uint64_t ssl_h, k_rref out, int64_t max_bytes) {
    if (!ssl_h || max_bytes <= 0) return -1;
    SSL *ssl = (SSL *)(uintptr_t)ssl_h;
    uint8_t buf[16384];
    int want = (int)(max_bytes > (int64_t)sizeof(buf) ? (int64_t)sizeof(buf) : max_bytes);
    ERR_clear_error();
    int n = SSL_read(ssl, buf, want);
    if (n > 0) {
        k_bld_append(out, buf, (int64_t)n);
        return (int64_t)n;
    }
    return kgw_tls_result(ssl, n);
}

void kgw_tls_resume_writes(uint64_t ssl_h) {
    if (ssl_h) SSL_set_mode((SSL *)(uintptr_t)ssl_h, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
}

int64_t kgw_tls_write_some(uint64_t ssl_h, kgw_slice data) {
    if (!ssl_h || data.len <= 0) return -1;
    SSL *ssl = (SSL *)(uintptr_t)ssl_h;
    int chunk = (int)(data.len > 65536 ? 65536 : data.len);
    ERR_clear_error();
    int n = SSL_write(ssl, data.data, chunk);
    return kgw_tls_result(ssl, n);
}

int64_t kgw_tls_write(uint64_t ssl_h, kgw_slice data) {
    if (!ssl_h || data.len < 0) return -1;
    if (data.len == 0) return 0;
    SSL *ssl = (SSL *)(uintptr_t)ssl_h;
    int64_t total = 0;
    while (total < data.len) {
        int chunk = (int)((data.len - total) > 65536 ? 65536 : (data.len - total));
        int n = SSL_write(ssl, data.data + total, chunk);
        if (n <= 0) return -1;
        total += n;
    }
    return total;
}

int32_t kgw_tls_shutdown_write(uint64_t ssl_h) {
    if (!ssl_h) return -1;
    SSL *ssl = (SSL *)(uintptr_t)ssl_h;
    ERR_clear_error();
    int status = SSL_shutdown(ssl);
    // 0 means our close_notify was sent; SSL_read drains the other half.
    return status >= 0 ? 1 : kgw_tls_result(ssl, status);
}

void kgw_tls_close(uint64_t ssl_h) {
    if (ssl_h) {
        SSL *ssl = (SSL *)(uintptr_t)ssl_h;
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
}

void kgw_tls_discard(uint64_t ssl_h) {
    if (ssl_h) SSL_free((SSL *)(uintptr_t)ssl_h);
}

uint8_t kgw_tls_alpn_proto(uint64_t ssl_h, k_rref out) {
    if (!ssl_h) return 0;
    const unsigned char *data = NULL;
    unsigned int len = 0;
    SSL_get0_alpn_selected((const SSL *)(uintptr_t)ssl_h, &data, &len);
    if (data && len > 0) {
        k_bld_append(out, data, (int64_t)len);
        return 1;
    }
    return 0;
}

/* ============================================================================
 * Native OpenSSL 3.5+ RFC 9000 QUIC Server Transport Shims (for Pure-K HTTP/3)
 * ============================================================================ */

uint8_t kgw_quic_supported(void) {
#ifdef KGW_HAVE_OSSL_QUIC
    return 1;
#else
    return 0;
#endif
}

#ifdef KGW_HAVE_OSSL_QUIC

static int kgw_h3_alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                                 const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    static const unsigned char srv_protos[] = "\x02h3";
    if (SSL_select_next_proto((unsigned char **)out, outlen,
                              srv_protos, (unsigned int)(sizeof(srv_protos) - 1),
                              in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

typedef struct {
    const void *data;
    size_t len;
    int family;
    unsigned char addr[16];
} kgw_quic_destination;

typedef struct {
    SSL_CTX *ctx;
    SSL *listener;
    kgw_sock_t fd;
    size_t unresolved, count;
    kgw_quic_destination batch[64];
} kgw_quic_listener;

typedef struct {
    SSL *ssl;
    kgw_quic_listener *listener;
    char ip[INET6_ADDRSTRLEN];
} kgw_quic_connection;

// A UDP BIO serves many clients. OpenSSL 3.5 exposes the destination on
// BIO_sendmmsg and then reports the same outbound datagram on the sending
// connection's message callback. Match the exact buffer in that batch,
// never an arbitrary last sender on the shared socket. Both callbacks run
// synchronously on the listener worker and retain no packet contents.
static long kgw_quic_sent(BIO *bio, int op, const char *args, size_t len,
                          int argi, long argl, int ret, size_t *processed) {
    (void)len; (void)argi; (void)argl; (void)processed;
    if (op != (BIO_CB_SENDMMSG | BIO_CB_RETURN)) return ret;
    kgw_quic_listener *ql = (kgw_quic_listener *)BIO_get_callback_arg(bio);
    ql->count = 0;
    if (ret <= 0 || !ql->unresolved || !args) return ret;
    const BIO_MMSG_CB_ARGS *batch = (const BIO_MMSG_CB_ARGS *)args;
    if (!batch->msgs_processed || !batch->msg) return ret;
    for (size_t i = 0; i < *batch->msgs_processed && i < sizeof(ql->batch) / sizeof(ql->batch[0]); ++i) {
        const BIO_MSG *m = (const BIO_MSG *)((const char *)batch->msg + i * batch->stride);
        if (!m->peer || !m->data) continue;
        kgw_quic_destination *dst = &ql->batch[ql->count];
        dst->family = BIO_ADDR_family(m->peer);
        size_t n = sizeof(dst->addr);
        if (!BIO_ADDR_rawaddress(m->peer, dst->addr, &n)) continue;
        if (!((dst->family == AF_INET && n == 4) || (dst->family == AF_INET6 && n == 16))) continue;
        dst->data = m->data;
        dst->len = m->data_len;
        ql->count++;
    }
    return ret;
}

static void kgw_quic_identify_peer(int outgoing, int version, int type,
                                   const void *data, size_t len, SSL *ssl, void *arg) {
    (void)version;
    if (!outgoing || type != SSL3_RT_QUIC_DATAGRAM || !arg) return;
    kgw_quic_connection *c = (kgw_quic_connection *)arg;
    if (c->ssl != ssl || c->ip[0]) return;
    kgw_quic_listener *ql = c->listener;
    for (size_t i = 0; i < ql->count; ++i) {
        kgw_quic_destination *dst = &ql->batch[i];
        if (dst->data != data || dst->len != len) continue;
        if (inet_ntop(dst->family, dst->addr, c->ip, sizeof(c->ip))) {
            ql->unresolved--;
            dst->data = NULL;
        }
        break;
    }
}

// SSL listeners retain their original context. Pin the latest immutable
// certificate set during this handshake only. Each SSL retains its own
// certificate, key, trust store and SNI child references after the callback.
static int kgw_quic_sni_cb(SSL *ssl, int *ad, void *arg) {
    kgw_sni_table *tbl = (kgw_sni_table *)arg;
    if (!CRYPTO_THREAD_read_lock(tbl->quic_lock)) return SSL_TLSEXT_ERR_ALERT_FATAL;
    SSL_CTX *next = tbl->quic_replacement;
    int result = SSL_TLSEXT_ERR_ALERT_FATAL;
    if (!next) {
        result = kgw_sni_cb(ssl, ad, tbl);
    } else {
        STACK_OF(X509) *chain = NULL;
        SSL_CTX_get0_chain_certs(next, &chain);
        if (SSL_use_cert_and_key(ssl, SSL_CTX_get0_certificate(next),
                                 SSL_CTX_get0_privatekey(next), chain, 1) == 1 &&
            SSL_set1_verify_cert_store(ssl, SSL_CTX_get_cert_store(next)) == 1) {
            SSL_set_verify(ssl, SSL_CTX_get_verify_mode(next), SSL_CTX_get_verify_callback(next));
            result = kgw_sni_cb(ssl, ad, SSL_CTX_get_ex_data(next, kgw_sni_ex_idx));
        }
    }
    CRYPTO_THREAD_unlock(tbl->quic_lock);
    return result;
}

// Takes ownership of the staged context. Called only at commit, never
// during staging, so a failed update leaves all handshakes unchanged.
void kgw_quic_ctx_replace(uint64_t parent_h, uint64_t replacement_h) {
    SSL_CTX *parent = (SSL_CTX *)(uintptr_t)parent_h;
    SSL_CTX *next = (SSL_CTX *)(uintptr_t)replacement_h;
    kgw_sni_table *tbl = SSL_CTX_get_ex_data(parent, kgw_sni_ex_idx);
    if (!CRYPTO_THREAD_write_lock(tbl->quic_lock)) {
        SSL_CTX_free(next);
        kgw_set_error("failed to lock QUIC certificate set");
        return;
    }
    SSL_CTX *previous = tbl->quic_replacement;
    tbl->quic_replacement = next;
    CRYPTO_THREAD_unlock(tbl->quic_lock);
    SSL_CTX_free(previous);
}

static SSL_CTX *kgw_quic_server_ctx_base(kgw_slice client_ca_path) {
    char ca[4096];
    if (!kgw_copy_path(client_ca_path, ca, sizeof(ca))) return NULL;
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx) return NULL;
    kgw_sni_table *tbl = kgw_ensure_sni_table(ctx);
    if (!tbl || !(tbl->quic_lock = CRYPTO_THREAD_lock_new())) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_tlsext_servername_callback(ctx, kgw_quic_sni_cb);
    SSL_CTX_set_tlsext_servername_arg(ctx, tbl);
    /* A suspended K stream can resume at a different buffer address. */
    SSL_CTX_set_mode(ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_alpn_select_cb(ctx, kgw_h3_alpn_select_cb, NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
    SSL_CTX_sess_set_cache_size(ctx, 20480);
    if (ca[0] != '\0') {
        if (SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1) {
            kgw_set_error("failed to load QUIC client CA");
            SSL_CTX_free(ctx);
            return NULL;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    }
    return ctx;
}

uint64_t kgw_quic_server_ctx_new(kgw_slice cert_path, kgw_slice key_path, kgw_slice client_ca_path) {
    char cert[4096], key[4096];
    if (!kgw_copy_path(cert_path, cert, sizeof(cert)) || !kgw_copy_path(key_path, key, sizeof(key))) return 0;
    SSL_CTX *ctx = kgw_quic_server_ctx_base(client_ca_path);
    if (!ctx) return 0;
    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        kgw_set_error("failed to load QUIC server certificate or key");
        SSL_CTX_free(ctx);
        return 0;
    }
    return (uint64_t)(uintptr_t)ctx;
}

uint64_t kgw_quic_server_ctx_from_pem(kgw_slice cert_pem, kgw_slice key_pem, kgw_slice client_ca_path) {
    if (cert_pem.len <= 0 || cert_pem.len > INT_MAX || key_pem.len <= 0 || key_pem.len > INT_MAX) return 0;
    SSL_CTX *ctx = kgw_quic_server_ctx_base(client_ca_path);
    if (!ctx) return 0;
    BIO *cert_bio = BIO_new_mem_buf(cert_pem.data, (int)cert_pem.len);
    BIO *key_bio = BIO_new_mem_buf(key_pem.data, (int)key_pem.len);
    STACK_OF(X509_INFO) *certs = cert_bio ? PEM_X509_INFO_read_bio(cert_bio, NULL, NULL, NULL) : NULL;
    EVP_PKEY *key = key_bio ? PEM_read_bio_PrivateKey(key_bio, NULL, NULL, NULL) : NULL;
    int ok = key && certs && sk_X509_INFO_num(certs) > 0;
    for (int i = 0; ok && i < sk_X509_INFO_num(certs); i++) {
        X509 *cert = sk_X509_INFO_value(certs, i)->x509;
        ok = cert && (i == 0 ? SSL_CTX_use_certificate(ctx, cert) : SSL_CTX_add1_chain_cert(ctx, cert)) == 1;
    }
    ok = ok && SSL_CTX_use_PrivateKey(ctx, key) == 1 && SSL_CTX_check_private_key(ctx) == 1;
    EVP_PKEY_free(key);
    sk_X509_INFO_pop_free(certs, X509_INFO_free);
    BIO_free(cert_bio);
    BIO_free(key_bio);
    if (!ok) {
        kgw_set_error("invalid QUIC certificate chain or key");
        SSL_CTX_free(ctx);
        return 0;
    }
    return (uint64_t)(uintptr_t)ctx;
}

uint8_t kgw_quic_server_ctx_add_sni(uint64_t parent_h, kgw_slice server_name, kgw_slice cert_path, kgw_slice key_path) {
    if (!parent_h || server_name.len <= 0 || server_name.len > 511) return 0;
    char sname[512], cert[4096], key[4096];
    if (!kgw_copy_path(server_name, sname, sizeof(sname)) ||
        !kgw_copy_path(cert_path, cert, sizeof(cert)) ||
        !kgw_copy_path(key_path, key, sizeof(key))) {
        return 0;
    }
    SSL_CTX *parent = (SSL_CTX *)(uintptr_t)parent_h;
    kgw_sni_table *tbl = kgw_ensure_sni_table(parent);
    if (!tbl || tbl->count >= 32) {
        kgw_set_error("QUIC SNI certificate table capacity exceeded");
        return 0;
    }
    // OpenSSL 3.5 QUIC executes SNI callbacks on the inner TLS 1.3 handshake SSL
    // (TLS_server_method), so the SNI child CTX must use TLS_server_method.
    SSL_CTX *child = SSL_CTX_new(TLS_server_method());
    if (!child) return 0;
    SSL_CTX_set_alpn_select_cb(child, kgw_h3_alpn_select_cb, NULL);
    SSL_CTX_set_session_cache_mode(child, SSL_SESS_CACHE_SERVER);
    SSL_CTX_sess_set_cache_size(child, 20480);
    if (SSL_CTX_use_certificate_chain_file(child, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(child, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(child) != 1) {
        kgw_set_error("failed to load QUIC SNI certificate or key");
        SSL_CTX_free(child);
        return 0;
    }
    char *sn_copy = (char *)malloc((size_t)server_name.len + 1);
    if (!sn_copy) {
        SSL_CTX_free(child);
        return 0;
    }
    memcpy(sn_copy, sname, (size_t)server_name.len + 1);
    tbl->entries[tbl->count].server_name = sn_copy;
    tbl->entries[tbl->count].ctx = child;
    tbl->count++;
    return 1;
}

static kgw_sock_t kgw_quic_bind_udp(const char *host, int32_t port) {
    kgw_wsa_ensure();
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", (int)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    hints.ai_flags = AI_PASSIVE;
    struct addrinfo *res = NULL;
    const char *node = (host && host[0] != '\0') ? host : "0.0.0.0";
    if (getaddrinfo(node, port_str, &hints, &res) != 0 || !res) return KGW_INVALID_SOCK;
    kgw_sock_t fd = KGW_INVALID_SOCK;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        kgw_sock_t s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (!kgw_sock_valid(s)) continue;
        int one = 1;
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
#ifdef SO_REUSEPORT
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEPORT, (const char *)&one, sizeof(one));
#endif
        int buf_sz = 4 * 1024 * 1024;
        (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&buf_sz, sizeof(buf_sz));
        (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&buf_sz, sizeof(buf_sz));
        if (p->ai_family == AF_INET6 && strcmp(node, "::") == 0) {
            int zero = 0;
            (void)setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&zero, sizeof(zero));
        }
        (void)kgw_sock_set_nonblock(s, 1);
        if (bind(s, p->ai_addr, (int)p->ai_addrlen) == 0) {
            fd = s;
            break;
        }
        kgw_sock_close(s);
    }
    freeaddrinfo(res);
    return fd;
}

uint64_t kgw_quic_listener_new(uint64_t ctx_h, kgw_slice host_s, int32_t port) {
    if (!ctx_h || port < 0 || port > 65535) return 0;
    char host[512];
    if (!kgw_copy_path(host_s, host, sizeof(host))) return 0;
    kgw_sock_t fd = kgw_quic_bind_udp(host, port);
    if (!kgw_sock_valid(fd)) {
        kgw_set_error("failed to bind QUIC UDP socket");
        return 0;
    }
    SSL_CTX *ctx = (SSL_CTX *)(uintptr_t)ctx_h;
    if (SSL_CTX_up_ref(ctx) != 1) {
        kgw_sock_close(fd);
        return 0;
    }
    SSL *listener = SSL_new_listener(ctx, 0);
    if (!listener) {
        SSL_CTX_free(ctx);
        kgw_sock_close(fd);
        return 0;
    }
    BIO *bio = BIO_new_dgram((int)fd, BIO_CLOSE);
    if (!bio) {
        SSL_free(listener);
        SSL_CTX_free(ctx);
        kgw_sock_close(fd);
        return 0;
    }
    SSL_set_bio(listener, bio, bio);
    if (SSL_set_blocking_mode(listener, 0) != 1 || SSL_listen(listener) != 1) {
        kgw_set_error("failed to start OpenSSL QUIC listener");
        SSL_free(listener);
        SSL_CTX_free(ctx);
        return 0;
    }
    kgw_quic_listener *ql = (kgw_quic_listener *)calloc(1, sizeof(*ql));
    if (!ql) {
        SSL_free(listener);
        SSL_CTX_free(ctx);
        return 0;
    }
    ql->ctx = ctx;
    ql->listener = listener;
    ql->fd = fd;
    BIO_set_callback_arg(bio, (char *)ql);
    BIO_set_callback_ex(bio, kgw_quic_sent);
    return (uint64_t)(uintptr_t)ql;
}

int32_t kgw_quic_listener_port(uint64_t listener_h) {
    if (!listener_h) return 0;
    kgw_quic_listener *ql = (kgw_quic_listener *)(uintptr_t)listener_h;
    struct sockaddr_storage sa;
    socklen_t slen = sizeof(sa);
    if (getsockname(ql->fd, (struct sockaddr *)&sa, &slen) != 0) return 0;
    if (sa.ss_family == AF_INET) return (int32_t)ntohs(((struct sockaddr_in *)&sa)->sin_port);
    if (sa.ss_family == AF_INET6) return (int32_t)ntohs(((struct sockaddr_in6 *)&sa)->sin6_port);
    return 0;
}

int64_t kgw_quic_listener_wait_fd(uint64_t listener_h, int32_t *timeout_ms) {
    if (!listener_h || !timeout_ms) return 0;
    kgw_quic_listener *ql = (kgw_quic_listener *)(uintptr_t)listener_h;
    int wait_ms = *timeout_ms;
    if (wait_ms == 0) return (int64_t)ql->fd + 1;
    struct timeval tv;
    int is_inf = 1;
    if (SSL_get_event_timeout(ql->listener, &tv, &is_inf) == 1 && !is_inf) {
        int64_t ev_ms = (int64_t)tv.tv_sec * 1000LL + (int64_t)(tv.tv_usec + 999) / 1000LL;
        if (ev_ms < 0) ev_ms = 0;
        if (wait_ms < 0 || ev_ms < (int64_t)wait_ms) wait_ms = (int)ev_ms;
    }
    *timeout_ms = wait_ms;
    return (int64_t)ql->fd + 1;
}

int32_t kgw_quic_listener_poll(uint64_t listener_h, int32_t timeout_ms) {
    if (!listener_h) return -1;
    kgw_quic_listener *ql = (kgw_quic_listener *)(uintptr_t)listener_h;
    /* Drain once per turn. Reading before a blocking poll can consume the
     * datagram that should wake it and delay dispatch until the timer fires. */
    if (timeout_ms == 0) {
        return SSL_handle_events(ql->listener) == 1 ? 0 : -1;
    }
    int32_t wait_ms = timeout_ms;
    if (kgw_quic_listener_wait_fd(listener_h, &wait_ms) <= 0) return -1;
    kgw_pollfd_t pfd;
    pfd.fd = ql->fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int rc = kgw_poll(&pfd, 1, wait_ms);
    if (rc < 0 && !kgw_sock_is_eintr(kgw_sock_errno())) return -1;
    if (SSL_handle_events(ql->listener) != 1) return -1;
    return rc > 0 ? 1 : 0;
}

uint64_t kgw_quic_listener_accept(uint64_t listener_h) {
    if (!listener_h) return 0;
    kgw_quic_listener *ql = (kgw_quic_listener *)(uintptr_t)listener_h;
    /* SSL_handle_events already drained the shared UDP socket this turn. */
    if (SSL_get_accept_connection_queue_len(ql->listener) == 0) return 0;
    SSL *conn = SSL_accept_connection(ql->listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    if (!conn) return 0;
    /* The K worker pumps the listener before dispatch, after a batch of
     * writes and at timer expiry. Avoid another UDP drain on every stream
     * read/write. Nonblocking streams inherit the connection's mode. */
    if (SSL_set_blocking_mode(conn, 0) != 1 ||
        SSL_set_event_handling_mode(conn, SSL_VALUE_EVENT_HANDLING_MODE_EXPLICIT) != 1 ||
        SSL_set_incoming_stream_policy(conn, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0) != 1 ||
        SSL_set_default_stream_mode(conn, SSL_DEFAULT_STREAM_MODE_NONE) != 1) {
        SSL_free(conn);
        return 0;
    }
    kgw_quic_connection *c = calloc(1, sizeof(*c));
    if (!c) { SSL_free(conn); return 0; }
    c->ssl = conn;
    c->listener = ql;
    ql->unresolved++;
    SSL_set_msg_callback_arg(conn, c);
    SSL_set_msg_callback(conn, kgw_quic_identify_peer);
    return (uint64_t)(uintptr_t)c;
}

uint8_t kgw_quic_conn_peer_ip(uint64_t conn_h, k_rref out) {
    kgw_quic_connection *c = (kgw_quic_connection *)(uintptr_t)conn_h;
    if (!c || !c->ip[0]) return 0;
    SSL_set_msg_callback(c->ssl, NULL);
    k_bld_append(out, c->ip, (int64_t)strlen(c->ip));
    return 1;
}

void kgw_quic_listener_free(uint64_t listener_h) {
    if (!listener_h) return;
    kgw_quic_listener *ql = (kgw_quic_listener *)(uintptr_t)listener_h;
    if (ql->listener) SSL_free(ql->listener);
    if (ql->ctx) SSL_CTX_free(ql->ctx);
    free(ql);
}

int32_t kgw_quic_conn_tick(uint64_t conn_h) {
    if (!conn_h) return 0;
    SSL *conn = ((kgw_quic_connection *)(uintptr_t)conn_h)->ssl;
    SSL_CONN_CLOSE_INFO cc_info;
    if (SSL_get_conn_close_info(conn, &cc_info, sizeof(cc_info)) == 1) return 0;
    if ((SSL_get_shutdown(conn) & SSL_RECEIVED_SHUTDOWN) != 0) return 0;
    /* 0 is closed, 1 still handshaking, 2 ready for server streams. */
    return SSL_is_init_finished(conn) ? 2 : 1;
}

uint64_t kgw_quic_conn_accept_stream(uint64_t conn_h, uint8_t *out_is_uni, uint64_t *out_stream_id) {
    if (out_is_uni) *out_is_uni = 0;
    if (out_stream_id) *out_stream_id = 0;
    if (!conn_h) return 0;
    SSL *conn = ((kgw_quic_connection *)(uintptr_t)conn_h)->ssl;
    if (SSL_get_accept_stream_queue_len(conn) == 0) return 0;
    SSL *st = SSL_accept_stream(conn, SSL_ACCEPT_STREAM_NO_BLOCK);
    if (!st) return 0;
    (void)SSL_set_blocking_mode(st, 0);
    int stype = SSL_get_stream_type(st);
    if (out_is_uni) *out_is_uni = (stype != SSL_STREAM_TYPE_BIDI) ? 1 : 0;
    if (out_stream_id) *out_stream_id = SSL_get_stream_id(st);
    return (uint64_t)(uintptr_t)st;
}

uint64_t kgw_quic_conn_open_uni_stream(uint64_t conn_h) {
    if (!conn_h) return 0;
    SSL *conn = ((kgw_quic_connection *)(uintptr_t)conn_h)->ssl;
    /* The worker opens the control stream only after the handshake. The
     * peer may still delay its initial grant of unidirectional streams. */
    SSL *st = SSL_new_stream(conn, SSL_STREAM_FLAG_UNI | SSL_STREAM_FLAG_NO_BLOCK | SSL_STREAM_FLAG_ADVANCE);
    if (!st) return 0;
    (void)SSL_set_blocking_mode(st, 0);
    return (uint64_t)(uintptr_t)st;
}

int64_t kgw_quic_stream_read(uint64_t st_h, k_rref out, int64_t max_bytes) {
    if (!st_h || max_bytes <= 0) return -1;
    SSL *st = (SSL *)(uintptr_t)st_h;
    uint8_t buf[16384];
    size_t want = (size_t)(max_bytes > (int64_t)sizeof(buf) ? (int64_t)sizeof(buf) : max_bytes);
    size_t got = 0;
    ERR_clear_error();
    int rc = SSL_read_ex(st, buf, want, &got);
    if (rc == 1) {
        if (got > 0) k_bld_append(out, buf, (int64_t)got);
        return (int64_t)got;
    }
    int err = SSL_get_error(st, 0);
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return -2;
    return -1;
}

int64_t kgw_quic_stream_write(uint64_t st_h, kgw_slice data) {
    if (!st_h || data.len < 0) return -1;
    if (data.len == 0) return 0;
    SSL *st = (SSL *)(uintptr_t)st_h;
    size_t chunk = (size_t)(data.len > 65536 ? 65536 : data.len);
    size_t sent = 0;
    ERR_clear_error();
    int rc = SSL_write_ex(st, data.data, chunk, &sent);
    if (rc == 1) return (int64_t)sent;
    int err = SSL_get_error(st, 0);
    if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) return -2;
    return -1;
}

uint8_t kgw_quic_stream_conclude(uint64_t st_h) {
    if (!st_h) return 0;
    return SSL_stream_conclude((SSL *)(uintptr_t)st_h, 0) == 1 ? 1 : 0;
}

uint8_t kgw_quic_stream_cancelled(uint64_t st_h) {
    if (!st_h) return 1;
    SSL *st = (SSL *)(uintptr_t)st_h;
    /* OpenSSL may already have sent RESET_STREAM in response to STOP_SENDING. */
    int state = SSL_get_stream_write_state(st);
    return state == SSL_STREAM_STATE_RESET_REMOTE || state == SSL_STREAM_STATE_RESET_LOCAL ||
           state == SSL_STREAM_STATE_CONN_CLOSED ||
           SSL_get_stream_read_state(st) == SSL_STREAM_STATE_RESET_REMOTE;
}

uint8_t kgw_quic_stream_reset(uint64_t st_h, uint64_t app_err) {
    if (!st_h) return 0;
    SSL_STREAM_RESET_ARGS args;
    memset(&args, 0, sizeof(args));
    args.quic_error_code = app_err;
    return SSL_stream_reset((SSL *)(uintptr_t)st_h, &args, sizeof(args)) == 1 ? 1 : 0;
}

void kgw_quic_stream_free(uint64_t st_h) {
    if (st_h) SSL_free((SSL *)(uintptr_t)st_h);
}

void kgw_quic_conn_close(uint64_t conn_h, uint64_t app_err) {
    if (!conn_h) return;
    SSL *conn = ((kgw_quic_connection *)(uintptr_t)conn_h)->ssl;
    kgw_quic_connection *c = (kgw_quic_connection *)(uintptr_t)conn_h;
    if (!c->ip[0]) c->listener->unresolved--;
    SSL_set_msg_callback(conn, NULL);
    SSL_set_msg_callback_arg(conn, NULL);
    free(c);
    SSL_SHUTDOWN_EX_ARGS args;
    memset(&args, 0, sizeof(args));
    args.quic_error_code = app_err;
    (void)SSL_shutdown_ex(conn, SSL_SHUTDOWN_FLAG_RAPID, &args, sizeof(args));
    SSL_free(conn);
}

#else

void kgw_quic_ctx_replace(uint64_t parent_h, uint64_t replacement_h) {
    (void)parent_h;
    SSL_CTX_free((SSL_CTX *)(uintptr_t)replacement_h);
}

uint64_t kgw_quic_server_ctx_new(kgw_slice cert_path, kgw_slice key_path, kgw_slice client_ca_path) {
    (void)cert_path; (void)key_path; (void)client_ca_path;
    kgw_set_error("HTTP/3 QUIC server requires OpenSSL 3.5+");
    return 0;
}
uint64_t kgw_quic_server_ctx_from_pem(kgw_slice cert_pem, kgw_slice key_pem, kgw_slice client_ca_path) {
    (void)cert_pem; (void)key_pem; (void)client_ca_path;
    kgw_set_error("HTTP/3 QUIC server requires OpenSSL 3.5+");
    return 0;
}
uint8_t kgw_quic_server_ctx_add_sni(uint64_t parent_h, kgw_slice server_name, kgw_slice cert_path, kgw_slice key_path) {
    (void)parent_h; (void)server_name; (void)cert_path; (void)key_path;
    return 0;
}
uint64_t kgw_quic_listener_new(uint64_t ctx_h, kgw_slice host_s, int32_t port) {
    (void)ctx_h; (void)host_s; (void)port;
    kgw_set_error("HTTP/3 QUIC server requires OpenSSL 3.5+");
    return 0;
}
int32_t kgw_quic_listener_port(uint64_t listener_h) { (void)listener_h; return 0; }
int64_t kgw_quic_listener_wait_fd(uint64_t listener_h, int32_t *timeout_ms) { (void)listener_h; (void)timeout_ms; return 0; }
int32_t kgw_quic_listener_poll(uint64_t listener_h, int32_t timeout_ms) { (void)listener_h; (void)timeout_ms; return -1; }
uint64_t kgw_quic_listener_accept(uint64_t listener_h) { (void)listener_h; return 0; }
void kgw_quic_listener_free(uint64_t listener_h) { (void)listener_h; }
uint8_t kgw_quic_conn_peer_ip(uint64_t conn_h, k_rref out) { (void)conn_h; (void)out; return 0; }
int32_t kgw_quic_conn_tick(uint64_t conn_h) { (void)conn_h; return 0; }
uint64_t kgw_quic_conn_accept_stream(uint64_t conn_h, uint8_t *out_is_uni, uint64_t *out_stream_id) {
    (void)conn_h; if (out_is_uni) *out_is_uni = 0; if (out_stream_id) *out_stream_id = 0; return 0;
}
uint64_t kgw_quic_conn_open_uni_stream(uint64_t conn_h) { (void)conn_h; return 0; }
int64_t kgw_quic_stream_read(uint64_t st_h, k_rref out, int64_t max_bytes) { (void)st_h; (void)out; (void)max_bytes; return -1; }
int64_t kgw_quic_stream_write(uint64_t st_h, kgw_slice data) { (void)st_h; (void)data; return -1; }
uint8_t kgw_quic_stream_conclude(uint64_t st_h) { (void)st_h; return 0; }
uint8_t kgw_quic_stream_cancelled(uint64_t st_h) { (void)st_h; return 1; }
uint8_t kgw_quic_stream_reset(uint64_t st_h, uint64_t app_err) { (void)st_h; (void)app_err; return 0; }
void kgw_quic_stream_free(uint64_t st_h) { (void)st_h; }
void kgw_quic_conn_close(uint64_t conn_h, uint64_t app_err) { (void)conn_h; (void)app_err; }

#endif
